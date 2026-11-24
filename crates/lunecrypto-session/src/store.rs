//! Account and session envelopes v1 (D74): `header(4, kind) ‖ aead_box v1(key, inner,
//! aad = header)` over a fixed-field inner layout with bounded counts.
//!
//! Parsing an inner layout fails closed: a count over its bound, a truncation, a trailing
//! byte, an unknown role or flag value, an id out of order (the layouts are canonical, so
//! `encode(decode(x)) == x`), an inconsistent field, or a pickle vodozemac refuses all give
//! the single `Error::Rejected`. The inner plaintext lives only in zeroizing buffers sized
//! before they are filled.
//!
//! Account inner layout (all integers big-endian):
//!
//! ```text
//! identity_signing(32) ‖ identity_dh(32) ‖ identity_signature(64) ‖ next_id(u32)
//! gen_count(u16, 1..=4) × [ spk_id(u32) ‖ spk(32) ‖ spk_signature(64)
//!                           ‖ pq_id(u32) ‖ pq_seed(64) ‖ pq_signature(64)
//!                           ‖ replay_count(u16, ≤ 4096) × ek(32), strictly increasing ]
//! opk_count(u16, ≤ 2048) × [ id(u32) ‖ secret(32) ], ids strictly increasing
//! pq_count(u16, ≤ 2048)  × [ id(u32) ‖ seed(64) ],  ids strictly increasing
//! ```
//!
//! Session inner layout:
//!
//! ```text
//! role(u8: 0x01 initiator, 0x02 responder) ‖ k0(32) ‖ ad_prefix(1699)
//! ‖ header_len(u16) ‖ header(1743 or 1747) ‖ pickle_len(u32, ≤ 1 MiB) ‖ pickle JSON
//! ```
//!
//! The peer identity and the session id are derived from `ad_prefix` and the header on
//! import, never stored twice.

use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

use lunecrypto_core::aead::XChaCha20Poly1305Key;
use lunecrypto_core::aead_box;
use lunecrypto_core::kem::MlKem1024DecapsulationKey;
use lunecrypto_core::kex::{KeyAgreement, X25519SecretKey};
use lunecrypto_core::sign::{Ed25519SigningKey, SignatureScheme};
use lunecrypto_core::{Error, Rng};
use zeroize::Zeroizing;

use crate::account::{Account, Generation, MAX_GENERATIONS, MAX_ONE_TIME_KEYS, MAX_REPLAY_ENTRIES};
use crate::olm::Ratchet;
use crate::pqxdh::{self, IdentityKey, Primitives, identity_message};
use crate::session::{Role, Session};
use crate::wire;

/// The largest vodozemac pickle a session envelope may carry.
pub(crate) const MAX_PICKLE_LEN: usize = 1 << 20;
/// `IdentityKey(IK_A) ‖ IdentityKey(IK_B) ‖ EncodeKEM(PQPK_B)`.
pub(crate) const AD_PREFIX_LEN: usize = 2 * wire::IDENTITY_KEY_LEN + wire::ENCODED_KEM_LEN;

const ROLE_INITIATOR: u8 = 0x01;
const ROLE_RESPONDER: u8 = 0x02;

const IDENTITY_LEN: usize = 32 + 32 + wire::SIGNATURE_LEN + 4;
const GENERATION_FIXED_LEN: usize = 4 + 32 + wire::SIGNATURE_LEN + 4 + 64 + wire::SIGNATURE_LEN + 2;

/// Seals `inner` into an envelope of `kind`.
fn seal<P: Primitives>(
    rng: &mut dyn Rng,
    key: &XChaCha20Poly1305Key,
    kind: u8,
    inner: &[u8],
) -> Result<Vec<u8>, Error> {
    let header = wire::header(kind);
    let boxed = aead_box::seal::<P::XChaCha20Poly1305>(rng, key, inner, &header)?;
    Ok(pqxdh::concat(&[&header, &boxed]))
}

/// Opens an envelope of `kind`; the plaintext is zeroized on drop.
fn open<P: Primitives>(
    key: &XChaCha20Poly1305Key,
    kind: u8,
    envelope: &[u8],
) -> Result<lunecrypto_core::SecretVec, Error> {
    let (got, boxed) = envelope
        .split_at_checked(wire::HEADER_LEN)
        .ok_or(Error::Rejected)?;
    let header = wire::header(kind);
    if got != header {
        return Err(Error::Rejected);
    }
    aead_box::open::<P::XChaCha20Poly1305>(key, boxed, &header).map_err(|_| Error::Rejected)
}

/// A bounded writer into a zeroizing buffer of exactly the computed length.
struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    fn with_len(len: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(len)))
    }

    fn put(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn u16(&mut self, value: usize) -> Result<(), Error> {
        let value = u16::try_from(value).map_err(|_| Error::InvalidParameter)?;
        self.put(&value.to_be_bytes());
        Ok(())
    }

    fn u32(&mut self, value: u32) {
        self.put(&value.to_be_bytes());
    }

    /// The buffer, checked against the length it was sized for (no reallocation happened).
    fn finish(self, len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self.0.len() == len {
            Ok(self.0)
        } else {
            Err(Error::InvalidParameter)
        }
    }
}

/// A cursor over the opened inner layout; every shortfall is `Rejected`.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(Error::Rejected)?;
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Rejected)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        let [b] = *self.array::<1>()?;
        Ok(b)
    }

    fn u16(&mut self) -> Result<usize, Error> {
        Ok(usize::from(u16::from_be_bytes(*self.array::<2>()?)))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(*self.array::<4>()?))
    }

    /// A count, refused above `max` before anything is allocated for it.
    fn count(&mut self, max: usize) -> Result<usize, Error> {
        let n = self.u16()?;
        if n > max { Err(Error::Rejected) } else { Ok(n) }
    }

    fn finish(self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Rejected)
        }
    }
}

/// Requires `next` to be strictly above the previous id (canonical, duplicate-free order).
fn ascending<T: Ord + Copy>(previous: &mut Option<T>, next: T) -> Result<(), Error> {
    if previous.is_some_and(|p| next <= p) {
        return Err(Error::Rejected);
    }
    *previous = Some(next);
    Ok(())
}

fn account_inner_len<P>(account: &Account<P>) -> usize {
    let generations: usize = account
        .generations
        .iter()
        .map(|g| GENERATION_FIXED_LEN + 32 * g.replay.len())
        .sum();
    IDENTITY_LEN
        + 2
        + generations
        + 2
        + account.one_time_ec.len() * (4 + 32)
        + 2
        + account.one_time_pq.len() * (4 + 64)
}

impl<P: Primitives> Account<P> {
    /// Exports the account as an encrypted envelope (kind `0x05`) under `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` fails (the box nonce).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::aead::XChaCha20Poly1305Key;
    /// use lunecrypto_session::Account;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, _session, bob, _first) = started();
    /// let key = XChaCha20Poly1305Key::from_bytes([7; 32]);
    /// let envelope = bob.export(&mut lunecrypto_backend_rustcrypto::OsRng, &key)?;
    /// let again = Account::<Suite>::import(&key, &envelope)?;
    /// assert_eq!(again.identity_key(), bob.identity_key());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    ///
    /// # Security
    ///
    /// The envelope holds every private key of the account. Store it under a key only this
    /// party holds, and replace the stored copy atomically after every
    /// [`Account::accept`] and before acting on its plaintext. The plaintext layout is built
    /// in a zeroizing buffer sized in advance; vodozemac and serde_json are not involved.
    pub fn export(&self, rng: &mut dyn Rng, key: &XChaCha20Poly1305Key) -> Result<Vec<u8>, Error> {
        let len = account_inner_len(self);
        let mut w = Writer::with_len(len);
        w.put(self.identity_signing.expose_secret());
        w.put(self.identity_dh.expose_secret());
        w.put(&self.identity_signature);
        w.u32(self.next_id);
        w.u16(self.generations.len())?;
        for g in &self.generations {
            w.u32(g.spk_id);
            w.put(g.spk.expose_secret());
            w.put(&g.spk_signature);
            w.u32(g.pq_id);
            w.put(g.pq.expose_secret());
            w.put(&g.pq_signature);
            w.u16(g.replay.len())?;
            for entry in &g.replay {
                w.put(entry);
            }
        }
        w.u16(self.one_time_ec.len())?;
        for (id, k) in &self.one_time_ec {
            w.u32(*id);
            w.put(k.expose_secret());
        }
        w.u16(self.one_time_pq.len())?;
        for (id, k) in &self.one_time_pq {
            w.u32(*id);
            w.put(k.expose_secret());
        }
        let inner = w.finish(len)?;
        seal::<P>(rng, key, wire::KIND_ACCOUNT_ENVELOPE, &inner)
    }

    /// Imports an account envelope written by [`Account::export`].
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for a wrong key, any change to the envelope, a session envelope,
    /// or an inner layout that is not exactly v1 within its bounds.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::aead::XChaCha20Poly1305Key;
    /// use lunecrypto_session::Account;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, _session, bob, _first) = started();
    /// let key = XChaCha20Poly1305Key::from_bytes([7; 32]);
    /// let envelope = bob.export(&mut lunecrypto_backend_rustcrypto::OsRng, &key)?;
    /// let wrong = XChaCha20Poly1305Key::from_bytes([8; 32]);
    /// assert_eq!(Account::<Suite>::import(&wrong, &envelope).map(|_| ()), Err(Error::Rejected));
    /// assert!(Account::<Suite>::import(&key, &envelope).is_ok());
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// # Security
    ///
    /// `key` must be the key the envelope was exported under; the account's private keys are
    /// restored from it.
    pub fn import(key: &XChaCha20Poly1305Key, envelope: &[u8]) -> Result<Self, Error> {
        let inner = open::<P>(key, wire::KIND_ACCOUNT_ENVELOPE, envelope)?;
        Self::decode(inner.expose_secret()).map_err(|_| Error::Rejected)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { rest: bytes };
        let identity_signing = Ed25519SigningKey::try_from_slice(r.array::<32>()?)?;
        let identity_dh = X25519SecretKey::try_from_slice(r.array::<32>()?)?;
        let identity_signature = *r.array::<{ wire::SIGNATURE_LEN }>()?;
        let next_id = r.u32()?;
        let identity = IdentityKey::from_bytes(&wire::encode_identity_key(
            P::Ed25519::verifying_key(&identity_signing).as_bytes(),
            P::X25519::public_key(&identity_dh).as_bytes(),
        ))?;
        // The stored self-signature must be this identity's.
        pqxdh::verify::<P>(
            &identity.ed25519(),
            &identity_message(identity.as_bytes()),
            &identity_signature,
        )?;

        let gen_count = r.count(MAX_GENERATIONS)?;
        if gen_count == 0 {
            return Err(Error::Rejected);
        }
        let mut generations = Vec::with_capacity(gen_count);
        let mut ids = BTreeSet::new();
        for _ in 0..gen_count {
            let spk_id = r.u32()?;
            let spk = X25519SecretKey::try_from_slice(r.array::<32>()?)?;
            let spk_signature = *r.array::<{ wire::SIGNATURE_LEN }>()?;
            let pq_id = r.u32()?;
            let pq = MlKem1024DecapsulationKey::try_from_slice(r.array::<64>()?)?;
            let pq_signature = *r.array::<{ wire::SIGNATURE_LEN }>()?;
            if !ids.insert(spk_id) || !ids.insert(pq_id) {
                return Err(Error::Rejected);
            }
            let replay_count = r.count(MAX_REPLAY_ENTRIES)?;
            let mut replay = BTreeSet::new();
            let mut previous = None;
            for _ in 0..replay_count {
                let entry = *r.array::<32>()?;
                ascending(&mut previous, entry)?;
                replay.insert(entry);
            }
            let spk_public = *P::X25519::public_key(&spk).as_bytes();
            generations.push(Generation {
                spk_id,
                spk,
                spk_public,
                spk_signature,
                pq_id,
                pq,
                pq_signature,
                replay,
            });
        }

        let opk_count = r.count(MAX_ONE_TIME_KEYS)?;
        let mut one_time_ec = BTreeMap::new();
        let mut previous = None;
        for _ in 0..opk_count {
            let id = r.u32()?;
            ascending(&mut previous, id)?;
            if !ids.insert(id) {
                return Err(Error::Rejected);
            }
            one_time_ec.insert(id, X25519SecretKey::try_from_slice(r.array::<32>()?)?);
        }
        let pq_count = r.count(MAX_ONE_TIME_KEYS)?;
        let mut one_time_pq = BTreeMap::new();
        let mut previous = None;
        for _ in 0..pq_count {
            let id = r.u32()?;
            ascending(&mut previous, id)?;
            if !ids.insert(id) {
                return Err(Error::Rejected);
            }
            one_time_pq.insert(
                id,
                MlKem1024DecapsulationKey::try_from_slice(r.array::<64>()?)?,
            );
        }
        r.finish()?;
        // Every id in use was drawn before `next_id`.
        if ids.last().is_some_and(|&max| max >= next_id) {
            return Err(Error::Rejected);
        }
        Ok(Self {
            identity_signing,
            identity_dh,
            identity,
            identity_signature,
            generations,
            one_time_pq,
            one_time_ec,
            next_id,
            _primitives: PhantomData,
        })
    }
}

impl<P: Primitives> Session<P> {
    /// Exports the session as an encrypted envelope (kind `0x04`) under `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` fails (the box nonce).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::aead::XChaCha20Poly1305Key;
    /// use lunecrypto_session::Session;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, session, _bob, _first) = started();
    /// let key = XChaCha20Poly1305Key::from_bytes([7; 32]);
    /// let envelope = session.export(&mut lunecrypto_backend_rustcrypto::OsRng, &key)?;
    /// let again = Session::<Suite>::import(&key, &envelope)?;
    /// assert_eq!(again.session_id(), session.session_id());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    ///
    /// # Security
    ///
    /// The envelope holds the ratchet's current keys. Replace the stored copy after every
    /// `encrypt` and `decrypt`; an old copy re-used would repeat message keys. The ratchet
    /// state is serialized by serde_json into a zeroizing buffer sized in advance, but
    /// serde_json's and vodozemac's own temporaries are outside that guarantee.
    pub fn export(&self, rng: &mut dyn Rng, key: &XChaCha20Poly1305Key) -> Result<Vec<u8>, Error> {
        let pickle = self.ratchet.pickle_json()?;
        if pickle.len() > MAX_PICKLE_LEN {
            return Err(Error::InvalidParameter);
        }
        let len = 1 + 32 + AD_PREFIX_LEN + 2 + self.header.len() + 4 + pickle.len();
        let mut w = Writer::with_len(len);
        w.put(&[match self.role {
            Role::Initiator => ROLE_INITIATOR,
            Role::Responder => ROLE_RESPONDER,
        }]);
        w.put(self.initial_key.expose_secret());
        w.put(&self.ad_prefix);
        w.u16(self.header.len())?;
        w.put(&self.header);
        w.u32(u32::try_from(pickle.len()).map_err(|_| Error::InvalidParameter)?);
        w.put(&pickle);
        let inner = w.finish(len)?;
        seal::<P>(rng, key, wire::KIND_SESSION_ENVELOPE, &inner)
    }

    /// Imports a session envelope written by [`Session::export`].
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for a wrong key, any change to the envelope, an account envelope,
    /// an inner layout that is not exactly v1, or a pickle vodozemac does not accept.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::aead::XChaCha20Poly1305Key;
    /// use lunecrypto_session::Session;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, session, mut bob, first) = started();
    /// let key = XChaCha20Poly1305Key::from_bytes([7; 32]);
    /// let envelope = session.export(&mut lunecrypto_backend_rustcrypto::OsRng, &key)?;
    /// let mut again = Session::<Suite>::import(&key, &envelope)?;
    /// // The imported session continues the conversation: Bob accepts and replies.
    /// let mut accepted = bob.accept(&first)?;
    /// let reply = accepted.session.encrypt(&mut lunecrypto_backend_rustcrypto::OsRng, b"hi")?;
    /// assert_eq!(again.decrypt(&reply)?.expose_secret(), b"hi");
    /// let bad = XChaCha20Poly1305Key::from_bytes([8; 32]);
    /// assert_eq!(Session::<Suite>::import(&bad, &envelope).map(|_| ()), Err(Error::Rejected));
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// # Security
    ///
    /// `key` must be the key the envelope was exported under.
    pub fn import(key: &XChaCha20Poly1305Key, envelope: &[u8]) -> Result<Self, Error> {
        let inner = open::<P>(key, wire::KIND_SESSION_ENVELOPE, envelope)?;
        Self::decode(inner.expose_secret()).map_err(|_| Error::Rejected)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { rest: bytes };
        let role = match r.u8()? {
            ROLE_INITIATOR => Role::Initiator,
            ROLE_RESPONDER => Role::Responder,
            _ => return Err(Error::Rejected),
        };
        let initial_key = XChaCha20Poly1305Key::try_from_slice(r.array::<32>()?)?;
        let ad_prefix = r.take(AD_PREFIX_LEN)?;
        let (initiator, rest) = ad_prefix
            .split_at_checked(wire::IDENTITY_KEY_LEN)
            .ok_or(Error::Rejected)?;
        let (responder, kem) = rest
            .split_at_checked(wire::IDENTITY_KEY_LEN)
            .ok_or(Error::Rejected)?;
        let initiator = IdentityKey::from_bytes(initiator)?;
        let responder = IdentityKey::from_bytes(responder)?;
        if kem.first() != Some(&wire::KEM_TYPE) {
            return Err(Error::Rejected);
        }
        let header_len = r.u16()?;
        if header_len != wire::INITIAL_PREFIX_LEN_NO_OPK
            && header_len != wire::INITIAL_PREFIX_LEN_WITH_OPK
        {
            return Err(Error::Rejected);
        }
        let header = r.take(header_len)?;
        // The header must parse as an initial message's header, and its sender must be the
        // initiator named in the aad.
        let probe = pqxdh::concat(&[header, &[0u8; wire::INITIAL_BOX_MIN_LEN]]);
        let probe = {
            let mut p = probe;
            if let Some(dst) = p.get_mut(header_len..header_len + wire::INITIAL_BOX_HEADER.len()) {
                dst.copy_from_slice(&wire::INITIAL_BOX_HEADER);
            }
            p
        };
        let fields = wire::parse_initial(&probe)?;
        if fields.before_box != header
            || IdentityKey::from_signed(&fields.header.sender) != initiator
        {
            return Err(Error::Rejected);
        }
        let pickle_len = usize::try_from(r.u32()?).map_err(|_| Error::Rejected)?;
        if pickle_len > MAX_PICKLE_LEN {
            return Err(Error::Rejected);
        }
        let ratchet = Ratchet::from_pickle_json(r.take(pickle_len)?)?;
        r.finish()?;
        let peer = match role {
            Role::Initiator => responder,
            Role::Responder => initiator,
        };
        Ok(Self {
            role,
            ratchet,
            id: pqxdh::session_id::<P>(header),
            peer,
            initial_key,
            header: header.to_vec(),
            ad_prefix: ad_prefix.to_vec(),
            _primitives: PhantomData,
        })
    }
}

#[cfg(test)]
mod tests;
