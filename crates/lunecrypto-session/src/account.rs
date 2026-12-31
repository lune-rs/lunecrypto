//! The responder side: an identity, its prekeys and the fail-closed accept (D70, D73).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

use lunecrypto_core::aead_box;
use lunecrypto_core::kem::{Kem, MlKem1024DecapsulationKey};
use lunecrypto_core::kex::{KeyAgreement, X25519PublicKey, X25519SecretKey};
use lunecrypto_core::sign::{Ed25519SigningKey, SignatureScheme};
use lunecrypto_core::{Error, Rng, SecretVec};

use crate::olm::{self, LocalKeys};
use crate::pqxdh::{
    self, Agreed, IdentityKey, Primitives, identity_message, pqpk_message, spk_message,
};
use crate::session::Session;
use crate::wire::{self, BundleFields, OneTimeKey, SignedIdentity};

/// Signed-prekey generations kept (current and previous ones, D74).
pub(crate) const MAX_GENERATIONS: usize = 4;
/// One-time keys of each kind (`OPK`, one-time `PQOPK`) kept at once (D74).
pub(crate) const MAX_ONE_TIME_KEYS: usize = 2048;
/// Replay entries per signed prekey (D73).
pub(crate) const MAX_REPLAY_ENTRIES: usize = 4096;
/// Bundles one `bundles(n)` call may emit.
pub(crate) const MAX_BUNDLES_PER_CALL: usize = 100;

/// One signed-prekey generation: `SPK` and the last-resort `PQSPK` published with it, their
/// signatures, and the `EK_A` values of the last-resort-only messages it accepted.
pub(crate) struct Generation {
    pub(crate) spk_id: u32,
    pub(crate) spk: X25519SecretKey,
    pub(crate) spk_public: [u8; 32],
    pub(crate) spk_signature: [u8; wire::SIGNATURE_LEN],
    pub(crate) pq_id: u32,
    pub(crate) pq: MlKem1024DecapsulationKey,
    pub(crate) pq_signature: [u8; wire::SIGNATURE_LEN],
    pub(crate) replay: BTreeSet<[u8; 32]>,
}

/// A party's long-term state: its identity, signed prekeys, one-time prekeys and the
/// replay sets. Bob accepts sessions with it; Alice initiates with its identity.
///
/// # Examples
///
/// ```
/// use lunecrypto_session::Account;
///
/// lunecrypto_session::doctest_suite!();
/// let mut rng = lunecrypto_backend_rustcrypto::OsRng;
/// let mut bob = Account::<Suite>::generate(&mut rng)?;
/// let bundles = bob.bundles(&mut rng, 2)?;
/// assert_eq!(bundles.len(), 2);
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub struct Account<P> {
    pub(crate) identity_signing: Ed25519SigningKey,
    pub(crate) identity_dh: X25519SecretKey,
    pub(crate) identity: IdentityKey,
    pub(crate) identity_signature: [u8; wire::SIGNATURE_LEN],
    /// Oldest first; the last one is current. Never empty, at most `MAX_GENERATIONS`.
    pub(crate) generations: Vec<Generation>,
    pub(crate) one_time_pq: BTreeMap<u32, MlKem1024DecapsulationKey>,
    pub(crate) one_time_ec: BTreeMap<u32, X25519SecretKey>,
    pub(crate) next_id: u32,
    pub(crate) _primitives: PhantomData<fn() -> P>,
}

/// The result of a successful [`Account::accept`]: the responder session, the peer's
/// identity (verify it before trusting the plaintext) and the first plaintext.
///
/// # Examples
///
/// ```
/// lunecrypto_session::doctest_suite!();
/// let (alice, _session, mut bob, first) = started();
/// let accepted = bob.accept(&first)?;
/// assert_eq!(&accepted.peer, alice.identity_key());
/// assert_eq!(accepted.plaintext.expose_secret(), b"hello");
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub struct Accepted<P> {
    /// The new session.
    pub session: Session<P>,
    /// The initiator's identity key, as signed in the message. Not yet trusted.
    pub peer: IdentityKey,
    /// The first message's plaintext.
    pub plaintext: SecretVec,
}

impl<P> fmt::Debug for Accepted<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Accepted")
            .field("session", &self.session)
            .field("peer", &self.peer)
            .field("plaintext", &self.plaintext)
            .finish()
    }
}

impl<P> fmt::Debug for Account<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Account([redacted])")
    }
}

/// Draws a fresh key id: sequential from a random offset (§4.13).
fn take_id(next: &mut u32) -> Result<u32, Error> {
    let id = *next;
    *next = next.checked_add(1).ok_or(Error::InvalidParameter)?;
    Ok(id)
}

impl Generation {
    fn generate<P: Primitives>(
        rng: &mut dyn Rng,
        signer: &Ed25519SigningKey,
        next: &mut u32,
    ) -> Result<Self, Error> {
        let spk_id = take_id(next)?;
        let pq_id = take_id(next)?;
        let spk = X25519SecretKey::generate(rng)?;
        let pq = MlKem1024DecapsulationKey::generate(rng)?;
        let spk_public = *P::X25519::public_key(&spk).as_bytes();
        let pq_public = P::MlKem1024::encapsulation_key(&pq);
        let spk_signature = pqxdh::sign::<P>(signer, &spk_message(spk_id, &spk_public), rng)?;
        let pq_signature =
            pqxdh::sign::<P>(signer, &pqpk_message(pq_id, pq_public.as_bytes()), rng)?;
        Ok(Self {
            spk_id,
            spk,
            spk_public,
            spk_signature,
            pq_id,
            pq,
            pq_signature,
            replay: BTreeSet::new(),
        })
    }
}

/// Which PQ prekey a message used.
enum PqUse {
    OneTime,
    LastResort,
}

/// Everything accept computed before its commit point; owns nothing borrowed from the
/// account.
struct Verified<P> {
    session: Session<P>,
    peer: IdentityKey,
    plaintext: SecretVec,
    spk_id: u32,
    pq_id: u32,
    pq_use: PqUse,
    opk_id: Option<u32>,
    ephemeral: [u8; 32],
}

impl<P: Primitives> Account<P> {
    /// Creates an account: an Ed25519 + X25519 identity, one signed prekey and one
    /// last-resort PQ prekey, all from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_session::Account;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let account = Account::<Suite>::generate(&mut lunecrypto_backend_rustcrypto::OsRng)?;
    /// assert_eq!(account.identity_key().as_bytes()[0], 0x03);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut offset = [0u8; 4];
        rng.try_fill_bytes(&mut offset).map_err(|_| Error::Rng)?;
        // A random offset with room below `u32::MAX` for every id this account can use.
        let mut next_id = u32::from_be_bytes(offset) & 0x0fff_ffff;
        let identity_signing = Ed25519SigningKey::generate(rng)?;
        let identity_dh = X25519SecretKey::generate(rng)?;
        let identity = IdentityKey::from_bytes(&wire::encode_identity_key(
            P::Ed25519::verifying_key(&identity_signing).as_bytes(),
            P::X25519::public_key(&identity_dh).as_bytes(),
        ))?;
        let identity_signature = pqxdh::sign::<P>(
            &identity_signing,
            &identity_message(identity.as_bytes()),
            rng,
        )?;
        let generation = Generation::generate::<P>(rng, &identity_signing, &mut next_id)?;
        Ok(Self {
            identity_signing,
            identity_dh,
            identity,
            identity_signature,
            generations: vec![generation],
            one_time_pq: BTreeMap::new(),
            one_time_ec: BTreeMap::new(),
            next_id,
            _primitives: PhantomData,
        })
    }

    /// This account's identity key.
    ///
    /// # Security
    ///
    /// Public data. Give it to the peer, who must verify its fingerprint out of band.
    ///
    /// # Examples
    ///
    /// ```
    /// lunecrypto_session::doctest_suite!();
    /// let (alice, _session, _bob, _first) = started();
    /// assert_eq!(alice.identity_key().as_bytes().len(), 65);
    /// ```
    #[must_use]
    pub const fn identity_key(&self) -> &IdentityKey {
        &self.identity
    }

    pub(crate) fn signed_identity(&self) -> SignedIdentity<'_> {
        SignedIdentity {
            ed25519: self.identity_ed25519(),
            x25519: self.identity_x25519(),
            signature: &self.identity_signature,
        }
    }

    fn identity_ed25519(&self) -> &[u8; 32] {
        self.identity
            .as_bytes()
            .get(1..33)
            .and_then(|s| s.try_into().ok())
            .unwrap_or(&[0u8; 32])
    }

    fn identity_x25519(&self) -> &[u8; 32] {
        self.identity
            .as_bytes()
            .get(33..65)
            .and_then(|s| s.try_into().ok())
            .unwrap_or(&[0u8; 32])
    }

    fn current(&self) -> Result<&Generation, Error> {
        self.generations.last().ok_or(Error::Rejected)
    }

    fn encode_bundle(
        &self,
        generation: &Generation,
        pq: (u32, &[u8; wire::KEM_KEY_LEN], &[u8; wire::SIGNATURE_LEN]),
        opk: Option<(u32, &[u8; 32])>,
    ) -> Vec<u8> {
        wire::encode_bundle(&BundleFields {
            identity: self.signed_identity(),
            spk_id: generation.spk_id,
            spk: &generation.spk_public,
            spk_signature: &generation.spk_signature,
            pq_id: pq.0,
            pqpk: pq.1,
            pqpk_signature: pq.2,
            opk: opk.map(|(id, key)| OneTimeKey { id, key }),
        })
    }

    /// Emits `n` one-time bundles (D70): each carries the current signed prekey, a fresh
    /// one-time `OPK` and a fresh one-time PQ prekey. Hand each one out once.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `n` is 0 or above 100, or if the account would hold
    /// more than 2048 one-time keys of a kind; [`Error::Rng`] if `rng` fails. On an error
    /// the account is unchanged.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, _session, mut bob, _first) = started();
    /// let mut rng = lunecrypto_backend_rustcrypto::OsRng;
    /// assert_eq!(bob.bundles(&mut rng, 3)?.len(), 3);
    /// assert_eq!(bob.bundles(&mut rng, 0).map(|_| ()), Err(Error::InvalidParameter));
    /// # Ok::<(), Error>(())
    /// ```
    pub fn bundles(&mut self, rng: &mut dyn Rng, n: usize) -> Result<Vec<Vec<u8>>, Error> {
        if n == 0 || n > MAX_BUNDLES_PER_CALL {
            return Err(Error::InvalidParameter);
        }
        let held = self.one_time_ec.len().max(self.one_time_pq.len());
        if held.saturating_add(n) > MAX_ONE_TIME_KEYS {
            return Err(Error::InvalidParameter);
        }
        let generation = self.current()?;
        let mut next_id = self.next_id;
        let mut fresh = Vec::with_capacity(n);
        let mut bundles = Vec::with_capacity(n);
        for _ in 0..n {
            let opk_id = take_id(&mut next_id)?;
            let pq_id = take_id(&mut next_id)?;
            let opk = X25519SecretKey::generate(rng)?;
            let pq = MlKem1024DecapsulationKey::generate(rng)?;
            let opk_public = *P::X25519::public_key(&opk).as_bytes();
            let pq_public = P::MlKem1024::encapsulation_key(&pq);
            let pq_signature = pqxdh::sign::<P>(
                &self.identity_signing,
                &pqpk_message(pq_id, pq_public.as_bytes()),
                rng,
            )?;
            bundles.push(self.encode_bundle(
                generation,
                (pq_id, pq_public.as_bytes(), &pq_signature),
                Some((opk_id, &opk_public)),
            ));
            fresh.push((opk_id, opk, pq_id, pq));
        }
        // Commit only after every draw succeeded.
        for (opk_id, opk, pq_id, pq) in fresh {
            self.one_time_ec.insert(opk_id, opk);
            self.one_time_pq.insert(pq_id, pq);
        }
        self.next_id = next_id;
        Ok(bundles)
    }

    /// The last-resort bundle: the current signed prekey and the last-resort PQ prekey, no
    /// one-time prekey. Messages to it are replay-checked by `EK_A` (D73).
    ///
    /// # Examples
    ///
    /// ```
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, _session, bob, _first) = started();
    /// assert_eq!(bob.last_resort_bundle().len(), 1872);
    /// ```
    #[must_use]
    pub fn last_resort_bundle(&self) -> Vec<u8> {
        let Some(generation) = self.generations.last() else {
            return Vec::new();
        };
        let pq_public = P::MlKem1024::encapsulation_key(&generation.pq);
        self.encode_bundle(
            generation,
            (
                generation.pq_id,
                pq_public.as_bytes(),
                &generation.pq_signature,
            ),
            None,
        )
    }

    /// Starts a new signed-prekey generation (a new `SPK` and last-resort PQ prekey). The
    /// previous generations stay usable for late messages; at most four are kept, the
    /// oldest dropped first. When a generation is dropped, the unused one-time keys of the
    /// bundles made under it are deleted too (they can no longer complete a handshake), so
    /// they stop counting toward the 2048-key bound of [`Account::bundles`] (D82).
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` fails; the account is then unchanged.
    ///
    /// # Examples
    ///
    /// ```
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, _session, mut bob, _first) = started();
    /// let before = bob.last_resort_bundle();
    /// bob.rotate_signed_prekeys(&mut lunecrypto_backend_rustcrypto::OsRng)?;
    /// assert_ne!(bob.last_resort_bundle(), before);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn rotate_signed_prekeys(&mut self, rng: &mut dyn Rng) -> Result<(), Error> {
        let mut next_id = self.next_id;
        let generation = Generation::generate::<P>(rng, &self.identity_signing, &mut next_id)?;
        self.generations.push(generation);
        if self.generations.len() > MAX_GENERATIONS {
            self.generations.remove(0);
            self.drop_unreachable_one_time_keys();
        }
        self.next_id = next_id;
        Ok(())
    }

    /// Deletes every signed-prekey generation but the current one (messages to the older
    /// prekeys are `Rejected` from then on), and the unused one-time keys of the bundles
    /// made under them (D82). One-time bundles made under the current generation stay
    /// usable.
    ///
    /// # Examples
    ///
    /// ```
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, _session, mut bob, _first) = started();
    /// bob.rotate_signed_prekeys(&mut lunecrypto_backend_rustcrypto::OsRng)?;
    /// bob.forget_previous_signed_prekeys();
    /// assert!(!bob.needs_rotation());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn forget_previous_signed_prekeys(&mut self) {
        let keep = self.generations.len().saturating_sub(1);
        self.generations.drain(..keep);
        self.drop_unreachable_one_time_keys();
    }

    /// Deletes every one-time key whose id is below the oldest kept generation's `spk_id`.
    ///
    /// Ids come from one sequential counter (`take_id`), so a bundle made under generation G
    /// carries one-time ids above G's `spk_id`; a key below every kept `spk_id` belongs to a
    /// bundle naming a dropped generation, whose messages fail the `spk_id` lookup in
    /// `verify_initial` before the one-time key is read.
    fn drop_unreachable_one_time_keys(&mut self) {
        let Some(oldest) = self.generations.iter().map(|g| g.spk_id).min() else {
            return;
        };
        self.one_time_ec = self.one_time_ec.split_off(&oldest);
        self.one_time_pq = self.one_time_pq.split_off(&oldest);
    }

    /// True when the current generation's replay set is full: last-resort-only messages are
    /// then `Rejected` until [`Account::rotate_signed_prekeys`] runs (D73).
    ///
    /// # Examples
    ///
    /// ```
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, _session, bob, _first) = started();
    /// assert!(!bob.needs_rotation());
    /// ```
    #[must_use]
    pub fn needs_rotation(&self) -> bool {
        self.generations
            .last()
            .is_none_or(|g| g.replay.len() >= MAX_REPLAY_ENTRIES)
    }

    /// Accepts an initial message (D73): all or nothing.
    ///
    /// The order is parse, verify the sender's self-signature, read-only lookups, KEM and
    /// DHs, open the box, build the session and decrypt the first inner message, and only
    /// then commit: delete the one-time keys used, or record `EK_A` for a last-resort-only
    /// message.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure, whatever the cause; the account is then
    /// unchanged.
    ///
    /// # Security
    ///
    /// The peer is authenticated only as far as its identity key is: compare `peer` with a
    /// verified identity before acting on the plaintext, and persist the account before
    /// acting on it (a crash after acting would let the message be accepted again).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (alice, _session, mut bob, first) = started();
    /// let accepted = bob.accept(&first)?;
    /// assert_eq!(&accepted.peer, alice.identity_key());
    /// assert_eq!(accepted.plaintext.expose_secret(), b"hello");
    /// // The one-time keys are spent: the same message is refused.
    /// assert_eq!(bob.accept(&first).map(|_| ()), Err(Error::Rejected));
    /// # Ok::<(), Error>(())
    /// ```
    pub fn accept(&mut self, message: &[u8]) -> Result<Accepted<P>, Error> {
        let verified = self.verify_initial(message).map_err(|_| Error::Rejected)?;
        // ---- commit point: nothing above mutated the account ----
        if matches!(verified.pq_use, PqUse::LastResort) && verified.opk_id.is_none() {
            // The generation was found by `verify_initial` and nothing removed it since.
            if let Some(generation) = self
                .generations
                .iter_mut()
                .find(|g| g.spk_id == verified.spk_id)
            {
                generation.replay.insert(verified.ephemeral);
            }
        }
        if let Some(id) = verified.opk_id {
            self.one_time_ec.remove(&id);
        }
        if matches!(verified.pq_use, PqUse::OneTime) {
            self.one_time_pq.remove(&verified.pq_id);
        }
        Ok(Accepted {
            session: verified.session,
            peer: verified.peer,
            plaintext: verified.plaintext,
        })
    }

    /// Accept up to its commit point; takes `&self`, so it cannot change the account.
    fn verify_initial(&self, message: &[u8]) -> Result<Verified<P>, Error> {
        let fields = wire::parse_initial(message)?;
        let header = fields.header;
        let peer = pqxdh::verify_signed_identity::<P>(&header.sender)?;

        // Read-only lookups.
        let generation = self
            .generations
            .iter()
            .find(|g| g.spk_id == header.spk_id)
            .ok_or(Error::Rejected)?;
        let (pq_secret, pq_use) = if let Some(pq) = self.one_time_pq.get(&header.pq_id) {
            (pq, PqUse::OneTime)
        } else {
            let last_resort = self
                .generations
                .iter()
                .find(|g| g.pq_id == header.pq_id)
                .ok_or(Error::Rejected)?;
            (&last_resort.pq, PqUse::LastResort)
        };
        let opk = match header.opk_id {
            Some(id) => Some(self.one_time_ec.get(&id).ok_or(Error::Rejected)?),
            None => None,
        };
        let replay_checked = opk.is_none() && matches!(pq_use, PqUse::LastResort);
        if replay_checked
            && (generation.replay.len() >= MAX_REPLAY_ENTRIES
                || generation.replay.contains(header.ephemeral))
        {
            return Err(Error::Rejected);
        }

        // KEM and DHs. ML-KEM decapsulation never fails on a wrong ciphertext (implicit
        // rejection); the box below is the check.
        let ephemeral = X25519PublicKey::from_bytes(*header.ephemeral);
        let peer_dh = X25519PublicKey::from_bytes(peer.x25519());
        let agreed = Agreed {
            ss: P::MlKem1024::decapsulate(pq_secret, header.ciphertext)?,
            dh1: pqxdh::agree::<P>(&generation.spk, &peer_dh)?,
            dh2: pqxdh::agree::<P>(&self.identity_dh, &ephemeral)?,
            dh3: pqxdh::agree::<P>(&generation.spk, &ephemeral)?,
            dh4: match opk {
                Some(key) => Some(pqxdh::agree::<P>(key, &ephemeral)?),
                None => None,
            },
        };
        let schedule = pqxdh::schedule::<P>(&agreed)?;
        drop(agreed);

        // The aad uses Bob's own stored identity and PQ key, never the peer's copy.
        let pq_public = P::MlKem1024::encapsulation_key(pq_secret);
        let ad_prefix = pqxdh::ad_prefix(&peer, &self.identity, pq_public.as_bytes());
        let aad = pqxdh::concat(&[&ad_prefix, fields.before_box]);
        let inner =
            aead_box::open::<P::XChaCha20Poly1305>(&schedule.initial_key, fields.boxed, &aad)?;

        let one_time = match opk {
            Some(key) => *P::X25519::public_key(key).as_bytes(),
            None => generation.spk_public,
        };
        let keys = LocalKeys {
            identity: peer.x25519(),
            base: *header.ephemeral,
            one_time,
        };
        let (ratchet, plaintext) = olm::bob_first(
            &schedule.root,
            &generation.spk,
            &keys,
            inner.expose_secret(),
        )?;
        let session = Session::responder(
            ratchet,
            peer,
            schedule.initial_key,
            fields.before_box.to_vec(),
            ad_prefix,
        );
        Ok(Verified {
            session,
            peer,
            plaintext,
            spk_id: header.spk_id,
            pq_id: header.pq_id,
            pq_use,
            opk_id: header.opk_id,
            ephemeral: *header.ephemeral,
        })
    }

    /// Every field as plain bytes in a fixed order (test oracle for state preservation).
    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.identity_signing.expose_secret());
        out.extend_from_slice(self.identity_dh.expose_secret());
        out.extend_from_slice(self.identity.as_bytes());
        out.extend_from_slice(&self.identity_signature);
        out.extend_from_slice(&self.next_id.to_be_bytes());
        out.extend_from_slice(
            &u32::try_from(self.generations.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for g in &self.generations {
            out.extend_from_slice(&g.spk_id.to_be_bytes());
            out.extend_from_slice(g.spk.expose_secret());
            out.extend_from_slice(&g.spk_public);
            out.extend_from_slice(&g.spk_signature);
            out.extend_from_slice(&g.pq_id.to_be_bytes());
            out.extend_from_slice(g.pq.expose_secret());
            out.extend_from_slice(&g.pq_signature);
            out.extend_from_slice(
                &u32::try_from(g.replay.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes(),
            );
            for e in &g.replay {
                out.extend_from_slice(e);
            }
        }
        out.extend_from_slice(
            &u32::try_from(self.one_time_pq.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for (id, k) in &self.one_time_pq {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(k.expose_secret());
        }
        out.extend_from_slice(
            &u32::try_from(self.one_time_ec.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for (id, k) in &self.one_time_ec {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(k.expose_secret());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    //! State-preservation, replay, rotation, low-order and determinism tests. They need
    //! `snapshot()` and in-crate constructors, so they are unit tests (P2).

    use std::marker::PhantomData;

    use lunecrypto_core::kex::{X25519PublicKey, X25519SecretKey};
    use lunecrypto_core::{Error, Rng};
    use lunecrypto_testkit::rng::FixedRng;

    use super::{Account, MAX_ONE_TIME_KEYS, MAX_REPLAY_ENTRIES};
    use crate::pqxdh::{self, Bundle, TrustedIdentity, identity_message};
    use crate::session::Session;
    use crate::test_backend::{FailAfter, Rustcrypto};
    use crate::wire;

    type A = Account<Rustcrypto>;
    type S = Session<Rustcrypto>;
    type B = Bundle<Rustcrypto>;

    const EK_AT: usize = wire::HEADER_LEN + wire::SIGNED_IDENTITY_LEN + 1;
    const CT_AT: usize = wire::HEADER_LEN + wire::SIGNED_IDENTITY_LEN + wire::ENCODED_EC_LEN;
    const SPK_ID_AT: usize = CT_AT + wire::KEM_CT_LEN;
    const PQ_ID_AT: usize = SPK_ID_AT + 4;
    const OPK_ID_AT: usize = PQ_ID_AT + 5;
    const SENDER_SIG_AT: usize = wire::HEADER_LEN + wire::IDENTITY_KEY_LEN;

    /// X25519 points whose agreement output is all zero (RFC 7748 §6.1 low-order inputs).
    const LOW_ORDER: [[u8; 32]; 3] = [
        [0u8; 32],
        {
            let mut one = [0u8; 32];
            one[0] = 1;
            one
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
    ];

    fn rng(tag: u8) -> FixedRng {
        FixedRng::new([tag; 32])
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    fn trusted(account: &A) -> TrustedIdentity {
        TrustedIdentity::from_verified(*account.identity_key())
    }

    fn flip(bytes: &[u8], at: usize) -> Vec<u8> {
        let mut out = bytes.to_vec();
        if let Some(b) = out.get_mut(at) {
            *b ^= 0x01;
        }
        out
    }

    fn put(bytes: &[u8], at: usize, value: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        if let Some(dst) = out.get_mut(at..at + value.len()) {
            dst.copy_from_slice(value);
        }
        out
    }

    struct Pair {
        alice: A,
        bob: A,
        arng: FixedRng,
        brng: FixedRng,
    }

    fn pair(tag: u8) -> Result<Pair, Error> {
        let mut arng = rng(tag);
        let mut brng = rng(tag.wrapping_add(0x80));
        Ok(Pair {
            alice: A::generate(&mut arng)?,
            bob: A::generate(&mut brng)?,
            arng,
            brng,
        })
    }

    impl Pair {
        fn bundle(&mut self, one_time: bool) -> Result<B, Error> {
            let bytes = if one_time {
                self.bob
                    .bundles(&mut self.brng, 1)?
                    .pop()
                    .ok_or(Error::Rejected)?
            } else {
                self.bob.last_resort_bundle()
            };
            B::parse(&bytes)
        }

        fn initiate(&mut self, bundle: &B, plaintext: &[u8]) -> Result<(S, Vec<u8>), Error> {
            let trusted = trusted(&self.bob);
            S::initiate(&mut self.arng, &self.alice, bundle, &trusted, plaintext)
        }

        fn message(&mut self, one_time: bool) -> Result<(S, Vec<u8>), Error> {
            let bundle = self.bundle(one_time)?;
            self.initiate(&bundle, b"hello")
        }

        /// `accept` must be `Rejected` and leave the account byte-equal, by snapshot and by
        /// export under the same `Rng` and key (D73's export-equality form, step 4).
        fn assert_rejected_unchanged(&mut self, message: &[u8], what: &str) {
            let store_key = lunecrypto_core::aead::XChaCha20Poly1305Key::from_bytes([0x3C; 32]);
            let export = |bob: &A| bob.export(&mut rng(0xEE), &store_key).ok();
            let before = (self.bob.snapshot(), export(&self.bob));
            let got = self.bob.accept(message).map(|_| ());
            assert_eq!(got, Err(Error::Rejected), "{what}");
            assert!(before.0 == self.bob.snapshot(), "account changed: {what}");
            assert!(
                before.1.is_some() && before.1 == export(&self.bob),
                "export changed: {what}"
            );
        }
    }

    #[test]
    fn accept_failures_leave_the_account_unchanged() -> Result<(), Error> {
        let mut p = pair(0x11)?;
        let carol = A::generate(&mut rng(0xC1))?;
        for one_time in [true, false] {
            let (alice_session, good) = p.message(one_time)?;
            let n = good.len();
            let cases: Vec<(String, Vec<u8>)> = vec![
                ("flipped CT".into(), flip(&good, CT_AT + 100)),
                ("flipped EK_A".into(), flip(&good, EK_AT + 5)),
                ("flipped box tag".into(), flip(&good, n - 1)),
                ("flipped box nonce".into(), flip(&good, n - 20 - 16)),
                (
                    "bad sender self-signature".into(),
                    flip(&good, SENDER_SIG_AT + 3),
                ),
                (
                    "flipped sender ed25519 key".into(),
                    flip(&good, wire::HEADER_LEN + 2),
                ),
                (
                    "flipped sender x25519 key".into(),
                    flip(&good, wire::HEADER_LEN + 40),
                ),
                ("unknown SPK id".into(), flip(&good, SPK_ID_AT + 3)),
                ("unknown PQ id".into(), flip(&good, PQ_ID_AT + 3)),
                ("trailing byte".into(), [good.as_slice(), &[0]].concat()),
                (
                    "16 trailing bytes".into(),
                    [good.as_slice(), &[0u8; 16]].concat(),
                ),
                ("empty".into(), Vec::new()),
                (
                    "inner Olm message flipped under the right k0".into(),
                    alice_session.reseal_initial(&mut p.arng, &good, |inner| {
                        if let Some(b) = inner.last_mut() {
                            *b ^= 0x01;
                        }
                    })?,
                ),
                (
                    "inner Olm message truncated under the right k0".into(),
                    alice_session.reseal_initial(&mut p.arng, &good, |inner| {
                        inner.truncate(inner.len().saturating_sub(1));
                    })?,
                ),
                (
                    "sender identity replaced by another signed identity".into(),
                    put(
                        &good,
                        wire::HEADER_LEN,
                        &wire::encode_signed_identity(&carol.signed_identity()),
                    ),
                ),
            ];
            for (what, bad) in &cases {
                p.assert_rejected_unchanged(bad, &format!("{what} (one_time={one_time})"));
            }
            if one_time {
                p.assert_rejected_unchanged(&flip(&good, OPK_ID_AT + 3), "unknown OPK id");
            }
            // Every truncation, including cuts inside the box.
            for len in 0..n {
                p.assert_rejected_unchanged(
                    good.get(..len).unwrap_or_default(),
                    &format!("truncated to {len} (one_time={one_time})"),
                );
            }
            // Nothing was consumed by the failures: the good message is still accepted,
            // and then its one-time keys or its EK_A are spent.
            let accepted = p.bob.accept(&good)?;
            assert_eq!(accepted.plaintext.expose_secret(), b"hello");
            assert_eq!(accepted.peer, *p.alice.identity_key());
            drop(accepted);
            p.assert_rejected_unchanged(&good, &format!("replay (one_time={one_time})"));
        }
        Ok(())
    }

    #[test]
    fn accept_consumes_exactly_the_one_time_keys_used() -> Result<(), Error> {
        let mut p = pair(0x12)?;
        let (_s, m) = p.message(true)?;
        assert_eq!(p.bob.one_time_ec.len(), 1);
        assert_eq!(p.bob.one_time_pq.len(), 1);
        p.bob.accept(&m)?;
        assert!(p.bob.one_time_ec.is_empty() && p.bob.one_time_pq.is_empty());
        assert!(p.bob.generations.iter().all(|g| g.replay.is_empty()));
        let (_s, m) = p.message(false)?;
        p.bob.accept(&m)?;
        let ek: [u8; 32] = m
            .get(EK_AT..EK_AT + 32)
            .and_then(|s| s.try_into().ok())
            .ok_or(Error::Rejected)?;
        assert!(
            p.bob
                .generations
                .last()
                .is_some_and(|g| g.replay.contains(&ek))
        );
        Ok(())
    }

    #[test]
    fn a_substituted_responder_identity_is_rejected() -> Result<(), Error> {
        // Alice is made to run PQXDH against Bob's prekeys under Carol's identity: DH2 and
        // the aad then differ from Bob's, and Bob must refuse without consuming anything.
        let mut p = pair(0x13)?;
        let carol = A::generate(&mut rng(0xC2))?;
        let real = p.bundle(true)?;
        let forged = B {
            identity: *carol.identity_key(),
            spk_id: real.spk_id,
            spk: real.spk.clone(),
            pq_id: real.pq_id,
            pqpk: real.pqpk.clone(),
            opk: real.opk.clone(),
            _primitives: PhantomData,
        };
        let (_s, m) = S::initiate(&mut p.arng, &p.alice, &forged, &trusted(&carol), b"x")?;
        p.assert_rejected_unchanged(&m, "substituted IK_B");
        Ok(())
    }

    #[test]
    fn low_order_points_are_rejected() -> Result<(), Error> {
        let mut p = pair(0x14)?;
        for point in LOW_ORDER {
            // EK_A in the message.
            let (_s, good) = p.message(true)?;
            p.assert_rejected_unchanged(&put(&good, EK_AT, &point), "low-order EK_A");

            // IK_A.x under a valid self-signature.
            let mut ik = [0u8; wire::IDENTITY_KEY_LEN];
            ik.copy_from_slice(&wire::encode_identity_key(
                &p.alice.identity.ed25519(),
                &point,
            ));
            let sig = pqxdh::sign::<Rustcrypto>(
                &p.alice.identity_signing,
                &identity_message(&ik),
                &mut p.arng,
            )?;
            let forged = put(&put(&good, wire::HEADER_LEN, &ik), SENDER_SIG_AT, &sig);
            p.assert_rejected_unchanged(&forged, "low-order IK_A.x");

            // SPK and OPK in the bundle: Alice's initiate refuses.
            let real = p.bundle(true)?;
            let low = X25519PublicKey::from_bytes(point);
            let bad_signed_prekey = B {
                identity: real.identity,
                spk_id: real.spk_id,
                spk: low.clone(),
                pq_id: real.pq_id,
                pqpk: real.pqpk.clone(),
                opk: real.opk.clone(),
                _primitives: PhantomData,
            };
            assert_eq!(
                p.initiate(&bad_signed_prekey, b"x").map(|_| ()),
                Err(Error::Rejected)
            );
            let bad_one_time = B {
                identity: real.identity,
                spk_id: real.spk_id,
                spk: real.spk.clone(),
                pq_id: real.pq_id,
                pqpk: real.pqpk.clone(),
                opk: real.opk.as_ref().map(|(id, _)| (*id, low.clone())),
                _primitives: PhantomData,
            };
            assert_eq!(
                p.initiate(&bad_one_time, b"x").map(|_| ()),
                Err(Error::Rejected)
            );
        }
        Ok(())
    }

    #[test]
    fn a_full_replay_set_rejects_and_needs_rotation() -> Result<(), Error> {
        let mut p = pair(0x15)?;
        assert!(!p.bob.needs_rotation());
        let generation = p.bob.generations.last_mut().ok_or(Error::Rejected)?;
        for i in 0..MAX_REPLAY_ENTRIES - 1 {
            let mut entry = [0xEEu8; 32];
            if let Some(dst) = entry.get_mut(..8) {
                dst.copy_from_slice(&(i as u64).to_be_bytes());
            }
            generation.replay.insert(entry);
        }
        // One slot left: accepted, and the set is then full.
        let (_s, m) = p.message(false)?;
        p.bob.accept(&m)?;
        assert!(p.bob.needs_rotation());
        let (_s, m) = p.message(false)?;
        p.assert_rejected_unchanged(&m, "last-resort-only with a full replay set");
        // One-time messages are not replay-checked and still work.
        let (_s, m) = p.message(true)?;
        p.bob.accept(&m)?;
        // Rotation starts a fresh set.
        p.bob.rotate_signed_prekeys(&mut p.brng)?;
        assert!(!p.bob.needs_rotation());
        let (_s, m) = p.message(false)?;
        p.bob.accept(&m)?;
        Ok(())
    }

    #[test]
    fn rotation_keeps_four_generations_and_forget_drops_the_rest() -> Result<(), Error> {
        let mut p = pair(0x16)?;
        let old = p.bundle(false)?;
        p.bob.rotate_signed_prekeys(&mut p.brng)?;
        // A late message to the previous generation is still accepted.
        let (_s, m) = p.initiate(&old, b"late")?;
        assert_eq!(p.bob.accept(&m)?.plaintext.expose_secret(), b"late");
        for _ in 0..5 {
            p.bob.rotate_signed_prekeys(&mut p.brng)?;
        }
        assert_eq!(p.bob.generations.len(), super::MAX_GENERATIONS);
        let (_s, m) = p.initiate(&old, b"too late")?;
        p.assert_rejected_unchanged(&m, "dropped generation");
        let previous = p.bundle(false)?;
        p.bob.rotate_signed_prekeys(&mut p.brng)?;
        p.bob.forget_previous_signed_prekeys();
        assert_eq!(p.bob.generations.len(), 1);
        let (_s, m) = p.initiate(&previous, b"forgotten")?;
        p.assert_rejected_unchanged(&m, "forgotten generation");
        let (_s, m) = p.message(false)?;
        p.bob.accept(&m)?;
        Ok(())
    }

    #[test]
    fn dropping_a_generation_deletes_its_unused_one_time_keys() -> Result<(), Error> {
        let mut p = pair(0x1A)?;
        // All but one of the one-time budget under the first generation; none is used.
        for _ in 0..MAX_ONE_TIME_KEYS / 100 {
            p.bob.bundles(&mut p.brng, 100)?;
        }
        p.bob.bundles(&mut p.brng, MAX_ONE_TIME_KEYS % 100 - 1)?;
        p.bob.rotate_signed_prekeys(&mut p.brng)?;
        // The last one, made under the second generation, which the eviction below keeps.
        let kept = p.bundle(true)?;
        assert_eq!(p.bob.one_time_ec.len(), MAX_ONE_TIME_KEYS);
        assert_eq!(
            p.bob.bundles(&mut p.brng, 1).map(|_| ()),
            Err(Error::InvalidParameter)
        );
        // Two more rotations keep the first generation, so its keys stay.
        for _ in 0..2 {
            p.bob.rotate_signed_prekeys(&mut p.brng)?;
        }
        assert_eq!(p.bob.one_time_ec.len(), MAX_ONE_TIME_KEYS);
        assert_eq!(p.bob.one_time_pq.len(), MAX_ONE_TIME_KEYS);
        // The fourth rotation evicts the first generation and its 2047 unused keys.
        p.bob.rotate_signed_prekeys(&mut p.brng)?;
        assert_eq!(p.bob.generations.len(), super::MAX_GENERATIONS);
        assert_eq!(p.bob.one_time_ec.len(), 1);
        assert_eq!(p.bob.one_time_pq.len(), 1);
        assert_eq!(p.bob.bundles(&mut p.brng, 100)?.len(), 100);
        let (_s, m) = p.initiate(&kept, b"kept")?;
        assert_eq!(p.bob.accept(&m)?.plaintext.expose_secret(), b"kept");
        assert_eq!(p.bob.one_time_ec.len(), 100);
        Ok(())
    }

    #[test]
    fn forget_deletes_older_one_time_keys_and_keeps_current_ones() -> Result<(), Error> {
        let mut p = pair(0x1B)?;
        let old = p.bundle(true)?;
        p.bob.rotate_signed_prekeys(&mut p.brng)?;
        let current = p.bundle(true)?;
        p.bob.forget_previous_signed_prekeys();
        assert_eq!(p.bob.one_time_ec.len(), 1);
        assert_eq!(p.bob.one_time_pq.len(), 1);
        let (_s, m) = p.initiate(&old, b"old")?;
        p.assert_rejected_unchanged(&m, "forgotten generation");
        let (_s, m) = p.initiate(&current, b"current")?;
        assert_eq!(p.bob.accept(&m)?.plaintext.expose_secret(), b"current");
        assert!(p.bob.one_time_ec.is_empty() && p.bob.one_time_pq.is_empty());
        Ok(())
    }

    #[test]
    fn bundles_checks_its_bounds_and_changes_nothing_on_error() -> Result<(), Error> {
        let mut p = pair(0x17)?;
        for n in [0, 101] {
            let before = p.bob.snapshot();
            assert_eq!(
                p.bob.bundles(&mut p.brng, n).map(|_| ()),
                Err(Error::InvalidParameter)
            );
            // Not `assert_eq!`: a failure would print the key bytes.
            let unchanged = before == p.bob.snapshot();
            assert!(unchanged);
        }
        let batch = p.bob.bundles(&mut p.brng, 100)?;
        assert_eq!(batch.len(), 100);
        assert!(batch.iter().all(|b| b.len() == wire::BUNDLE_LEN_WITH_OPK));
        assert_eq!(p.bob.last_resort_bundle().len(), wire::BUNDLE_LEN_NO_OPK);
        for i in 0..u32::try_from(MAX_ONE_TIME_KEYS - 100).unwrap_or(0) {
            p.bob
                .one_time_ec
                .insert(0xF000_0000 + i, X25519SecretKey::from_bytes([7; 32]));
        }
        let before = p.bob.snapshot();
        assert_eq!(
            p.bob.bundles(&mut p.brng, 1).map(|_| ()),
            Err(Error::InvalidParameter)
        );
        let unchanged = before == p.bob.snapshot();
        assert!(unchanged);
        Ok(())
    }

    #[test]
    fn a_failing_rng_changes_no_account_state() -> Result<(), Error> {
        let mut p = pair(0x18)?;
        // bundles(3) draws 3 x (32 + 64) bytes; rotate draws 32 + 64.
        for budget in [0, 31, 32, 95, 96, 200, 287] {
            let before = p.bob.snapshot();
            let mut failing = FailAfter {
                budget,
                inner: rng(0x99),
            };
            assert_eq!(p.bob.bundles(&mut failing, 3).map(|_| ()), Err(Error::Rng));
            // Not `assert_eq!`: a failure would print the key bytes.
            let unchanged = before == p.bob.snapshot();
            assert!(unchanged);
        }
        for budget in [0, 31, 32, 95] {
            let before = p.bob.snapshot();
            let mut failing = FailAfter {
                budget,
                inner: rng(0x99),
            };
            assert_eq!(p.bob.rotate_signed_prekeys(&mut failing), Err(Error::Rng));
            // Not `assert_eq!`: a failure would print the key bytes.
            let unchanged = before == p.bob.snapshot();
            assert!(unchanged);
        }
        Ok(())
    }

    #[test]
    fn a_failing_rng_leaves_the_session_unchanged() -> Result<(), Error> {
        let mut p = pair(0x19)?;
        let (mut alice, m1) = p.message(true)?;
        let before = alice.ratchet_json()?;
        let mut failing = FailAfter {
            budget: 0,
            inner: rng(0x98),
        };
        assert_eq!(
            alice.encrypt(&mut failing, b"m2").map(|_| ()),
            Err(Error::Rng)
        );
        // Not `assert_eq!`: a failure would print the ratchet's secrets.
        let unchanged = *before == *alice.ratchet_json()?;
        assert!(unchanged);
        let m2 = alice.encrypt(&mut p.arng, b"m2")?;
        let mut bob = p.bob.accept(&m1)?.session;
        assert_eq!(bob.decrypt(&m2)?.expose_secret(), b"m2");
        Ok(())
    }

    #[test]
    fn determinism_under_a_fixed_rng() -> Result<(), Error> {
        // D75 rev 1: initial messages and Bob's state after accept are a function of the
        // injected Rng; Bob's first reply is not (vodozemac draws a ratchet key from the OS
        // when his ratchet activates, the D80 boundary).
        type Run = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);
        let run = || -> Result<Run, Error> {
            let mut p = pair(0x1A)?;
            let (mut alice, m1) = p.message(true)?;
            let m2 = alice.encrypt(&mut p.arng, b"second")?;
            let mut accepted = p.bob.accept(&m1)?;
            accepted.session.decrypt(&m2)?;
            let bob_state = accepted.session.ratchet_json()?.to_vec();
            let reply = accepted.session.encrypt(&mut p.brng, b"reply")?;
            Ok((m1, m2, bob_state, reply))
        };
        let (m1, m2, state1, reply1) = run()?;
        let (n1, n2, state2, reply2) = run()?;
        assert_eq!(m1, n1, "initial message 1");
        assert_eq!(m2, n2, "initial message 2");
        assert!(state1 == state2, "Bob's pre-activation state");
        assert_ne!(
            reply1, reply2,
            "Bob's first reply draws from vodozemac's own rng"
        );
        Ok(())
    }

    #[test]
    fn debug_is_redacted() -> Result<(), Error> {
        let mut p = pair(0x1B)?;
        let (alice, m) = p.message(true)?;
        let accepted = p.bob.accept(&m)?;
        let secret_hex = hex(p.bob.identity_dh.expose_secret());
        for text in [
            format!("{:?}", p.bob),
            format!("{alice:?}"),
            format!("{accepted:?}"),
        ] {
            assert!(text.contains("[redacted]"), "{text}");
            assert!(!text.contains(&secret_hex));
            assert!(!text.contains("hello"));
        }
        let _ = p.arng.try_fill_bytes(&mut [0u8; 1]);
        Ok(())
    }
}
