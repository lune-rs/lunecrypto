//! A Double Ratchet session started by PQXDH: initiate, encrypt and decrypt (D71, D72).

use std::fmt;
use std::marker::PhantomData;

use lunecrypto_core::aead::{AeadKey, XChaCha20Poly1305Key};
use lunecrypto_core::aead_box;
use lunecrypto_core::kem::Kem;
use lunecrypto_core::kex::{KeyAgreement, X25519PublicKey, X25519SecretKey};
use lunecrypto_core::{Error, Rng, SecretVec};

use crate::account::Account;
use crate::olm::{self, LocalKeys, Outgoing, Ratchet};
use crate::pqxdh::{self, Agreed, Bundle, IdentityKey, Primitives, TrustedIdentity};
use crate::wire::{self, InitialHeader, NormalFields};

const NONCE_LEN: usize = <XChaCha20Poly1305Key as AeadKey>::NONCE_LEN;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Initiator,
    Responder,
}

/// An `Rng` that hands out one pre-drawn nonce, so a session draws its randomness before it
/// advances the ratchet (an `Rng` failure then changes nothing).
struct PreDrawn {
    nonce: Option<[u8; NONCE_LEN]>,
}

impl Rng for PreDrawn {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        match self.nonce.take() {
            Some(nonce) if dest.len() == NONCE_LEN => {
                dest.copy_from_slice(&nonce);
                Ok(())
            }
            _ => Err(Error::Rng),
        }
    }
}

/// An end-to-end session with one peer: PQXDH, then the Olm Double Ratchet.
///
/// Until the initiator has decrypted a reply, every message it sends is initial-kind (the
/// full PQXDH header and a box), so a lost or late first message does not break the
/// session. After that, both sides send normal-kind messages.
///
/// # Examples
///
/// ```
/// lunecrypto_session::doctest_suite!();
/// let mut rng = lunecrypto_backend_rustcrypto::OsRng;
/// let (_alice, mut session, mut bob, first) = started();
/// let mut accepted = bob.accept(&first)?;
/// let reply = accepted.session.encrypt(&mut rng, b"hi alice")?;
/// assert_eq!(session.decrypt(&reply)?.expose_secret(), b"hi alice");
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub struct Session<P> {
    pub(crate) role: Role,
    pub(crate) ratchet: Ratchet,
    pub(crate) id: [u8; 32],
    pub(crate) peer: IdentityKey,
    /// `k0`, kept for the session's life (D71): it opens or seals the initial box.
    pub(crate) initial_key: XChaCha20Poly1305Key,
    /// The initial header (every byte before the box).
    pub(crate) header: Vec<u8>,
    /// `IK_A ‖ IK_B ‖ EncodeKEM(PQPK_B)`, the fixed part of the box's aad.
    pub(crate) ad_prefix: Vec<u8>,
    pub(crate) _primitives: PhantomData<fn() -> P>,
}

impl<P> fmt::Debug for Session<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session([redacted])")
    }
}

/// The session id an initial-kind message belongs to, for routing it to an existing
/// session: `SHA-256("lunecrypto-pqxdh-v1 session" ‖ the message bytes before the box)`.
///
/// # Errors
///
/// [`Error::Rejected`] if `message` is not a well-formed initial message (a normal message
/// carries no session id).
///
/// # Examples
///
/// ```
/// use lunecrypto_session::message_session_id;
///
/// lunecrypto_session::doctest_suite!();
/// let (_alice, session, _bob, first) = started();
/// assert_eq!(message_session_id::<Suite>(&first)?, session.session_id());
/// assert!(message_session_id::<Suite>(&first[..10]).is_err());
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub fn message_session_id<P: Primitives>(message: &[u8]) -> Result<[u8; 32], Error> {
    let fields = wire::parse_initial(message)?;
    Ok(pqxdh::session_id::<P>(fields.before_box))
}

impl<P: Primitives> Session<P> {
    /// Starts a session with the owner of `bundle` and encrypts the first message.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the bundle's identity is not `trusted` or a bundle key is
    /// unusable (a low-order point, an invalid ML-KEM key); [`Error::Rng`] if `rng` fails.
    /// On an error nothing is returned.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_session::{Bundle, Session, TrustedIdentity};
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let mut rng = lunecrypto_backend_rustcrypto::OsRng;
    /// let (alice, _session, mut bob, _first) = started();
    /// let bundle = Bundle::<Suite>::parse(&bob.bundles(&mut rng, 1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (_session, message) = Session::initiate(&mut rng, &alice, &bundle, &trusted, b"hi")?;
    /// assert_eq!(bob.accept(&message)?.plaintext.expose_secret(), b"hi");
    /// // A bundle of an identity that was not verified is refused.
    /// let other = TrustedIdentity::from_verified(*alice.identity_key());
    /// assert_eq!(
    ///     Session::initiate(&mut rng, &alice, &bundle, &other, b"hi").map(|_| ()),
    ///     Err(Error::Rejected)
    /// );
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// # Security
    ///
    /// `trusted` must come from an out-of-band check of the peer's fingerprint.
    pub fn initiate(
        rng: &mut dyn Rng,
        account: &Account<P>,
        bundle: &Bundle<P>,
        trusted: &TrustedIdentity,
        plaintext: &[u8],
    ) -> Result<(Self, Vec<u8>), Error> {
        if bundle.identity_key() != trusted.identity_key() {
            return Err(Error::Rejected);
        }
        let peer = *bundle.identity_key();
        let peer_dh = X25519PublicKey::from_bytes(peer.x25519());

        let ephemeral = X25519SecretKey::generate(rng)?;
        let ephemeral_public = P::X25519::public_key(&ephemeral);
        let (ciphertext, ss) = P::MlKem1024::encapsulate(&bundle.pqpk, rng)?;
        let ciphertext: [u8; wire::KEM_CT_LEN] = ciphertext
            .as_slice()
            .try_into()
            .map_err(|_| Error::Rejected)?;
        let agreed = Agreed {
            dh1: pqxdh::agree::<P>(&account.identity_dh, &bundle.spk)?,
            dh2: pqxdh::agree::<P>(&ephemeral, &peer_dh)?,
            dh3: pqxdh::agree::<P>(&ephemeral, &bundle.spk)?,
            dh4: match &bundle.opk {
                Some((_, key)) => Some(pqxdh::agree::<P>(&ephemeral, key)?),
                None => None,
            },
            ss,
        };
        let schedule = pqxdh::schedule::<P>(&agreed)?;
        drop(agreed);
        drop(ephemeral);

        // RatchetInitAlice: Alice's ratchet key `a` and one `KDF_RK` step over `SPK_B`.
        let ratchet_key = X25519SecretKey::generate(rng)?;
        let (root, chain) = pqxdh::kdf_rk::<P>(&schedule.root, &ratchet_key, &bundle.spk)?;
        let keys = LocalKeys {
            identity: account.identity_key().x25519(),
            base: *ephemeral_public.as_bytes(),
            one_time: *bundle
                .opk
                .as_ref()
                .map_or(&bundle.spk, |(_, key)| key)
                .as_bytes(),
        };
        let ratchet = olm::alice(&root, &chain, &ratchet_key, &keys);
        drop((root, chain, ratchet_key));

        let header = InitialHeader {
            sender: account.signed_identity(),
            ephemeral: ephemeral_public.as_bytes(),
            ciphertext: &ciphertext,
            spk_id: bundle.spk_id,
            pq_id: bundle.pq_id,
            opk_id: bundle.opk.as_ref().map(|(id, _)| *id),
        }
        .encode();
        let mut session = Self {
            role: Role::Initiator,
            ratchet,
            id: pqxdh::session_id::<P>(&header),
            peer,
            initial_key: schedule.initial_key,
            ad_prefix: pqxdh::ad_prefix(account.identity_key(), &peer, bundle.pqpk.as_bytes()),
            header,
            _primitives: PhantomData,
        };
        let message = session.encrypt(rng, plaintext)?;
        Ok((session, message))
    }

    /// Bob's session after a successful first decrypt inside `Account::accept`.
    pub(crate) fn responder(
        ratchet: Ratchet,
        peer: IdentityKey,
        initial_key: XChaCha20Poly1305Key,
        header: Vec<u8>,
        ad_prefix: Vec<u8>,
    ) -> Self {
        Self {
            role: Role::Responder,
            ratchet,
            id: pqxdh::session_id::<P>(&header),
            peer,
            initial_key,
            header,
            ad_prefix,
            _primitives: PhantomData,
        }
    }

    /// Encrypts `plaintext` for the peer.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` fails (the session is then unchanged); [`Error::Rejected`] if
    /// the ratchet refuses.
    ///
    /// # Examples
    ///
    /// ```
    /// lunecrypto_session::doctest_suite!();
    /// let mut rng = lunecrypto_backend_rustcrypto::OsRng;
    /// let (_alice, mut session, mut bob, first) = started();
    /// // Until Alice has decrypted a reply every message is initial-kind, so a second one
    /// // before the first arrives is still accepted.
    /// let second = session.encrypt(&mut rng, b"again")?;
    /// let accepted = bob.accept(&second)?;
    /// assert_eq!(accepted.plaintext.expose_secret(), b"again");
    /// let mut bob_session = accepted.session;
    /// assert_eq!(bob_session.decrypt(&first)?.expose_secret(), b"hello");
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn encrypt(&mut self, rng: &mut dyn Rng, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        // Draw the box nonce before the ratchet moves, so an `Rng` failure changes nothing.
        let mut nonce = PreDrawn { nonce: None };
        if self.role == Role::Initiator && !self.ratchet.has_received() {
            let mut bytes = [0u8; NONCE_LEN];
            rng.try_fill_bytes(&mut bytes).map_err(|_| Error::Rng)?;
            nonce.nonce = Some(bytes);
        }
        match self.ratchet.encrypt(plaintext)? {
            Outgoing::Initial(inner) => {
                if self.role != Role::Initiator {
                    return Err(Error::Rejected);
                }
                let aad = pqxdh::concat(&[&self.ad_prefix, &self.header]);
                let boxed = aead_box::seal::<P::XChaCha20Poly1305>(
                    &mut nonce,
                    &self.initial_key,
                    &inner,
                    &aad,
                )?;
                Ok(pqxdh::concat(&[&self.header, &boxed]))
            }
            Outgoing::Normal(inner) => Ok(wire::encode_normal(&NormalFields { olm: &inner })),
        }
    }

    /// Decrypts a message from the peer: an initial-kind message of this session (on the
    /// responder side) or a normal-kind message.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure, whatever the cause. A failed decrypt is not
    /// meant to change the session, but one case is known where the stored state differs
    /// afterwards: a forged normal-kind message with a fresh ratchet key, received by the
    /// responder after its accept and before its first reply, makes vodozemac activate the
    /// ratchet before it checks the MAC. Do not rely on an export taken after a failed
    /// decrypt being equal to one taken before.
    ///
    /// # Security
    ///
    /// Takes untrusted input and returns plaintext as a secret.
    ///
    /// The message bytes are not canonical: vodozemac checks the Olm MAC over the fields it
    /// re-encodes, not over the bytes it received, so an inserted unknown field still
    /// decrypts (it adds no plaintext, no forgery and no replay). Never use a message's bytes
    /// as an identifier or a deduplication key; use the application's own message ids.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, _session, mut bob, first) = started();
    /// let mut bob_session = bob.accept(&first)?.session;
    /// // A second copy of the first message is the same ratchet message: refused.
    /// assert_eq!(bob_session.decrypt(&first).map(|_| ()), Err(Error::Rejected));
    /// # Ok::<(), Error>(())
    /// ```
    pub fn decrypt(&mut self, message: &[u8]) -> Result<SecretVec, Error> {
        self.decrypt_inner(message).map_err(|_| Error::Rejected)
    }

    fn decrypt_inner(&mut self, message: &[u8]) -> Result<SecretVec, Error> {
        if let Ok(fields) = wire::parse_initial(message) {
            if self.role != Role::Responder || fields.before_box != self.header.as_slice() {
                return Err(Error::Rejected);
            }
            let aad = pqxdh::concat(&[&self.ad_prefix, fields.before_box]);
            let inner =
                aead_box::open::<P::XChaCha20Poly1305>(&self.initial_key, fields.boxed, &aad)?;
            return self.ratchet.decrypt(inner.expose_secret());
        }
        let fields = wire::parse_normal(message)?;
        self.ratchet.decrypt(fields.olm)
    }

    /// The session id (see [`message_session_id`]); equal on both sides.
    ///
    /// # Examples
    ///
    /// ```
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, session, mut bob, first) = started();
    /// assert_eq!(bob.accept(&first)?.session.session_id(), session.session_id());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn session_id(&self) -> [u8; 32] {
        self.id
    }

    /// The peer's identity key.
    ///
    /// # Security
    ///
    /// Public data. On the responder side it is the key the initiator signed, not yet one
    /// the application verified.
    ///
    /// # Examples
    ///
    /// ```
    /// lunecrypto_session::doctest_suite!();
    /// let (alice, session, mut bob, first) = started();
    /// assert_eq!(bob.accept(&first)?.session.peer_identity(), alice.identity_key());
    /// assert_ne!(session.peer_identity(), alice.identity_key());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn peer_identity(&self) -> &IdentityKey {
        &self.peer
    }

    /// Opens one of this initiator's own initial-kind messages, lets `tamper` change the
    /// inner Olm bytes, and re-seals them under the same `k0` and header (test only: a box
    /// that opens around an inner message the ratchet must refuse).
    #[cfg(test)]
    pub(crate) fn reseal_initial(
        &self,
        rng: &mut dyn Rng,
        message: &[u8],
        tamper: impl FnOnce(&mut Vec<u8>),
    ) -> Result<Vec<u8>, Error> {
        let fields = wire::parse_initial(message)?;
        let aad = pqxdh::concat(&[&self.ad_prefix, fields.before_box]);
        let inner = aead_box::open::<P::XChaCha20Poly1305>(&self.initial_key, fields.boxed, &aad)?;
        let mut inner = inner.expose_secret().to_vec();
        tamper(&mut inner);
        let boxed = aead_box::seal::<P::XChaCha20Poly1305>(rng, &self.initial_key, &inner, &aad)?;
        Ok(pqxdh::concat(&[fields.before_box, &boxed]))
    }

    /// vodozemac's session pickle as JSON (test oracle for D75 determinism).
    #[cfg(test)]
    pub(crate) fn ratchet_json(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
        self.ratchet.pickle_json()
    }
}
