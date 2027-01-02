//! End-to-end sessions: a signed prekey bundle, a PQXDH key agreement and a Double Ratchet,
//! for two parties that may not be online at the same time.
//!
//! Bob (the responder) creates an [`Account`] and publishes [`Account::bundles`]: one-time
//! prekey bundles a server stores as opaque bytes and hands out once each, plus a
//! last-resort bundle ([`Account::last_resort_bundle`]) for when none is left. Alice
//! (the initiator) parses a bundle ([`Bundle::parse`]), checks Bob's identity key against
//! one she verified out of band ([`TrustedIdentity`]), and starts a [`Session`] with
//! [`Session::initiate`], which returns the first message. Bob calls [`Account::accept`]
//! on it, gets his own [`Session`] and the first plaintext, and both sides continue with
//! [`Session::encrypt`] and [`Session::decrypt`].
//!
//! The key agreement is PQXDH (Signal, Revision 3) over X25519 and ML-KEM-1024, so a
//! recording of the traffic stays secret against a later quantum computer; the ratchet
//! that follows is the Olm Double Ratchet of the pinned `vodozemac` crate. Identities are an
//! Ed25519 signing key and an X25519 key ([`IdentityKey`], 65 bytes). Objects carry suite id
//! `0x0004` in their headers. Persist an account or a session with
//! [`Account::export`] / [`Session::export`], encrypted under a key you hold.
//!
//! # What this does not give you
//!
//! - **It is unaudited.** The PQXDH composition is lunecrypto's own, written under the D12
//!   exception on top of lunecrypto's primitives and the Olm ratchet; nobody outside this
//!   project has reviewed it (`docs/guide/security.md`).
//! - **Verify the peer's identity key out of band.** A bundle or a message proves only that
//!   its sender holds the identity key inside it. Compare [`identity_fingerprint`] with the
//!   value the peer gave you through a channel the server does not control, and only then
//!   build a [`TrustedIdentity`] (PQXDH §4.1, §4.10). [`Account::accept`] returns the
//!   sender's identity in [`Accepted::peer`]; check it before acting on the plaintext.
//! - **Authentication is not post-quantum.** Identity signatures are Ed25519 and the
//!   identity DH is X25519, so a quantum adversary who can break those can impersonate a
//!   party in a new session; the confidentiality of the key agreement is what is
//!   post-quantum (PQXDH §4.8). The ratchet after it is classical (X25519): healing after a
//!   compromise of the session state relies on X25519 alone. NIST deprecated Ed25519 on
//!   2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement,
//!   which session identities do not offer. What an application does about it, today and
//!   later: `docs/guide/security.md`, "Moving sessions and groups off Ed25519".
//! - **Replay is bounded, not excluded.** A one-time bundle is consumed when its first
//!   message is accepted, so that message cannot be accepted again. A message to the
//!   last-resort bundle has no one-time key: the account records its ephemeral key and
//!   refuses a repeat, up to 4096 entries per signed prekey. When the set is full such
//!   messages are refused and [`Account::needs_rotation`] turns true; call
//!   [`Account::rotate_signed_prekeys`] (PQXDH §4.2). Keep one-time bundles in stock.
//! - **Persist before you act.** [`Account::accept`] changes the in-memory account (it
//!   deletes the one-time keys it used). Replace the stored copy of [`Account::export`]
//!   atomically, before acting on the plaintext: a crash after acting and before storing
//!   lets the same message be accepted again. Likewise store [`Session::export`] after
//!   every [`Session::encrypt`] and [`Session::decrypt`]; reusing an old copy repeats
//!   message keys.
//! - **Not all randomness is injectable.** Every function here that draws randomness has a
//!   `_with_rng` twin, but the ratchet crate draws a fresh ratchet key from the operating
//!   system's generator whenever a side sends its first message after it has received one.
//!   Those messages, and exports taken after them, are not reproducible under an injected
//!   `Rng`.
//! - **Normal messages use an 8-byte MAC.** The Olm configuration is vodozemac's stable one
//!   (AES-256-CBC with HMAC-SHA-256 truncated to 8 bytes, as all of Matrix uses): an online
//!   forgery succeeds with probability 2⁻⁶⁴ per attempt. The first message's initial box
//!   keeps its full 16-byte tag.
//! - **Message bytes are not canonical.** The Olm MAC covers the fields the ratchet crate
//!   re-encodes, not the bytes it received, so an inserted unknown field still decrypts.
//!   Never use a message's bytes as an identifier or a deduplication key.
//!
//! The ratchet crate's own types are not part of this module: nothing here exposes a message
//! key, a chain key, a root key or the ratchet's internals.
//!
//! # When to use
//!
//! For a long-lived conversation between two parties, one of whom may be offline when the
//! other starts it: chat, device-to-device messaging, per-user queues, where each message
//! needs forward secrecy and the conversation must heal after a key compromise. Not a
//! group protocol (that is MLS, in a later milestone).
//!
//! # When not to use
//!
//! Not for one message to someone who published a key and nothing more (use
//! [`sealed`](crate::sealed)), not when two online parties just need a shared key (use
//! [`kex`](crate::kex)), and not when you need a signature or a stateless encryption of data
//! at rest ([`aead`](crate::aead)). Not where you cannot store state durably and atomically:
//! a session that is rolled back to an older copy repeats keys.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! // Bob creates an account and publishes bundles; Alice has her own account.
//! let alice = Account::generate()?;
//! let mut bob = Account::generate()?;
//! let published = bob.bundles(5)?;
//!
//! // Alice takes one bundle and (after checking Bob's fingerprint out of band) trusts it.
//! let bundle = Bundle::parse(&published[0])?;
//! let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
//! let (mut alice_session, first) = Session::initiate(&alice, &bundle, &trusted, b"hello bob")?;
//!
//! // Bob accepts the first message, checks who sent it, and answers.
//! let accepted = bob.accept(&first)?;
//! assert_eq!(accepted.plaintext.expose_secret(), b"hello bob");
//! assert_eq!(&accepted.peer, alice.identity_key());
//! let mut bob_session = accepted.session;
//! let reply = bob_session.encrypt(b"hello alice")?;
//! assert_eq!(alice_session.decrypt(&reply)?.expose_secret(), b"hello alice");
//! # Ok(())
//! # }
//! ```
//!
//! The ratchet crate's internals are not reachable from here:
//!
//! ```compile_fail
//! use lunecrypto::session::olm;
//! ```

use alloc::vec::Vec;

use lunecrypto_backend_rustcrypto as backend;
use lunecrypto_session as inner;

pub use lunecrypto_session::{IdentityKey, TrustedIdentity};

use crate::aead::Key;
use crate::rng::{OsRng, Rng};
use crate::{Error, SecretVec};

/// The session crate's primitive set over the RustCrypto backend. Private: the public types
/// below hide it.
struct Suite;

impl inner::Primitives for Suite {
    type X25519 = backend::X25519;
    type MlKem1024 = backend::MlKem1024;
    type Ed25519 = backend::Ed25519;
    type HkdfSha256 = backend::HkdfSha256;
    type XChaCha20Poly1305 = backend::XChaCha20Poly1305;
    type Sha256 = backend::Sha256;
}

/// The identity fingerprint of `key`: 32 bytes, `SHA-256("lunecrypto-pqxdh-v1 fingerprint" ‖
/// IdentityKey)`. It covers the keys only, so a re-signed bundle keeps it. Show it to the
/// peer, or have them show theirs, over a channel the server does not control.
///
/// # Security
///
/// Public data. The fingerprint is only as good as the channel you compare it over: read it
/// aloud, scan it, or take it from a source the peer's server cannot change (PQXDH §4.1).
///
/// # Examples
///
/// ```
/// use lunecrypto::session::{Account, identity_fingerprint};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let account = Account::generate()?;
/// let fingerprint = identity_fingerprint(account.identity_key());
/// assert_eq!(fingerprint.len(), 32);
/// assert_eq!(fingerprint, identity_fingerprint(account.identity_key()));
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn identity_fingerprint(key: &IdentityKey) -> [u8; 32] {
    inner::identity_fingerprint::<Suite>(key)
}

/// The id of the session an initial message belongs to, for routing it to an existing
/// [`Session`] (`SHA-256("lunecrypto-pqxdh-v1 session" ‖ the message bytes before its box)`).
/// It equals [`Session::session_id`] on both sides.
///
/// # Errors
///
/// [`Error::Rejected`] if `message` is not a well-formed initial message; a normal message
/// carries no session id.
///
/// # Examples
///
/// ```
/// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity, message_session_id};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let alice = Account::generate()?;
/// let mut bob = Account::generate()?;
/// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
/// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
/// let (session, first) = Session::initiate(&alice, &bundle, &trusted, b"hi")?;
/// assert_eq!(message_session_id(&first)?, session.session_id());
/// assert!(message_session_id(&first[..10]).is_err());
/// # Ok(())
/// # }
/// ```
pub fn message_session_id(message: &[u8]) -> Result<[u8; 32], Error> {
    inner::message_session_id::<Suite>(message)
}

/// A party's long-term state: its identity, signed prekeys, one-time prekeys and the replay
/// sets. Bob accepts sessions with it; Alice initiates with its identity.
///
/// There is no `Clone`: two live copies would each spend the same one-time keys. Persist it
/// with [`Account::export`] and restore it with [`Account::import`].
///
/// # Security
///
/// Holds private keys, zeroized on drop, with a redacted `Debug`. A copy of its export is a
/// copy of the identity.
///
/// # Examples
///
/// ```
/// use lunecrypto::session::Account;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let mut account = Account::generate()?;
/// assert_eq!(account.bundles(2)?.len(), 2);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Account(inner::Account<Suite>);

impl Account {
    /// Creates an account: an Ed25519 + X25519 identity, one signed prekey and one
    /// last-resort PQ prekey, all drawn from the operating system's randomness.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// # Security
    ///
    /// Returns key material. Export it ([`Account::export`]) and store it somewhere protected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let account = Account::generate()?;
    /// assert_eq!(account.identity_key().as_bytes().len(), 65);
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate() -> Result<Self, Error> {
        Self::generate_with_rng(&mut OsRng)
    }

    /// [`Account::generate`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// Returns key material, only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::rng::OsRng;
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let account = Account::generate_with_rng(&mut OsRng)?;
    /// assert_eq!(account.identity_key().as_bytes()[0], 0x03);
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate_with_rng(rng: &mut dyn Rng) -> Result<Self, Error> {
        inner::Account::generate(rng).map(Self)
    }

    /// This account's identity key.
    ///
    /// # Security
    ///
    /// Public data. Give it, and its [`identity_fingerprint`], to the peer, who must verify
    /// it out of band.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let account = Account::generate()?;
    /// assert_eq!(account.identity_key().as_bytes().len(), 65);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn identity_key(&self) -> &IdentityKey {
        self.0.identity_key()
    }

    /// Emits `n` one-time bundles: each carries the current signed prekey, a fresh one-time
    /// key and a fresh one-time PQ prekey. Publish them, and hand each out once.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `n` is 0 or above 100, or if the account would hold
    ///   more than 2048 one-time keys of a kind.
    /// - [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// On an error the account is unchanged.
    ///
    /// # Security
    ///
    /// The private halves stay in the account until a message uses them. Store the account
    /// ([`Account::export`]) after this call, or the published bundles cannot be accepted
    /// after a restart.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), Error> {
    /// let mut account = Account::generate()?;
    /// assert_eq!(account.bundles(3)?.len(), 3);
    /// assert_eq!(account.bundles(0).map(|_| ()), Err(Error::InvalidParameter));
    /// # Ok(())
    /// # }
    /// ```
    pub fn bundles(&mut self, n: usize) -> Result<Vec<Vec<u8>>, Error> {
        self.bundles_with_rng(&mut OsRng, n)
    }

    /// [`Account::bundles`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// As [`Account::bundles`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The one-time keys are only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::rng::OsRng;
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let mut account = Account::generate()?;
    /// assert_eq!(account.bundles_with_rng(&mut OsRng, 2)?.len(), 2);
    /// # Ok(())
    /// # }
    /// ```
    pub fn bundles_with_rng(&mut self, rng: &mut dyn Rng, n: usize) -> Result<Vec<Vec<u8>>, Error> {
        self.0.bundles(rng, n)
    }

    /// The last-resort bundle: the current signed prekey and the last-resort PQ prekey and no
    /// one-time key. Publish it as the fallback for when the one-time bundles run out;
    /// messages to it are replay-checked by their ephemeral key (see the
    /// [module documentation](crate::session)).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::session::{Account, Bundle};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let account = Account::generate()?;
    /// let bundle = Bundle::parse(&account.last_resort_bundle())?;
    /// assert_eq!(bundle.identity_key(), account.identity_key());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn last_resort_bundle(&self) -> Vec<u8> {
        self.0.last_resort_bundle()
    }

    /// Starts a new signed-prekey generation (a new signed prekey and last-resort PQ
    /// prekey), drawn from the operating system's randomness. Earlier generations stay
    /// usable for late messages; at most four are kept, the oldest dropped first. The unused
    /// one-time keys of bundles made under a dropped generation are deleted with it (those
    /// bundles can no longer start a session), which frees room for new [`Account::bundles`].
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the operating system's randomness source failed; the account is
    /// then unchanged.
    ///
    /// # Security
    ///
    /// Rotate regularly and when [`Account::needs_rotation`] is true, then publish a new
    /// last-resort bundle and store the account. Call
    /// [`Account::forget_previous_signed_prekeys`] once old messages can no longer arrive:
    /// until then a compromise of the account reveals their keys.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let mut account = Account::generate()?;
    /// let before = account.last_resort_bundle();
    /// account.rotate_signed_prekeys()?;
    /// assert_ne!(account.last_resort_bundle(), before);
    /// # Ok(())
    /// # }
    /// ```
    pub fn rotate_signed_prekeys(&mut self) -> Result<(), Error> {
        self.rotate_signed_prekeys_with_rng(&mut OsRng)
    }

    /// [`Account::rotate_signed_prekeys`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed; the account is then unchanged.
    ///
    /// # Security
    ///
    /// The new keys are only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::rng::OsRng;
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let mut account = Account::generate()?;
    /// account.rotate_signed_prekeys_with_rng(&mut OsRng)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn rotate_signed_prekeys_with_rng(&mut self, rng: &mut dyn Rng) -> Result<(), Error> {
        self.0.rotate_signed_prekeys(rng)
    }

    /// Deletes every signed-prekey generation but the current one, and the unused one-time
    /// keys of bundles made under them. Messages to the older bundles are then `Rejected`;
    /// one-time bundles made under the current generation stay usable.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let mut account = Account::generate()?;
    /// account.rotate_signed_prekeys()?;
    /// account.forget_previous_signed_prekeys();
    /// assert!(!account.needs_rotation());
    /// # Ok(())
    /// # }
    /// ```
    pub fn forget_previous_signed_prekeys(&mut self) {
        self.0.forget_previous_signed_prekeys();
    }

    /// True when the current generation's replay set is full: messages to the last-resort
    /// bundle are then `Rejected` until [`Account::rotate_signed_prekeys`] runs.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// assert!(!Account::generate()?.needs_rotation());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn needs_rotation(&self) -> bool {
        self.0.needs_rotation()
    }

    /// Accepts an initial message: all or nothing.
    ///
    /// The message is parsed, the sender's self-signature verified, the keys it names looked
    /// up, the key agreement computed, its box opened and the first inner message decrypted;
    /// only then are the one-time keys it used deleted (or, for a last-resort-only message,
    /// its ephemeral key recorded). On any failure the account is unchanged.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure and nothing more: a malformed or modified
    /// message, a bad signature, an unknown or already used key, a repeated last-resort
    /// message, a full replay set. The error never says which.
    ///
    /// # Security
    ///
    /// Takes untrusted input. The peer is authenticated only as far as its identity key is:
    /// compare [`Accepted::peer`] with a verified identity before acting on the plaintext,
    /// and replace the stored export of this account before acting (a crash after acting
    /// would let the message be accepted again).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (_session, first) = Session::initiate(&alice, &bundle, &trusted, b"hello")?;
    /// let accepted = bob.accept(&first)?;
    /// assert_eq!(accepted.plaintext.expose_secret(), b"hello");
    /// // The one-time keys are spent: the same message is refused.
    /// assert_eq!(bob.accept(&first).map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn accept(&mut self, message: &[u8]) -> Result<Accepted, Error> {
        let accepted = self.0.accept(message)?;
        Ok(Accepted {
            session: Session(accepted.session),
            peer: accepted.peer,
            plaintext: accepted.plaintext,
        })
    }

    /// Exports the account as an encrypted envelope under `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the operating system's randomness source failed (the box nonce).
    ///
    /// # Security
    ///
    /// The envelope holds every private key of the account: store it under a key only this
    /// party holds, and replace the stored copy atomically after every [`Account::accept`]
    /// and [`Account::bundles`], before acting on a plaintext.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead;
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = aead::generate_key()?;
    /// let account = Account::generate()?;
    /// let envelope = account.export(&key)?;
    /// assert_eq!(Account::import(&key, &envelope)?.identity_key(), account.identity_key());
    /// # Ok(())
    /// # }
    /// ```
    pub fn export(&self, key: &Key) -> Result<Vec<u8>, Error> {
        self.export_with_rng(&mut OsRng, key)
    }

    /// [`Account::export`] with an injected randomness source (for tests): the box nonce is
    /// drawn from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The envelope holds every private key of the account. A repeated nonce under one key
    /// breaks the encryption: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead;
    /// use lunecrypto::rng::OsRng;
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = aead::generate_key()?;
    /// let account = Account::generate()?;
    /// let envelope = account.export_with_rng(&mut OsRng, &key)?;
    /// assert!(Account::import(&key, &envelope).is_ok());
    /// # Ok(())
    /// # }
    /// ```
    pub fn export_with_rng(&self, rng: &mut dyn Rng, key: &Key) -> Result<Vec<u8>, Error> {
        self.0.export(rng, key)
    }

    /// Imports an account envelope written by [`Account::export`].
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure and nothing more: a wrong key, any change to the
    /// envelope, a session envelope, or an inner layout that is not exactly version 1.
    ///
    /// # Security
    ///
    /// Takes untrusted input and key material. `key` must be the key the envelope was exported
    /// under; the account's private keys are restored from it.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead;
    /// use lunecrypto::Error;
    /// use lunecrypto::session::Account;
    ///
    /// # fn main() -> Result<(), Error> {
    /// let key = aead::generate_key()?;
    /// let envelope = Account::generate()?.export(&key)?;
    /// let other = aead::generate_key()?;
    /// assert_eq!(Account::import(&other, &envelope).map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn import(key: &Key, envelope: &[u8]) -> Result<Self, Error> {
        inner::Account::import(key, envelope).map(Self)
    }
}

/// A prekey bundle whose three signatures (identity, signed prekey, PQ prekey) verified. It
/// is public data, as published by [`Account::bundles`].
///
/// # Examples
///
/// ```
/// use lunecrypto::session::{Account, Bundle};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let mut account = Account::generate()?;
/// let bundle = Bundle::parse(&account.bundles(1)?[0])?;
/// assert_eq!(bundle.identity_key(), account.identity_key());
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Bundle(inner::Bundle<Suite>);

impl Bundle {
    /// Parses a bundle and checks the identity self-signature and the signatures over the
    /// signed prekey and the PQ prekey.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for any malformed bundle or failed signature, and nothing more.
    ///
    /// # Security
    ///
    /// Takes untrusted input. A valid bundle proves only that whoever made it holds the
    /// identity key inside it: compare [`Bundle::identity_key`] with a key you verified out
    /// of band before building a [`TrustedIdentity`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::session::{Account, Bundle};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let account = Account::generate()?;
    /// let mut bytes = account.last_resort_bundle();
    /// assert!(Bundle::parse(&bytes).is_ok());
    /// bytes[10] ^= 1;
    /// assert_eq!(Bundle::parse(&bytes).map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        inner::Bundle::parse(bytes).map(Self)
    }

    /// The identity key the bundle is signed by.
    ///
    /// # Security
    ///
    /// Public data. The bundle's own signatures only bind it to this key: whether the key
    /// belongs to the person you mean is your check ([`TrustedIdentity`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::session::{Account, Bundle};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let account = Account::generate()?;
    /// let bundle = Bundle::parse(&account.last_resort_bundle())?;
    /// assert_eq!(bundle.identity_key(), account.identity_key());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn identity_key(&self) -> &IdentityKey {
        self.0.identity_key()
    }
}

/// The result of a successful [`Account::accept`]: the responder's session, the sender's
/// identity and the first plaintext.
///
/// # Security
///
/// `peer` is the identity the sender signed with, not one you have verified: compare it with
/// a [`TrustedIdentity`] source before acting on `plaintext`. The plaintext is a secret,
/// zeroized on drop.
///
/// # Examples
///
/// ```
/// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let alice = Account::generate()?;
/// let mut bob = Account::generate()?;
/// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
/// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
/// let (_session, first) = Session::initiate(&alice, &bundle, &trusted, b"hello")?;
/// let accepted = bob.accept(&first)?;
/// assert_eq!(&accepted.peer, alice.identity_key());
/// assert_eq!(accepted.plaintext.expose_secret(), b"hello");
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Accepted {
    /// The responder's session with the sender.
    pub session: Session,
    /// The sender's identity key, as it signed it. Not yet verified.
    pub peer: IdentityKey,
    /// The first message's plaintext.
    pub plaintext: SecretVec,
}

/// An end-to-end session with one peer: PQXDH, then the Olm Double Ratchet.
///
/// Until the initiator has decrypted a reply, every message it sends is an initial message
/// (the full key-agreement header and a box), so a lost or late first message does not break
/// the session. After that both sides send normal messages.
///
/// There is no `Clone`: a copy would repeat message keys. Persist it with
/// [`Session::export`] after every [`Session::encrypt`] and [`Session::decrypt`].
///
/// # Security
///
/// Holds the ratchet's keys, zeroized on drop, with a redacted `Debug`.
///
/// # Examples
///
/// ```
/// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let alice = Account::generate()?;
/// let mut bob = Account::generate()?;
/// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
/// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
/// let (mut alice_session, first) = Session::initiate(&alice, &bundle, &trusted, b"hello")?;
/// let mut bob_session = bob.accept(&first)?.session;
/// let reply = bob_session.encrypt(b"hi")?;
/// assert_eq!(alice_session.decrypt(&reply)?.expose_secret(), b"hi");
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Session(inner::Session<Suite>);

impl Session {
    /// Starts a session with the owner of `bundle` and encrypts the first message,
    /// drawing from the operating system's randomness.
    ///
    /// # Errors
    ///
    /// - [`Error::Rejected`] if the bundle's identity key is not `trusted`, or a key in the
    ///   bundle is unusable (a low-order point, an invalid ML-KEM key).
    /// - [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// On an error nothing is returned.
    ///
    /// # Security
    ///
    /// `trusted` must come from an out-of-band check of the peer's [`identity_fingerprint`];
    /// without it a server can substitute its own keys (PQXDH §4.1). `account` supplies the
    /// sender's identity. Hand each one-time bundle to one initiator only.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// // A bundle whose identity is not the trusted one is refused.
    /// let wrong = TrustedIdentity::from_verified(*alice.identity_key());
    /// assert_eq!(
    ///     Session::initiate(&alice, &bundle, &wrong, b"hi").map(|_| ()),
    ///     Err(Error::Rejected)
    /// );
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (_session, first) = Session::initiate(&alice, &bundle, &trusted, b"hi")?;
    /// assert_eq!(bob.accept(&first)?.plaintext.expose_secret(), b"hi");
    /// # Ok(())
    /// # }
    /// ```
    pub fn initiate(
        account: &Account,
        bundle: &Bundle,
        trusted: &TrustedIdentity,
        plaintext: &[u8],
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::initiate_with_rng(&mut OsRng, account, bundle, trusted, plaintext)
    }

    /// [`Session::initiate`] with an injected randomness source (for tests): the ephemeral
    /// key, the ratchet key, the KEM randomness and the box nonce come from `rng`.
    ///
    /// # Errors
    ///
    /// As [`Session::initiate`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// A predictable `rng` makes the session keys predictable and breaks the encryption: use
    /// [`OsRng`] outside tests. `trusted` must come from an out-of-band check.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::rng::OsRng;
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (_session, first) =
    ///     Session::initiate_with_rng(&mut OsRng, &alice, &bundle, &trusted, b"hi")?;
    /// assert_eq!(bob.accept(&first)?.plaintext.expose_secret(), b"hi");
    /// # Ok(())
    /// # }
    /// ```
    pub fn initiate_with_rng(
        rng: &mut dyn Rng,
        account: &Account,
        bundle: &Bundle,
        trusted: &TrustedIdentity,
        plaintext: &[u8],
    ) -> Result<(Self, Vec<u8>), Error> {
        inner::Session::initiate(rng, &account.0, &bundle.0, trusted, plaintext)
            .map(|(session, message)| (Self(session), message))
    }

    /// Encrypts `plaintext` for the peer.
    ///
    /// Until the initiator has decrypted a reply the result is an initial message that
    /// [`Account::accept`] (or [`Session::decrypt`] on the responder's session) takes in any
    /// order; after that it is a normal message.
    ///
    /// # Errors
    ///
    /// - [`Error::Rng`] if the operating system's randomness source failed; the session is
    ///   then unchanged.
    /// - [`Error::Rejected`] if the ratchet refuses.
    ///
    /// # Security
    ///
    /// Takes plaintext. Replace the stored export of this session ([`Session::export`])
    /// before sending the message: a session restored from an older copy repeats message
    /// keys. The plaintext length is visible.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (mut alice_session, first) = Session::initiate(&alice, &bundle, &trusted, b"one")?;
    /// // Alice may send again before Bob answers; the messages can arrive in any order.
    /// let second = alice_session.encrypt(b"two")?;
    /// let accepted = bob.accept(&second)?;
    /// assert_eq!(accepted.plaintext.expose_secret(), b"two");
    /// let mut bob_session = accepted.session;
    /// assert_eq!(bob_session.decrypt(&first)?.expose_secret(), b"one");
    /// # Ok(())
    /// # }
    /// ```
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.encrypt_with_rng(&mut OsRng, plaintext)
    }

    /// [`Session::encrypt`] with an injected randomness source (for tests): the box nonce of
    /// an initial message comes from `rng`. The ratchet crate draws its own ratchet keys
    /// from the operating system whatever `rng` is (see the
    /// [module documentation](crate::session)).
    ///
    /// # Errors
    ///
    /// As [`Session::encrypt`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// A repeated or predictable box nonce weakens the first message's box: use [`OsRng`]
    /// outside tests. See [`Session::encrypt`] for persisting the session.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::rng::OsRng;
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (mut session, _first) = Session::initiate(&alice, &bundle, &trusted, b"one")?;
    /// let second = session.encrypt_with_rng(&mut OsRng, b"two")?;
    /// assert_eq!(bob.accept(&second)?.plaintext.expose_secret(), b"two");
    /// # Ok(())
    /// # }
    /// ```
    pub fn encrypt_with_rng(
        &mut self,
        rng: &mut dyn Rng,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.0.encrypt(rng, plaintext)
    }

    /// Decrypts a message from the peer: an initial message of this session (on the
    /// responder's side) or a normal message.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure and nothing more: a malformed, modified, replayed
    /// or foreign message. A failed decrypt is not meant to change the session, but one case
    /// is known where the stored state differs afterwards: a forged normal message with a
    /// fresh ratchet key, received by the responder after its accept and before its first
    /// reply, makes the ratchet crate activate the ratchet before it checks the MAC. Do not
    /// rely on an export taken after a failed decrypt being equal to one taken before.
    ///
    /// # Security
    ///
    /// Takes untrusted input and returns plaintext as a secret, only after it verified.
    /// Replace the stored export of this session ([`Session::export`]) after every call.
    ///
    /// Message bytes are not canonical: the ratchet crate checks the Olm MAC over the fields
    /// it re-encodes, not over the bytes it received, so an inserted unknown field still
    /// decrypts (it adds no plaintext, no forgery and no replay). Never use a message's bytes
    /// as an identifier or a deduplication key; use your own message ids.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (mut alice_session, first) = Session::initiate(&alice, &bundle, &trusted, b"hello")?;
    /// let mut bob_session = bob.accept(&first)?.session;
    /// let mut reply = bob_session.encrypt(b"hi")?;
    /// assert_eq!(alice_session.decrypt(&reply)?.expose_secret(), b"hi");
    /// // A modified message is refused, with no further detail.
    /// let last = reply.len() - 1;
    /// reply[last] ^= 1;
    /// assert_eq!(alice_session.decrypt(&reply).map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn decrypt(&mut self, message: &[u8]) -> Result<SecretVec, Error> {
        self.0.decrypt(message)
    }

    /// The session id (see [`message_session_id`]); equal on both sides.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (session, first) = Session::initiate(&alice, &bundle, &trusted, b"hi")?;
    /// assert_eq!(bob.accept(&first)?.session.session_id(), session.session_id());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn session_id(&self) -> [u8; 32] {
        self.0.session_id()
    }

    /// The peer's identity key.
    ///
    /// # Security
    ///
    /// Public data. On the responder's side it is the key the initiator signed, which you
    /// have not verified until you compared it with a trusted one.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (session, first) = Session::initiate(&alice, &bundle, &trusted, b"hi")?;
    /// assert_eq!(session.peer_identity(), bob.identity_key());
    /// assert_eq!(bob.accept(&first)?.session.peer_identity(), alice.identity_key());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn peer_identity(&self) -> &IdentityKey {
        self.0.peer_identity()
    }

    /// Exports the session as an encrypted envelope under `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the operating system's randomness source failed (the box nonce).
    ///
    /// # Security
    ///
    /// The envelope holds the ratchet's current keys: store it under a key only this party
    /// holds, and replace the stored copy atomically after every [`Session::encrypt`] and
    /// [`Session::decrypt`]. An older copy used again repeats message keys.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead;
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = aead::generate_key()?;
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (session, _first) = Session::initiate(&alice, &bundle, &trusted, b"hi")?;
    /// let envelope = session.export(&key)?;
    /// assert_eq!(Session::import(&key, &envelope)?.session_id(), session.session_id());
    /// # Ok(())
    /// # }
    /// ```
    pub fn export(&self, key: &Key) -> Result<Vec<u8>, Error> {
        self.export_with_rng(&mut OsRng, key)
    }

    /// [`Session::export`] with an injected randomness source (for tests): the box nonce is
    /// drawn from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The envelope holds the ratchet's current keys. A repeated nonce under one key breaks
    /// the encryption: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead;
    /// use lunecrypto::rng::OsRng;
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = aead::generate_key()?;
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (session, _first) = Session::initiate(&alice, &bundle, &trusted, b"hi")?;
    /// let envelope = session.export_with_rng(&mut OsRng, &key)?;
    /// assert!(Session::import(&key, &envelope).is_ok());
    /// # Ok(())
    /// # }
    /// ```
    pub fn export_with_rng(&self, rng: &mut dyn Rng, key: &Key) -> Result<Vec<u8>, Error> {
        self.0.export(rng, key)
    }

    /// Imports a session envelope written by [`Session::export`].
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure and nothing more: a wrong key, any change to the
    /// envelope, an account envelope, an inner layout that is not exactly version 1, or a
    /// ratchet state the ratchet crate does not accept.
    ///
    /// # Security
    ///
    /// Takes untrusted input and key material. `key` must be the key the envelope was
    /// exported under. Importing an old envelope restores an old ratchet state and repeats
    /// message keys.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::aead;
    /// use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let key = aead::generate_key()?;
    /// let alice = Account::generate()?;
    /// let mut bob = Account::generate()?;
    /// let bundle = Bundle::parse(&bob.bundles(1)?[0])?;
    /// let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    /// let (session, first) = Session::initiate(&alice, &bundle, &trusted, b"hi")?;
    /// let envelope = session.export(&key)?;
    /// // The restored session continues the conversation.
    /// let mut restored = Session::import(&key, &envelope)?;
    /// let reply = bob.accept(&first)?.session.encrypt(b"hello")?;
    /// assert_eq!(restored.decrypt(&reply)?.expose_secret(), b"hello");
    /// let other = aead::generate_key()?;
    /// assert_eq!(Session::import(&other, &envelope).map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn import(key: &Key, envelope: &[u8]) -> Result<Self, Error> {
        inner::Session::import(key, envelope).map(Self)
    }
}
