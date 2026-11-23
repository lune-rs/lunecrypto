//! Key exchange: two parties agree on a 32-byte key, with one message from the initiator to
//! the responder.
//!
//! The responder generates a key pair ([`generate_key`]) and publishes the [`PublicKey`].
//! The initiator calls [`initiate`] with that key and a `context`, sends the returned
//! `message` (1120 bytes) and keeps the [`SharedKey`]. The responder calls [`respond`] with
//! the message and the same `context` and gets the same key. This is a key exchange
//! built from a post-quantum KEM and a KDF: HPKE (RFC 9180) base mode with X-Wing (a hybrid
//! of X25519 and ML-KEM-768), HKDF-SHA256 and its secret export, which takes exactly a
//! caller `context`. The `message` is the bare X-Wing ciphertext, in its standard encoding.
//!
//! What it does **not** give you:
//!
//! - It authenticates neither side. Anyone with the responder's public key can run
//!   [`initiate`], and nothing in the message says who sent it.
//! - It gives no key confirmation. A wrong or modified `message`, a different `context`, or
//!   the wrong secret key gives the responder a **different key, not an error** (implicit
//!   rejection). The mismatch shows up when the key is first used, for example as
//!   [`aead::open`](crate::aead::open) returning `Rejected`.
//! - The version is carried only by the function and its internal label (`lunecrypto kex
//!   v1`); the message has no version byte. A peer that runs another kex variant, or calls
//!   the wrong function, derives a different key without an error.
//!
//! Put the protocol name, its version and both parties' identities in `context`: it
//! is bound into the key, so a key derived for one purpose is not the key for another. Never
//! reuse one `context` for unrelated purposes. Derive more keys from the result with
//! [`kdf::derive`](crate::kdf::derive).
//!
//! The raw Diffie-Hellman function stays available as [`x25519`], for protocols that name
//! X25519. The `hpke` crate this runs on has not been independently audited, and X-Wing's
//! specification is an individual Internet-Draft (see `docs/guide/security.md`).
//!
//! # When to use
//!
//! To agree a key between two parties when the initiator has the responder's public key:
//! a handshake step of a protocol you design, a key for a channel you build yourself.
//!
//! # When not to use
//!
//! Not as a complete protocol: it authenticates nobody (an attacker who swaps the public
//! key sits in the middle), so pair it with signatures or a trusted way to get the public
//! key. Not to send a message (use [`sealed`](crate::sealed) to encrypt to a public key).
//! Not for a conversation with replies and forward secrecy (sessions and MLS arrive in later
//! milestones). Not where a protocol names raw X25519 ([`x25519`]).
//!
//! # Examples
//!
//! ```
//! use lunecrypto::kex;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! // The responder generates a key pair and publishes the public key.
//! let secret = kex::generate_key()?;
//! let public = kex::public_key(&secret);
//! // The initiator derives a key and a message for it, and sends the message.
//! let context = b"example protocol v1 | alice | bob";
//! let (message, initiator_key) = kex::initiate(&public, context)?;
//! // The responder derives the same key from the message and the same context.
//! let responder_key = kex::respond(&secret, &message, context)?;
//! assert_eq!(responder_key, initiator_key);
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use lunecrypto_backend_rustcrypto::XWingHkdfSha256ChaCha20Poly1305 as Backend;
use lunecrypto_core::kex as core_kex;

use crate::kem::xwing;
use crate::rng::{OsRng, Rng};
use crate::{Error, Secret};

pub mod x25519;

/// The responder's secret key: an X-Wing decapsulation key (a 32-byte seed), zeroized on
/// drop, with a redacted `Debug` and no `Clone`. It is the same type as
/// [`sealed::SecretKey`](crate::sealed::SecretKey) and
/// [`kem::DecapsulationKey`](crate::kem::DecapsulationKey). Not the X25519 key of
/// [`x25519`].
///
/// # Security
///
/// Key material. `expose_secret` exports the raw seed: do not log it or store it
/// unprotected. One X-Wing key may serve both [`sealed`](crate::sealed) and `kex`, because
/// their HPKE labels keep the keys they derive apart. Do not also use it for raw
/// [`kem`](crate::kem): the secret [`kem::decapsulate`](crate::kem::decapsulate) returns is
/// the very secret HPKE derives every `sealed` and `kex` key from, so a raw `kem` key needs
/// its own key pair.
///
/// # Examples
///
/// ```
/// use lunecrypto::kex;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kex::SecretKey::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type SecretKey = xwing::DecapsulationKey;

/// The responder's public key: an X-Wing encapsulation key (1216 bytes). Public data. Only
/// its length is checked when it is built; [`initiate`] refuses a key that is not valid.
/// Not the X25519 key of [`x25519`].
///
/// # Security
///
/// Public data, safe to share and log. Nothing here says who holds the matching secret
/// key: get the public key over a channel you trust, or authenticate it, or the exchange
/// can be intercepted.
///
/// # Examples
///
/// ```
/// use lunecrypto::kex;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = kex::generate_key()?;
/// let public = kex::public_key(&secret);
/// assert_eq!(kex::PublicKey::try_from_slice(public.as_bytes())?, public);
/// # Ok(())
/// # }
/// ```
pub type PublicKey = xwing::EncapsulationKey;

/// The 32-byte key both parties derive, zeroized on drop, with a redacted `Debug` and no
/// `Clone`.
///
/// # Security
///
/// Key material, not authenticated and not confirmed. Use it as a key (an AEAD key, or the
/// input of [`kdf::derive`](crate::kdf::derive)); the first use is what detects a
/// mismatch.
///
/// # Examples
///
/// ```
/// use lunecrypto::kex;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = kex::generate_key()?;
/// let (_, key): (_, kex::SharedKey) = kex::initiate(&kex::public_key(&secret), b"ctx")?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type SharedKey = Secret<32>;

/// Generates a fresh random secret key from the operating system's randomness. Publish
/// [`public_key`] of it.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed; no key is returned
/// then.
///
/// # Security
///
/// Returns key material. Store it somewhere protected; never log it. See [`SecretKey`] for
/// sharing one key between `sealed` and `kex`.
///
/// # Examples
///
/// ```
/// use lunecrypto::kex;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kex::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key() -> Result<SecretKey, Error> {
    xwing::generate_key()
}

/// [`generate_key`] with an injected randomness source (for tests).
///
/// # Errors
///
/// [`Error::Rng`] if `rng` failed, whatever error it returned.
///
/// # Security
///
/// Returns key material. The key is only as good as `rng`: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::kex;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kex::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<SecretKey, Error> {
    xwing::generate_key_with_rng(rng)
}

/// The public key that matches `key`.
///
/// # Security
///
/// Takes key material and returns public data.
///
/// # Examples
///
/// ```
/// use lunecrypto::kex;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kex::generate_key()?;
/// assert_eq!(kex::public_key(&key).as_bytes().len(), 1216);
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn public_key(key: &SecretKey) -> PublicKey {
    xwing::encapsulation_key(key)
}

/// Starts the exchange to `peer`'s public key: returns `(message, key)`. Send `message` (the
/// bare 1120-byte X-Wing ciphertext, no header) to the peer, who calls [`respond`] with the
/// same `context` to derive the same 32-byte `key`.
///
/// `context` is any byte string, empty allowed. Put the protocol name, its version and both
/// parties' identities in it; it is bound into the key.
///
/// Version note: the message does not carry the kex version ("v1" is in the function and its
/// internal label only). A peer that responds with another kex variant derives a different
/// key, without an error.
///
/// # Errors
///
/// - [`Error::Rejected`] if `peer` is not a valid public key; this is checked before any
///   randomness is drawn.
/// - [`Error::Rng`] if the operating system's randomness source failed; nothing is derived
///   then.
///
/// # Security
///
/// Takes a public key from outside; returns a secret key, zeroized on drop. Neither side
/// is authenticated and nothing confirms the key: anyone can send a message to the peer's
/// public key, and a modified message gives the responder a different key, not an error.
/// Use the key as a key only (derive more keys from it with [`kdf::derive`](crate::kdf::derive)).
///
/// # Examples
///
/// ```
/// use lunecrypto::kex;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = kex::generate_key()?;
/// let public = kex::public_key(&secret);
/// let (message, key) = kex::initiate(&public, b"example v1")?;
/// assert_eq!(message.len(), 1120);
/// assert_eq!(kex::respond(&secret, &message, b"example v1")?, key);
/// // A different context gives a different key, and no error.
/// assert_ne!(kex::respond(&secret, &message, b"example v2")?, key);
/// # Ok(())
/// # }
/// ```
pub fn initiate(peer: &PublicKey, context: &[u8]) -> Result<(Vec<u8>, SharedKey), Error> {
    initiate_with_rng(&mut OsRng, peer, context)
}

/// [`initiate`] with an injected randomness source (for tests): exactly 32 bytes are drawn
/// from `rng`, after the key check.
///
/// # Errors
///
/// - [`Error::Rejected`] if `peer` is not a valid public key (checked first, so an invalid
///   key gives `Rejected` even when `rng` would fail).
/// - [`Error::Rng`] if `rng` failed, whatever error it returned.
///
/// # Security
///
/// Takes a public key from outside and returns a secret. A predictable `rng` makes the key
/// predictable: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::kex;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = kex::generate_key()?;
/// let (message, key) = kex::initiate_with_rng(&mut OsRng, &kex::public_key(&secret), b"ctx")?;
/// assert_eq!(kex::respond(&secret, &message, b"ctx")?, key);
/// # Ok(())
/// # }
/// ```
pub fn initiate_with_rng(
    rng: &mut dyn Rng,
    peer: &PublicKey,
    context: &[u8],
) -> Result<(Vec<u8>, SharedKey), Error> {
    core_kex::hpke_initiate::<Backend>(peer, context, rng)
}

/// Completes the exchange on the responder's side: derives the 32-byte key from the
/// initiator's `message` and the same `context`.
///
/// A `message` of the right length that was modified, made for another key, or made by
/// another kex variant, does not give an error: it gives a different, unpredictable key
/// (implicit rejection). So does a different `context`. The mismatch shows up where the key
/// is used, for example as [`aead::open`](crate::aead::open) returning `Rejected`.
///
/// Version note: the message does not carry the kex version; see [`initiate`].
///
/// # Errors
///
/// [`Error::Rejected`] if `message` does not have exactly 1120 bytes. It says no more.
///
/// # Security
///
/// Takes key material and untrusted input; returns a secret key, zeroized on drop. Success
/// does not prove that the message was made for this key, nor who made it.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::kex;
///
/// # fn main() -> Result<(), Error> {
/// let secret = kex::generate_key()?;
/// let (message, key) = kex::initiate(&kex::public_key(&secret), b"ctx")?;
/// assert_eq!(kex::respond(&secret, &message, b"ctx")?, key);
/// // A message of another length is refused.
/// assert_eq!(kex::respond(&secret, &message[..1119], b"ctx").map(|_| ()), Err(Error::Rejected));
/// // A modified message gives a different key, not an error.
/// let mut modified = message;
/// modified[0] ^= 1;
/// assert_ne!(kex::respond(&secret, &modified, b"ctx")?, key);
/// # Ok(())
/// # }
/// ```
pub fn respond(key: &SecretKey, message: &[u8], context: &[u8]) -> Result<SharedKey, Error> {
    core_kex::hpke_respond::<Backend>(key, message, context)
}
