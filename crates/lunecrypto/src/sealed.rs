//! Sealed boxes: encrypt a message to someone's public key, so that only the holder of the
//! matching secret key can read it.
//!
//! The recipient generates a key pair ([`generate_key`]) and publishes the [`PublicKey`]. A
//! sender calls [`seal`] with that key and sends the returned box; the recipient calls
//! [`open`] with the [`SecretKey`]. The recipient does not have to be online and nothing
//! has to be agreed beforehand.
//!
//! This is HPKE (RFC 9180) in base mode with X-Wing (a hybrid of X25519 and ML-KEM-768,
//! post-quantum), HKDF-SHA256 and ChaCha20-Poly1305, wrapped in the sealed box v1 format
//! (`docs/guide/formats.md`, suite `0x0003`): `0x01 ‖ 0x0003 ‖ enc (1120 bytes) ‖
//! ciphertext ‖ tag`, which is 1139 bytes longer than the plaintext. The header is bound
//! into the authenticated data, so changing the version or the suite fails the tag. There
//! is no algorithm menu: one suite, and a later suite is a new module, never a silent
//! change here.
//!
//! What a sealed box does **not** give you:
//!
//! - It does not authenticate the sender: anyone who has the public key can seal a
//!   message to it. A box that opens proves only that someone with the public key made it.
//! - It is not a signature. Use [`sign`](crate::sign) for that.
//! - It hides the content, not its length: the plaintext length is visible.
//! - The `aad` is authenticated but not stored in the box; the opener must supply the
//!   same one.
//!
//! The `hpke` crate this runs on has not been independently audited, and X-Wing's
//! specification is an individual Internet-Draft (see `docs/guide/security.md`).
//!
//! # When to use
//!
//! To send one message to someone who has published a public key, when they may be
//! offline: an encrypted note for a user, a backup readable only by a recovery key, a
//! report encrypted to a collector.
//!
//! # When not to use
//!
//! Not when both sides already share a key (use [`aead`](crate::aead)), not when two
//! parties that are both online need a shared key (use [`kex`](crate::kex)), and not
//! where the receiver must know who sent the message or where a conversation needs
//! forward secrecy and replies (sessions and MLS arrive in later milestones). Not as a
//! signature.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::Error;
//! use lunecrypto::sealed;
//!
//! # fn main() -> Result<(), Error> {
//! // The recipient generates a key pair and publishes the public key.
//! let secret = sealed::generate_key()?;
//! let public = sealed::public_key(&secret);
//! // Anyone can seal to it; the recipient opens.
//! let boxed = sealed::seal(&public, b"attack at dawn", b"context")?;
//! assert_eq!(boxed.len(), 14 + 1139);
//! assert_eq!(sealed::open(&secret, &boxed, b"context")?.expose_secret(), b"attack at dawn");
//! // Another key, another `aad` or any modified byte gives `Rejected` and nothing more.
//! let other = sealed::generate_key()?;
//! assert_eq!(sealed::open(&other, &boxed, b"context").map(|_| ()), Err(Error::Rejected));
//! assert_eq!(sealed::open(&secret, &boxed, b"other").map(|_| ()), Err(Error::Rejected));
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use lunecrypto_backend_rustcrypto::XWingHkdfSha256ChaCha20Poly1305 as Backend;
use lunecrypto_core::sealed_box;

use crate::kem::xwing;
use crate::rng::{OsRng, Rng};
use crate::{Error, SecretVec};

/// The recipient's secret key: an X-Wing decapsulation key (a 32-byte seed), zeroized on
/// drop, with a redacted `Debug` and no `Clone`. It is the same type as
/// [`kem::DecapsulationKey`](crate::kem::DecapsulationKey) and
/// [`kex::SecretKey`](crate::kex::SecretKey).
///
/// # Security
///
/// Key material. `expose_secret` exports the raw seed: do not log it or store it unprotected. One X-Wing key may serve
/// both [`sealed`](crate::sealed) and [`kex`](crate::kex), because their HPKE labels keep
/// the keys they derive apart. Do not also use it for raw [`kem`](crate::kem): the secret
/// [`kem::decapsulate`](crate::kem::decapsulate) returns is the very secret HPKE derives
/// every `sealed` and `kex` key from, so a raw `kem` key needs its own key pair.
///
/// # Examples
///
/// ```
/// use lunecrypto::sealed;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sealed::SecretKey::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type SecretKey = xwing::DecapsulationKey;

/// The recipient's public key: an X-Wing encapsulation key (1216 bytes). Public data. Only
/// its length is checked when it is built; [`seal`] refuses a key that is not valid. It is
/// the same type as [`kem::EncapsulationKey`](crate::kem::EncapsulationKey).
///
/// # Security
///
/// Public data, safe to share and log. A key from an untrusted source proves nothing about
/// who holds the matching secret key: sealing to it hides the message from everyone but that
/// holder, whoever they are.
///
/// # Examples
///
/// ```
/// use lunecrypto::sealed;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = sealed::generate_key()?;
/// let public = sealed::public_key(&secret);
/// assert_eq!(sealed::PublicKey::try_from_slice(public.as_bytes())?, public);
/// # Ok(())
/// # }
/// ```
pub type PublicKey = xwing::EncapsulationKey;

/// Generates a fresh random key pair's secret key from the operating system's randomness.
/// Publish [`public_key`] of it.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed; no key is returned
/// then.
///
/// # Security
///
/// Returns key material. Store it somewhere protected; never log it. See
/// [`SecretKey`] for sharing one key between `sealed` and `kex`.
///
/// # Examples
///
/// ```
/// use lunecrypto::sealed;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sealed::generate_key()?;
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
/// use lunecrypto::rng::OsRng;
/// use lunecrypto::sealed;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sealed::generate_key_with_rng(&mut OsRng)?;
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
/// use lunecrypto::sealed;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sealed::generate_key()?;
/// assert_eq!(sealed::public_key(&key).as_bytes().len(), 1216);
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn public_key(key: &SecretKey) -> PublicKey {
    xwing::encapsulation_key(key)
}

/// Encrypts `plaintext` to the public key `key`, binding `aad`. Returns a sealed box v1
/// (`0x01 ‖ 0x0003 ‖ enc ‖ ciphertext ‖ tag`, see `docs/guide/formats.md`), 1139 bytes
/// longer than the plaintext.
///
/// `aad` is authenticated but not encrypted and not stored: the same `aad` must be given
/// to [`open`]. Pass `b""` for none.
///
/// # Errors
///
/// - [`Error::Rejected`] if `key` is not a valid public key; this is checked before any
///   randomness is drawn.
/// - [`Error::Rng`] if the operating system's randomness source failed; nothing is
///   encrypted then.
///
/// No other error is reachable (the library never invents a value for one).
///
/// # Security
///
/// Takes a public key from outside. Anyone who has the public key can seal: the box does
/// not authenticate its sender and is not a signature. The plaintext length is visible.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::sealed;
///
/// # fn main() -> Result<(), Error> {
/// let secret = sealed::generate_key()?;
/// let boxed = sealed::seal(&sealed::public_key(&secret), b"hello", b"")?;
/// assert_eq!(sealed::open(&secret, &boxed, b"")?.expose_secret(), b"hello");
/// // A key of the right length that is not a valid key is refused.
/// let bad = sealed::PublicKey::from_bytes([0xff; 1216]);
/// assert_eq!(sealed::seal(&bad, b"hello", b"").map(|_| ()), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn seal(key: &PublicKey, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    seal_with_rng(&mut OsRng, key, plaintext, aad)
}

/// [`seal`] with an injected randomness source (for tests): exactly 32 bytes are drawn from
/// `rng`, after the key check.
///
/// # Errors
///
/// - [`Error::Rejected`] if `key` is not a valid public key (checked first, so an invalid
///   key gives `Rejected` even when `rng` would fail).
/// - [`Error::Rng`] if `rng` failed, whatever error it returned; nothing is encrypted then.
///
/// # Security
///
/// Takes a public key from outside. A predictable `rng` makes the encapsulation
/// predictable and breaks the encryption: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto::sealed;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = sealed::generate_key()?;
/// let boxed = sealed::seal_with_rng(&mut OsRng, &sealed::public_key(&secret), b"hello", b"")?;
/// assert_eq!(sealed::open(&secret, &boxed, b"")?.expose_secret(), b"hello");
/// # Ok(())
/// # }
/// ```
pub fn seal_with_rng(
    rng: &mut dyn Rng,
    key: &PublicKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    sealed_box::seal::<Backend>(key, plaintext, aad, rng)
}

/// Verifies and decrypts a box produced by [`seal`], with the recipient's secret key and
/// the same `aad`.
///
/// The plaintext is returned as a [`SecretVec`], zeroized on drop. It is decrypted into a
/// buffer that wipes itself, so a box that fails the tag leaves no plaintext behind.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure and nothing more: a box that is too short, one
/// with another version or suite in its header, a wrong key, a wrong `aad`, or any modified,
/// truncated or extended byte. The error never says which check failed.
///
/// # Security
///
/// Takes key material and untrusted input; returns plaintext as a secret. The plaintext is
/// returned only after the tag verified. A box that opens proves only that someone with
/// the public key made it, not who.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::sealed;
///
/// # fn main() -> Result<(), Error> {
/// let secret = sealed::generate_key()?;
/// let boxed = sealed::seal(&sealed::public_key(&secret), b"hello", b"v1")?;
/// assert_eq!(sealed::open(&secret, &boxed, b"v1")?.expose_secret(), b"hello");
/// // A different `aad`, another key or a modified box is refused, with no further detail.
/// assert_eq!(sealed::open(&secret, &boxed, b"v2").map(|_| ()), Err(Error::Rejected));
/// let other = sealed::generate_key()?;
/// assert_eq!(sealed::open(&other, &boxed, b"v1").map(|_| ()), Err(Error::Rejected));
/// let mut modified = boxed;
/// let last = modified.len() - 1;
/// modified[last] ^= 1;
/// assert_eq!(sealed::open(&secret, &modified, b"v1").map(|_| ()), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn open(key: &SecretKey, sealed: &[u8], aad: &[u8]) -> Result<SecretVec, Error> {
    sealed_box::open::<Backend>(key, sealed, aad)
}
