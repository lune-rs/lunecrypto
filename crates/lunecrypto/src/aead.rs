//! Authenticated encryption: encrypt data so that nobody without the key can read or
//! change it.
//!
//! The functions of this module use XChaCha20-Poly1305 (the default, suite `0x0001`).
//! Use [`aes256gcm`] only when a protocol names AES-256-GCM. Both write the AEAD box v1
//! format (`docs/guide/formats.md`): a self-describing header, a random nonce and the
//! ciphertext with its tag. The caller never chooses a nonce.
//!
//! Pattern facade module: M2 modules (`hpke`, `sign`, …) copy this shape — a default
//! function set over one backend type alias per suite, explicit submodules with the same
//! function set, a `_with_rng` twin of every function that draws randomness, plain forms
//! that use [`OsRng`](crate::rng::OsRng), and errors propagated from the backend, never
//! replaced.
//!
//! # When to use
//!
//! To protect data at rest or in transit with a key both sides share: files, database
//! fields, tokens, messages.
//!
//! # When not to use
//!
//! Not for passwords (hash them with a password hash, which this version does not
//! offer), not for protecting data with a key derived from a password without a KDF, and
//! not where the key itself must be bound to the ciphertext: the box is not
//! key-committing.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::Error;
//! use lunecrypto::aead;
//!
//! # fn main() -> Result<(), Error> {
//! let key = aead::generate_key()?;
//! let sealed = aead::seal(&key, b"attack at dawn", b"context")?;
//! assert_eq!(aead::open(&key, &sealed, b"context")?.expose_secret(), b"attack at dawn");
//! // A wrong key, a wrong `aad` or any modified byte gives `Rejected` and nothing more.
//! let other = aead::generate_key()?;
//! assert_eq!(aead::open(&other, &sealed, b"context").map(|_| ()), Err(Error::Rejected));
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use crate::rng::Rng;
use crate::{Error, SecretVec};

pub mod aes256gcm;
pub mod xchacha20poly1305;

/// The default AEAD key: an XChaCha20-Poly1305 key (32 bytes), zeroized on drop, with a
/// redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. `Key::expose_secret` exports the raw bytes: do not log them or store
/// them unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = aead::Key::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type Key = xchacha20poly1305::Key;

/// Generates a fresh random XChaCha20-Poly1305 key from the operating system's
/// randomness.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed; no key is
/// returned then.
///
/// # Security
///
/// Returns key material. Store it somewhere protected; never log it.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = aead::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key() -> Result<Key, Error> {
    xchacha20poly1305::generate_key()
}

/// [`generate_key`] with an injected randomness source (for tests).
///
/// # Errors
///
/// [`Error::Rng`] if `rng` failed.
///
/// # Security
///
/// Returns key material. The key is only as good as `rng`: use
/// [`OsRng`](crate::rng::OsRng) outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = aead::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<Key, Error> {
    xchacha20poly1305::generate_key_with_rng(rng)
}

/// Encrypts and authenticates `plaintext` under `key` with XChaCha20-Poly1305, binding
/// `aad`, with a fresh random nonce. Returns an AEAD box v1
/// (`0x01 ‖ suite ‖ nonce ‖ ciphertext ‖ tag`, see `docs/guide/formats.md`).
///
/// `aad` is authenticated but not encrypted and not stored: the same `aad` must be given
/// to [`open`]. Pass `b""` for none.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed; nothing is
/// encrypted then.
///
/// # Security
///
/// Takes key material. The nonce is drawn at random and never chosen by the caller. The
/// box is not key-committing: a box can be crafted that opens under two different keys,
/// so do not use it where the key itself must be bound to the ciphertext.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = aead::generate_key()?;
/// let sealed = aead::seal(&key, b"hello", b"")?;
/// assert_eq!(aead::open(&key, &sealed, b"")?.expose_secret(), b"hello");
/// # Ok(())
/// # }
/// ```
pub fn seal(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    xchacha20poly1305::seal(key, plaintext, aad)
}

/// [`seal`] with an injected randomness source (for tests): the nonce is drawn from
/// `rng`, exactly 24 bytes.
///
/// # Errors
///
/// [`Error::Rng`] if `rng` failed; nothing is encrypted then.
///
/// # Security
///
/// Takes key material. A predictable `rng` repeats nonces and breaks the encryption: use
/// [`OsRng`](crate::rng::OsRng) outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = aead::generate_key()?;
/// let sealed = aead::seal_with_rng(&mut OsRng, &key, b"hello", b"")?;
/// assert_eq!(aead::open(&key, &sealed, b"")?.expose_secret(), b"hello");
/// # Ok(())
/// # }
/// ```
pub fn seal_with_rng(
    rng: &mut dyn Rng,
    key: &Key,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    xchacha20poly1305::seal_with_rng(rng, key, plaintext, aad)
}

/// Verifies and decrypts a box produced by [`seal`], with the same `key` and `aad`.
///
/// The plaintext is returned as a [`SecretVec`], zeroized on drop.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure and nothing more: a wrong key, a wrong `aad`, a
/// modified or truncated box, or a box sealed with another suite (for example by
/// [`aes256gcm::seal`]). The error never says which check failed.
///
/// # Security
///
/// Takes key material and untrusted input; returns plaintext as a secret. The plaintext
/// is returned only after the tag verified.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::aead;
///
/// # fn main() -> Result<(), Error> {
/// let key = aead::generate_key()?;
/// let sealed = aead::seal(&key, b"hello", b"v1")?;
/// assert_eq!(aead::open(&key, &sealed, b"v1")?.expose_secret(), b"hello");
/// // A different `aad` is refused, with no further detail.
/// assert_eq!(aead::open(&key, &sealed, b"v2").map(|_| ()), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn open(key: &Key, sealed: &[u8], aad: &[u8]) -> Result<SecretVec, Error> {
    xchacha20poly1305::open(key, sealed, aad)
}
