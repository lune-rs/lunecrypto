//! XChaCha20-Poly1305: authenticated encryption with a 24-byte random nonce (suite
//! `0x0001`, the default).
//!
//! The same function set as the [`aead`](crate::aead) root, which delegates here. A
//! 24-byte nonce can be drawn at random for every message without a practical limit on
//! the number of messages per key.
//!
//! # When to use
//!
//! The default for new data: choose it unless a protocol or a standard names AES-256-GCM.
//!
//! # When not to use
//!
//! Do not use it where a standard requires AES-GCM (use
//! [`aes256gcm`](crate::aead::aes256gcm)), and do not use it to encrypt a stream in
//! chunks: each call produces one self-contained box.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::aead::xchacha20poly1305;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = xchacha20poly1305::generate_key()?;
//! let sealed = xchacha20poly1305::seal(&key, b"secret message", b"header")?;
//! let opened = xchacha20poly1305::open(&key, &sealed, b"header")?;
//! assert_eq!(opened.expose_secret(), b"secret message");
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use lunecrypto_backend_rustcrypto::XChaCha20Poly1305 as Backend;
use lunecrypto_core::{Error, SecretVec, aead_box};

use crate::rng::{OsRng, Rng};

/// The XChaCha20-Poly1305 key: 32 bytes, zeroized on drop, no `Clone`, redacted `Debug`.
///
/// # Security
///
/// Key material. [`Key::expose_secret`] exports the raw bytes: do not log them or store
/// them unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead::xchacha20poly1305;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xchacha20poly1305::Key::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type Key = lunecrypto_core::aead::XChaCha20Poly1305Key;

/// Generates a fresh random key from the operating system's randomness.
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
/// use lunecrypto::aead::xchacha20poly1305;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xchacha20poly1305::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key() -> Result<Key, Error> {
    generate_key_with_rng(&mut OsRng)
}

/// [`generate_key`] with an injected randomness source (for tests).
///
/// # Errors
///
/// [`Error::Rng`] if `rng` failed.
///
/// # Security
///
/// Returns key material. The key is only as good as `rng`: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead::xchacha20poly1305;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xchacha20poly1305::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<Key, Error> {
    Key::generate(rng)
}

/// Encrypts and authenticates `plaintext` under `key`, binding `aad`, with a fresh
/// random nonce. Returns an AEAD box v1 (`0x01 ‖ suite ‖ nonce ‖ ciphertext ‖ tag`,
/// see `docs/guide/formats.md`).
///
/// `aad` is authenticated but not encrypted and not stored: the same `aad` must be
/// given to [`open`]. Pass `b""` for none.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed; nothing is
/// encrypted then.
///
/// # Security
///
/// Takes key material. The nonce is drawn at random and never chosen by the caller.
/// The box is not key-committing: a box can be crafted that opens under two
/// different keys, so do not use it where the key itself must be bound to the
/// ciphertext.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead::xchacha20poly1305;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xchacha20poly1305::generate_key()?;
/// let sealed = xchacha20poly1305::seal(&key, b"hello", b"")?;
/// assert_eq!(xchacha20poly1305::open(&key, &sealed, b"")?.expose_secret(), b"hello");
/// # Ok(())
/// # }
/// ```
pub fn seal(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    seal_with_rng(&mut OsRng, key, plaintext, aad)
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
/// Takes key material. A predictable `rng` repeats nonces and breaks the encryption:
/// use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead::xchacha20poly1305;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xchacha20poly1305::generate_key()?;
/// let sealed = xchacha20poly1305::seal_with_rng(&mut OsRng, &key, b"hello", b"")?;
/// assert_eq!(xchacha20poly1305::open(&key, &sealed, b"")?.expose_secret(), b"hello");
/// # Ok(())
/// # }
/// ```
pub fn seal_with_rng(
    rng: &mut dyn Rng,
    key: &Key,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    aead_box::seal::<Backend>(rng, key, plaintext, aad)
}

/// Verifies and decrypts a box produced by [`seal`], with the same `key` and `aad`.
///
/// The plaintext is returned as a [`SecretVec`], zeroized on drop.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure and nothing more: a wrong key, a wrong `aad`, a
/// modified or truncated box, or a box sealed with another suite. The error never says
/// which check failed.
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
/// use lunecrypto::aead::xchacha20poly1305;
///
/// # fn main() -> Result<(), Error> {
/// let key = xchacha20poly1305::generate_key()?;
/// let sealed = xchacha20poly1305::seal(&key, b"hello", b"v1")?;
/// assert_eq!(xchacha20poly1305::open(&key, &sealed, b"v1")?.expose_secret(), b"hello");
/// // A different `aad` is refused, with no further detail.
/// assert_eq!(xchacha20poly1305::open(&key, &sealed, b"v2").map(|_| ()),
/// Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn open(key: &Key, sealed: &[u8], aad: &[u8]) -> Result<SecretVec, Error> {
    aead_box::open::<Backend>(key, sealed, aad)
}
