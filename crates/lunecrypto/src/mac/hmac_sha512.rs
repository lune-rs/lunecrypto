//! HMAC-SHA-512 (RFC 2104, RFC 4231), explicitly: a key of any length of at least one byte
//! (generated keys are 64 bytes) and a 64-byte tag.
//!
//! The same function set as the [`mac`](crate::mac) root, which stays HMAC-SHA-256.
//!
//! # When to use
//!
//! When a protocol or format names HMAC-SHA-512.
//!
//! # When not to use
//!
//! For a free choice use [`mac`](crate::mac). Not to hide data (use [`aead`](crate::aead))
//! and not to derive keys (use [`kdf`](crate::kdf)).
//!
//! # Examples
//!
//! ```
//! use lunecrypto::mac::hmac_sha512;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = hmac_sha512::Key::try_from_slice(b"shared secret")?;
//! let tag = hmac_sha512::compute(&key, b"message")?;
//! hmac_sha512::verify(&key, b"message", tag.as_bytes())?;
//! # Ok(())
//! # }
//! ```

use lunecrypto_backend_rustcrypto::HmacSha512 as Backend;
use lunecrypto_core::mac::Mac as _;

use super::CtBytes;
use crate::Error;
use crate::rng::{OsRng, Rng};

/// The HMAC-SHA-512 key: any length of at least one byte, zeroized on drop, with a
/// redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. `Key::expose_secret` exports the raw bytes: do not log them or
/// store them unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::mac::hmac_sha512;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = hmac_sha512::Key::try_from_slice(b"shared secret")?;
/// assert_eq!(key.expose_secret(), b"shared secret");
/// assert!(hmac_sha512::Key::try_from_slice(b"").is_err());
/// # Ok(())
/// # }
/// ```
pub type Key = lunecrypto_core::mac::HmacSha512Key;

/// An HMAC-SHA-512 tag: 64 bytes. Equality is constant-time.
///
/// # Examples
///
/// ```
/// use lunecrypto::mac::hmac_sha512;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = hmac_sha512::generate_key()?;
/// let tag = hmac_sha512::compute(&key, b"message")?;
/// assert_eq!(tag.as_bytes().len(), 64);
/// assert_eq!(tag, hmac_sha512::compute(&key, b"message")?);
/// assert_ne!(tag, hmac_sha512::compute(&key, b"other")?);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag(CtBytes<64>);

impl Tag {
    /// The 64 tag bytes. To check a received tag use `verify`: do not compare these
    /// bytes with `==`.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::hmac_sha512;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = hmac_sha512::generate_key()?;
    /// let tag = hmac_sha512::compute(&key, b"message")?;
    /// hmac_sha512::verify(&key, b"message", tag.as_bytes())?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0.0
    }
}

/// Generates a fresh random 64-byte key from the operating system's randomness.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed.
///
/// # Security
///
/// Returns key material. Store it somewhere protected; never log it.
///
/// # Examples
///
/// ```
/// use lunecrypto::mac::hmac_sha512;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = hmac_sha512::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 64);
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
/// Returns key material. The key is only as good as `rng`: use
/// [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::mac::hmac_sha512;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = hmac_sha512::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 64);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<Key, Error> {
    Key::generate(rng)
}

/// Computes the HMAC-SHA-512 tag of `data` under `key`.
///
/// # Errors
///
/// [`Error::Rejected`] if the backend refuses the key bytes; no tag is fabricated.
///
/// # Security
///
/// Takes key material. Check a received tag with [`verify`], or compare [`Tag`]s
/// with `==` (constant time).
///
/// # Examples
///
/// ```
/// use lunecrypto::mac::hmac_sha512;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = hmac_sha512::generate_key()?;
/// let tag = hmac_sha512::compute(&key, b"message")?;
/// assert_eq!(tag.as_bytes().len(), 64);
/// # Ok(())
/// # }
/// ```
pub fn compute(key: &Key, data: &[u8]) -> Result<Tag, Error> {
    // The backend's error is propagated as is: no tag is fabricated (Revision 1).
    Backend::compute(key, data).map(|tag| Tag(CtBytes(tag)))
}

/// Checks that `tag` is the HMAC-SHA-512 tag of `data` under `key`, in constant time.
///
/// # Errors
///
/// [`Error::Rejected`] if `tag` is not exactly 64 bytes or does not match.
///
/// # Security
///
/// Takes key material and an untrusted tag. A truncated tag is refused, never
/// compared as a prefix.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::mac::hmac_sha512;
///
/// # fn main() -> Result<(), Error> {
/// let key = hmac_sha512::generate_key()?;
/// let tag = hmac_sha512::compute(&key, b"message")?;
/// hmac_sha512::verify(&key, b"message", tag.as_bytes())?;
/// assert_eq!(hmac_sha512::verify(&key, b"message", &[]), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Error> {
    Backend::verify(key, data, tag)
}
