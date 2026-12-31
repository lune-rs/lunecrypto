//! Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//!
//! Legacy HMAC-SHA-1 (RFC 2104, RFC 2202): a key of any length of at least one byte
//! (generated keys are 20 bytes) and a 20-byte tag. There is no SHA-1 hash in lunecrypto.
//!
//! lunecrypto computes the HMAC and nothing more. It does not truncate the tag to a code
//! (RFC 4226 dynamic truncation) and keeps no state. The application owns the truncation,
//! the constant-time comparison of codes, the limit on attempts and the refusal of a code
//! that was already used. [`verify`] checks only a full 20-byte tag, never a code.
//!
//! # When to use
//!
//! For one-time codes (RFC 4226 and RFC 6238), and for an existing protocol that requires
//! HMAC-SHA-1.
//!
//! # When not to use
//!
//! Never for a new design: use [`mac`](crate::mac) (HMAC-SHA-256). SHA-1 is broken as a
//! hash; HMAC-SHA-1 is not known to be forgeable, but nothing new should depend on it.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::mac::legacy_hmac_sha1;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! // The shared secret of a one-time-code enrolment (RFC 4226, appendix D).
//! let key = legacy_hmac_sha1::Key::try_from_slice(b"12345678901234567890")?;
//! // The message is the counter, 8 bytes big-endian; truncating the tag is yours to do.
//! let tag = legacy_hmac_sha1::compute(&key, &0u64.to_be_bytes())?;
//! assert_eq!(tag.as_bytes().len(), 20);
//! # Ok(())
//! # }
//! ```

use lunecrypto_backend_rustcrypto::LegacyHmacSha1 as Backend;
use lunecrypto_core::mac::Mac as _;

use super::CtBytes;
use crate::Error;
use crate::rng::{OsRng, Rng};

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// The HMAC-SHA-1 key: any length of at least one byte, zeroized on drop, with a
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
/// use lunecrypto::mac::legacy_hmac_sha1;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = legacy_hmac_sha1::Key::try_from_slice(b"shared secret")?;
/// assert_eq!(key.expose_secret(), b"shared secret");
/// assert!(legacy_hmac_sha1::Key::try_from_slice(b"").is_err());
/// # Ok(())
/// # }
/// ```
pub type Key = lunecrypto_core::mac::LegacyHmacSha1Key;

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// An HMAC-SHA-1 tag: 20 bytes. Equality is constant-time.
///
/// # Examples
///
/// ```
/// use lunecrypto::mac::legacy_hmac_sha1;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = legacy_hmac_sha1::generate_key()?;
/// let tag = legacy_hmac_sha1::compute(&key, b"message")?;
/// assert_eq!(tag.as_bytes().len(), 20);
/// assert_eq!(tag, legacy_hmac_sha1::compute(&key, b"message")?);
/// assert_ne!(tag, legacy_hmac_sha1::compute(&key, b"other")?);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag(CtBytes<20>);

impl Tag {
    /// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
    ///
    /// The 20 tag bytes. To check a received tag use `verify`: do not compare these
    /// bytes with `==`.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::legacy_hmac_sha1;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = legacy_hmac_sha1::generate_key()?;
    /// let tag = legacy_hmac_sha1::compute(&key, b"message")?;
    /// legacy_hmac_sha1::verify(&key, b"message", tag.as_bytes())?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0.0
    }
}

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// Generates a fresh random 20-byte key from the operating system's randomness.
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
/// use lunecrypto::mac::legacy_hmac_sha1;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = legacy_hmac_sha1::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 20);
/// # Ok(())
/// # }
/// ```
pub fn generate_key() -> Result<Key, Error> {
    generate_key_with_rng(&mut OsRng)
}

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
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
/// use lunecrypto::mac::legacy_hmac_sha1;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = legacy_hmac_sha1::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 20);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<Key, Error> {
    Key::generate(rng)
}

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// Computes the HMAC-SHA-1 tag of `data` under `key`.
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
/// use lunecrypto::mac::legacy_hmac_sha1;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = legacy_hmac_sha1::generate_key()?;
/// let tag = legacy_hmac_sha1::compute(&key, b"message")?;
/// assert_eq!(tag.as_bytes().len(), 20);
/// # Ok(())
/// # }
/// ```
pub fn compute(key: &Key, data: &[u8]) -> Result<Tag, Error> {
    // The backend's error is propagated as is: no tag is fabricated (Revision 1).
    Backend::compute(key, data).map(|tag| Tag(CtBytes(tag)))
}

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// Checks that `tag` is the HMAC-SHA-1 tag of `data` under `key`, in constant time.
///
/// # Errors
///
/// [`Error::Rejected`] if `tag` is not exactly 20 bytes or does not match.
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
/// use lunecrypto::mac::legacy_hmac_sha1;
///
/// # fn main() -> Result<(), Error> {
/// let key = legacy_hmac_sha1::generate_key()?;
/// let tag = legacy_hmac_sha1::compute(&key, b"message")?;
/// legacy_hmac_sha1::verify(&key, b"message", tag.as_bytes())?;
/// assert_eq!(legacy_hmac_sha1::verify(&key, b"message", &[]), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Error> {
    Backend::verify(key, data, tag)
}
