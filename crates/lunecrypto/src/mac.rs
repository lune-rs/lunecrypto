//! Message authentication: prove that a message came from a holder of a shared key and
//! was not changed.
//!
//! [`compute`] and [`verify`] use HMAC-SHA-256 (the default); [`hmac_sha256`] is the
//! explicit form. Tags are compared in constant time, and [`verify`] refuses a truncated
//! tag instead of comparing a prefix.
//!
//! [`hmac_sha512`] is for protocols that name it. [`legacy_hmac_sha1`] is only for one-time
//! codes (RFC 4226, RFC 6238) and protocols that require it, never new designs.
//!
//! Revision 1 invariant: this facade and the backend adapters propagate every vendor
//! error and never fabricate output (no zero tag, no placeholder key).
//!
//! # When to use
//!
//! To authenticate a message or a token between parties that share a key, when the data
//! itself need not be secret.
//!
//! # When not to use
//!
//! Not to hide data (use [`aead`](crate::aead), which authenticates too), not to derive
//! keys (use [`kdf`](crate::kdf)), and never compare tags with `==` on raw bytes: use
//! [`verify`] or [`Tag`]'s own equality.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::mac;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = mac::generate_key()?;
//! let tag = mac::compute(&key, b"message")?;
//! mac::verify(&key, b"message", tag.as_bytes())?;
//! # Ok(())
//! # }
//! ```

use core::fmt;

use subtle::ConstantTimeEq as _;

use crate::Error;
use crate::rng::Rng;

pub use hmac_sha256::{Key, Tag};

/// The bytes of a SHA-512 or SHA-1 tag, compared in constant time, so that their `Tag`
/// types can derive `PartialEq` and `Eq` (the API snapshot names a derive by its full path,
/// a hand-written impl only by the type name).
#[derive(Clone, Copy)]
struct CtBytes<const N: usize>([u8; N]);

impl<const N: usize> fmt::Debug for CtBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl<const N: usize> PartialEq for CtBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl<const N: usize> Eq for CtBytes<N> {}

/// Generates a fresh random 32-byte HMAC-SHA-256 key from the operating system's
/// randomness.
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
/// use lunecrypto::mac;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mac::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key() -> Result<Key, Error> {
    hmac_sha256::generate_key()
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
/// use lunecrypto::mac;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mac::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<Key, Error> {
    hmac_sha256::generate_key_with_rng(rng)
}

/// Computes the HMAC-SHA-256 tag of `data` under `key`.
///
/// # Errors
///
/// [`Error::Rejected`] if the backend refuses the key bytes; no tag is fabricated.
///
/// # Security
///
/// Takes key material. Check a received tag with [`verify`], or compare [`Tag`]s with
/// `==` (constant time); never compare raw bytes with `==`.
///
/// # Examples
///
/// ```
/// use lunecrypto::mac;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mac::generate_key()?;
/// let tag = mac::compute(&key, b"message")?;
/// assert_eq!(tag, mac::compute(&key, b"message")?);
/// # Ok(())
/// # }
/// ```
pub fn compute(key: &Key, data: &[u8]) -> Result<Tag, Error> {
    hmac_sha256::compute(key, data)
}

/// Checks that `tag` is the HMAC-SHA-256 tag of `data` under `key`, in constant time.
///
/// # Errors
///
/// [`Error::Rejected`] if `tag` is not exactly 32 bytes (a truncated tag is refused, not
/// compared as a prefix) or does not match.
///
/// # Security
///
/// Takes key material and an untrusted tag. The error never says why it was rejected.
///
/// # Examples
///
/// ```
/// use lunecrypto::{Error, mac};
///
/// # fn main() -> Result<(), Error> {
/// let key = mac::generate_key()?;
/// let tag = mac::compute(&key, b"message")?;
/// mac::verify(&key, b"message", tag.as_bytes())?;
/// assert_eq!(mac::verify(&key, b"other", tag.as_bytes()), Err(Error::Rejected));
/// assert_eq!(mac::verify(&key, b"message", &tag.as_bytes()[..31]), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Error> {
    hmac_sha256::verify(key, data, tag)
}

pub mod hmac_sha512;
pub mod legacy_hmac_sha1;

pub mod hmac_sha256 {
    //! HMAC-SHA-256 (RFC 2104), explicitly: a key of any length of at least one byte
    //! (generated keys are 32 bytes) and a 32-byte tag.
    //!
    //! The same function set as the [`mac`](crate::mac) root, which delegates here.
    //!
    //! # When to use
    //!
    //! When a protocol or format names HMAC-SHA-256.
    //!
    //! # When not to use
    //!
    //! Not to hide data (use [`aead`](crate::aead)) and not to derive keys (use
    //! [`kdf`](crate::kdf)).
    //!
    //! # Examples
    //!
    //! ```
    //! use lunecrypto::mac::hmac_sha256;
    //!
    //! # fn main() -> Result<(), lunecrypto::Error> {
    //! let key = hmac_sha256::Key::try_from_slice(b"shared secret")?;
    //! let tag = hmac_sha256::compute(&key, b"message")?;
    //! hmac_sha256::verify(&key, b"message", tag.as_bytes())?;
    //! # Ok(())
    //! # }
    //! ```

    use lunecrypto_backend_rustcrypto::HmacSha256 as Backend;
    use lunecrypto_core::mac::Mac as _;
    use subtle::ConstantTimeEq as _;

    use crate::Error;
    use crate::rng::{OsRng, Rng};

    /// The HMAC-SHA-256 key: any length of at least one byte, zeroized on drop, with a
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
    /// use lunecrypto::mac::hmac_sha256;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = hmac_sha256::Key::try_from_slice(b"shared secret")?;
    /// assert_eq!(key.expose_secret(), b"shared secret");
    /// assert!(hmac_sha256::Key::try_from_slice(b"").is_err());
    /// # Ok(())
    /// # }
    /// ```
    pub type Key = lunecrypto_core::mac::HmacSha256Key;

    /// An HMAC-SHA-256 tag: 32 bytes. Equality is constant-time.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = mac::generate_key()?;
    /// let tag = mac::compute(&key, b"message")?;
    /// assert_eq!(tag.as_bytes().len(), 32);
    /// assert_eq!(tag, mac::compute(&key, b"message")?);
    /// assert_ne!(tag, mac::compute(&key, b"other")?);
    /// # Ok(())
    /// # }
    /// ```
    #[derive(Debug, Clone, Copy)]
    pub struct Tag([u8; 32]);

    impl Tag {
        /// The 32 tag bytes. To check a received tag use `verify`: do not compare these
        /// bytes with `==`.
        ///
        /// # Examples
        ///
        /// ```
        /// use lunecrypto::mac;
        ///
        /// # fn main() -> Result<(), lunecrypto::Error> {
        /// let key = mac::generate_key()?;
        /// let tag = mac::compute(&key, b"message")?;
        /// mac::verify(&key, b"message", tag.as_bytes())?;
        /// # Ok(())
        /// # }
        /// ```
        #[must_use]
        pub const fn as_bytes(&self) -> &[u8; 32] {
            &self.0
        }
    }

    impl PartialEq for Tag {
        fn eq(&self, other: &Self) -> bool {
            bool::from(self.0.ct_eq(&other.0))
        }
    }

    impl Eq for Tag {}

    /// Generates a fresh random 32-byte key from the operating system's randomness.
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
    /// use lunecrypto::mac::hmac_sha256;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = hmac_sha256::generate_key()?;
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
    /// Returns key material. The key is only as good as `rng`: use
    /// [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::hmac_sha256;
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = hmac_sha256::generate_key_with_rng(&mut OsRng)?;
    /// assert_eq!(key.expose_secret().len(), 32);
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<Key, Error> {
        Key::generate(rng)
    }

    /// Computes the HMAC-SHA-256 tag of `data` under `key`.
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
    /// use lunecrypto::mac::hmac_sha256;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = hmac_sha256::generate_key()?;
    /// let tag = hmac_sha256::compute(&key, b"message")?;
    /// assert_eq!(tag.as_bytes().len(), 32);
    /// # Ok(())
    /// # }
    /// ```
    pub fn compute(key: &Key, data: &[u8]) -> Result<Tag, Error> {
        // The backend's error is propagated as is: no tag is fabricated (Revision 1).
        Backend::compute(key, data).map(Tag)
    }

    /// Checks that `tag` is the HMAC-SHA-256 tag of `data` under `key`, in constant time.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if `tag` is not exactly 32 bytes or does not match.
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
    /// use lunecrypto::mac::hmac_sha256;
    ///
    /// # fn main() -> Result<(), Error> {
    /// let key = hmac_sha256::generate_key()?;
    /// let tag = hmac_sha256::compute(&key, b"message")?;
    /// hmac_sha256::verify(&key, b"message", tag.as_bytes())?;
    /// assert_eq!(hmac_sha256::verify(&key, b"message", &[]), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn verify(key: &Key, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        Backend::verify(key, data, tag)
    }
}
