//! Key derivation: turn one secret into any number of independent keys.
//!
//! [`derive`](fn@derive) is HKDF-SHA-256 (RFC 5869). The `info` argument names the purpose of the
//! derived key: two uses of one secret must use different `info` strings, or they get
//! the same key. An empty salt means "no salt", as RFC 5869 defines it. The output is at
//! most 8160 bytes (255 × 32).
//!
//! # When to use
//!
//! To split a high-entropy secret (a key, a shared secret from a key exchange) into
//! several keys for different purposes, or to stretch it to a needed length.
//!
//! # When not to use
//!
//! Not to turn a low-entropy password into a key (HKDF is fast by design: use a password
//! hash, which this version does not offer), and not to authenticate data (use
//! [`mac`](crate::mac)).
//!
//! # Examples
//!
//! ```
//! use lunecrypto::kdf;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let secret = [7u8; 32];
//! let encryption_key = kdf::derive(&secret, b"salt", b"myapp v1 encryption", 32)?;
//! let mac_key = kdf::derive(&secret, b"salt", b"myapp v1 mac", 32)?;
//! // Different `info` gives independent keys.
//! assert_ne!(encryption_key, mac_key);
//! # Ok(())
//! # }
//! ```

use crate::{Error, SecretVec};

/// HKDF-SHA-256 (RFC 5869): derives `len` bytes from the input keying material `ikm`,
/// `salt` and `info`, in one call (extract, then expand).
///
/// An empty `salt` means "no salt". `info` must separate the uses of one `ikm`: equal
/// `info` gives equal keys. `len` may be 0 (an empty output) up to 8160.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `len` is more than 8160.
///
/// # Security
///
/// Takes secret `ikm` and returns key material as a [`SecretVec`], zeroized on drop.
/// `info` must be distinct for each purpose of the derived key.
///
/// # Examples
///
/// ```
/// use lunecrypto::{Error, kdf};
///
/// # fn main() -> Result<(), Error> {
/// let key = kdf::derive(b"input secret", b"", b"myapp v1 session", 32)?;
/// assert_eq!(key.len(), 32);
/// assert_eq!(kdf::derive(b"input secret", b"", b"x", 8161).map(|_| ()), Err(Error::InvalidParameter));
/// # Ok(())
/// # }
/// ```
pub fn derive(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<SecretVec, Error> {
    hkdf_sha256::derive(ikm, salt, info, len)
}

pub mod hkdf_sha256 {
    //! HKDF-SHA-256 (RFC 5869), explicitly, with the two steps separate: [`extract`]
    //! turns input keying material into a pseudorandom key ([`Prk`]), and [`expand`]
    //! derives any number of outputs from it.
    //!
    //! The [`kdf`](crate::kdf) root's `derive` delegates to this module's [`derive`](fn@derive).
    //!
    //! # When to use
    //!
    //! When one secret yields several keys: extract once, then expand once per purpose.
    //!
    //! # When not to use
    //!
    //! For a single output use [`kdf::derive`](crate::kdf::derive). Not for passwords
    //! (HKDF is not a password hash).
    //!
    //! # Examples
    //!
    //! ```
    //! use lunecrypto::kdf::hkdf_sha256;
    //!
    //! # fn main() -> Result<(), lunecrypto::Error> {
    //! let prk = hkdf_sha256::extract(b"input secret", b"salt");
    //! let a = hkdf_sha256::expand(&prk, b"myapp v1 a", 32)?;
    //! let b = hkdf_sha256::expand(&prk, b"myapp v1 b", 32)?;
    //! assert_ne!(a, b);
    //! # Ok(())
    //! # }
    //! ```

    use lunecrypto_backend_rustcrypto::HkdfSha256 as Backend;
    use lunecrypto_core::kdf::Hkdf as _;

    use crate::{Error, SecretVec};

    /// The HKDF-SHA-256 pseudorandom key: 32 bytes, the output of [`extract`], zeroized
    /// on drop, with a redacted `Debug` and no `Clone`.
    ///
    /// # Security
    ///
    /// Key material. `Prk::expose_secret` exports the raw bytes: do not log them or
    /// store them unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::kdf::hkdf_sha256;
    ///
    /// let prk = hkdf_sha256::extract(b"input secret", b"salt");
    /// assert_eq!(prk.expose_secret().len(), 32);
    /// ```
    pub type Prk = lunecrypto_core::kdf::HkdfSha256Prk;

    /// HKDF-Extract: derives a pseudorandom key from the input keying material `ikm` and
    /// `salt`. An empty `salt` means "no salt".
    ///
    /// # Security
    ///
    /// Takes secret `ikm` and returns key material.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::kdf::hkdf_sha256;
    ///
    /// let prk = hkdf_sha256::extract(b"input secret", b"salt");
    /// assert_eq!(prk, hkdf_sha256::extract(b"input secret", b"salt"));
    /// ```
    #[must_use]
    pub fn extract(ikm: &[u8], salt: &[u8]) -> Prk {
        Backend::extract(salt, ikm)
    }

    /// HKDF-Expand: derives `len` bytes from `prk` and `info`. `len` may be 0 (an empty
    /// output) up to 8160.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `len` is more than 8160.
    ///
    /// # Security
    ///
    /// Takes key material and returns key material as a [`SecretVec`]. `info` must be
    /// distinct for each purpose of the derived key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::kdf::hkdf_sha256;
    ///
    /// # fn main() -> Result<(), Error> {
    /// let prk = hkdf_sha256::extract(b"input secret", b"salt");
    /// assert_eq!(hkdf_sha256::expand(&prk, b"info", 42)?.len(), 42);
    /// assert_eq!(hkdf_sha256::expand(&prk, b"info", 8161).map(|_| ()), Err(Error::InvalidParameter));
    /// # Ok(())
    /// # }
    /// ```
    pub fn expand(prk: &Prk, info: &[u8], len: usize) -> Result<SecretVec, Error> {
        Backend::expand(prk, info, len)
    }

    /// Extract then expand in one call: derives `len` bytes from `ikm`, `salt` and
    /// `info`. An empty `salt` means "no salt".
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `len` is more than 8160.
    ///
    /// # Security
    ///
    /// Takes secret `ikm` and returns key material as a [`SecretVec`]. `info` must be
    /// distinct for each purpose of the derived key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::kdf::hkdf_sha256;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = hkdf_sha256::derive(b"input secret", b"salt", b"myapp v1 key", 32)?;
    /// assert_eq!(key.len(), 32);
    /// # Ok(())
    /// # }
    /// ```
    pub fn derive(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<SecretVec, Error> {
        Backend::derive(salt, ikm, info, len)
    }
}
