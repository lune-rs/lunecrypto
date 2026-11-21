//! HKDF pseudorandom keys and the HKDF backend trait (SPI).
//!
//! # When to use
//!
//! To read the facts of an HKDF instance ([`HkdfPrk`]), or to write a backend adapter
//! that implements [`Hkdf`].
//!
//! # When not to use
//!
//! Applications do not call [`Hkdf`]: use `lunecrypto::kdf`. Core examples run through
//! the facade because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::kdf::hkdf_sha256::Prk;
//! use lunecrypto_core::kdf::HkdfPrk;
//!
//! assert_eq!(Prk::PRK_LEN, 32);
//! assert_eq!(Prk::MAX_OUTPUT_LEN, 8160);
//! ```

use crate::secret::fixed_key;
use crate::{Error, SecretVec, sealed};

/// The facts of one HKDF instance, carried by its PRK type. Sealed: only core defines
/// PRK types.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::kdf::{HkdfPrk, HkdfSha256Prk};
///
/// assert_eq!(HkdfSha256Prk::PRK_LEN, 32);
/// ```
pub trait HkdfPrk: sealed::Sealed {
    /// PRK length in bytes (the hash output length).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kdf::{HkdfPrk, HkdfSha256Prk};
    ///
    /// assert_eq!(HkdfSha256Prk::PRK_LEN, 32);
    /// ```
    const PRK_LEN: usize;
    /// The longest output `expand` allows: 255 × the hash output length.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kdf::{HkdfPrk, HkdfSha256Prk};
    ///
    /// assert_eq!(HkdfSha256Prk::MAX_OUTPUT_LEN, 255 * 32);
    /// ```
    const MAX_OUTPUT_LEN: usize;

    /// The raw PRK bytes.
    ///
    /// # Security
    ///
    /// Exports key material. Meant for backends; do not log it or store it unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kdf::{HkdfPrk, HkdfSha256Prk};
    ///
    /// let prk = HkdfSha256Prk::from_bytes([1u8; 32]);
    /// assert_eq!(HkdfPrk::expose_secret(&prk).len(), HkdfSha256Prk::PRK_LEN);
    /// ```
    fn expose_secret(&self) -> &[u8];
}

/// One HKDF instance (RFC 5869) implemented by a backend (SPI). Associated functions
/// only.
///
/// # Examples
///
/// ```
/// // The facade's `kdf` functions call this trait on the backend's HKDF type.
/// use lunecrypto::kdf;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kdf::derive(b"input secret", b"salt", b"info", 32)?;
/// assert_eq!(key.len(), 32);
/// # Ok(())
/// # }
/// ```
pub trait Hkdf {
    /// The core PRK type, which fixes the hash.
    type Prk: HkdfPrk;

    /// HKDF-Extract: derives a PRK from input keying material and a salt. An empty salt
    /// means "no salt" (RFC 5869: a string of hash-length zeros, which gives the same
    /// PRK).
    ///
    /// # Security
    ///
    /// `ikm` and the result are key material.
    ///
    /// # Examples
    ///
    /// ```
    /// // `kdf::hkdf_sha256::extract` is this function; an empty salt equals 32 zero bytes.
    /// use lunecrypto::kdf::hkdf_sha256;
    ///
    /// assert_eq!(
    ///     hkdf_sha256::extract(b"ikm", b""),
    ///     hkdf_sha256::extract(b"ikm", &[0u8; 32])
    /// );
    /// ```
    fn extract(salt: &[u8], ikm: &[u8]) -> Self::Prk;

    /// HKDF-Expand: derives `len` bytes from `prk` and `info`. `len == 0` gives an
    /// empty output.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `len > Self::Prk::MAX_OUTPUT_LEN`.
    ///
    /// # Security
    ///
    /// `info` must separate the uses of one PRK; two uses with equal `info` get equal
    /// keys.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::kdf::hkdf_sha256;
    ///
    /// # fn main() -> Result<(), Error> {
    /// let prk = hkdf_sha256::extract(b"ikm", b"salt");
    /// assert_eq!(hkdf_sha256::expand(&prk, b"info", 0)?.len(), 0);
    /// assert_eq!(hkdf_sha256::expand(&prk, b"info", 8161).map(|_| ()), Err(Error::InvalidParameter));
    /// # Ok(())
    /// # }
    /// ```
    fn expand(prk: &Self::Prk, info: &[u8], len: usize) -> Result<SecretVec, Error>;

    /// Extract then expand in one call.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `len > Self::Prk::MAX_OUTPUT_LEN`.
    ///
    /// # Security
    ///
    /// As [`Hkdf::extract`] and [`Hkdf::expand`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::kdf;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let one_shot = kdf::derive(b"ikm", b"salt", b"info", 16)?;
    /// let prk = kdf::hkdf_sha256::extract(b"ikm", b"salt");
    /// assert_eq!(one_shot, kdf::hkdf_sha256::expand(&prk, b"info", 16)?);
    /// # Ok(())
    /// # }
    /// ```
    fn derive(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<SecretVec, Error> {
        Self::expand(&Self::extract(salt, ikm), info, len)
    }
}

fixed_key! {
    /// An HKDF-SHA-256 pseudorandom key (32 bytes), the output of extract.
    HkdfSha256Prk, 32, "lunecrypto::kdf::hkdf_sha256::Prk"
}

impl sealed::Sealed for HkdfSha256Prk {}

impl HkdfPrk for HkdfSha256Prk {
    const PRK_LEN: usize = 32;
    const MAX_OUTPUT_LEN: usize = 255 * 32;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
