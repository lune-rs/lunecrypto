//! HKDF pseudorandom keys and the HKDF backend trait (SPI).

use crate::secret::fixed_key;
use crate::{Error, SecretVec, sealed};

/// The facts of one HKDF instance, carried by its PRK type. Sealed: only core defines
/// PRK types.
pub trait HkdfPrk: sealed::Sealed {
    /// PRK length in bytes (the hash output length).
    const PRK_LEN: usize;
    /// The longest output `expand` allows: 255 × the hash output length.
    const MAX_OUTPUT_LEN: usize;

    /// The raw PRK bytes.
    ///
    /// # Security
    ///
    /// Exports key material. Meant for backends; do not log it or store it unprotected.
    fn expose_secret(&self) -> &[u8];
}

/// One HKDF instance (RFC 5869) implemented by a backend (SPI). Associated functions
/// only.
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
    fn derive(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<SecretVec, Error> {
        Self::expand(&Self::extract(salt, ikm), info, len)
    }
}

fixed_key! {
    /// An HKDF-SHA-256 pseudorandom key (32 bytes), the output of extract.
    HkdfSha256Prk, 32
}

impl sealed::Sealed for HkdfSha256Prk {}

impl HkdfPrk for HkdfSha256Prk {
    const PRK_LEN: usize = 32;
    const MAX_OUTPUT_LEN: usize = 255 * 32;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
