//! SHA-256 and SHA-512 over the `sha2` crate. The only module that names `sha2`; the
//! HMAC and HKDF adapters reach it through the aliases below.

use lunecrypto_core::hash::Hash;
use sha2::Digest as _;

/// The vendor SHA-256 type, for the HMAC and HKDF adapters.
pub(crate) type Sha256Impl = sha2::Sha256;
/// The vendor SHA-512 type, kept beside [`Sha256Impl`].
pub(crate) type Sha512Impl = sha2::Sha512;

/// SHA-256 (FIPS 180-4): 32-byte digest.
///
/// Implements the core [`Hash`] SPI.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::Sha256;
/// use lunecrypto_core::hash::Hash;
///
/// assert_eq!(Sha256::digest(b"abc"), lunecrypto::hash::sha256::digest(b"abc"));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Sha256;

/// SHA-512 (FIPS 180-4): 64-byte digest.
///
/// Implements the core [`Hash`] SPI.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::Sha512;
/// use lunecrypto_core::hash::Hash;
///
/// assert_eq!(Sha512::digest(b"abc"), lunecrypto::hash::sha512::digest(b"abc"));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Sha512;

impl Hash for Sha256 {
    type Output = [u8; 32];

    fn digest(data: &[u8]) -> Self::Output {
        Sha256Impl::digest(data).into()
    }
}

impl Hash for Sha512 {
    type Output = [u8; 64];

    fn digest(data: &[u8]) -> Self::Output {
        Sha512Impl::digest(data).into()
    }
}

#[cfg(test)]
mod tests {
    use super::{Sha256, Sha512};
    use lunecrypto_core::hash::Hash as _;

    // Known answers for SHA-256 and SHA-512 come from the vendored ACVP vectors
    // (step 5); these are property tests that need no labelled output.
    #[test]
    fn deterministic_and_input_dependent() {
        assert_eq!(Sha256::digest(b"abc"), Sha256::digest(b"abc"));
        assert_ne!(Sha256::digest(b"abc"), Sha256::digest(b"abd"));
        assert_ne!(Sha256::digest(b"abc"), Sha256::digest(b""));
        assert_eq!(Sha512::digest(b"abc"), Sha512::digest(b"abc"));
        assert_ne!(Sha512::digest(b"abc"), Sha512::digest(b"abd"));
        assert_ne!(Sha512::digest(b"abc"), Sha512::digest(b""));
    }

    #[test]
    fn output_lengths() {
        assert_eq!(Sha256::digest(b"").len(), 32);
        assert_eq!(Sha512::digest(b"").len(), 64);
    }
}
