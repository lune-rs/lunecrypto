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
#[derive(Debug, Clone, Copy)]
pub struct Sha256;

/// SHA-512 (FIPS 180-4): 64-byte digest.
///
/// Implements the core [`Hash`] SPI.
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

    #[test]
    fn abc_known_answers() {
        // FIPS 180-4 examples.
        assert_eq!(
            Sha256::digest(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
        assert_eq!(
            Sha512::digest(b"abc"),
            [
                0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20,
                0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6,
                0x4b, 0x55, 0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba,
                0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
                0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f
            ]
        );
    }

    #[test]
    fn empty_input() {
        assert_eq!(Sha256::digest(b"")[..4], [0xe3, 0xb0, 0xc4, 0x42]);
        assert_eq!(Sha512::digest(b"")[..4], [0xcf, 0x83, 0xe1, 0x35]);
    }
}
