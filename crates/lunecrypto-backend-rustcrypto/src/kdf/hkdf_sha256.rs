//! HKDF-SHA-256 (RFC 5869) over the `hkdf` crate.

use crate::hash::sha2_family::Sha256Impl;
use hkdf::Hkdf;
use lunecrypto_core::kdf::{Hkdf as HkdfSpi, HkdfPrk as _, HkdfSha256Prk};
use lunecrypto_core::{Error, SecretVec};
use zeroize::Zeroize as _;

/// HKDF with SHA-256: 32-byte PRK, outputs of up to 8160 bytes (255 × 32).
///
/// Implements the core [`HkdfSpi`] SPI.
#[derive(Debug, Clone, Copy)]
pub struct HkdfSha256;

impl HkdfSpi for HkdfSha256 {
    type Prk = HkdfSha256Prk;

    fn extract(salt: &[u8], ikm: &[u8]) -> Self::Prk {
        // An empty salt means "no salt": the vendor then uses a string of zeros, and
        // an empty HMAC key is zero-padded to the same block.
        let salt = if salt.is_empty() { None } else { Some(salt) };
        let (mut prk, _expander) = Hkdf::<Sha256Impl>::extract(salt, ikm);
        let mut bytes = [0u8; 32];
        for (dst, src) in bytes.iter_mut().zip(prk.as_slice()) {
            *dst = *src;
        }
        prk.as_mut_slice().zeroize();
        // Moved into the key, which zeroizes its own copy on drop.
        let out = HkdfSha256Prk::from_bytes(bytes);
        bytes.zeroize();
        out
    }

    fn expand(prk: &Self::Prk, info: &[u8], len: usize) -> Result<SecretVec, Error> {
        if len > Self::Prk::MAX_OUTPUT_LEN {
            return Err(Error::InvalidParameter);
        }
        let expander =
            Hkdf::<Sha256Impl>::from_prk(prk.expose_secret()).map_err(|_| Error::Rejected)?;
        let mut okm = SecretVec::zeroed(len);
        expander
            .expand(info, okm.expose_secret_mut())
            .map_err(|_| Error::InvalidParameter)?;
        Ok(okm)
    }
}

#[cfg(test)]
mod tests {
    use super::HkdfSha256;
    use lunecrypto_core::Error;
    use lunecrypto_core::kdf::Hkdf as _;

    /// RFC 5869 test case 1.
    const IKM: [u8; 22] = [0x0b; 22];
    const SALT: [u8; 13] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    const INFO: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    const PRK: [u8; 32] = [
        0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba,
        0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2,
        0xb3, 0xe5,
    ];
    const OKM: [u8; 42] = [
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f,
        0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4,
        0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
    ];

    #[test]
    fn rfc5869_case_1() {
        let prk = HkdfSha256::extract(&SALT, &IKM);
        assert_eq!(prk.expose_secret(), &PRK);
        let okm = HkdfSha256::expand(&prk, &INFO, 42);
        assert_eq!(okm.map(|o| o.expose_secret().to_vec()), Ok(OKM.to_vec()));
        let derived = HkdfSha256::derive(&SALT, &IKM, &INFO, 42);
        assert_eq!(
            derived.map(|o| o.expose_secret().to_vec()),
            Ok(OKM.to_vec())
        );
    }

    #[test]
    fn empty_salt_equals_zero_salt() {
        assert_eq!(
            HkdfSha256::extract(&[], &IKM),
            HkdfSha256::extract(&[0u8; 32], &IKM)
        );
    }

    #[test]
    fn length_limits() {
        let prk = HkdfSha256::extract(&SALT, &IKM);
        assert_eq!(HkdfSha256::expand(&prk, &INFO, 0).map(|o| o.len()), Ok(0));
        assert_eq!(
            HkdfSha256::expand(&prk, &INFO, 8160).map(|o| o.len()),
            Ok(8160)
        );
        assert_eq!(
            HkdfSha256::expand(&prk, &INFO, 8161).map(|o| o.len()),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            HkdfSha256::derive(&SALT, &IKM, &INFO, usize::MAX).map(|o| o.len()),
            Err(Error::InvalidParameter)
        );
    }
}
