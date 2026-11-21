//! HMAC-SHA-256 over the `hmac` crate.

use crate::hash::sha2_family::Sha256Impl;
use hmac::{Hmac, KeyInit as _, Mac as _};
use lunecrypto_core::Error;
use lunecrypto_core::mac::{HmacSha256Key, Mac};

/// HMAC-SHA-256 (RFC 2104): any key length of at least one byte, 32-byte tag.
///
/// Implements the core [`Mac`] SPI.
#[derive(Debug, Clone, Copy)]
pub struct HmacSha256;

impl Mac for HmacSha256 {
    type Key = HmacSha256Key;
    type Tag = [u8; 32];

    fn compute(key: &Self::Key, data: &[u8]) -> Self::Tag {
        // HMAC accepts every key length: `new_from_slice` is always `Ok`
        // (hmac-0.13.0/src/block_api.rs:53-69). The zero tag is unreachable and exists
        // only because `Mac::compute` is infallible and the crate may not panic.
        let Ok(mut mac) = Hmac::<Sha256Impl>::new_from_slice(key.expose_secret()) else {
            return [0u8; 32];
        };
        mac.update(data);
        mac.finalize().into_bytes().into()
    }

    fn verify(key: &Self::Key, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        let mut mac =
            Hmac::<Sha256Impl>::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        mac.update(data);
        // `verify_slice` compares in constant time and refuses any other tag length.
        mac.verify_slice(tag).map_err(|_| Error::Rejected)
    }
}

#[cfg(test)]
mod tests {
    use super::HmacSha256;
    use lunecrypto_core::Error;
    use lunecrypto_core::mac::{HmacSha256Key, Mac as _};

    /// RFC 4231 test case 2.
    const KEY: &[u8] = b"Jefe";
    const DATA: &[u8] = b"what do ya want for nothing?";
    const TAG: [u8; 32] = [
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75,
        0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec,
        0x38, 0x43,
    ];

    fn key() -> Result<HmacSha256Key, Error> {
        HmacSha256Key::try_from_slice(KEY)
    }

    #[test]
    fn rfc4231_case_2() {
        assert_eq!(key().map(|k| HmacSha256::compute(&k, DATA)), Ok(TAG));
        assert_eq!(
            key().and_then(|k| HmacSha256::verify(&k, DATA, &TAG)),
            Ok(())
        );
    }

    #[test]
    fn long_key_is_hashed() {
        // A key longer than the 64-byte block works and differs from its prefix.
        let long = HmacSha256Key::try_from_slice(&[7u8; 100]);
        let short = HmacSha256Key::try_from_slice(&[7u8; 64]);
        assert_ne!(
            long.map(|k| HmacSha256::compute(&k, DATA)),
            short.map(|k| HmacSha256::compute(&k, DATA))
        );
    }

    #[test]
    fn verify_refuses_every_other_tag() -> Result<(), Error> {
        let key = key()?;
        let mut wrong = TAG;
        wrong[0] ^= 1;
        assert_eq!(HmacSha256::verify(&key, DATA, &wrong), Err(Error::Rejected));
        assert_eq!(
            HmacSha256::verify(&key, b"other", &TAG),
            Err(Error::Rejected)
        );
        // Truncated and extended tags are refused, never compared as a prefix.
        for len in [0usize, 1, 16, 31] {
            assert_eq!(
                HmacSha256::verify(&key, DATA, TAG.get(..len).unwrap_or_default()),
                Err(Error::Rejected)
            );
        }
        let mut longer = TAG.to_vec();
        longer.push(0);
        assert_eq!(
            HmacSha256::verify(&key, DATA, &longer),
            Err(Error::Rejected)
        );
        Ok(())
    }
}
