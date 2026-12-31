//! HMAC-SHA-256, HMAC-SHA-512 and legacy HMAC-SHA-1 over the `hmac` crate. The only module
//! that names `hmac`; the hashes come from the aliases of the hash adapters.

use crate::hash::sha1_legacy::Sha1Impl;
use crate::hash::sha2_family::{Sha256Impl, Sha512Impl};
use hmac::{Hmac, KeyInit as _, Mac as _};
use lunecrypto_core::Error;
use lunecrypto_core::mac::{HmacSha256Key, HmacSha512Key, LegacyHmacSha1Key, Mac};

/// HMAC-SHA-256 (RFC 2104): any key length of at least one byte, 32-byte tag.
///
/// Implements the core [`Mac`] SPI.
///
/// # Security
///
/// Takes key material. `verify` compares in constant time and refuses any tag that is
/// not exactly 32 bytes. A vendor error is mapped to [`Error::Rejected`], never replaced
/// by a placeholder tag.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto_backend_rustcrypto::HmacSha256;
/// use lunecrypto_core::mac::{HmacSha256Key, Mac};
///
/// # fn main() -> Result<(), Error> {
/// let key = HmacSha256Key::try_from_slice(b"key")?;
/// let tag = HmacSha256::compute(&key, b"data")?;
/// HmacSha256::verify(&key, b"data", &tag)?;
/// assert_eq!(HmacSha256::verify(&key, b"other", &tag), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct HmacSha256;

impl Mac for HmacSha256 {
    type Key = HmacSha256Key;
    type Tag = [u8; 32];

    fn compute(key: &Self::Key, data: &[u8]) -> Result<Self::Tag, Error> {
        let mut mac =
            Hmac::<Sha256Impl>::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().into())
    }

    fn verify(key: &Self::Key, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        let mut mac =
            Hmac::<Sha256Impl>::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        mac.update(data);
        // `verify_slice` compares in constant time and refuses any other tag length.
        mac.verify_slice(tag).map_err(|_| Error::Rejected)
    }
}

/// HMAC-SHA-512 (RFC 2104, RFC 4231): any key length of at least one byte, 64-byte tag.
///
/// Implements the core [`Mac`] SPI.
///
/// # Security
///
/// Takes key material. `verify` compares in constant time and refuses any tag that is
/// not exactly 64 bytes. A key longer than the 128-byte block is hashed. A vendor error is
/// mapped to [`Error::Rejected`], never replaced by a placeholder tag.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto_backend_rustcrypto::HmacSha512;
/// use lunecrypto_core::mac::{HmacSha512Key, Mac};
///
/// # fn main() -> Result<(), Error> {
/// let key = HmacSha512Key::try_from_slice(b"key")?;
/// let tag = HmacSha512::compute(&key, b"data")?;
/// HmacSha512::verify(&key, b"data", &tag)?;
/// assert_eq!(HmacSha512::verify(&key, b"other", &tag), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct HmacSha512;

impl Mac for HmacSha512 {
    type Key = HmacSha512Key; // gitleaks:allow (a type name, not a key)
    type Tag = [u8; 64];

    fn compute(key: &Self::Key, data: &[u8]) -> Result<Self::Tag, Error> {
        let mut mac =
            Hmac::<Sha512Impl>::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().into())
    }

    fn verify(key: &Self::Key, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        let mut mac =
            Hmac::<Sha512Impl>::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        mac.update(data);
        // `verify_slice` compares in constant time and refuses any other tag length.
        mac.verify_slice(tag).map_err(|_| Error::Rejected)
    }
}

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// HMAC-SHA-1 (RFC 2104, RFC 2202): any key length of at least one byte, 20-byte tag.
/// Implements the core [`Mac`] SPI.
///
/// # Security
///
/// Takes key material. `verify` compares in constant time and refuses any tag that is
/// not exactly 20 bytes. A key longer than the 64-byte block is hashed. A vendor error is
/// mapped to [`Error::Rejected`], never replaced by a placeholder tag. Code truncation,
/// attempt limits and refusing a used code are the application's job.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto_backend_rustcrypto::LegacyHmacSha1;
/// use lunecrypto_core::mac::{LegacyHmacSha1Key, Mac};
///
/// # fn main() -> Result<(), Error> {
/// let key = LegacyHmacSha1Key::try_from_slice(b"key")?;
/// let tag = LegacyHmacSha1::compute(&key, b"data")?;
/// LegacyHmacSha1::verify(&key, b"data", &tag)?;
/// assert_eq!(LegacyHmacSha1::verify(&key, b"other", &tag), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct LegacyHmacSha1;

impl Mac for LegacyHmacSha1 {
    type Key = LegacyHmacSha1Key;
    type Tag = [u8; 20];

    fn compute(key: &Self::Key, data: &[u8]) -> Result<Self::Tag, Error> {
        let mut mac =
            Hmac::<Sha1Impl>::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().into())
    }

    fn verify(key: &Self::Key, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        let mut mac =
            Hmac::<Sha1Impl>::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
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

    // Known answers for HMAC-SHA-256 come from the vendored Wycheproof vectors (step 5);
    // these are property tests that need no labelled output.
    const DATA: &[u8] = b"what do ya want for nothing?";

    fn key(bytes: &[u8]) -> Result<HmacSha256Key, Error> {
        HmacSha256Key::try_from_slice(bytes)
    }

    #[test]
    fn compute_then_verify_round_trips() -> Result<(), Error> {
        for key_len in [1usize, 4, 32, 64, 65, 100] {
            let key = key(&alloc::vec![7u8; key_len])?;
            let tag = HmacSha256::compute(&key, DATA)?;
            assert_eq!(HmacSha256::verify(&key, DATA, &tag), Ok(()));
            assert_eq!(HmacSha256::compute(&key, DATA)?, tag);
        }
        Ok(())
    }

    #[test]
    fn tag_depends_on_key_and_data() -> Result<(), Error> {
        let a = key(b"key-a")?;
        let b = key(b"key-b")?;
        assert_ne!(
            HmacSha256::compute(&a, DATA)?,
            HmacSha256::compute(&b, DATA)?
        );
        assert_ne!(
            HmacSha256::compute(&a, DATA)?,
            HmacSha256::compute(&a, b"other")?
        );
        // A key longer than the block is hashed, so it differs from its 64-byte prefix.
        assert_ne!(
            HmacSha256::compute(&key(&[7u8; 100])?, DATA)?,
            HmacSha256::compute(&key(&[7u8; 64])?, DATA)?
        );
        Ok(())
    }

    #[test]
    fn verify_refuses_a_flipped_tag_byte() -> Result<(), Error> {
        let key = key(b"key")?;
        let tag = HmacSha256::compute(&key, DATA)?;
        for index in 0..tag.len() {
            let mut wrong = tag;
            if let Some(byte) = wrong.get_mut(index) {
                *byte ^= 1;
            }
            assert_eq!(HmacSha256::verify(&key, DATA, &wrong), Err(Error::Rejected));
        }
        assert_eq!(
            HmacSha256::verify(&key, b"other", &tag),
            Err(Error::Rejected)
        );
        Ok(())
    }

    #[test]
    fn verify_refuses_every_tag_length_but_32() -> Result<(), Error> {
        let key = key(b"key")?;
        let tag = HmacSha256::compute(&key, DATA)?;
        // Truncated tags are refused, never compared as a prefix; longer ones carry the
        // right tag as a prefix.
        for len in (0..=33usize).filter(|len| *len != 32) {
            let mut candidate = tag.to_vec();
            candidate.resize(len, 0);
            assert_eq!(
                HmacSha256::verify(&key, DATA, &candidate),
                Err(Error::Rejected)
            );
        }
        Ok(())
    }
}
