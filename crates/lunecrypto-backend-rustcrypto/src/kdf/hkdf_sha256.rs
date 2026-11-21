//! HKDF-SHA-256 (RFC 5869) over the `hkdf` crate.

use crate::hash::sha2_family::Sha256Impl;
use hkdf::Hkdf;
use lunecrypto_core::kdf::{Hkdf as HkdfSpi, HkdfPrk as _, HkdfSha256Prk};
use lunecrypto_core::{Error, SecretVec};
use zeroize::Zeroize as _;

/// HKDF with SHA-256: 32-byte PRK, outputs of up to 8160 bytes (255 × 32).
///
/// Implements the core [`HkdfSpi`] SPI.
///
/// # Security
///
/// Takes secret input keying material and returns key material. `info` must be distinct
/// for each purpose of the derived key.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto_backend_rustcrypto::HkdfSha256;
/// use lunecrypto_core::kdf::Hkdf;
///
/// # fn main() -> Result<(), Error> {
/// let prk = HkdfSha256::extract(b"salt", b"input secret");
/// let okm = HkdfSha256::expand(&prk, b"info", 42)?;
/// assert_eq!(okm.len(), 42);
/// assert_eq!(HkdfSha256::expand(&prk, b"info", 8161).map(|_| ()), Err(Error::InvalidParameter));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct HkdfSha256;

impl HkdfSpi for HkdfSha256 {
    type Prk = HkdfSha256Prk;

    fn extract(salt: &[u8], ikm: &[u8]) -> Self::Prk {
        // An empty salt means "no salt": the vendor then uses a string of zeros, and
        // an empty HMAC key is zero-padded to the same block.
        let salt = if salt.is_empty() { None } else { Some(salt) };
        let (mut prk, _expander) = Hkdf::<Sha256Impl>::extract(salt, ikm);
        // The conversion is checked at compile time: a vendor output of another size would
        // not compile, and nothing is padded or truncated.
        let mut bytes: [u8; 32] = prk.into();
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

    // Known answers for HKDF-SHA-256 come from the vendored Wycheproof vectors (step 5);
    // these are property tests that need no labelled output.
    const IKM: [u8; 22] = [0x0b; 22];
    const SALT: [u8; 13] = [0x5a; 13];
    const INFO: [u8; 10] = [0xf0; 10];

    #[test]
    fn extract_then_expand_equals_derive() -> Result<(), Error> {
        for len in [0usize, 1, 32, 33, 42, 255, 8160] {
            let prk = HkdfSha256::extract(&SALT, &IKM);
            let expanded = HkdfSha256::expand(&prk, &INFO, len)?;
            let derived = HkdfSha256::derive(&SALT, &IKM, &INFO, len)?;
            assert_eq!(expanded.len(), len);
            assert_eq!(expanded, derived);
        }
        Ok(())
    }

    #[test]
    fn output_depends_on_every_input() -> Result<(), Error> {
        let base = HkdfSha256::derive(&SALT, &IKM, &INFO, 42)?;
        assert_ne!(base, HkdfSha256::derive(b"other-salt", &IKM, &INFO, 42)?);
        assert_ne!(base, HkdfSha256::derive(&SALT, b"other-ikm", &INFO, 42)?);
        assert_ne!(base, HkdfSha256::derive(&SALT, &IKM, b"other-info", 42)?);
        // A longer output extends the shorter one (RFC 5869 expand is a prefix stream).
        let longer = HkdfSha256::derive(&SALT, &IKM, &INFO, 64)?;
        assert_eq!(
            base.expose_secret(),
            longer.expose_secret().get(..42).unwrap_or_default()
        );
        Ok(())
    }

    #[test]
    fn empty_salt_equals_zero_salt() {
        assert_eq!(
            HkdfSha256::extract(&[], &IKM),
            HkdfSha256::extract(&[0u8; 32], &IKM)
        );
    }

    #[test]
    fn length_limits() -> Result<(), Error> {
        let prk = HkdfSha256::extract(&SALT, &IKM);
        let empty = HkdfSha256::expand(&prk, &INFO, 0)?;
        assert!(empty.is_empty());
        assert_eq!(HkdfSha256::expand(&prk, &INFO, 8160)?.len(), 8160);
        assert_eq!(
            HkdfSha256::expand(&prk, &INFO, 8161).map(|o| o.len()),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            HkdfSha256::derive(&SALT, &IKM, &INFO, usize::MAX).map(|o| o.len()),
            Err(Error::InvalidParameter)
        );
        Ok(())
    }
}
