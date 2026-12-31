//! ECDSA P-256 with SHA-256 over the `p256` crate. The only module that names it.
//!
//! The private key is the 32-byte scalar: the vendor `SigningKey` is rebuilt from it for every
//! call and dropped (the vendor zeroizes its scalar on drop). The vendor does not wipe the
//! RFC 6979 generator state or the nonce bytes it derives, and `p256` and `ecdsa` were never
//! independently audited.
//!
//! The vendor is lenient where this library is not: it pads private keys of 24 to 31 bytes and
//! accepts compressed points and the compact tag `0x05`. Core checks every length and the tag
//! before this module sees the bytes, and this module checks the tag again.

use alloc::vec::Vec;

use lunecrypto_core::ecdsa_p256::{
    EcdsaP256Scheme, EcdsaP256SigningKey, EcdsaP256VerifyingKey, MAX_SIGNATURE_LEN,
};
use lunecrypto_core::{Error, Rng};
use p256::ecdsa::signature::{RandomizedSigner as _, Verifier as _};
use p256::ecdsa::{DerSignature, Signature, SigningKey, VerifyingKey};

use crate::rng::bridge::seeded;

/// ES256 (ECDSA over P-256 with SHA-256): 32-byte private scalar, 65-byte uncompressed public
/// key, DER signature of at most 72 bytes.
///
/// Implements the core [`EcdsaP256Scheme`] SPI. Signing is hedged and always emits a low `s`;
/// verification accepts both.
///
/// # Security
///
/// Takes key material. For compatibility only: `p256` and `ecdsa` have never been
/// independently audited. Vendor errors are mapped to core errors without detail.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::EcdsaP256;
/// use lunecrypto_core::Error;
/// use lunecrypto_core::ecdsa_p256::{EcdsaP256Scheme, EcdsaP256SigningKey};
///
/// # fn main() -> Result<(), Error> {
/// let key = EcdsaP256SigningKey::<EcdsaP256>::generate(&mut OsRng)?;
/// let verifying_key = EcdsaP256::verifying_key(&key)?;
/// let signature = EcdsaP256::sign(&key, b"hello", &mut OsRng)?;
/// assert_eq!(EcdsaP256::verify(&verifying_key, b"hello", &signature), Ok(()));
/// assert_eq!(EcdsaP256::verify(&verifying_key, b"hullo", &signature), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct EcdsaP256;

fn signing_key(scalar: &[u8]) -> Result<SigningKey, Error> {
    let scalar = <&[u8; 32]>::try_from(scalar).map_err(|_| Error::Rejected)?;
    SigningKey::from_bytes(scalar.into()).map_err(|_| Error::Rejected)
}

fn public_key(encoded: &[u8; 65]) -> Result<VerifyingKey, Error> {
    if encoded[0] != 0x04 {
        return Err(Error::Rejected);
    }
    VerifyingKey::from_sec1_bytes(encoded).map_err(|_| Error::Rejected)
}

impl EcdsaP256Scheme for EcdsaP256 {
    fn check_signing_key(key: &[u8; 32]) -> Result<(), Error> {
        signing_key(key).map(|_| ())
    }

    fn check_verifying_key(key: &[u8; 65]) -> Result<(), Error> {
        public_key(key).map(|_| ())
    }

    fn verifying_key(
        key: &EcdsaP256SigningKey<Self>,
    ) -> Result<EcdsaP256VerifyingKey<Self>, Error> {
        let vendor = signing_key(key.expose_secret())?;
        let point = vendor.verifying_key().to_sec1_point(false);
        EcdsaP256VerifyingKey::try_from_slice(point.as_bytes())
    }

    fn sign(
        key: &EcdsaP256SigningKey<Self>,
        msg: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        let vendor = signing_key(key.expose_secret())?;
        // The vendor draws 32 bytes of additional data for RFC 6979 from this generator, so a
        // weak `Rng` falls back to the deterministic scheme.
        let mut generator = seeded(rng)?;
        let signature: Signature = vendor
            .try_sign_with_rng(&mut generator, msg)
            .map_err(|_| Error::Rejected)?;
        Ok(signature.normalize_s().to_der().as_bytes().to_vec())
    }

    fn verify(key: &EcdsaP256VerifyingKey<Self>, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        if sig.len() > MAX_SIGNATURE_LEN {
            return Err(Error::Rejected);
        }
        let vendor = public_key(key.as_bytes())?;
        let signature = DerSignature::from_bytes(sig).map_err(|_| Error::Rejected)?;
        vendor.verify(msg, &signature).map_err(|_| Error::Rejected)
    }
}

#[cfg(test)]
mod tests {
    //! RFC 6979 appendix A.2.5, P-256 with SHA-256, at vendor level: the nonce is derived from
    //! the key and the message alone, so the vendor's deterministic signer must reproduce the
    //! published `(r, s)`. The vendor does not normalize `s`, so the raw values are compared as
    //! published; our verification accepts both halves of `s`, which the second test shows.

    use alloc::vec::Vec;

    use lunecrypto_core::Error;
    use lunecrypto_core::ecdsa_p256::{
        EcdsaP256Scheme as _, EcdsaP256SigningKey, EcdsaP256VerifyingKey,
    };
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};

    use super::EcdsaP256;

    fn hex32(text: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            let pair = text.get(2 * i..2 * i + 2).unwrap_or("zz");
            *byte = u8::from_str_radix(pair, 16).unwrap_or(0);
        }
        out
    }

    const X: &str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
    const UX: &str = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
    const UY: &str = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";

    const CASES: [(&[u8], &str, &str); 2] = [
        (
            b"sample",
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        ),
        (
            b"test",
            "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
            "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
        ),
    ];

    #[test]
    fn rfc6979_a_2_5_sha_256() {
        let vendor = SigningKey::from_bytes(&hex32(X).into());
        assert!(vendor.is_ok());
        let Ok(vendor) = vendor else { return };
        let point = vendor.verifying_key().to_sec1_point(false);
        let mut expected = Vec::from([0x04u8]);
        expected.extend_from_slice(&hex32(UX));
        expected.extend_from_slice(&hex32(UY));
        assert_eq!(point.as_bytes(), expected.as_slice());
        for (msg, r, s) in CASES {
            let published = Signature::from_scalars(hex32(r), hex32(s));
            assert!(published.is_ok());
            let signature: Signature = vendor.sign(msg);
            assert_eq!(Ok(signature), published.map_err(|_| Error::Rejected));
        }
    }

    #[test]
    fn the_published_signatures_verify_with_either_s() -> Result<(), Error> {
        let key = EcdsaP256SigningKey::<EcdsaP256>::try_from_slice(&hex32(X))?;
        let public: EcdsaP256VerifyingKey<EcdsaP256> = EcdsaP256::verifying_key(&key)?;
        let mut high = 0;
        for (msg, r, s) in CASES {
            let published =
                Signature::from_scalars(hex32(r), hex32(s)).map_err(|_| Error::Rejected)?;
            let low = published.normalize_s();
            high += usize::from(low != published);
            for signature in [published, low] {
                EcdsaP256::verify(&public, msg, signature.to_der().as_bytes())?;
            }
        }
        // "sample" has a high `s`, so both halves are exercised.
        assert_eq!(high, 1);
        Ok(())
    }
}
