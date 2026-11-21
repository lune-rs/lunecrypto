//! X-Wing (X25519 + ML-KEM-768 hybrid KEM, individual Internet-Draft) over the `x-wing`
//! crate. The only module that names it.
//!
//! The decapsulation key is the 32-byte seed (D40): the vendor key is rebuilt from it for
//! every call and dropped (the vendor zeroizes it on drop). The encapsulation key is checked
//! when it is used (the ML-KEM modulus check), before any randomness is drawn. Encapsulation
//! draws through the Rng bridge, one fresh generator per call. Decapsulation keeps the
//! draft's behaviour (D46): it does not refuse a non-contributory X25519 part, because the
//! draft's combiner and test vectors assume it does not.

use alloc::vec::Vec;

use lunecrypto_core::kem::{Kem, XWingDecapsulationKey, XWingEncapsulationKey};
use lunecrypto_core::{Error, Rng, Secret};
use x_wing::{
    Decapsulate as _, Decapsulator as _, Encapsulate as _, EncapsulationKey as VendorEk,
    KeyExport as _,
};
use zeroize::Zeroize as _;

use crate::rng::bridge::seeded;

/// X-Wing (draft-connolly-cfrg-xwing-kem): 32-byte seed, 1216-byte encapsulation key,
/// 1120-byte ciphertext, 32-byte shared secret.
///
/// Implements the core [`Kem`] SPI. `encapsulate` checks the encapsulation key first
/// ([`Error::Rejected`] if it is invalid), then draws from the `Rng`; a modified ciphertext
/// decapsulates to an unrelated secret, not an error (implicit rejection).
///
/// # Security
///
/// Takes key material and returns a secret. The specification is an individual draft
/// (not yet an RFC), and the `x-wing` crate has not been independently audited (see
/// `docs/guide/security.md`).
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::XWing;
/// use lunecrypto_core::Error;
/// use lunecrypto_core::kem::{Kem, XWingDecapsulationKey};
///
/// # fn main() -> Result<(), Error> {
/// let key = XWingDecapsulationKey::generate(&mut OsRng)?;
/// let (ciphertext, secret) = XWing::encapsulate(&XWing::encapsulation_key(&key), &mut OsRng)?;
/// assert_eq!(ciphertext.len(), 1120);
/// assert_eq!(XWing::decapsulate(&key, &ciphertext)?, secret);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct XWing;

/// Rebuilds the vendor decapsulation key from the seed, wiping the stack copy.
fn vendor_key(key: &XWingDecapsulationKey) -> x_wing::DecapsulationKey {
    let mut seed = *key.expose_secret();
    let vendor = x_wing::DecapsulationKey::from(seed);
    seed.zeroize();
    vendor
}

impl Kem for XWing {
    type DecapsulationKey = XWingDecapsulationKey;
    type EncapsulationKey = XWingEncapsulationKey;

    fn encapsulation_key(key: &Self::DecapsulationKey) -> Self::EncapsulationKey {
        XWingEncapsulationKey::from_bytes(vendor_key(key).encapsulation_key().to_bytes().0)
    }

    fn encapsulate(
        key: &Self::EncapsulationKey,
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Secret<32>), Error> {
        // The key check comes first: an invalid key is `Rejected` and draws nothing.
        let vendor = VendorEk::try_from(key.as_bytes().as_slice()).map_err(|_| Error::Rejected)?;
        let mut generator = seeded(rng)?;
        let (ciphertext, mut shared) = vendor.encapsulate_with_rng(&mut generator);
        let mut secret = Secret::from_bytes([0u8; 32]);
        secret.expose_secret_mut().clone_from(&shared.0);
        shared.0.zeroize();
        Ok((ciphertext.to_vec(), secret))
    }

    fn decapsulate(key: &Self::DecapsulationKey, ct: &[u8]) -> Result<Secret<32>, Error> {
        let mut shared = vendor_key(key)
            .decapsulate_slice(ct)
            .map_err(|_| Error::Rejected)?;
        let mut secret = Secret::from_bytes([0u8; 32]);
        secret.expose_secret_mut().clone_from(&shared.0);
        shared.0.zeroize();
        Ok(secret)
    }
}

/// Vendor-level checks for the draft's vectors: encapsulation with fixed randomness needs the
/// vendor's doc-hidden deterministic entry point, used here and nowhere else. The SPI runs
/// the other half of each vector in `tests/xwing_draft.rs`.
#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;

    use lunecrypto_core::kem::KemKey;
    use lunecrypto_testkit::{vectors, xwing};

    use super::*;

    type TestResult = Result<(), String>;

    #[test]
    fn core_lengths_equal_the_vendor_sizes() {
        assert_eq!(
            <XWingDecapsulationKey as KemKey>::SEED_LEN,
            x_wing::DECAPSULATION_KEY_SIZE
        );
        assert_eq!(
            <XWingDecapsulationKey as KemKey>::ENCAPSULATION_KEY_LEN,
            x_wing::ENCAPSULATION_KEY_SIZE
        );
        assert_eq!(
            <XWingDecapsulationKey as KemKey>::CIPHERTEXT_LEN,
            x_wing::CIPHERTEXT_SIZE
        );
        assert_eq!(size_of::<x_wing::SharedKey>(), 32);
    }

    #[test]
    fn draft_vectors_encapsulate_deterministic() -> TestResult {
        let vectors = xwing::xwing_vectors(&vectors::read("xwing/test-vectors.json")?)?;
        assert_eq!(vectors.len(), 3);
        for (index, vector) in vectors.iter().enumerate() {
            let ek = VendorEk::try_from(vector.pk.as_slice())
                .map_err(|_| format!("vector {index}: pk refused"))?;
            let eseed =
                vector.eseed.as_slice().try_into().map_err(|_| {
                    format!("vector {index}: eseed of {} bytes", vector.eseed.len())
                })?;
            let (ct, ss) = ek.encapsulate_deterministic(&eseed);
            if ct.as_slice() != vector.ct || ss.as_slice() != vector.ss {
                return Err(format!("vector {index}: ct or ss differs"));
            }
        }
        Ok(())
    }

    #[test]
    fn encapsulate_checks_the_key_before_drawing_and_maps_rng_failures() -> TestResult {
        crate::kem::order::encapsulate_order::<XWing>(&XWingDecapsulationKey::from_bytes([3u8; 32]))
    }
}
