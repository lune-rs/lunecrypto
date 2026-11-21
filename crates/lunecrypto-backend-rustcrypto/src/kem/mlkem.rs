//! ML-KEM-768 and ML-KEM-1024 (FIPS 203) over the `ml-kem` crate. The only module that
//! names it.
//!
//! The decapsulation key is the 64-byte seed `d ‖ z` (D40): the vendor key is rebuilt from
//! it for every call and dropped (the vendor zeroizes it on drop). The encapsulation key is
//! checked fully (FIPS 203 §7.2 modulus check) when it is used, before any randomness is
//! drawn. Encapsulation draws through the Rng bridge, one fresh generator per call.
//! Decapsulation never fails on a well-sized ciphertext: a modified one yields an
//! unrelated secret (implicit rejection).

use alloc::vec::Vec;

use lunecrypto_core::kem::{
    Kem, MlKem768DecapsulationKey, MlKem768EncapsulationKey, MlKem1024DecapsulationKey,
    MlKem1024EncapsulationKey,
};
use lunecrypto_core::{Error, Rng, Secret};
use ml_kem::{Decapsulate as _, Encapsulate as _, KeyExport as _, ml_kem_768, ml_kem_1024};
use zeroize::Zeroize as _;

use crate::rng::bridge::seeded;

/// ML-KEM-768 (FIPS 203): 64-byte seed, 1184-byte encapsulation key, 1088-byte ciphertext,
/// 32-byte shared secret.
///
/// Implements the core [`Kem`] SPI. `encapsulate` checks the encapsulation key first
/// ([`Error::Rejected`] if it is invalid), then draws from the `Rng`; a modified ciphertext
/// decapsulates to an unrelated secret, not an error (implicit rejection).
///
/// # Security
///
/// Takes key material and returns a secret. The `ml-kem` crate has not been independently
/// audited (see `docs/guide/security.md`).
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::MlKem768;
/// use lunecrypto_core::Error;
/// use lunecrypto_core::kem::{Kem, MlKem768DecapsulationKey};
///
/// # fn main() -> Result<(), Error> {
/// let key = MlKem768DecapsulationKey::generate(&mut OsRng)?;
/// let (ciphertext, secret) = MlKem768::encapsulate(&MlKem768::encapsulation_key(&key), &mut OsRng)?;
/// assert_eq!(ciphertext.len(), 1088);
/// assert_eq!(MlKem768::decapsulate(&key, &ciphertext)?, secret);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct MlKem768;

/// ML-KEM-1024 (FIPS 203): 64-byte seed, 1568-byte encapsulation key, 1568-byte
/// ciphertext, 32-byte shared secret.
///
/// Implements the core [`Kem`] SPI; same behaviour as [`MlKem768`].
///
/// # Security
///
/// Takes key material and returns a secret. The `ml-kem` crate has not been independently
/// audited (see `docs/guide/security.md`).
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::MlKem1024;
/// use lunecrypto_core::Error;
/// use lunecrypto_core::kem::{Kem, MlKem1024DecapsulationKey};
///
/// # fn main() -> Result<(), Error> {
/// let key = MlKem1024DecapsulationKey::generate(&mut OsRng)?;
/// let (ciphertext, secret) = MlKem1024::encapsulate(&MlKem1024::encapsulation_key(&key), &mut OsRng)?;
/// assert_eq!(ciphertext.len(), 1568);
/// assert_eq!(MlKem1024::decapsulate(&key, &ciphertext)?, secret);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct MlKem1024;

impl Kem for MlKem768 {
    type DecapsulationKey = MlKem768DecapsulationKey; // gitleaks:allow (a type name, not a key)
    type EncapsulationKey = MlKem768EncapsulationKey; // gitleaks:allow (a type name, not a key)

    fn encapsulation_key(key: &Self::DecapsulationKey) -> Self::EncapsulationKey {
        let vendor = vendor_key::<ml_kem_768::DecapsulationKey>(key.expose_secret());
        MlKem768EncapsulationKey::from_bytes(vendor.encapsulation_key().to_bytes().0)
    }

    fn encapsulate(
        key: &Self::EncapsulationKey,
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Secret<32>), Error> {
        // The key check comes first: an invalid key is `Rejected` and draws nothing.
        let vendor = ml_kem_768::EncapsulationKey::new(&(*key.as_bytes()).into())
            .map_err(|_| Error::Rejected)?;
        let mut generator = seeded(rng)?;
        let (ciphertext, mut shared) = vendor.encapsulate_with_rng(&mut generator);
        let mut secret = Secret::from_bytes([0u8; 32]);
        secret.expose_secret_mut().clone_from(&shared.0);
        shared.0.zeroize();
        Ok((ciphertext.to_vec(), secret))
    }

    fn decapsulate(key: &Self::DecapsulationKey, ct: &[u8]) -> Result<Secret<32>, Error> {
        let vendor = vendor_key::<ml_kem_768::DecapsulationKey>(key.expose_secret());
        let mut shared = vendor.decapsulate_slice(ct).map_err(|_| Error::Rejected)?;
        let mut secret = Secret::from_bytes([0u8; 32]);
        secret.expose_secret_mut().clone_from(&shared.0);
        shared.0.zeroize();
        Ok(secret)
    }
}

impl Kem for MlKem1024 {
    type DecapsulationKey = MlKem1024DecapsulationKey; // gitleaks:allow (a type name, not a key)
    type EncapsulationKey = MlKem1024EncapsulationKey; // gitleaks:allow (a type name, not a key)

    fn encapsulation_key(key: &Self::DecapsulationKey) -> Self::EncapsulationKey {
        let vendor = vendor_key::<ml_kem_1024::DecapsulationKey>(key.expose_secret());
        MlKem1024EncapsulationKey::from_bytes(vendor.encapsulation_key().to_bytes().0)
    }

    fn encapsulate(
        key: &Self::EncapsulationKey,
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Secret<32>), Error> {
        // The key check comes first: an invalid key is `Rejected` and draws nothing.
        let vendor = ml_kem_1024::EncapsulationKey::new(&(*key.as_bytes()).into())
            .map_err(|_| Error::Rejected)?;
        let mut generator = seeded(rng)?;
        let (ciphertext, mut shared) = vendor.encapsulate_with_rng(&mut generator);
        let mut secret = Secret::from_bytes([0u8; 32]);
        secret.expose_secret_mut().clone_from(&shared.0);
        shared.0.zeroize();
        Ok((ciphertext.to_vec(), secret))
    }

    fn decapsulate(key: &Self::DecapsulationKey, ct: &[u8]) -> Result<Secret<32>, Error> {
        let vendor = vendor_key::<ml_kem_1024::DecapsulationKey>(key.expose_secret());
        let mut shared = vendor.decapsulate_slice(ct).map_err(|_| Error::Rejected)?;
        let mut secret = Secret::from_bytes([0u8; 32]);
        secret.expose_secret_mut().clone_from(&shared.0);
        shared.0.zeroize();
        Ok(secret)
    }
}

/// Rebuilds a vendor decapsulation key from the 64-byte seed, wiping the stack copy. The
/// vendor takes its seed by value (no by-reference constructor exists), so the moved value
/// is the vendor's to drop; this function owns and wipes only `copy`.
fn vendor_key<K: From<ml_kem::Seed>>(seed: &[u8; 64]) -> K {
    let mut copy = *seed;
    let key = K::from(copy.into());
    copy.zeroize();
    key
}

/// Vendor-level checks for the vector cases the SPI cannot express: the expanded
/// (FIPS 203) decapsulation key and caller-chosen encapsulation randomness. The deprecated
/// and doc-hidden vendor entry points are used here and nowhere else. Each parameter set runs
/// every case of every file it appears in and asserts the file's own counts (taken with an
/// independent Python script).
#[cfg(test)]
#[allow(
    deprecated,
    reason = "the expanded decapsulation key exists only in vendor test vectors"
)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use core::mem::size_of;

    use lunecrypto_core::kem::KemKey;
    use lunecrypto_testkit::{acvp, vectors, wycheproof};
    use ml_kem::array::{Array, ArraySize};
    use ml_kem::{B32, ExpandedKeyEncoding as _, Seed};

    use super::*;

    type TestResult = Result<(), String>;

    fn array<N: ArraySize>(bytes: &[u8], what: &str) -> Result<Array<u8, N>, String> {
        Array::try_from(bytes).map_err(|_| format!("{what}: {} bytes", bytes.len()))
    }

    macro_rules! vendor_vectors {
        ($module:ident, $vendor:ident, $set:literal, $file:literal, $dk:ident, $adapter:ident) => {
            mod $module {
                use super::*;

                type Dk = $vendor::DecapsulationKey;
                type Ek = $vendor::EncapsulationKey;
                type Expanded = $vendor::ExpandedDecapsulationKey;

                #[test]
                fn core_lengths_equal_the_vendor_sizes() {
                    assert_eq!(<$dk as KemKey>::SEED_LEN, size_of::<Seed>());
                    assert_eq!(
                        <$dk as KemKey>::ENCAPSULATION_KEY_LEN,
                        size_of::<ml_kem::Key<Ek>>()
                    );
                    assert_eq!(
                        <$dk as KemKey>::CIPHERTEXT_LEN,
                        size_of::<$vendor::Ciphertext>()
                    );
                    assert_eq!(size_of::<ml_kem::SharedKey>(), 32);
                }

                #[test]
                fn wycheproof_keygen_seed_expanded_keys() -> TestResult {
                    let json =
                        vectors::read(concat!("wycheproof/", $file, "_keygen_seed_test.json"))?;
                    let cases = wycheproof::mlkem_keygen_vectors(&json, $set)?;
                    assert_eq!(cases.len(), 100);
                    for (index, case) in cases.iter().enumerate() {
                        let dk = Dk::from_seed(array(&case.seed, "seed")?);
                        if dk.encapsulation_key().to_bytes().as_slice() != case.ek {
                            return Err(format!("case {index}: ek differs"));
                        }
                        if dk.to_expanded_bytes().as_slice() != case.dk {
                            return Err(format!("case {index}: the expanded dk differs"));
                        }
                    }
                    Ok(())
                }

                #[test]
                fn wycheproof_encaps_valid_cases() -> TestResult {
                    let json = vectors::read(concat!("wycheproof/", $file, "_encaps_test.json"))?;
                    let cases = wycheproof::mlkem_encaps_vectors(&json, $set)?;
                    assert_eq!(cases.valid.len(), 133);
                    for (index, case) in cases.valid.iter().enumerate() {
                        let ek = Ek::new(&array(&case.ek, "ek")?)
                            .map_err(|_| format!("case {index}: a valid ek was refused"))?;
                        let m: B32 = array(&case.m, "m")?;
                        let (c, k) = ek.encapsulate_deterministic(&m);
                        if c.as_slice() != case.c || k.as_slice() != case.k {
                            return Err(format!("case {index}: c or K differs"));
                        }
                    }
                    Ok(())
                }

                #[test]
                fn wycheproof_semi_expanded_decaps() -> TestResult {
                    let json = vectors::read(concat!(
                        "wycheproof/",
                        $file,
                        "_semi_expanded_decaps_test.json"
                    ))?;
                    let cases = wycheproof::mlkem_semi_expanded_vectors(&json, $set)?;
                    let (mut valid, mut bad_dk_length, mut bad_ct_length, mut bad_dk) =
                        (0, 0, 0, 0);
                    for (index, case) in cases.iter().enumerate() {
                        let has = |flag: &str| case.flags.iter().any(|f| f == flag);
                        let expanded = Expanded::try_from(case.dk.as_slice());
                        if has("IncorrectDecapsulationKeyLength") {
                            if expanded.is_ok() {
                                return Err(format!("case {index}: a dk of the wrong length fits"));
                            }
                            bad_dk_length += 1;
                            continue;
                        }
                        let expanded = expanded
                            .map_err(|_| format!("case {index}: dk of {} bytes", case.dk.len()))?;
                        let dk = Dk::from_expanded_bytes(&expanded);
                        if has("InvalidDecapsulationKey") {
                            if dk.is_ok() {
                                return Err(format!("case {index}: a corrupted dk was accepted"));
                            }
                            bad_dk += 1;
                            continue;
                        }
                        let dk = dk.map_err(|_| format!("case {index}: dk refused"))?;
                        if has("IncorrectCiphertextLength") {
                            if dk.decapsulate_slice(&case.c).is_ok() {
                                return Err(format!(
                                    "case {index}: a ciphertext of the wrong length"
                                ));
                            }
                            bad_ct_length += 1;
                        } else {
                            let k = dk
                                .decapsulate_slice(&case.c)
                                .map_err(|_| format!("case {index}: ciphertext refused"))?;
                            if Some(k.as_slice()) != case.k.as_deref() {
                                return Err(format!("case {index}: K differs"));
                            }
                            valid += 1;
                        }
                    }
                    assert_eq!((valid, bad_dk_length, bad_ct_length, bad_dk), (3, 2, 2, 2));
                    Ok(())
                }

                #[test]
                fn acvp_keygen_expanded_keys() -> TestResult {
                    let json = vectors::read("acvp/ML-KEM-keyGen-FIPS203/internalProjection.json")?;
                    let (cases, scope) = acvp::mlkem_keygen_cases(&json, $set)?;
                    assert_eq!(scope.in_set, 25);
                    assert_eq!(cases.len(), 25);
                    for (index, case) in cases.iter().enumerate() {
                        let dk = Dk::from_seed(array(&case.seed, "seed")?);
                        if dk.encapsulation_key().to_bytes().as_slice() != case.ek
                            || dk.to_expanded_bytes().as_slice() != case.dk
                        {
                            return Err(format!("case {index}: ek or the expanded dk differs"));
                        }
                    }
                    Ok(())
                }

                #[test]
                fn acvp_encapsulation_decapsulation_and_key_checks() -> TestResult {
                    let json =
                        vectors::read("acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json")?;
                    let cases = acvp::mlkem_encap_decap_cases(&json, $set)?;
                    assert_eq!(cases.scope.in_set, 55);
                    assert_eq!(cases.encaps.len(), 25);
                    for (index, case) in cases.encaps.iter().enumerate() {
                        let ek = Ek::new(&array(&case.ek, "ek")?)
                            .map_err(|_| format!("encaps {index}: ek refused"))?;
                        let m: B32 = array(&case.m, "m")?;
                        let (c, k) = ek.encapsulate_deterministic(&m);
                        if c.as_slice() != case.c || k.as_slice() != case.k {
                            return Err(format!("encaps {index}: c or k differs"));
                        }
                    }
                    assert_eq!(cases.decaps.len(), 10);
                    for (index, case) in cases.decaps.iter().enumerate() {
                        let dk = Dk::from_expanded_bytes(&array(&case.dk, "dk")?)
                            .map_err(|_| format!("decaps {index}: dk refused"))?;
                        let k = dk
                            .decapsulate_slice(&case.c)
                            .map_err(|_| format!("decaps {index}: ciphertext refused"))?;
                        if k.as_slice() != case.k {
                            return Err(format!("decaps {index}: k differs"));
                        }
                    }
                    assert_eq!(cases.dk_checks.len(), 10);
                    let mut passed = 0;
                    for (index, case) in cases.dk_checks.iter().enumerate() {
                        let accepted = Expanded::try_from(case.dk.as_slice())
                            .is_ok_and(|dk| Dk::from_expanded_bytes(&dk).is_ok());
                        if accepted != case.test_passed {
                            return Err(format!(
                                "dk check {index}: testPassed {}, vendor accepted {accepted}",
                                case.test_passed
                            ));
                        }
                        passed += usize::from(accepted);
                    }
                    assert_eq!(passed, 5);
                    Ok(())
                }
            }
        };
    }

    vendor_vectors!(
        mlkem768,
        ml_kem_768,
        "ML-KEM-768",
        "mlkem_768",
        MlKem768DecapsulationKey,
        MlKem768
    );
    vendor_vectors!(
        mlkem1024,
        ml_kem_1024,
        "ML-KEM-1024",
        "mlkem_1024",
        MlKem1024DecapsulationKey,
        MlKem1024
    );

    #[test]
    fn encapsulate_checks_the_key_before_drawing_and_maps_rng_failures() -> TestResult {
        crate::kem::order::encapsulate_order::<MlKem768>(&MlKem768DecapsulationKey::from_bytes(
            [3u8; 64],
        ))?;
        crate::kem::order::encapsulate_order::<MlKem1024>(&MlKem1024DecapsulationKey::from_bytes(
            [3u8; 64],
        ))
    }
}
