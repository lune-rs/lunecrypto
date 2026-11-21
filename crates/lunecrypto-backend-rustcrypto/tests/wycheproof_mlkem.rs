//! Wycheproof ML-KEM vectors against this backend, through the SPI (D32, D49).
//!
//! The totals are the files' own counts, taken from the vendored JSON with an independent
//! script (Python `json`), not from this code. Cases that need the vendor's own entry points
//! (expanded keys, fixed encapsulation randomness) run in the adapter's `#[cfg(test)]`
//! module (`src/kem/mlkem.rs`), which asserts its own counts.

use lunecrypto_backend_rustcrypto::{MlKem768, MlKem1024};
use lunecrypto_core::kem::{MlKem768DecapsulationKey, MlKem1024DecapsulationKey};
use lunecrypto_testkit::vectors;
use lunecrypto_testkit::wycheproof::{
    self, MlKemEncapsTotals, MlKemKeygenTotals, MlKemSemiExpandedTotals, MlKemTotals,
};

#[test]
fn mlkem768_test() -> Result<(), String> {
    let json = vectors::read("wycheproof/mlkem_768_test.json")?;
    let totals = wycheproof::run_mlkem::<MlKem768>(
        &json,
        "ML-KEM-768",
        MlKem768DecapsulationKey::try_from_slice,
    )?;
    // 201 tests: 161 valid (152 + 8 MalleableCiphertext + 1 Strcmp), 20 with a seed of the
    // wrong length and 20 with a ciphertext of the wrong length.
    assert_eq!(
        totals,
        MlKemTotals {
            cases: 201,
            valid_matched: 161,
            invalid_refused_at_key: 20,
            invalid_refused_at_ciphertext: 20,
        }
    );
    Ok(())
}

#[test]
fn mlkem1024_test() -> Result<(), String> {
    let json = vectors::read("wycheproof/mlkem_1024_test.json")?;
    let totals = wycheproof::run_mlkem::<MlKem1024>(
        &json,
        "ML-KEM-1024",
        MlKem1024DecapsulationKey::try_from_slice,
    )?;
    // 202 tests: 162 valid, 20 with a seed of the wrong length, 20 with a ciphertext of the
    // wrong length.
    assert_eq!(
        totals,
        MlKemTotals {
            cases: 202,
            valid_matched: 162,
            invalid_refused_at_key: 20,
            invalid_refused_at_ciphertext: 20,
        }
    );
    Ok(())
}

#[test]
fn mlkem768_keygen_seed() -> Result<(), String> {
    let json = vectors::read("wycheproof/mlkem_768_keygen_seed_test.json")?;
    let totals = wycheproof::run_mlkem_keygen::<MlKem768>(
        &json,
        "ML-KEM-768",
        MlKem768DecapsulationKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlKemKeygenTotals {
            cases: 100,
            ek_matched: 100
        }
    );
    Ok(())
}

#[test]
fn mlkem1024_keygen_seed() -> Result<(), String> {
    let json = vectors::read("wycheproof/mlkem_1024_keygen_seed_test.json")?;
    let totals = wycheproof::run_mlkem_keygen::<MlKem1024>(
        &json,
        "ML-KEM-1024",
        MlKem1024DecapsulationKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlKemKeygenTotals {
            cases: 100,
            ek_matched: 100
        }
    );
    Ok(())
}

#[test]
fn mlkem768_encaps() -> Result<(), String> {
    let json = vectors::read("wycheproof/mlkem_768_encaps_test.json")?;
    let totals = wycheproof::run_mlkem_encaps::<MlKem768>(&json, "ML-KEM-768")?;
    // 265 tests: 133 valid, 20 keys of the wrong length, 112 keys of the right length that
    // are not reduced (100 "not reduced" + 12 ModulusOverflow).
    assert_eq!(
        totals,
        MlKemEncapsTotals {
            cases: 265,
            invalid_refused_at_parse: 20,
            invalid_refused_at_check: 112,
            valid_accepted: 133,
        }
    );
    Ok(())
}

#[test]
fn mlkem1024_encaps() -> Result<(), String> {
    let json = vectors::read("wycheproof/mlkem_1024_encaps_test.json")?;
    let totals = wycheproof::run_mlkem_encaps::<MlKem1024>(&json, "ML-KEM-1024")?;
    // 269 tests: 133 valid, 20 keys of the wrong length, 116 not reduced (100 + 16
    // ModulusOverflow).
    assert_eq!(
        totals,
        MlKemEncapsTotals {
            cases: 269,
            invalid_refused_at_parse: 20,
            invalid_refused_at_check: 116,
            valid_accepted: 133,
        }
    );
    Ok(())
}

#[test]
fn semi_expanded_decaps_is_out_of_scope() -> Result<(), String> {
    // lunecrypto takes seeds only: all 9 expanded keys of each file are refused (3 valid
    // and 6 invalid cases; the vendor runs them in the adapter).
    let json = vectors::read("wycheproof/mlkem_768_semi_expanded_decaps_test.json")?;
    let totals = wycheproof::run_mlkem_semi_expanded::<MlKem768>(
        &json,
        "ML-KEM-768",
        MlKem768DecapsulationKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlKemSemiExpandedTotals {
            cases: 9,
            refused: 9
        }
    );
    let json = vectors::read("wycheproof/mlkem_1024_semi_expanded_decaps_test.json")?;
    let totals = wycheproof::run_mlkem_semi_expanded::<MlKem1024>(
        &json,
        "ML-KEM-1024",
        MlKem1024DecapsulationKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlKemSemiExpandedTotals {
            cases: 9,
            refused: 9
        }
    );
    Ok(())
}
