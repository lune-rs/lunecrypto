//! Wycheproof ML-DSA vectors against this backend, through the SPI (D32, D49).
//!
//! The totals are the files' own counts, taken from the vendored JSON with an independent
//! script (Python `json`), not from this code. Signing cases that need the vendor's own entry
//! points (the file's `rnd`, a precomputed `mu`, an expanded private key) run in the adapter's
//! `#[cfg(test)]` module (`src/sign/mldsa.rs`), which asserts its own counts.

use lunecrypto_backend_rustcrypto::{MlDsa44, MlDsa65, MlDsa87};
use lunecrypto_core::sign::{MlDsa44SigningKey, MlDsa65SigningKey, MlDsa87SigningKey};
use lunecrypto_testkit::vectors;
use lunecrypto_testkit::wycheproof::{
    self, MlDsaSignNoseedTotals, MlDsaSignSeedTotals, MlDsaVerifyTotals,
};

#[test]
fn mldsa44_verify() -> Result<(), String> {
    let json = vectors::read("wycheproof/mldsa_44_verify_test.json")?;
    let totals = wycheproof::run_mldsa_verify::<MlDsa44>(&json, "ML-DSA-44")?;
    // 180 tests: 77 valid; 103 invalid, of which 4 have a verifying key of the wrong length.
    assert_eq!(
        totals,
        MlDsaVerifyTotals {
            cases: 180,
            valid_matched: 77,
            invalid_refused: 99,
            invalid_refused_at_key: 4,
        }
    );
    Ok(())
}

#[test]
fn mldsa44_sign_seed() -> Result<(), String> {
    let json = vectors::read("wycheproof/mldsa_44_sign_seed_test.json")?;
    let totals = wycheproof::run_mldsa_sign_seed::<MlDsa44>(
        &json,
        "ML-DSA-44",
        MlDsa44SigningKey::try_from_slice,
    )?;
    // 86 tests in 28 groups: 3 groups with a seed of the wrong length (1 case each), and in
    // the other 25: 74 valid cases with a message, 8 with a `mu` only, 1 over-long context.
    assert_eq!(
        totals,
        MlDsaSignSeedTotals {
            cases: 86,
            groups_refused_at_key: 3,
            cases_refused_at_key: 3,
            verifying_keys_matched: 25,
            verified: 74,
            mu_only: 8,
            invalid_context: 1,
        }
    );
    Ok(())
}

#[test]
fn mldsa44_sign_noseed_is_out_of_scope() -> Result<(), String> {
    // lunecrypto takes seeds only: all 23 expanded private keys are refused. 73 tests: 68
    // valid (61 verify through the SPI), 5 invalid.
    let json = vectors::read("wycheproof/mldsa_44_sign_noseed_test.json")?;
    let totals = wycheproof::run_mldsa_sign_noseed::<MlDsa44>(
        &json,
        "ML-DSA-44",
        MlDsa44SigningKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlDsaSignNoseedTotals {
            cases: 73,
            groups_refused: 23,
            verified: 61,
            valid_left_to_the_adapter: 7,
            invalid_counted: 5,
        }
    );
    Ok(())
}

#[test]
fn mldsa65_verify() -> Result<(), String> {
    let json = vectors::read("wycheproof/mldsa_65_verify_test.json")?;
    let totals = wycheproof::run_mldsa_verify::<MlDsa65>(&json, "ML-DSA-65")?;
    // 210 tests: 79 valid; 131 invalid, of which 4 have a verifying key of the wrong length.
    assert_eq!(
        totals,
        MlDsaVerifyTotals {
            cases: 210,
            valid_matched: 79,
            invalid_refused: 127,
            invalid_refused_at_key: 4,
        }
    );
    Ok(())
}

#[test]
fn mldsa87_verify() -> Result<(), String> {
    let json = vectors::read("wycheproof/mldsa_87_verify_test.json")?;
    let totals = wycheproof::run_mldsa_verify::<MlDsa87>(&json, "ML-DSA-87")?;
    // 241 tests: 71 valid; 170 invalid, of which 4 have a verifying key of the wrong length.
    assert_eq!(
        totals,
        MlDsaVerifyTotals {
            cases: 241,
            valid_matched: 71,
            invalid_refused: 166,
            invalid_refused_at_key: 4,
        }
    );
    Ok(())
}

#[test]
fn mldsa65_sign_seed() -> Result<(), String> {
    let json = vectors::read("wycheproof/mldsa_65_sign_seed_test.json")?;
    let totals = wycheproof::run_mldsa_sign_seed::<MlDsa65>(
        &json,
        "ML-DSA-65",
        MlDsa65SigningKey::try_from_slice,
    )?;
    // 105 tests in 42 groups: 3 groups with a seed of the wrong length (1 case each), and in
    // the other 39: 84 valid cases with a message, 17 with a `mu` only, 1 over-long context.
    assert_eq!(
        totals,
        MlDsaSignSeedTotals {
            cases: 105,
            groups_refused_at_key: 3,
            cases_refused_at_key: 3,
            verifying_keys_matched: 39,
            verified: 84,
            mu_only: 17,
            invalid_context: 1,
        }
    );
    Ok(())
}

#[test]
fn mldsa87_sign_seed() -> Result<(), String> {
    let json = vectors::read("wycheproof/mldsa_87_sign_seed_test.json")?;
    let totals = wycheproof::run_mldsa_sign_seed::<MlDsa87>(
        &json,
        "ML-DSA-87",
        MlDsa87SigningKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlDsaSignSeedTotals {
            cases: 96,
            groups_refused_at_key: 3,
            cases_refused_at_key: 3,
            verifying_keys_matched: 39,
            verified: 75,
            mu_only: 17,
            invalid_context: 1,
        }
    );
    Ok(())
}

#[test]
fn mldsa65_sign_noseed_is_out_of_scope() -> Result<(), String> {
    // lunecrypto takes seeds only: all 23 expanded private keys are refused. 78 tests: 73
    // valid (63 verify through the SPI), 5 invalid.
    let json = vectors::read("wycheproof/mldsa_65_sign_noseed_test.json")?;
    let totals = wycheproof::run_mldsa_sign_noseed::<MlDsa65>(
        &json,
        "ML-DSA-65",
        MlDsa65SigningKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlDsaSignNoseedTotals {
            cases: 78,
            groups_refused: 23,
            verified: 63,
            valid_left_to_the_adapter: 10,
            invalid_counted: 5,
        }
    );
    Ok(())
}

#[test]
fn mldsa87_sign_noseed_is_out_of_scope() -> Result<(), String> {
    let json = vectors::read("wycheproof/mldsa_87_sign_noseed_test.json")?;
    let totals = wycheproof::run_mldsa_sign_noseed::<MlDsa87>(
        &json,
        "ML-DSA-87",
        MlDsa87SigningKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlDsaSignNoseedTotals {
            cases: 69,
            groups_refused: 23,
            verified: 54,
            valid_left_to_the_adapter: 10,
            invalid_counted: 5,
        }
    );
    Ok(())
}
