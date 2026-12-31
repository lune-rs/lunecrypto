//! ACVP-Server ML-DSA vectors against this backend, through the SPI (D49).
//!
//! The totals are the files' own counts, taken with an independent script (Python `json`).
//! `ML-DSA-keyGen-FIPS204` has 75 cases (25 per parameter set), `ML-DSA-sigGen-FIPS204` 360
//! (120 per parameter set: 30 pure, 30 HashML-DSA, 30 internal, 30 external-mu) and
//! `ML-DSA-sigVer-FIPS204` 180 (60 per parameter set: 15 in each of those). The HashML-DSA
//! groups are counted, not run: lunecrypto does not offer it. Each parameter set has its own
//! run; in the ML-DSA-65 and -87 runs the ML-DSA-44 groups count as `out_of_scope`, and the
//! ML-DSA-44 run counts the other two sets as `other_set`. Cases that need an expanded key,
//! the file's `rnd` or the internal interfaces run in the adapter's `#[cfg(test)]` module
//! (`src/sign/mldsa.rs`).

use lunecrypto_backend_rustcrypto::{MlDsa44, MlDsa65, MlDsa87};
use lunecrypto_core::sign::{MlDsa44SigningKey, MlDsa65SigningKey, MlDsa87SigningKey};
use lunecrypto_testkit::acvp::{
    self, MlDsaAcvpScope, MlDsaKeygenAcvpTotals, MlDsaSigGenAcvpTotals,
};
use lunecrypto_testkit::vectors;

const KEYGEN: &str = "acvp/ML-DSA-keyGen-FIPS204/internalProjection.json";
const SIGGEN: &str = "acvp/ML-DSA-sigGen-FIPS204/internalProjection.json";
const SIGVER: &str = "acvp/ML-DSA-sigVer-FIPS204/internalProjection.json";

#[test]
fn mldsa44_keygen() -> Result<(), String> {
    let totals = acvp::run_mldsa_keygen_acvp::<MlDsa44>(
        &vectors::read(KEYGEN)?,
        "ML-DSA-44",
        MlDsa44SigningKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlDsaKeygenAcvpTotals {
            scope: MlDsaAcvpScope {
                in_set: 25,
                prehash_counted: 0,
                out_of_scope: 0,
                other_set: 50,
            },
            pk_matched: 25
        }
    );
    Ok(())
}

#[test]
fn mldsa44_siggen() -> Result<(), String> {
    let totals = acvp::run_mldsa_siggen_acvp::<MlDsa44>(&vectors::read(SIGGEN)?, "ML-DSA-44")?;
    assert_eq!(
        totals,
        MlDsaSigGenAcvpTotals {
            scope: MlDsaAcvpScope {
                in_set: 90,
                prehash_counted: 30,
                out_of_scope: 0,
                other_set: 240,
            },
            external_verified: 30,
            internal_left_to_the_adapter: 60,
        }
    );
    Ok(())
}

#[test]
fn mldsa44_sigver() -> Result<(), String> {
    let totals = acvp::run_mldsa_sigver_acvp::<MlDsa44>(&vectors::read(SIGVER)?, "ML-DSA-44")?;
    assert_eq!(totals.scope.in_set, 45);
    assert_eq!(totals.scope.prehash_counted, 15);
    assert_eq!(totals.scope.out_of_scope, 0);
    assert_eq!(totals.scope.other_set, 120);
    assert_eq!(totals.internal_left_to_the_adapter, 30);
    assert_eq!(totals.external_accepted, 3);
    assert_eq!(totals.external_refused, 12);
    Ok(())
}

#[test]
fn keygen() -> Result<(), String> {
    let scope = MlDsaAcvpScope {
        in_set: 25,
        prehash_counted: 0,
        out_of_scope: 25,
        other_set: 25,
    };
    let totals = acvp::run_mldsa_keygen_acvp::<MlDsa65>(
        &vectors::read(KEYGEN)?,
        "ML-DSA-65",
        MlDsa65SigningKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlDsaKeygenAcvpTotals {
            scope,
            pk_matched: 25
        }
    );
    let totals = acvp::run_mldsa_keygen_acvp::<MlDsa87>(
        &vectors::read(KEYGEN)?,
        "ML-DSA-87",
        MlDsa87SigningKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlDsaKeygenAcvpTotals {
            scope,
            pk_matched: 25
        }
    );
    Ok(())
}

#[test]
fn siggen() -> Result<(), String> {
    // Per set: 90 cases in scope (30 pure, 60 internal or external-mu) and 30 HashML-DSA.
    let scope = MlDsaAcvpScope {
        in_set: 90,
        prehash_counted: 30,
        out_of_scope: 120,
        other_set: 120,
    };
    let json = vectors::read(SIGGEN)?;
    for totals in [
        acvp::run_mldsa_siggen_acvp::<MlDsa65>(&json, "ML-DSA-65")?,
        acvp::run_mldsa_siggen_acvp::<MlDsa87>(&json, "ML-DSA-87")?,
    ] {
        assert_eq!(
            totals,
            MlDsaSigGenAcvpTotals {
                scope,
                external_verified: 30,
                internal_left_to_the_adapter: 60,
            }
        );
    }
    Ok(())
}

#[test]
fn sigver() -> Result<(), String> {
    // Per set: 45 cases in scope (15 pure, 30 internal or external-mu) and 15 HashML-DSA.
    let json = vectors::read(SIGVER)?;
    for (totals, label) in [
        (
            acvp::run_mldsa_sigver_acvp::<MlDsa65>(&json, "ML-DSA-65")?,
            "65",
        ),
        (
            acvp::run_mldsa_sigver_acvp::<MlDsa87>(&json, "ML-DSA-87")?,
            "87",
        ),
    ] {
        assert_eq!(totals.scope.in_set, 45, "{label}");
        assert_eq!(totals.scope.prehash_counted, 15, "{label}");
        assert_eq!(totals.scope.out_of_scope, 60, "{label}");
        assert_eq!(totals.scope.other_set, 60, "{label}");
        assert_eq!(totals.internal_left_to_the_adapter, 30, "{label}");
        // 15 pure cases: 3 verify, 12 are refused.
        assert_eq!(totals.external_accepted, 3, "{label}");
        assert_eq!(totals.external_refused, 12, "{label}");
    }
    Ok(())
}
