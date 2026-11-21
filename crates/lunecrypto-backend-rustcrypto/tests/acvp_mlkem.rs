//! ACVP-Server ML-KEM vectors against this backend, through the SPI (D49).
//!
//! The totals are the files' own counts, taken with an independent script (Python `json`).
//! `ML-KEM-keyGen-FIPS203` has 75 cases (25 per parameter set) and `ML-KEM-encapDecap-FIPS203`
//! has 165 (55 per parameter set: 25 encapsulation, 10 decapsulation, 10 decapsulation-key
//! checks, 10 encapsulation-key checks). The ML-KEM-512 groups are counted, not run:
//! lunecrypto does not offer that parameter set. Cases that need an expanded key or fixed
//! encapsulation randomness run in the adapter's `#[cfg(test)]` module (`src/kem/mlkem.rs`).

use lunecrypto_backend_rustcrypto::{MlKem768, MlKem1024};
use lunecrypto_core::kem::{MlKem768DecapsulationKey, MlKem1024DecapsulationKey};
use lunecrypto_testkit::acvp::{
    self, MlKemAcvpScope, MlKemEncapDecapAcvpTotals, MlKemKeygenAcvpTotals,
};
use lunecrypto_testkit::vectors;

const KEYGEN: &str = "acvp/ML-KEM-keyGen-FIPS203/internalProjection.json";
const ENCAP_DECAP: &str = "acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json";

#[test]
fn mlkem768_keygen() -> Result<(), String> {
    let totals = acvp::run_mlkem_keygen_acvp::<MlKem768>(
        &vectors::read(KEYGEN)?,
        "ML-KEM-768",
        MlKem768DecapsulationKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlKemKeygenAcvpTotals {
            scope: MlKemAcvpScope {
                in_set: 25,
                out_of_scope: 25,
                other_set: 25
            },
            ek_matched: 25,
        }
    );
    Ok(())
}

#[test]
fn mlkem1024_keygen() -> Result<(), String> {
    let totals = acvp::run_mlkem_keygen_acvp::<MlKem1024>(
        &vectors::read(KEYGEN)?,
        "ML-KEM-1024",
        MlKem1024DecapsulationKey::try_from_slice,
    )?;
    assert_eq!(
        totals,
        MlKemKeygenAcvpTotals {
            scope: MlKemAcvpScope {
                in_set: 25,
                out_of_scope: 25,
                other_set: 25
            },
            ek_matched: 25,
        }
    );
    Ok(())
}

#[test]
fn mlkem768_encap_decap() -> Result<(), String> {
    let totals =
        acvp::run_mlkem_encap_decap_acvp::<MlKem768>(&vectors::read(ENCAP_DECAP)?, "ML-KEM-768")?;
    // 5 encapsulation-key checks pass and 5 fail; the other 45 cases are the adapter's.
    assert_eq!(
        totals,
        MlKemEncapDecapAcvpTotals {
            scope: MlKemAcvpScope {
                in_set: 55,
                out_of_scope: 55,
                other_set: 55
            },
            ek_check_accepted: 5,
            ek_check_refused: 5,
            left_to_the_adapter: 45,
        }
    );
    Ok(())
}

#[test]
fn mlkem1024_encap_decap() -> Result<(), String> {
    let totals =
        acvp::run_mlkem_encap_decap_acvp::<MlKem1024>(&vectors::read(ENCAP_DECAP)?, "ML-KEM-1024")?;
    assert_eq!(
        totals,
        MlKemEncapDecapAcvpTotals {
            scope: MlKemAcvpScope {
                in_set: 55,
                out_of_scope: 55,
                other_set: 55
            },
            ek_check_accepted: 5,
            ek_check_refused: 5,
            left_to_the_adapter: 45,
        }
    );
    Ok(())
}
