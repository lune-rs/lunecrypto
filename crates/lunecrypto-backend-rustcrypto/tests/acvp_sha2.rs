//! ACVP-Server SHA-2 vectors against this backend (D32).
//!
//! Totals are the files' own counts, taken with an independent script: AFT cases, one MCT
//! case (100 chained outputs, `mctVersion` alternate) and 4 LDT cases (8 to 64 GiB
//! messages, counted only: M1 has no streaming hash).

use lunecrypto_backend_rustcrypto::{Sha256, Sha512};
use lunecrypto_testkit::acvp::{self, ShaTotals};
use lunecrypto_testkit::vectors;

#[test]
fn sha2_256() -> Result<(), String> {
    let json = vectors::read("acvp/SHA2-256-1.0/internalProjection.json")?;
    let totals = acvp::run_sha2::<Sha256>(&json, "SHA2-256", 256)?;
    assert_eq!(
        totals,
        ShaTotals {
            aft: 512,
            mct_tests: 1,
            mct_outputs: 100,
            ldt_counted: 4,
        }
    );
    Ok(())
}

#[test]
fn sha2_512() -> Result<(), String> {
    let json = vectors::read("acvp/SHA2-512-1.0/internalProjection.json")?;
    let totals = acvp::run_sha2::<Sha512>(&json, "SHA2-512", 512)?;
    assert_eq!(
        totals,
        ShaTotals {
            aft: 1024,
            mct_tests: 1,
            mct_outputs: 100,
            ldt_counted: 4,
        }
    );
    Ok(())
}
