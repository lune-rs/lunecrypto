//! ACVP-Server SHA3-256 vectors against this backend (D49).
//!
//! Totals are the file's own counts, taken with an independent script (Python `json`; see
//! the step-3 entry in the task notes): 1194 AFT cases (151 whole-byte messages run, 1043
//! bit-length messages counted: the SPI takes bytes), one standard MCT case (100 chained
//! outputs) and 4 LDT cases (8 to 64 GiB messages, counted only: no streaming hash).

use lunecrypto_backend_rustcrypto::Sha3_256;
use lunecrypto_testkit::acvp::{self, Sha3Totals};
use lunecrypto_testkit::vectors;

#[test]
fn sha3_256() -> Result<(), String> {
    let json = vectors::read("acvp/SHA3-256-2.0/internalProjection.json")?;
    let totals = acvp::run_sha3_256::<Sha3_256>(&json)?;
    assert_eq!(
        totals,
        Sha3Totals {
            aft_run: 151,
            aft_bits_counted: 1043,
            mct_tests: 1,
            mct_outputs: 100,
            ldt_counted: 4,
        }
    );
    Ok(())
}
