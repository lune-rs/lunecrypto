//! X-Wing draft test vectors against this backend, through the SPI (D49).
//!
//! The file has 3 vectors (counted with an independent script, Python `json`). Each is run
//! through the SPI here (key from `seed`, public key `pk`, decapsulation of `ct` to `ss`) and
//! through the vendor's deterministic encapsulation in the adapter's `#[cfg(test)]` module
//! (`src/kem/xwing.rs`).

use lunecrypto_backend_rustcrypto::XWing;
use lunecrypto_core::kem::XWingDecapsulationKey;
use lunecrypto_testkit::vectors;
use lunecrypto_testkit::xwing::{self, XWingTotals};

#[test]
fn xwing_vectors() -> Result<(), String> {
    let json = vectors::read("xwing/test-vectors.json")?;
    let totals = xwing::run_xwing::<XWing>(&json, XWingDecapsulationKey::try_from_slice)?;
    assert_eq!(
        totals,
        XWingTotals {
            cases: 3,
            pk_matched: 3,
            ss_matched: 3,
        }
    );
    Ok(())
}
