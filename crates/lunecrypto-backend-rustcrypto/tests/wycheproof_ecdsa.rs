//! Wycheproof ECDSA P-256 with SHA-256 verification vectors (DER signatures) against this
//! backend (D32).
//!
//! The totals are the file's own counts, taken from the vendored JSON with an independent
//! script (Python `json`), not from this code: 484 tests, 174 `valid` and 310 `invalid`,
//! none `acceptable`. Every case runs; none is skipped. 71 of the valid signatures have a high
//! `s` (planner's probe), which this library accepts.

use lunecrypto_backend_rustcrypto::EcdsaP256;
use lunecrypto_testkit::vectors;
use lunecrypto_testkit::wycheproof::{self, Totals};

#[test]
fn ecdsa_p256_verify() -> Result<(), String> {
    let json = vectors::read("wycheproof/ecdsa_secp256r1_sha256_test.json")?;
    let totals = wycheproof::run_ecdsa_p256::<EcdsaP256>(&json)?;
    assert_eq!(
        totals,
        Totals {
            cases: 484,
            valid_matched: 174,
            invalid_refused: 310,
            out_of_scope_refused: 0,
        }
    );
    Ok(())
}
