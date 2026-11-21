//! BLAKE3 official test vectors against this backend (D49).
//!
//! The file has 35 cases (input lengths 0 to 102400), each with `hash`, `keyed_hash` and
//! `derive_key` outputs, counted with an independent script (Python `json`; see the step-3
//! entry in the task notes). The `hash` outputs are compared; the other two modes are not
//! offered and are counted.

use lunecrypto_backend_rustcrypto::Blake3;
use lunecrypto_testkit::blake3_vectors::{self, Blake3Totals};
use lunecrypto_testkit::vectors;

#[test]
fn blake3_hash() -> Result<(), String> {
    let json = vectors::read("blake3/test_vectors.json")?;
    let totals = blake3_vectors::run_blake3::<Blake3>(&json)?;
    assert_eq!(
        totals,
        Blake3Totals {
            hash_matched: 35,
            keyed_hash_not_offered: 35,
            derive_key_not_offered: 35,
        }
    );
    Ok(())
}
