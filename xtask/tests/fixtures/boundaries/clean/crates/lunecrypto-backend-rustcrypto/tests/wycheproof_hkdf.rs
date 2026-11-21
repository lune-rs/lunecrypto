//! Wycheproof HKDF-SHA-256 vectors against this backend (D32).

use lunecrypto_backend_rustcrypto::HkdfSha256;
use lunecrypto_testkit::vectors;
use lunecrypto_testkit::wycheproof::{self, Totals};

#[test]
fn hkdf_sha256() -> Result<(), String> {
    let json = vectors::read("wycheproof/hkdf_sha256_test.json")?;
    let totals = wycheproof::run_hkdf::<HkdfSha256>(&json)?;
    // 86 tests: 83 valid and 3 invalid (output longer than 255 * 32 bytes).
    assert_eq!(
        totals,
        Totals {
            cases: 86,
            valid_matched: 83,
            invalid_refused: 3,
            out_of_scope_refused: 0,
        }
    );
    Ok(())
}
