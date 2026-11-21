//! Wycheproof HMAC-SHA-256 vectors against this backend (D32).

use lunecrypto_backend_rustcrypto::HmacSha256;
use lunecrypto_core::mac::HmacSha256Key;
use lunecrypto_testkit::vectors;
use lunecrypto_testkit::wycheproof::{self, Totals};

#[test]
fn hmac_sha256() -> Result<(), String> {
    let json = vectors::read("wycheproof/hmac_sha256_test.json")?;
    let totals = wycheproof::run_mac::<HmacSha256>(&json, HmacSha256Key::try_from_slice)?;
    // 174 tests: 66 valid and 108 invalid, with key sizes 128, 256 and 520 bits and tag
    // sizes 128 and 256 bits. All run.
    assert_eq!(
        totals,
        Totals {
            cases: 174,
            valid_matched: 66,
            invalid_refused: 108,
            out_of_scope_refused: 0,
        }
    );
    Ok(())
}
