//! Wycheproof X25519 vectors against this backend (D32, D46).
//!
//! The totals are the file's own counts, taken from the vendored JSON with an independent
//! script (Python `json`), not from this code: 518 tests, 264 `valid`, 0 `invalid` and 254
//! `acceptable`, of which 31 have an all-zero expected shared secret (a low-order public key).
//!
//! `acceptable` follows D46: an all-zero expected secret must be `Rejected`; any other
//! `acceptable` case (twist and non-canonical public keys) must give exactly `shared`.

use lunecrypto_backend_rustcrypto::X25519;
use lunecrypto_core::kex::X25519SecretKey;
use lunecrypto_testkit::vectors;
use lunecrypto_testkit::wycheproof::{self, AcceptableTotals};

#[test]
fn x25519() -> Result<(), String> {
    let json = vectors::read("wycheproof/x25519_test.json")?;
    let totals = wycheproof::run_xdh::<X25519>(&json, X25519SecretKey::try_from_slice)?;
    assert_eq!(
        totals,
        AcceptableTotals {
            cases: 518,
            valid_matched: 264,
            invalid_refused: 0,
            acceptable_accepted: 223,
            acceptable_refused: 31,
        }
    );
    Ok(())
}
