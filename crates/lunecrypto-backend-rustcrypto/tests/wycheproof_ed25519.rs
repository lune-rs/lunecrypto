//! Wycheproof Ed25519 verification vectors against this backend (D32, D47).
//!
//! The totals are the file's own counts, taken from the vendored JSON with an independent
//! script (Python `json`), not from this code: 210 tests, 117 `valid`, 64 `invalid` and 29
//! `acceptable` (21 `MixedOrderPublicKey`, 8 `SmallOrderPublicKey`).
//!
//! `acceptable` is never skipped: the table below states, for each flag that occurs on an
//! `acceptable` case, what strict verification (`verify_strict`, D47) does. A case with a
//! flag that is not in the table is an error.

use lunecrypto_backend_rustcrypto::Ed25519;
use lunecrypto_testkit::vectors;
use lunecrypto_testkit::wycheproof::{self, AcceptableTotals, FlagRule, Outcome};

const RULES: &[FlagRule] = &[
    FlagRule {
        flag: "SmallOrderPublicKey",
        outcome: Outcome::Refused,
        reason: "verify_strict refuses a small-order public key: `self.point.is_small_order()` \
                 (ed25519-dalek 3.0.0 verifying.rs, `verify_strict`)",
    },
    FlagRule {
        flag: "MixedOrderPublicKey",
        outcome: Outcome::Accepted,
        reason: "verify_strict checks small order only, not a torsion component, and compares \
                 R cofactorless (verifying.rs, `verify_strict`); these 21 signatures satisfy \
                 that equation, as the cases show",
    },
];

#[test]
fn ed25519_verify() -> Result<(), String> {
    // Every rule must carry its reason: the table is the documentation of the policy.
    assert!(RULES.iter().all(|rule| !rule.reason.is_empty()));
    let json = vectors::read("wycheproof/ed25519_test.json")?;
    let totals = wycheproof::run_eddsa_verify::<Ed25519>(&json, RULES)?;
    assert_eq!(
        totals,
        AcceptableTotals {
            cases: 210,
            valid_matched: 117,
            invalid_refused: 64,
            acceptable_accepted: 21,
            acceptable_refused: 8,
        }
    );
    Ok(())
}
