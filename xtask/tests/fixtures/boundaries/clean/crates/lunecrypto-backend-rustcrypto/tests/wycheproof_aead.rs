//! Wycheproof AEAD vectors (XChaCha20-Poly1305, AES-GCM) against this backend (D32).
//!
//! The totals are the file's own counts, taken from the vendored JSON with an independent
//! script (Python `json`), not from this code.

use lunecrypto_backend_rustcrypto::{Aes256Gcm, XChaCha20Poly1305};
use lunecrypto_core::aead::{Aes256GcmKey, XChaCha20Poly1305Key};
use lunecrypto_testkit::vectors;
use lunecrypto_testkit::wycheproof::{self, Totals};

#[test]
fn xchacha20_poly1305() -> Result<(), String> {
    let json = vectors::read("wycheproof/xchacha20_poly1305_test.json")?;
    let totals = wycheproof::run_aead::<XChaCha20Poly1305>(
        &json,
        &wycheproof::XCHACHA20_POLY1305,
        XChaCha20Poly1305Key::try_from_slice,
    )?;
    // 315 tests: 306 with a 192-bit iv (246 valid, 60 invalid) and 9 other iv sizes.
    assert_eq!(
        totals,
        Totals {
            cases: 315,
            valid_matched: 246,
            invalid_refused: 60,
            out_of_scope_refused: 9,
        }
    );
    Ok(())
}

#[test]
fn aes_gcm() -> Result<(), String> {
    let json = vectors::read("wycheproof/aes_gcm_test.json")?;
    let totals = wycheproof::run_aead::<Aes256Gcm>(
        &json,
        &wycheproof::AES_256_GCM,
        Aes256GcmKey::try_from_slice,
    )?;
    // 316 tests: 66 with a 256-bit key and 96-bit iv (39 valid, 27 invalid); the other
    // 250 have an AES-128/192 key or a non-96-bit iv and are refused.
    assert_eq!(
        totals,
        Totals {
            cases: 316,
            valid_matched: 39,
            invalid_refused: 27,
            out_of_scope_refused: 250,
        }
    );
    Ok(())
}
