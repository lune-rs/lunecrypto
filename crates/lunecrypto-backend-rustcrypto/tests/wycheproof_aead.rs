//! Wycheproof AEAD vectors (XChaCha20-Poly1305, AES-GCM; D32) and, for the MLS provider
//! (D83), ChaCha20-Poly1305 and the 128-bit cases of AES-GCM, against this backend.
//!
//! The totals are the file's own counts, taken from the vendored JSON with an independent
//! script (Python `json`), not from this code.

use lunecrypto_backend_rustcrypto::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, XChaCha20Poly1305};
use lunecrypto_core::aead::{
    Aes128GcmKey, Aes256GcmKey, ChaCha20Poly1305Key, XChaCha20Poly1305Key,
};
use lunecrypto_testkit::vectors;
use lunecrypto_testkit::wycheproof::{self, AeadScope, Totals};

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

#[test]
fn chacha20_poly1305() -> Result<(), String> {
    let json = vectors::read("wycheproof/chacha20_poly1305_test.json")?;
    let totals = wycheproof::run_aead::<ChaCha20Poly1305>(
        &json,
        &AeadScope {
            key_bits: 256,
            iv_bits: 96,
            out_of_scope_iv_may_be_valid: false,
        },
        ChaCha20Poly1305Key::try_from_slice,
    )?;
    // 325 tests: 316 with a 96-bit iv (256 valid, 60 invalid) and 9 other iv sizes, all
    // `invalid` upstream.
    assert_eq!(
        totals,
        Totals {
            cases: 325,
            valid_matched: 256,
            invalid_refused: 60,
            out_of_scope_refused: 9,
        }
    );
    Ok(())
}

#[test]
fn aes_gcm_128() -> Result<(), String> {
    let json = vectors::read("wycheproof/aes_gcm_test.json")?;
    let totals = wycheproof::run_aead::<Aes128Gcm>(
        &json,
        &AeadScope {
            key_bits: 128,
            iv_bits: 96,
            out_of_scope_iv_may_be_valid: true,
        },
        Aes128GcmKey::try_from_slice,
    )?;
    // 316 tests: 67 with a 128-bit key and 96-bit iv (40 valid, 27 invalid); the other
    // 249 have an AES-192/256 key or a non-96-bit iv and are refused.
    assert_eq!(
        totals,
        Totals {
            cases: 316,
            valid_matched: 40,
            invalid_refused: 27,
            out_of_scope_refused: 249,
        }
    );
    Ok(())
}
