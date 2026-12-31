//! Wycheproof and RFC HMAC vectors against this backend (D32).

use lunecrypto_backend_rustcrypto::{HmacSha256, HmacSha512, LegacyHmacSha1};
use lunecrypto_core::mac::{HmacSha256Key, HmacSha512Key, LegacyHmacSha1Key};
use lunecrypto_testkit::wycheproof::{self, Totals};
use lunecrypto_testkit::{hmac_rfc, vectors};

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

#[test]
fn hmac_sha512() -> Result<(), String> {
    let json = vectors::read("wycheproof/hmac_sha512_test.json")?;
    let totals = wycheproof::run_mac::<HmacSha512>(&json, HmacSha512Key::try_from_slice)?;
    // 174 tests: 66 valid and 108 invalid, with key sizes 256, 512 and 520 bits and tag
    // sizes 256 and 512 bits. All run.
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

#[test]
fn hmac_sha1() -> Result<(), String> {
    let json = vectors::read("wycheproof/hmac_sha1_test.json")?;
    let totals = wycheproof::run_mac::<LegacyHmacSha1>(&json, LegacyHmacSha1Key::try_from_slice)?;
    // 170 tests: 66 valid and 104 invalid, with key sizes 80, 160 and 520 bits and tag
    // sizes 80 and 160 bits. All run.
    assert_eq!(
        totals,
        Totals {
            cases: 170,
            valid_matched: 66,
            invalid_refused: 104,
            out_of_scope_refused: 0,
        }
    );
    Ok(())
}

#[test]
fn hmac_sha512_rfc4231() -> Result<(), String> {
    let ran =
        hmac_rfc::run::<HmacSha512>(&hmac_rfc::RFC4231_SHA512, HmacSha512Key::try_from_slice)?;
    assert_eq!(ran, 7);
    Ok(())
}

#[test]
fn hmac_sha1_rfc2202() -> Result<(), String> {
    let ran = hmac_rfc::run::<LegacyHmacSha1>(
        &hmac_rfc::RFC2202_SHA1,
        LegacyHmacSha1Key::try_from_slice,
    )?;
    assert_eq!(ran, 7);
    Ok(())
}
