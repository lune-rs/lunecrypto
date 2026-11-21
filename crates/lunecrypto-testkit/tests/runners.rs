//! Known-answer failures for the instruments themselves: each runner must fail for the
//! stated reason when its input or the implementation under test is wrong.
//!
//! A runner that passes everything is worse than none, so every check here corrupts one
//! thing and asserts the failure names it.

use lunecrypto_backend_rustcrypto::{HkdfSha256, HmacSha256, Sha256, XChaCha20Poly1305};
use lunecrypto_core::aead::{Aead, XChaCha20Poly1305Key};
use lunecrypto_core::{Error, SecretVec};
use lunecrypto_testkit::{acvp, vectors, wycheproof};
use serde_json::Value;

type TestResult = Result<(), String>;

/// Parses a vendored file, lets `edit` change the JSON tree, and returns the new text.
fn edited(file: &str, edit: impl FnOnce(&mut Value) -> Option<()>) -> Result<String, String> {
    let mut json: Value = serde_json::from_str(&vectors::read(file)?).map_err(|e| e.to_string())?;
    edit(&mut json).ok_or("the edit found nothing to change")?;
    serde_json::to_string(&json).map_err(|e| e.to_string())
}

/// The first test (group, test) of `json` for which `pick` holds.
fn find_test(json: &mut Value, pick: impl Fn(&Value, &Value) -> bool) -> Option<&mut Value> {
    json.get_mut("testGroups")?
        .as_array_mut()?
        .iter_mut()
        .find_map(|group| {
            let snapshot = group.clone();
            group
                .get_mut("tests")?
                .as_array_mut()?
                .iter_mut()
                .find(|test| pick(&snapshot, test))
        })
}

fn xchacha(json: &str) -> Result<wycheproof::Totals, String> {
    wycheproof::run_aead::<XChaCha20Poly1305>(
        json,
        &wycheproof::XCHACHA20_POLY1305,
        XChaCha20Poly1305Key::try_from_slice,
    )
}

fn set(test: &mut Value, field: &str, value: &str) -> Option<()> {
    *test.get_mut(field)? = Value::String(value.to_string());
    Some(())
}

fn result_is(test: &Value, expected: &str) -> bool {
    test.get("result").and_then(Value::as_str) == Some(expected)
}

fn expect_failure(result: Result<impl std::fmt::Debug, String>, needle: &str) -> TestResult {
    match result {
        Ok(totals) => Err(format!(
            "expected a failure mentioning `{needle}`, got {totals:?}"
        )),
        Err(message) if message.contains(needle) => Ok(()),
        Err(message) => Err(format!(
            "failed, but not for the stated reason `{needle}`: {message}"
        )),
    }
}

#[test]
fn the_unmodified_file_passes() -> TestResult {
    xchacha(&vectors::read("wycheproof/xchacha20_poly1305_test.json")?).map(|_| ())
}

#[test]
fn a_changed_expected_ct_fails_the_aead_runner() -> TestResult {
    let json = edited("wycheproof/xchacha20_poly1305_test.json", |json| {
        let test = find_test(json, |group, test| {
            result_is(test, "valid") && group.get("ivSize").and_then(Value::as_u64) == Some(192)
        })?;
        let ct = test.get("ct")?.as_str()?.to_string();
        let flipped = if ct.starts_with('0') { "1" } else { "0" };
        set(test, "ct", &format!("{flipped}{}", ct.get(1..)?))
    })?;
    expect_failure(
        xchacha(&json),
        "encrypt output differs from the expected ct",
    )
}

#[test]
fn a_valid_case_made_invalid_fails() -> TestResult {
    let json = edited("wycheproof/xchacha20_poly1305_test.json", |json| {
        set(
            find_test(json, |_, test| result_is(test, "valid"))?,
            "result",
            "invalid",
        )
    })?;
    expect_failure(xchacha(&json), "an invalid case must be Rejected")
}

#[test]
fn an_invalid_case_made_valid_fails() -> TestResult {
    let json = edited("wycheproof/xchacha20_poly1305_test.json", |json| {
        let test = find_test(json, |group, test| {
            result_is(test, "invalid") && group.get("ivSize").and_then(Value::as_u64) == Some(192)
        })?;
        set(test, "result", "valid")
    })?;
    expect_failure(
        xchacha(&json),
        "encrypt output differs from the expected ct",
    )
}

#[test]
fn a_valid_case_with_an_out_of_scope_iv_is_a_stop_and_report() -> TestResult {
    let json = edited("wycheproof/xchacha20_poly1305_test.json", |json| {
        let test = find_test(json, |group, _| {
            group.get("ivSize").and_then(Value::as_u64) != Some(192)
        })?;
        set(test, "result", "valid")
    })?;
    expect_failure(xchacha(&json), "stop and report")
}

#[test]
fn an_unknown_result_has_no_rule() -> TestResult {
    let json = edited("wycheproof/xchacha20_poly1305_test.json", |json| {
        set(find_test(json, |_, _| true)?, "result", "acceptable")
    })?;
    expect_failure(xchacha(&json), "no rule for it")
}

#[test]
fn a_parser_that_reads_zero_cases_fails() -> TestResult {
    expect_failure(
        xchacha(r#"{"numberOfTests": 0, "testGroups": []}"#),
        "totals disagree",
    )?;
    expect_failure(
        xchacha(r#"{"numberOfTests": 315, "testGroups": []}"#),
        "totals disagree",
    )?;
    // A declared count that the groups do not hold.
    let json = edited("wycheproof/xchacha20_poly1305_test.json", |json| {
        *json.get_mut("numberOfTests")? = Value::from(316);
        Some(())
    })?;
    expect_failure(xchacha(&json), "totals disagree")
}

/// An implementation that encrypts to `plaintext ‖ 16 zero bytes` and accepts everything.
struct AcceptsAnything;

impl Aead for AcceptsAnything {
    type Key = XChaCha20Poly1305Key; // gitleaks:allow (a type name, not a key)

    fn encrypt(_: &Self::Key, _: &[u8], _: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = plaintext.to_vec();
        out.extend_from_slice(&[0u8; 16]);
        Ok(out)
    }

    fn decrypt(_: &Self::Key, _: &[u8], _: &[u8], ciphertext: &[u8]) -> Result<SecretVec, Error> {
        Ok(SecretVec::from_slice(ciphertext))
    }
}

#[test]
fn an_implementation_that_accepts_anything_fails() -> TestResult {
    let json = vectors::read("wycheproof/xchacha20_poly1305_test.json")?;
    let result = wycheproof::run_aead::<AcceptsAnything>(
        &json,
        &wycheproof::XCHACHA20_POLY1305,
        XChaCha20Poly1305Key::try_from_slice,
    );
    // Whichever case the runner reaches first, it must not pass.
    result
        .map(|_| ())
        .err()
        .map(|_| ())
        .ok_or_else(|| "the runner passed a broken AEAD".to_string())
}

#[test]
fn a_changed_hmac_tag_or_hkdf_okm_fails() -> TestResult {
    let mac = edited("wycheproof/hmac_sha256_test.json", |json| {
        let test = find_test(json, |_, test| result_is(test, "valid"))?;
        let tag = test.get("tag")?.as_str()?.to_string();
        let flipped = if tag.starts_with('0') { "1" } else { "0" };
        set(test, "tag", &format!("{flipped}{}", tag.get(1..)?))
    })?;
    expect_failure(
        wycheproof::run_mac::<HmacSha256>(
            &mac,
            lunecrypto_core::mac::HmacSha256Key::try_from_slice,
        ),
        "differs from compute",
    )?;
    let hkdf = edited("wycheproof/hkdf_sha256_test.json", |json| {
        let test = find_test(json, |_, test| result_is(test, "valid"))?;
        let okm = test.get("okm")?.as_str()?.to_string();
        let flipped = if okm.starts_with('0') { "1" } else { "0" };
        set(test, "okm", &format!("{flipped}{}", okm.get(1..)?))
    })?;
    expect_failure(
        wycheproof::run_hkdf::<HkdfSha256>(&hkdf),
        "derive output differs from okm",
    )
}

#[test]
fn a_changed_acvp_digest_fails_aft_and_mct() -> TestResult {
    let file = "acvp/SHA2-256-1.0/internalProjection.json";
    let aft = edited(file, |json| {
        let test = json
            .get_mut("testGroups")?
            .get_mut(0)?
            .get_mut("tests")?
            .get_mut(0)?;
        let md = test.get("md")?.as_str()?.to_string();
        let flipped = if md.starts_with('0') { "1" } else { "0" };
        set(test, "md", &format!("{flipped}{}", md.get(1..)?))
    })?;
    expect_failure(
        acvp::run_sha2::<Sha256>(&aft, "SHA2-256", 256),
        "digest differs from md",
    )?;

    let mct = edited(file, |json| {
        let test = json
            .get_mut("testGroups")?
            .get_mut(1)?
            .get_mut("tests")?
            .get_mut(0)?;
        let last = test.get_mut("resultsArray")?.as_array_mut()?.last_mut()?;
        let md = last.get("md")?.as_str()?.to_string();
        let flipped = if md.starts_with('0') { "1" } else { "0" };
        set(last, "md", &format!("{flipped}{}", md.get(1..)?))
    })?;
    expect_failure(
        acvp::run_sha2::<Sha256>(&mct, "SHA2-256", 256),
        "MCT output 99 differs",
    )?;

    // A wrong algorithm name, a wrong digest size and an empty file all fail.
    let text = vectors::read(file)?;
    expect_failure(
        acvp::run_sha2::<Sha256>(&text, "SHA2-512", 256),
        "expected algorithm",
    )?;
    expect_failure(
        acvp::run_sha2::<Sha256>(&text, "SHA2-256", 512),
        "digestSize",
    )?;
    expect_failure(
        acvp::run_sha2::<Sha256>(
            r#"{"algorithm": "SHA2-256", "testGroups": []}"#,
            "SHA2-256",
            256,
        ),
        "totals disagree",
    )
}

#[test]
fn the_mct_version_matters() -> TestResult {
    // The file's MCT group is `alternate`; running it as `standard` must not reproduce it.
    let file = "acvp/SHA2-256-1.0/internalProjection.json";
    let json = edited(file, |json| {
        *json
            .get_mut("testGroups")?
            .get_mut(1)?
            .get_mut("mctVersion")? = Value::from("standard");
        Some(())
    })?;
    expect_failure(
        acvp::run_sha2::<Sha256>(&json, "SHA2-256", 256),
        "MCT output 0 differs",
    )
}
