//! The cross-language vector file (D63): the committed file is what the library writes, every
//! line obeys the line rule, and the Rust runner executes every line through the facade with
//! a dispatcher of its own (the producer's is `cross_language::execute`).
//!
//! The C, Go and JS runners do the same over the same file. A failure of the first test means
//! library behaviour changed, which is a format change (hard rule 9): it is never fixed by
//! regenerating the file.

use std::collections::{BTreeMap, BTreeSet};

use lunecrypto::kem::{self, mlkem768, mlkem1024, xwing};
use lunecrypto::sign::{self, ed25519, mldsa65, mldsa87};
use lunecrypto::{Error, aead, hash, kdf, kex, mac, password, sealed};
use lunecrypto_testkit::cross_language;

type TestResult = Result<(), String>;

fn committed() -> Result<String, String> {
    let path = cross_language::path();
    std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

fn non_comment_lines(text: &str) -> Vec<&str> {
    text.lines().filter(|l| !l.starts_with('#')).collect()
}

// ---- The line rule ----------------------------------------------------------------------

fn is_name(token: &str, allow_dash: bool) -> bool {
    !token.is_empty()
        && token.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || (allow_dash && b == b'-')
        })
}

fn is_lower_hex(token: &str) -> bool {
    token.len().is_multiple_of(2)
        && !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_decimal(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit())
}

/// Checks one line against the rule of the file's header; returns what is wrong.
fn check_line(line: &str) -> Result<(), String> {
    if !line.is_ascii() || line.contains('\r') || line.contains('\t') {
        return Err("not plain ASCII without tab or CR".to_string());
    }
    if let Some(comment) = line.strip_prefix('#') {
        return if comment.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            Ok(())
        } else {
            Err("a comment with a non-printable byte".to_string())
        };
    }
    if line.starts_with(' ') || line.ends_with(' ') || line.contains("  ") {
        return Err("leading, trailing or doubled space".to_string());
    }
    let tokens: Vec<&str> = line.split(' ').collect();
    let [op, id, middle @ .., expect] = tokens.as_slice() else {
        return Err("fewer than three tokens".to_string());
    };
    if !is_name(op, false) {
        return Err(format!("op `{op}` is not [a-z0-9_]+"));
    }
    if !is_name(id, true) {
        return Err(format!("case id `{id}` is not [a-z0-9_-]+"));
    }
    for token in middle {
        if !(*token == "-" || is_lower_hex(token) || is_decimal(token)) {
            return Err(format!(
                "argument `{}` is not lowercase hex, `-` or decimal",
                abbreviate(token)
            ));
        }
    }
    let ok = *expect == "-"
        || *expect == "OK"
        || is_lower_hex(expect)
        || expect.strip_prefix("ERR:").is_some_and(is_decimal);
    if ok {
        Ok(())
    } else {
        Err(format!(
            "expectation `{}` is not hex, `-`, OK or ERR:<n>",
            abbreviate(expect)
        ))
    }
}

fn abbreviate(token: &str) -> String {
    token.chars().take(24).collect()
}

#[test]
fn the_file_is_what_the_library_writes() -> TestResult {
    let text = committed()?;
    let regenerated = cross_language::generate()?;
    assert!(
        regenerated == text,
        "the library no longer produces the committed file (a format change, hard rule 9: bump the version, never regenerate)"
    );
    // The producer is deterministic: a second run gives the same bytes.
    assert!(
        cross_language::generate()? == regenerated,
        "two runs of the producer differ"
    );
    assert!(
        text.len() <= 2 * 1024 * 1024,
        "the file is {} bytes",
        text.len()
    );
    assert!(text.ends_with('\n') && !text.ends_with("\n\n"));
    Ok(())
}

#[test]
fn every_line_obeys_the_line_rule() -> TestResult {
    let text = committed()?;
    for (number, line) in text.lines().enumerate() {
        check_line(line).map_err(|e| format!("line {}: {e}", number + 1))?;
    }
    assert_ne!(non_comment_lines(&text).len(), 0);
    Ok(())
}

#[test]
fn the_line_rule_check_rejects_what_it_should() {
    for bad in [
        " aead_open id aa OK",   // leading space
        "aead_open id aa OK ",   // trailing space
        "aead_open  id aa OK",   // doubled space
        "Aead_open id aa OK",    // uppercase op
        "aead_open ID aa OK",    // uppercase id
        "aead_open id AA OK",    // uppercase hex
        "aead_open id a OK",     // odd-length hex that is not decimal
        "aead_open id aa ok",    // lowercase OK
        "aead_open id aa ERR:x", // non-decimal code
        "aead_open id aa ERR:",  // empty code
        "aead_open\tid aa OK",   // tab
        "aead_open id",          // too few tokens
        "# a comment with a \u{7f} control",
        "# tab\there",
    ] {
        assert!(check_line(bad).is_err(), "should be rejected: {bad:?}");
    }
    for good in [
        "aead_open id aa bb",
        "x id - -",
        "x id 8160 OK",
        "x id aa ERR:3",
        "# anything printable ~",
    ] {
        assert!(check_line(good).is_ok(), "{good}");
    }
}

// ---- The Rust runner: its own dispatcher ------------------------------------------------

fn bytes(token: &str) -> Result<Vec<u8>, String> {
    if token == "-" {
        Ok(Vec::new())
    } else {
        hex::decode(token).map_err(|e| format!("hex: {e}"))
    }
}

fn expect_status(expect: &str, got: Result<(), Error>) -> TestResult {
    let got = match got {
        Ok(()) => "OK".to_string(),
        Err(e) => format!("ERR:{}", e.code()),
    };
    if got == expect {
        Ok(())
    } else {
        Err(format!("expected {expect}, got {got}"))
    }
}

fn expect_bytes(expect: &str, got: Result<Vec<u8>, Error>) -> TestResult {
    let got = match got {
        Ok(b) if b.is_empty() => "-".to_string(),
        Ok(b) => hex::encode(b),
        Err(e) => format!("ERR:{}", e.code()),
    };
    if got == expect {
        Ok(())
    } else {
        Err(format!(
            "expected {}, got {}",
            abbreviate(expect),
            abbreviate(&got)
        ))
    }
}

/// Signature and KEM modules share one shape; these macros give each a runner function.
macro_rules! signer {
    ($name:ident, $module:ident) => {
        mod $name {
            use super::*;

            pub(crate) fn verifying_key(expect: &str, key: &[u8]) -> TestResult {
                expect_bytes(
                    expect,
                    $module::SigningKey::try_from_slice(key)
                        .map(|k| $module::verifying_key(&k).as_bytes().to_vec()),
                )
            }

            pub(crate) fn verify(expect: &str, key: &[u8], msg: &[u8], sig: &[u8]) -> TestResult {
                expect_status(
                    expect,
                    $module::VerifyingKey::try_from_slice(key)
                        .and_then(|k| $module::verify(&k, msg, sig)),
                )
            }

            pub(crate) fn round_trip(msg: &[u8]) -> TestResult {
                let sk = $module::generate_key().map_err(|e| e.to_string())?;
                let vk = $module::verifying_key(&sk);
                let sig = $module::sign(&sk, msg).map_err(|e| e.to_string())?;
                $module::verify(&vk, msg, &sig)
                    .map_err(|e| format!("own signature refused: {e}"))?;
                let mut bad = sig.clone();
                if let Some(b) = bad.last_mut() {
                    *b ^= 1;
                }
                refused($module::verify(&vk, msg, &bad), "flipped signature")?;
                let mut other = msg.to_vec();
                other.push(0);
                refused($module::verify(&vk, &other, &sig), "altered message")
            }
        }
    };
}

fn refused(result: Result<(), Error>, what: &str) -> TestResult {
    if result == Err(Error::Rejected) {
        Ok(())
    } else {
        Err(format!("{what}: expected Rejected, got {result:?}"))
    }
}

signer!(sig_default, sign);
signer!(sig_65, mldsa65);
signer!(sig_87, mldsa87);
signer!(sig_ed, ed25519);

macro_rules! kem_module {
    ($name:ident, $module:ident) => {
        mod $name {
            use super::*;

            pub(crate) fn encapsulation_key(expect: &str, key: &[u8]) -> TestResult {
                expect_bytes(
                    expect,
                    $module::DecapsulationKey::try_from_slice(key)
                        .map(|k| $module::encapsulation_key(&k).as_bytes().to_vec()),
                )
            }

            pub(crate) fn decapsulate(expect: &str, key: &[u8], ct: &[u8]) -> TestResult {
                expect_bytes(
                    expect,
                    $module::DecapsulationKey::try_from_slice(key)
                        .and_then(|k| $module::decapsulate(&k, ct))
                        .map(|s| s.expose_secret().to_vec()),
                )
            }

            pub(crate) fn round_trip() -> TestResult {
                let dk = $module::generate_key().map_err(|e| e.to_string())?;
                let ek = $module::encapsulation_key(&dk);
                let (ct, secret) = $module::encapsulate(&ek).map_err(|e| e.to_string())?;
                let back = $module::decapsulate(&dk, &ct).map_err(|e| e.to_string())?;
                if back != secret {
                    return Err("the decapsulated secret differs".to_string());
                }
                let mut bad = ct.clone();
                if let Some(b) = bad.first_mut() {
                    *b ^= 1;
                }
                let other = $module::decapsulate(&dk, &bad).map_err(|e| e.to_string())?;
                if other == secret {
                    return Err("an altered ciphertext gave the same secret".to_string());
                }
                let short = bad.get(..bad.len() - 1).unwrap_or_default();
                refused(
                    $module::decapsulate(&dk, short).map(|_| ()),
                    "truncated ciphertext",
                )
            }
        }
    };
}

kem_module!(kem_default, kem);
kem_module!(kem_xwing, xwing);
kem_module!(kem_768, mlkem768);
kem_module!(kem_1024, mlkem1024);

fn aead_open(op: &str, key: &[u8], boxed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    match op {
        "aead_open" => aead::open(&aead::Key::try_from_slice(key)?, boxed, aad)
            .map(|p| p.expose_secret().to_vec()),
        "aead_xchacha20poly1305_open" => {
            let key = aead::xchacha20poly1305::Key::try_from_slice(key)?;
            aead::xchacha20poly1305::open(&key, boxed, aad).map(|p| p.expose_secret().to_vec())
        }
        _ => {
            let key = aead::aes256gcm::Key::try_from_slice(key)?;
            aead::aes256gcm::open(&key, boxed, aad).map(|p| p.expose_secret().to_vec())
        }
    }
}

/// Runs one non-comment line. Fails on an unknown op, a wrong token count or a mismatch.
#[allow(clippy::too_many_lines)] // one flat match over the op names, by design
fn run_line(line: &str) -> TestResult {
    let tokens: Vec<&str> = line.split(' ').collect();
    let [op, _id, args @ .., expect] = tokens.as_slice() else {
        return Err("fewer than three tokens".to_string());
    };
    let (op, expect) = (*op, *expect);
    let want = |n: usize| -> TestResult {
        if args.len() == n {
            Ok(())
        } else {
            Err(format!("{op}: {} arguments, want {n}", args.len()))
        }
    };
    let arg = |i: usize| -> Result<Vec<u8>, String> {
        bytes(
            args.get(i)
                .ok_or_else(|| format!("{op}: missing argument {i}"))?,
        )
    };
    let len = |i: usize| -> Result<usize, String> {
        args.get(i)
            .ok_or_else(|| format!("{op}: missing argument {i}"))?
            .parse::<usize>()
            .map_err(|e| format!("{op}: {e}"))
    };
    match op {
        "aead_open" | "aead_xchacha20poly1305_open" | "aead_aes256gcm_open" => {
            want(3)?;
            expect_bytes(expect, aead_open(op, &arg(0)?, &arg(1)?, &arg(2)?))
        }
        "hash_digest"
        | "hash_sha256_digest"
        | "hash_sha512_digest"
        | "hash_sha3_256_digest"
        | "hash_blake3_digest" => {
            want(1)?;
            let data = arg(0)?;
            let digest: Vec<u8> = match op {
                "hash_digest" => hash::digest(&data).to_vec(),
                "hash_sha256_digest" => hash::sha256::digest(&data).to_vec(),
                "hash_sha512_digest" => hash::sha512::digest(&data).to_vec(),
                "hash_sha3_256_digest" => hash::sha3_256::digest(&data).to_vec(),
                _ => hash::blake3::digest(&data).to_vec(),
            };
            expect_bytes(expect, Ok(digest))
        }
        "mac_compute" | "mac_hmac_sha256_compute" => {
            want(2)?;
            let data = arg(1)?;
            expect_bytes(
                expect,
                mac::Key::try_from_slice(&arg(0)?).and_then(|key| {
                    let tag = if op == "mac_compute" {
                        mac::compute(&key, &data)?
                    } else {
                        mac::hmac_sha256::compute(&key, &data)?
                    };
                    Ok(tag.as_bytes().to_vec())
                }),
            )
        }
        "mac_verify" | "mac_hmac_sha256_verify" => {
            want(3)?;
            let (data, tag) = (arg(1)?, arg(2)?);
            expect_status(
                expect,
                mac::Key::try_from_slice(&arg(0)?).and_then(|key| {
                    if op == "mac_verify" {
                        mac::verify(&key, &data, &tag)
                    } else {
                        mac::hmac_sha256::verify(&key, &data, &tag)
                    }
                }),
            )
        }
        "kdf_derive" | "kdf_hkdf_sha256_derive" => {
            want(4)?;
            let (ikm, salt, info, n) = (arg(0)?, arg(1)?, arg(2)?, len(3)?);
            let okm = if op == "kdf_derive" {
                kdf::derive(&ikm, &salt, &info, n)
            } else {
                kdf::hkdf_sha256::derive(&ikm, &salt, &info, n)
            };
            expect_bytes(expect, okm.map(|s| s.expose_secret().to_vec()))
        }
        "kdf_hkdf_sha256_extract" => {
            want(2)?;
            let prk = kdf::hkdf_sha256::extract(&arg(0)?, &arg(1)?);
            expect_bytes(expect, Ok(prk.expose_secret().to_vec()))
        }
        "kdf_hkdf_sha256_expand" => {
            want(3)?;
            let (info, n) = (arg(1)?, len(2)?);
            expect_bytes(
                expect,
                kdf::hkdf_sha256::Prk::try_from_slice(&arg(0)?)
                    .and_then(|prk| kdf::hkdf_sha256::expand(&prk, &info, n))
                    .map(|s| s.expose_secret().to_vec()),
            )
        }
        "password_verify" | "password_argon2id_verify" => {
            want(2)?;
            let (pw, phc) = (arg(0)?, arg(1)?);
            let result = match String::from_utf8(phc) {
                Err(_) => Err(Error::Rejected),
                Ok(phc) if op == "password_verify" => password::verify(&pw, &phc),
                Ok(phc) => password::argon2id::verify(&pw, &phc),
            };
            expect_status(expect, result)
        }
        "sign_verifying_key" => {
            want(1)?;
            sig_default::verifying_key(expect, &arg(0)?)
        }
        "sign_mldsa65_verifying_key" => {
            want(1)?;
            sig_65::verifying_key(expect, &arg(0)?)
        }
        "sign_mldsa87_verifying_key" => {
            want(1)?;
            sig_87::verifying_key(expect, &arg(0)?)
        }
        "sign_ed25519_verifying_key" => {
            want(1)?;
            sig_ed::verifying_key(expect, &arg(0)?)
        }
        "sign_verify" => {
            want(3)?;
            sig_default::verify(expect, &arg(0)?, &arg(1)?, &arg(2)?)
        }
        "sign_mldsa65_verify" => {
            want(3)?;
            sig_65::verify(expect, &arg(0)?, &arg(1)?, &arg(2)?)
        }
        "sign_mldsa87_verify" => {
            want(3)?;
            sig_87::verify(expect, &arg(0)?, &arg(1)?, &arg(2)?)
        }
        "sign_ed25519_verify" => {
            want(3)?;
            sig_ed::verify(expect, &arg(0)?, &arg(1)?, &arg(2)?)
        }
        "sign_ed25519_sign" => {
            want(2)?;
            let msg = arg(1)?;
            expect_bytes(
                expect,
                ed25519::SigningKey::try_from_slice(&arg(0)?).and_then(|k| ed25519::sign(&k, &msg)),
            )
        }
        "kem_encapsulation_key" => {
            want(1)?;
            kem_default::encapsulation_key(expect, &arg(0)?)
        }
        "kem_xwing_encapsulation_key" => {
            want(1)?;
            kem_xwing::encapsulation_key(expect, &arg(0)?)
        }
        "kem_mlkem768_encapsulation_key" => {
            want(1)?;
            kem_768::encapsulation_key(expect, &arg(0)?)
        }
        "kem_mlkem1024_encapsulation_key" => {
            want(1)?;
            kem_1024::encapsulation_key(expect, &arg(0)?)
        }
        "kem_decapsulate" => {
            want(2)?;
            kem_default::decapsulate(expect, &arg(0)?, &arg(1)?)
        }
        "kem_xwing_decapsulate" => {
            want(2)?;
            kem_xwing::decapsulate(expect, &arg(0)?, &arg(1)?)
        }
        "kem_mlkem768_decapsulate" => {
            want(2)?;
            kem_768::decapsulate(expect, &arg(0)?, &arg(1)?)
        }
        "kem_mlkem1024_decapsulate" => {
            want(2)?;
            kem_1024::decapsulate(expect, &arg(0)?, &arg(1)?)
        }
        "kex_public_key" => {
            want(1)?;
            expect_bytes(
                expect,
                kex::SecretKey::try_from_slice(&arg(0)?)
                    .map(|k| kex::public_key(&k).as_bytes().to_vec()),
            )
        }
        "kex_respond" => {
            want(3)?;
            let (message, context) = (arg(1)?, arg(2)?);
            expect_bytes(
                expect,
                kex::SecretKey::try_from_slice(&arg(0)?)
                    .and_then(|k| kex::respond(&k, &message, &context))
                    .map(|s| s.expose_secret().to_vec()),
            )
        }
        "kex_x25519_public_key" => {
            want(1)?;
            expect_bytes(
                expect,
                kex::x25519::SecretKey::try_from_slice(&arg(0)?)
                    .map(|k| kex::x25519::public_key(&k).as_bytes().to_vec()),
            )
        }
        "kex_x25519_diffie_hellman" => {
            want(2)?;
            let peer = arg(1)?;
            expect_bytes(
                expect,
                kex::x25519::SecretKey::try_from_slice(&arg(0)?)
                    .and_then(|k| {
                        kex::x25519::diffie_hellman(
                            &k,
                            &kex::x25519::PublicKey::try_from_slice(&peer)?,
                        )
                    })
                    .map(|s| s.expose_secret().to_vec()),
            )
        }
        "sealed_public_key" => {
            want(1)?;
            expect_bytes(
                expect,
                sealed::SecretKey::try_from_slice(&arg(0)?)
                    .map(|k| sealed::public_key(&k).as_bytes().to_vec()),
            )
        }
        "sealed_open" => {
            want(3)?;
            let (boxed, aad) = (arg(1)?, arg(2)?);
            expect_bytes(
                expect,
                sealed::SecretKey::try_from_slice(&arg(0)?)
                    .and_then(|k| sealed::open(&k, &boxed, &aad))
                    .map(|p| p.expose_secret().to_vec()),
            )
        }
        "error_message" => {
            want(1)?;
            let code: i32 = args
                .first()
                .ok_or("missing code")?
                .parse()
                .map_err(|e| format!("code: {e}"))?;
            let text = Error::from_code(code).map(|e| e.to_string());
            let got = text.map_or_else(|| "-".to_string(), |t| hex::encode(t.as_bytes()));
            if got == expect {
                Ok(())
            } else {
                Err(format!("expected {expect}, got {got}"))
            }
        }
        _ if op.starts_with("rt_") => {
            want(match op {
                "rt_aead" | "rt_aead_xchacha20poly1305" | "rt_aead_aes256gcm" | "rt_sealed" => 2,
                "rt_kem" | "rt_kem_xwing" | "rt_kem_mlkem768" | "rt_kem_mlkem1024"
                | "rt_kex_x25519" => 0,
                _ => 1,
            })?;
            if expect != "OK" {
                return Err(format!("{op}: a round trip expects OK, not {expect}"));
            }
            round_trip(op, args)
        }
        other => Err(format!("unknown op `{other}`")),
    }
}

fn flip_last(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(b) = out.last_mut() {
        *b ^= 1;
    }
    out
}

#[allow(clippy::too_many_lines)] // one flat match over the round-trip ops
fn round_trip(op: &str, args: &[&str]) -> TestResult {
    let arg = |i: usize| -> Result<Vec<u8>, String> {
        bytes(
            args.get(i)
                .ok_or_else(|| format!("{op}: missing argument {i}"))?,
        )
    };
    match op {
        "rt_aead" | "rt_aead_xchacha20poly1305" | "rt_aead_aes256gcm" => {
            let (pt, aad) = (arg(0)?, arg(1)?);
            let (boxed, key) = match op {
                "rt_aead" => {
                    let k = aead::generate_key().map_err(|e| e.to_string())?;
                    (aead::seal(&k, &pt, &aad), k.expose_secret().to_vec())
                }
                "rt_aead_xchacha20poly1305" => {
                    let k = aead::xchacha20poly1305::generate_key().map_err(|e| e.to_string())?;
                    (
                        aead::xchacha20poly1305::seal(&k, &pt, &aad),
                        k.expose_secret().to_vec(),
                    )
                }
                _ => {
                    let k = aead::aes256gcm::generate_key().map_err(|e| e.to_string())?;
                    (
                        aead::aes256gcm::seal(&k, &pt, &aad),
                        k.expose_secret().to_vec(),
                    )
                }
            };
            let boxed = boxed.map_err(|e| e.to_string())?;
            let open_op = match op {
                "rt_aead" => "aead_open",
                "rt_aead_xchacha20poly1305" => "aead_xchacha20poly1305_open",
                _ => "aead_aes256gcm_open",
            };
            if aead_open(open_op, &key, &boxed, &aad) != Ok(pt.clone()) {
                return Err("the opened plaintext differs".to_string());
            }
            if aead_open(open_op, &key, &flip_last(&boxed), &aad) != Err(Error::Rejected) {
                return Err("a flipped tag was accepted".to_string());
            }
            Ok(())
        }
        "rt_mac" | "rt_mac_hmac_sha256" => {
            let data = arg(0)?;
            let key = mac::generate_key().map_err(|e| e.to_string())?;
            let tag = mac::compute(&key, &data).map_err(|e| e.to_string())?;
            mac::verify(&key, &data, tag.as_bytes()).map_err(|e| e.to_string())?;
            let key2 = mac::hmac_sha256::generate_key().map_err(|e| e.to_string())?;
            let tag2 = mac::hmac_sha256::compute(&key2, &data).map_err(|e| e.to_string())?;
            mac::hmac_sha256::verify(&key2, &data, tag2.as_bytes()).map_err(|e| e.to_string())?;
            refused(
                mac::verify(&key, &data, &flip_last(tag.as_bytes())),
                "flipped tag",
            )
        }
        "rt_password" | "rt_password_argon2id" => {
            let pw = arg(0)?;
            let phc = if op == "rt_password" {
                password::hash(&pw)
            } else {
                password::argon2id::hash(&pw)
            }
            .map_err(|e| e.to_string())?;
            let verify = |pw: &[u8]| {
                if op == "rt_password" {
                    password::verify(pw, &phc)
                } else {
                    password::argon2id::verify(pw, &phc)
                }
            };
            verify(&pw).map_err(|e| e.to_string())?;
            let mut other = pw.clone();
            other.push(b'x');
            refused(verify(&other), "another password")
        }
        "rt_sealed" => {
            let (pt, aad) = (arg(0)?, arg(1)?);
            let sk = sealed::generate_key().map_err(|e| e.to_string())?;
            let boxed =
                sealed::seal(&sealed::public_key(&sk), &pt, &aad).map_err(|e| e.to_string())?;
            let opened = sealed::open(&sk, &boxed, &aad).map_err(|e| e.to_string())?;
            if opened.expose_secret() != pt.as_slice() {
                return Err("the opened plaintext differs".to_string());
            }
            refused(
                sealed::open(&sk, &flip_last(&boxed), &aad).map(|_| ()),
                "flipped box",
            )
        }
        "rt_sign" => sig_default::round_trip(&arg(0)?),
        "rt_sign_mldsa65" => sig_65::round_trip(&arg(0)?),
        "rt_sign_mldsa87" => sig_87::round_trip(&arg(0)?),
        "rt_sign_ed25519" => sig_ed::round_trip(&arg(0)?),
        "rt_kem" => kem_default::round_trip(),
        "rt_kem_xwing" => kem_xwing::round_trip(),
        "rt_kem_mlkem768" => kem_768::round_trip(),
        "rt_kem_mlkem1024" => kem_1024::round_trip(),
        "rt_kex" => {
            let context = arg(0)?;
            let sk = kex::generate_key().map_err(|e| e.to_string())?;
            let (message, initiator) =
                kex::initiate(&kex::public_key(&sk), &context).map_err(|e| e.to_string())?;
            let responder = kex::respond(&sk, &message, &context).map_err(|e| e.to_string())?;
            if initiator != responder {
                return Err("the two sides derived different keys".to_string());
            }
            let mut other = context.clone();
            other.push(0);
            let different = kex::respond(&sk, &message, &other).map_err(|e| e.to_string())?;
            if different == initiator {
                return Err("another context gave the same key".to_string());
            }
            Ok(())
        }
        "rt_kex_x25519" => {
            let (a, b) = (
                kex::x25519::generate_key().map_err(|e| e.to_string())?,
                kex::x25519::generate_key().map_err(|e| e.to_string())?,
            );
            let ab = kex::x25519::diffie_hellman(&a, &kex::x25519::public_key(&b))
                .map_err(|e| e.to_string())?;
            let ba = kex::x25519::diffie_hellman(&b, &kex::x25519::public_key(&a))
                .map_err(|e| e.to_string())?;
            if ab == ba {
                Ok(())
            } else {
                Err("the two sides derived different secrets".to_string())
            }
        }
        other => Err(format!("unknown round-trip op `{other}`")),
    }
}

#[test]
fn the_rust_runner_runs_every_case() -> TestResult {
    let text = committed()?;
    let lines = non_comment_lines(&text);
    let mut ran = 0usize;
    let mut failures = Vec::new();
    for line in &lines {
        match run_line(line) {
            Ok(()) => ran += 1,
            Err(e) => {
                let name: Vec<&str> = line.split(' ').take(2).collect();
                failures.push(format!("{}: {e}", name.join(" ")));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} case(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(ran, lines.len(), "ran {ran} of {} cases", lines.len());
    Ok(())
}

#[test]
fn the_runner_fails_on_what_it_must() -> TestResult {
    let text = committed()?;
    let lines = non_comment_lines(&text);
    let first_of = |op: &str| -> Result<&str, String> {
        lines
            .iter()
            .copied()
            .find(|l| l.split(' ').next() == Some(op))
            .ok_or_else(|| format!("no `{op}` line"))
    };
    // A known line passes.
    let good = first_of("hash_sha256_digest")?;
    run_line(good)?;
    // An unknown op, a wrong token count, a wrong expectation, a wrong code.
    assert!(run_line(&good.replacen("hash_sha256_digest", "hash_sha257_digest", 1)).is_err());
    assert!(run_line(&format!("{good} aa")).is_err());
    assert!(run_line("hash_sha256_digest only-two").is_err());
    let mut wrong: Vec<&str> = good.split(' ').collect();
    wrong.pop();
    wrong.push("00");
    assert!(run_line(&wrong.join(" ")).is_err());
    let bad_code = first_of("aead_open")?;
    let mut tokens: Vec<&str> = bad_code.split(' ').collect();
    tokens.pop();
    tokens.push("ERR:3");
    assert!(
        run_line(&tokens.join(" ")).is_err(),
        "a matching line must not pass with another code"
    );
    // A round trip that does not say OK, and one with the wrong argument count.
    assert!(run_line("rt_kem once ERR:1").is_err());
    assert!(run_line("rt_kem once aa OK").is_err());
    Ok(())
}

// ---- Coverage -----------------------------------------------------------------------------

fn op_of(line: &str) -> &str {
    line.split(' ').next().unwrap_or_default()
}

fn expect_of(line: &str) -> &str {
    line.rsplit(' ').next().unwrap_or_default()
}

#[test]
fn every_op_appears_and_every_failing_op_has_an_error_case() -> TestResult {
    let text = committed()?;
    let lines = non_comment_lines(&text);
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    let mut errors: BTreeMap<&str, usize> = BTreeMap::new();
    for line in &lines {
        *count.entry(op_of(line)).or_default() += 1;
        if expect_of(line).starts_with("ERR:") {
            *errors.entry(op_of(line)).or_default() += 1;
        }
    }
    let known: BTreeSet<&str> = cross_language::OPS.iter().copied().collect();
    assert_eq!(
        known.len(),
        cross_language::OPS.len(),
        "an op is listed twice"
    );
    let present: BTreeSet<&str> = count.keys().copied().collect();
    assert_eq!(
        present, known,
        "the file's ops differ from cross_language::OPS"
    );
    // Every op is documented in the header.
    let header: String = text
        .lines()
        .filter(|l| l.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for op in &known {
        assert!(header.contains(op), "the header does not document `{op}`");
    }
    // Ops that cannot fail on well-formed arguments need no error case: digests, the key
    // derivations that always succeed, `compute`, `sign`, error_message and the round trips.
    let cannot_fail = |op: &str| {
        op.starts_with("rt_")
            || op == "error_message"
            || op == "kdf_hkdf_sha256_extract"
            || op == "sign_ed25519_sign"
            || [
                "_digest",
                "_public_key",
                "_verifying_key",
                "_encapsulation_key",
            ]
            .iter()
            .any(|s| op.ends_with(s))
    };
    for op in &known {
        if cannot_fail(op) {
            continue;
        }
        // `mac_compute` fails only for an empty key, which the file does cover.
        assert!(
            errors.get(op).copied().unwrap_or(0) > 0,
            "`{op}` has no ERR case"
        );
    }
    // The ERR codes are the facade's: 1 for peer input, 3 only for a kdf length.
    for line in &lines {
        let expect = expect_of(line);
        if expect == "ERR:3" {
            assert!(op_of(line).starts_with("kdf_"), "ERR:3 on {}", op_of(line));
        } else if let Some(code) = expect.strip_prefix("ERR:") {
            assert_eq!(code, "1", "{}", op_of(line));
        }
    }
    Ok(())
}

#[test]
fn ids_are_unique_per_op_and_the_count_is_what_the_runners_assert() -> TestResult {
    let text = committed()?;
    let lines = non_comment_lines(&text);
    let mut seen = BTreeSet::new();
    for line in &lines {
        let mut tokens = line.split(' ');
        let key = (
            tokens.next().unwrap_or_default(),
            tokens.next().unwrap_or_default(),
        );
        assert!(seen.insert(key), "{} {} appears twice", key.0, key.1);
    }
    assert_eq!(seen.len(), lines.len());
    // Every runner prints and asserts this number; keep it findable.
    println!("cases: {}", lines.len());
    Ok(())
}

// ---- The session file (D78) ------------------------------------------------------------------

mod session_file {
    use std::collections::{BTreeMap, BTreeSet};

    use lunecrypto::Error;
    use lunecrypto::aead;
    use lunecrypto::session::{
        Account, Bundle, IdentityKey, Session, TrustedIdentity, identity_fingerprint,
        message_session_id,
    };
    use lunecrypto_testkit::cross_language;

    use super::{TestResult, abbreviate, bytes, check_line, expect_bytes, non_comment_lines};

    fn committed() -> Result<String, String> {
        let path = cross_language::session_path();
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    }

    #[test]
    fn the_session_file_is_what_the_library_writes() -> TestResult {
        let text = committed()?;
        let regenerated = cross_language::generate_session()?;
        assert!(
            regenerated == text,
            "the library no longer produces the committed session file (a format change, hard rule 9: bump the version; before M5 merges D81 applies)"
        );
        assert!(
            cross_language::generate_session()? == regenerated,
            "two runs of the producer differ"
        );
        assert!(
            text.len() <= 2 * 1024 * 1024,
            "the file is {} bytes",
            text.len()
        );
        assert!(text.ends_with('\n') && !text.ends_with("\n\n"));
        Ok(())
    }

    #[test]
    fn every_line_obeys_the_line_rule() -> TestResult {
        let text = committed()?;
        for (number, line) in text.lines().enumerate() {
            check_line(line).map_err(|e| format!("line {}: {e}", number + 1))?;
        }
        assert_ne!(non_comment_lines(&text).len(), 0);
        Ok(())
    }

    fn status(expect: &str, got: Result<(), Error>) -> TestResult {
        let got = match got {
            Ok(()) => "OK".to_string(),
            Err(e) => format!("ERR:{}", e.code()),
        };
        if got == expect {
            Ok(())
        } else {
            Err(format!("expected {expect}, got {got}"))
        }
    }

    fn store_key(token: &str) -> Result<aead::Key, Error> {
        aead::Key::try_from_slice(&bytes(token).map_err(|_| Error::Rejected)?)
    }

    /// The Rust runner's own dispatcher for the session ops (the producer's is
    /// `cross_language::execute_session`).
    fn run_line(line: &str) -> TestResult {
        let tokens: Vec<&str> = line.split(' ').collect();
        let [op, _id, args @ .., expect] = tokens.as_slice() else {
            return Err("fewer than three tokens".to_string());
        };
        let (op, expect) = (*op, *expect);
        let want = |n: usize| -> TestResult {
            if args.len() == n {
                Ok(())
            } else {
                Err(format!("{op}: {} arguments, want {n}", args.len()))
            }
        };
        let arg = |i: usize| -> Result<Vec<u8>, String> {
            bytes(
                args.get(i)
                    .ok_or_else(|| format!("{op}: missing argument {i}"))?,
            )
        };
        match op {
            "session_bundle_identity" => {
                want(1)?;
                expect_bytes(
                    expect,
                    Bundle::parse(&arg(0)?).map(|b| b.identity_key().as_bytes().to_vec()),
                )
            }
            "session_identity_fingerprint" => {
                want(1)?;
                expect_bytes(
                    expect,
                    IdentityKey::from_bytes(&arg(0)?).map(|k| identity_fingerprint(&k).to_vec()),
                )
            }
            "session_message_session_id" => {
                want(1)?;
                expect_bytes(expect, message_session_id(&arg(0)?).map(|id| id.to_vec()))
            }
            "session_account_accept" => {
                want(3)?;
                let (envelope, message) = (arg(0)?, arg(2)?);
                let key = store_key(args.get(1).copied().unwrap_or_default());
                expect_bytes(
                    expect,
                    key.and_then(|key| Account::import(&key, &envelope))
                        .and_then(|mut account| account.accept(&message))
                        .map(|a| a.plaintext.expose_secret().to_vec()),
                )
            }
            "session_decrypt" => {
                want(3)?;
                let (envelope, message) = (arg(0)?, arg(2)?);
                let key = store_key(args.get(1).copied().unwrap_or_default());
                expect_bytes(
                    expect,
                    key.and_then(|key| Session::import(&key, &envelope))
                        .and_then(|mut session| session.decrypt(&message))
                        .map(|p| p.expose_secret().to_vec()),
                )
            }
            "rt_session" => {
                want(1)?;
                if expect != "OK" {
                    return Err(format!("a round trip expects OK, not {expect}"));
                }
                status(expect, round_trip(&arg(0)?))
            }
            other => Err(format!("unknown op `{other}`")),
        }
    }

    /// The round trip of the header, over the operating system's randomness.
    fn round_trip(plaintext: &[u8]) -> Result<(), Error> {
        let reject = || Error::Rejected;
        let alice = Account::generate()?;
        let mut bob = Account::generate()?;
        let bundles = bob.bundles(2)?;
        let bundle = Bundle::parse(bundles.first().ok_or_else(reject)?)?;
        let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
        let (mut alice_session, first) = Session::initiate(&alice, &bundle, &trusted, plaintext)?;
        let second = alice_session.encrypt(b"second")?;
        let third = alice_session.encrypt(b"third")?;
        // Bob accepts the last message, then decrypts the other two in reverse order.
        let accepted = bob.accept(&third)?;
        if accepted.plaintext.expose_secret() != b"third" || accepted.peer != *alice.identity_key()
        {
            return Err(reject());
        }
        let mut bob_session = accepted.session;
        if bob_session.decrypt(&second)?.expose_secret() != b"second"
            || bob_session.decrypt(&first)?.expose_secret() != plaintext
        {
            return Err(reject());
        }
        if bob_session.session_id() != alice_session.session_id() {
            return Err(reject());
        }
        if bob.accept(&third).is_ok() {
            return Err(reject());
        }
        let mut reply = bob_session.encrypt(b"reply")?;
        if alice_session.decrypt(&reply)?.expose_secret() != b"reply" {
            return Err(reject());
        }
        if let Some(last) = reply.last_mut() {
            *last ^= 1;
        }
        if alice_session.decrypt(&reply).map(|_| ()) != Err(Error::Rejected) {
            return Err(reject());
        }
        // Export and import everything under a fresh key; the restored sessions continue.
        let key = aead::generate_key()?;
        let mut alice_session = Session::import(&key, &alice_session.export(&key)?)?;
        let mut bob_session = Session::import(&key, &bob_session.export(&key)?)?;
        let bob = Account::import(&key, &bob.export(&key)?)?;
        let to_bob = alice_session.encrypt(b"ping")?;
        if bob_session.decrypt(&to_bob)?.expose_secret() != b"ping" {
            return Err(reject());
        }
        let to_alice = bob_session.encrypt(b"pong")?;
        if alice_session.decrypt(&to_alice)?.expose_secret() != b"pong" {
            return Err(reject());
        }
        let mut bob = bob;
        if bob.accept(&first).is_ok() {
            return Err(reject());
        }
        Ok(())
    }

    #[test]
    fn the_rust_runner_runs_every_case() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut ran = 0usize;
        let mut failures = Vec::new();
        for line in &lines {
            match run_line(line) {
                Ok(()) => ran += 1,
                Err(e) => {
                    let name: Vec<&str> = line.split(' ').take(2).collect();
                    failures.push(format!("{}: {e}", name.join(" ")));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} case(s) failed:\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert_eq!(ran, lines.len(), "ran {ran} of {} cases", lines.len());
        println!("session cases: {}", lines.len());
        Ok(())
    }

    fn op_of(line: &str) -> &str {
        line.split(' ').next().unwrap_or_default()
    }

    fn expect_of(line: &str) -> &str {
        line.rsplit(' ').next().unwrap_or_default()
    }

    /// The instrument checks: the runner must fail on an unknown op, a wrong token count, a
    /// wrong expectation and a wrong code.
    #[test]
    fn the_runner_fails_on_what_it_must() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let first_of = |op: &str, ok: bool| -> Result<&str, String> {
            lines
                .iter()
                .copied()
                .find(|l| l.split(' ').next() == Some(op) && expect_of(l).starts_with("ERR:") != ok)
                .ok_or_else(|| format!("no `{op}` line"))
        };
        let good = first_of("session_message_session_id", true)?;
        run_line(good)?;
        assert!(
            run_line(&good.replacen(
                "session_message_session_id",
                "session_message_session_ie",
                1
            ))
            .is_err()
        );
        assert!(run_line(&format!("{good} aa")).is_err());
        assert!(run_line("session_message_session_id only-two").is_err());
        let mut wrong: Vec<&str> = good.split(' ').collect();
        wrong.pop();
        wrong.push("00");
        assert!(run_line(&wrong.join(" ")).is_err());
        // A line that must fail must not pass when it says OK-looking bytes or another code.
        let failing = first_of("session_account_accept", false)?;
        run_line(failing)?;
        let mut tokens: Vec<&str> = failing.split(' ').collect();
        tokens.pop();
        tokens.push("ERR:3");
        assert!(
            run_line(&tokens.join(" ")).is_err(),
            "a matching line must not pass with another code"
        );
        tokens.pop();
        tokens.push("00");
        assert!(run_line(&tokens.join(" ")).is_err());
        // An op of the first file is unknown here, and a round trip needs OK.
        assert!(run_line("hash_sha256_digest id 00 00").is_err());
        assert!(run_line("rt_session id 00 ERR:1").is_err());
        assert!(run_line("rt_session id OK").is_err());
        // A line the producer would never write: the runner computes, it does not trust.
        let positive = first_of("session_account_accept", true)?;
        let mut tokens: Vec<&str> = positive.split(' ').collect();
        tokens.pop();
        tokens.push("ERR:1");
        assert!(run_line(&tokens.join(" ")).is_err());
        Ok(())
    }

    #[test]
    fn every_op_appears_and_every_failing_op_has_an_error_case() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut count: BTreeMap<&str, usize> = BTreeMap::new();
        let mut errors: BTreeMap<&str, usize> = BTreeMap::new();
        for line in &lines {
            *count.entry(op_of(line)).or_default() += 1;
            if expect_of(line).starts_with("ERR:") {
                *errors.entry(op_of(line)).or_default() += 1;
            }
        }
        let known: BTreeSet<&str> = cross_language::SESSION_OPS.iter().copied().collect();
        assert_eq!(known.len(), cross_language::SESSION_OPS.len());
        let present: BTreeSet<&str> = count.keys().copied().collect();
        assert_eq!(present, known, "the file's ops differ from SESSION_OPS");
        let header: String = text
            .lines()
            .filter(|l| l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        for op in &known {
            assert!(header.contains(op), "the header does not document `{op}`");
        }
        for op in known.iter().filter(|op| !op.starts_with("rt_")) {
            assert!(
                errors.get(op).copied().unwrap_or(0) > 0,
                "`{op}` has no ERR case"
            );
        }
        // Every ERR is code 1 (Rejected); positive cases of every deterministic op exist.
        for line in &lines {
            let expect = expect_of(line);
            if let Some(code) = expect.strip_prefix("ERR:") {
                assert_eq!(code, "1", "{}", abbreviate(line));
            }
        }
        for op in known.iter().filter(|op| !op.starts_with("rt_")) {
            assert!(
                lines
                    .iter()
                    .any(|l| op_of(l) == *op && !expect_of(l).starts_with("ERR:")),
                "`{op}` has no positive case"
            );
        }
        Ok(())
    }

    #[test]
    fn ids_are_unique_per_op_and_the_count_matches() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut seen = BTreeSet::new();
        for line in &lines {
            let mut tokens = line.split(' ');
            let key = (
                tokens.next().unwrap_or_default(),
                tokens.next().unwrap_or_default(),
            );
            assert!(seen.insert(key), "{} {} appears twice", key.0, key.1);
        }
        assert_eq!(seen.len(), lines.len());
        Ok(())
    }
}

// ---- The MLS file (D97) ----------------------------------------------------------------------

mod mls_file {
    use std::collections::{BTreeMap, BTreeSet};

    use lunecrypto::Error;
    use lunecrypto::aead;
    use lunecrypto::mls::{
        Client, Group, Processed, TrustedKeyPackage, member_fingerprint, parse_key_package,
    };
    use lunecrypto_testkit::cross_language;

    use super::{TestResult, abbreviate, bytes, check_line, expect_bytes, non_comment_lines};

    fn committed() -> Result<String, String> {
        let path = cross_language::mls_path();
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    }

    #[test]
    fn the_mls_file_is_what_the_library_writes() -> TestResult {
        let text = committed()?;
        let regenerated = cross_language::generate_mls()?;
        assert!(
            regenerated == text,
            "the library no longer produces the committed MLS file (a format change, hard rule 9: bump the version)"
        );
        assert!(
            cross_language::generate_mls()? == regenerated,
            "two runs of the producer differ"
        );
        assert!(
            text.len() <= 2 * 1024 * 1024,
            "the file is {} bytes",
            text.len()
        );
        assert!(text.ends_with('\n') && !text.ends_with("\n\n"));
        Ok(())
    }

    #[test]
    fn every_line_obeys_the_line_rule() -> TestResult {
        let text = committed()?;
        for (number, line) in text.lines().enumerate() {
            check_line(line).map_err(|e| format!("line {}: {e}", number + 1))?;
        }
        assert_ne!(non_comment_lines(&text).len(), 0);
        Ok(())
    }

    fn store_key(token: &str) -> Result<aead::Key, Error> {
        aead::Key::try_from_slice(&bytes(token).map_err(|_| Error::Rejected)?)
    }

    /// The Rust runner's own dispatcher for the MLS ops (the producer's is
    /// `cross_language::execute_mls`).
    fn run_line(line: &str) -> TestResult {
        let tokens: Vec<&str> = line.split(' ').collect();
        let [op, _id, args @ .., expect] = tokens.as_slice() else {
            return Err("fewer than three tokens".to_string());
        };
        let (op, expect) = (*op, *expect);
        let want = |n: usize| -> TestResult {
            if args.len() == n {
                Ok(())
            } else {
                Err(format!("{op}: {} arguments, want {n}", args.len()))
            }
        };
        let arg = |i: usize| -> Result<Vec<u8>, String> {
            bytes(
                args.get(i)
                    .ok_or_else(|| format!("{op}: missing argument {i}"))?,
            )
        };
        match op {
            "mls_member_fingerprint" => {
                want(2)?;
                let key: [u8; 32] = arg(1)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| "the public key is not 32 bytes".to_string())?;
                expect_bytes(
                    expect,
                    member_fingerprint(&arg(0)?, &key).map(|f| f.to_vec()),
                )
            }
            "mls_key_package_info" => {
                want(1)?;
                expect_bytes(
                    expect,
                    parse_key_package(&arg(0)?).map(|info| info.fingerprint().to_vec()),
                )
            }
            "mls_group_process" => {
                want(3)?;
                let (envelope, message) = (arg(0)?, arg(2)?);
                let key = store_key(args.get(1).copied().unwrap_or_default());
                expect_bytes(
                    expect,
                    key.and_then(|key| Group::import(&key, &envelope))
                        .and_then(|mut group| match group.process(&message)? {
                            Processed::Application { plaintext, .. } => {
                                Ok(plaintext.expose_secret().to_vec())
                            }
                            Processed::Commit(_) => {
                                group.merge_staged(&[])?;
                                Ok(group.epoch_authenticator())
                            }
                            Processed::Proposal { .. } => Err(Error::Rejected),
                        }),
                )
            }
            "rt_mls" => {
                want(1)?;
                if expect != "OK" {
                    return Err(format!("a round trip expects OK, not {expect}"));
                }
                match round_trip(&arg(0)?) {
                    Ok(()) => Ok(()),
                    Err(e) => Err(format!("round trip failed: {e:?}")),
                }
            }
            other => Err(format!("unknown op `{other}`")),
        }
    }

    /// `text` sent by `sender` is read by both receivers; a one-bit change is refused first, and
    /// the real message still reads after it (a refusal changes nothing).
    fn send(sender: &mut Group, mut receivers: [&mut Group; 2], text: &[u8]) -> Result<(), Error> {
        let message = sender.encrypt(text)?;
        let mut bad = message.clone();
        if let Some(last) = bad.last_mut() {
            *last ^= 1;
        }
        for receiver in &mut receivers {
            if receiver.process(&bad).map(|_| ()) != Err(Error::Rejected) {
                return Err(Error::Rejected);
            }
            match receiver.process(&message)? {
                Processed::Application { plaintext, .. } if plaintext.expose_secret() == text => {}
                _ => return Err(Error::Rejected),
            }
        }
        Ok(())
    }

    fn commit(receiver: &mut Group, bytes: &[u8]) -> Result<bool, Error> {
        match receiver.process(bytes)? {
            Processed::Commit(view) => {
                let removes_self = view.removes_self();
                receiver.merge_staged(&[])?;
                Ok(removes_self)
            }
            _ => Err(Error::Rejected),
        }
    }

    /// The round trip of the header, over the operating system's randomness.
    #[allow(clippy::too_many_lines)] // one scenario, as the header states it
    fn round_trip(plaintext: &[u8]) -> Result<(), Error> {
        let reject = || Error::Rejected;
        let alice = Client::generate(b"alice")?;
        let mut bob = Client::generate(b"bob")?;
        let mut carol = Client::generate(b"carol")?;
        let (alice_fp, bob_fp, carol_fp) = (
            alice.fingerprint()?,
            bob.fingerprint()?,
            carol.fingerprint()?,
        );
        let trust =
            |client: &mut Client, fingerprint: &[u8; 32]| -> Result<TrustedKeyPackage, Error> {
                let package = client
                    .key_packages(1)?
                    .into_iter()
                    .next()
                    .ok_or_else(reject)?;
                TrustedKeyPackage::verify(parse_key_package(&package)?, fingerprint)
            };
        let (bob_trusted, carol_trusted) =
            (trust(&mut bob, &bob_fp)?, trust(&mut carol, &carol_fp)?);
        let mut alice_group = Group::create(&alice)?;
        let out = alice_group.add(&[bob_trusted, carol_trusted])?;
        alice_group.confirm_commit()?;
        let welcome = out.welcome().ok_or_else(reject)?;
        let mut bob_group = bob.join(welcome)?.accept(&mut bob, &alice_fp)?;
        let mut carol_group = carol.join(welcome)?.accept(&mut carol, &alice_fp)?;
        if bob_group.epoch_authenticator() != alice_group.epoch_authenticator()
            || carol_group.epoch_authenticator() != alice_group.epoch_authenticator()
        {
            return Err(reject());
        }
        // Three messages each way, built from the plaintext and a counter.
        for counter in 0u8..3 {
            let text = [plaintext, &[counter]].concat();
            send(&mut alice_group, [&mut bob_group, &mut carol_group], &text)?;
            send(&mut bob_group, [&mut alice_group, &mut carol_group], &text)?;
            send(&mut carol_group, [&mut alice_group, &mut bob_group], &text)?;
        }
        // Alice removes Carol; Bob merges it and Carol learns she is out.
        let removal = alice_group.remove(&[carol_group.leaf_index()])?;
        if commit(&mut bob_group, removal.commit())? {
            return Err(reject());
        }
        if !commit(&mut carol_group, removal.commit())? || carol_group.is_active() {
            return Err(reject());
        }
        alice_group.confirm_commit()?;
        if carol_group.encrypt(b"late").is_ok() || alice_group.members()?.len() != 2 {
            return Err(reject());
        }
        // Bob updates his key; Alice merges it.
        let update = bob_group.self_update()?;
        if commit(&mut alice_group, update.commit())? {
            return Err(reject());
        }
        bob_group.confirm_commit()?;
        if bob_group.epoch_authenticator() != alice_group.epoch_authenticator()
            || bob_group
                .members()?
                .iter()
                .all(|m| m.fingerprint() != bob_fp)
        {
            return Err(reject());
        }
        // Export and import everything under a fresh key; the restored groups continue.
        let key = aead::generate_key()?;
        let restored_client = Client::import(&key, &alice.export(&key)?)?;
        if restored_client.fingerprint()? != alice_fp {
            return Err(reject());
        }
        let mut alice_group = Group::import(&key, &alice_group.export(&key)?)?;
        let mut bob_group = Group::import(&key, &bob_group.export(&key)?)?;
        let message = alice_group.encrypt(b"ping")?;
        match bob_group.process(&message)? {
            Processed::Application { plaintext, .. } if plaintext.expose_secret() == b"ping" => {}
            _ => return Err(reject()),
        }
        let message = bob_group.encrypt(b"pong")?;
        match alice_group.process(&message)? {
            Processed::Application { plaintext, .. } if plaintext.expose_secret() == b"pong" => {}
            _ => return Err(reject()),
        }
        Ok(())
    }

    #[test]
    fn the_rust_runner_runs_every_case() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut ran = 0usize;
        let mut failures = Vec::new();
        for line in &lines {
            match run_line(line) {
                Ok(()) => ran += 1,
                Err(e) => {
                    let name: Vec<&str> = line.split(' ').take(2).collect();
                    failures.push(format!("{}: {e}", name.join(" ")));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} case(s) failed:\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert_eq!(ran, lines.len(), "ran {ran} of {} cases", lines.len());
        println!("mls cases: {}", lines.len());
        Ok(())
    }

    fn op_of(line: &str) -> &str {
        line.split(' ').next().unwrap_or_default()
    }

    fn expect_of(line: &str) -> &str {
        line.rsplit(' ').next().unwrap_or_default()
    }

    /// The instrument checks: the runner must fail on an unknown op, a wrong token count, a
    /// wrong expectation and a wrong code.
    #[test]
    fn the_runner_fails_on_what_it_must() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let first_of = |op: &str, ok: bool| -> Result<&str, String> {
            lines
                .iter()
                .copied()
                .find(|l| l.split(' ').next() == Some(op) && expect_of(l).starts_with("ERR:") != ok)
                .ok_or_else(|| format!("no `{op}` line"))
        };
        let good = first_of("mls_member_fingerprint", true)?;
        run_line(good)?;
        assert!(
            run_line(&good.replacen("mls_member_fingerprint", "mls_member_fingerprinu", 1))
                .is_err()
        );
        assert!(run_line(&format!("{good} aa")).is_err());
        assert!(run_line("mls_member_fingerprint only-two").is_err());
        let mut wrong: Vec<&str> = good.split(' ').collect();
        wrong.pop();
        wrong.push("00");
        assert!(run_line(&wrong.join(" ")).is_err());
        // A line that must fail must not pass with another code or with bytes.
        for op in ["mls_key_package_info", "mls_group_process"] {
            let failing = first_of(op, false)?;
            run_line(failing)?;
            let mut tokens: Vec<&str> = failing.split(' ').collect();
            tokens.pop();
            tokens.push("ERR:3");
            assert!(
                run_line(&tokens.join(" ")).is_err(),
                "a matching line must not pass with another code"
            );
            tokens.pop();
            tokens.push("00");
            assert!(run_line(&tokens.join(" ")).is_err());
        }
        // An op of the first file is unknown here, and a round trip needs OK.
        assert!(run_line("hash_sha256_digest id 00 00").is_err());
        assert!(run_line("rt_mls id 00 ERR:1").is_err());
        assert!(run_line("rt_mls id OK").is_err());
        // A line the producer would never write: the runner computes, it does not trust.
        let positive = first_of("mls_group_process", true)?;
        let mut tokens: Vec<&str> = positive.split(' ').collect();
        tokens.pop();
        tokens.push("ERR:1");
        assert!(run_line(&tokens.join(" ")).is_err());
        let mut tokens: Vec<&str> = positive.split(' ').collect();
        tokens.pop();
        tokens.push("00");
        assert!(run_line(&tokens.join(" ")).is_err());
        Ok(())
    }

    #[test]
    fn every_op_appears_and_every_failing_op_has_an_error_case() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut count: BTreeMap<&str, usize> = BTreeMap::new();
        let mut errors: BTreeMap<&str, usize> = BTreeMap::new();
        for line in &lines {
            *count.entry(op_of(line)).or_default() += 1;
            if expect_of(line).starts_with("ERR:") {
                *errors.entry(op_of(line)).or_default() += 1;
            }
        }
        let known: BTreeSet<&str> = cross_language::MLS_OPS.iter().copied().collect();
        assert_eq!(known.len(), cross_language::MLS_OPS.len());
        let present: BTreeSet<&str> = count.keys().copied().collect();
        assert_eq!(present, known, "the file's ops differ from MLS_OPS");
        let header: String = text
            .lines()
            .filter(|l| l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        for op in &known {
            assert!(header.contains(op), "the header does not document `{op}`");
        }
        // `mls_member_fingerprint` takes any identity and any 32-byte key: it has no error.
        for op in known
            .iter()
            .filter(|op| !op.starts_with("rt_") && **op != "mls_member_fingerprint")
        {
            assert!(
                errors.get(op).copied().unwrap_or(0) > 0,
                "`{op}` has no ERR case"
            );
        }
        // Every ERR is code 1 (Rejected).
        for line in &lines {
            if let Some(code) = expect_of(line).strip_prefix("ERR:") {
                assert_eq!(code, "1", "{}", abbreviate(line));
            }
        }
        // Positive cases of every deterministic op exist, except the key package: a recorded
        // key package expires, so the file holds only its mutations (positive parsing is the
        // round trip's).
        for op in known
            .iter()
            .filter(|op| !op.starts_with("rt_") && **op != "mls_key_package_info")
        {
            assert!(
                lines
                    .iter()
                    .any(|l| op_of(l) == *op && !expect_of(l).starts_with("ERR:")),
                "`{op}` has no positive case"
            );
        }
        // The file holds no key package that parses: every `mls_key_package_info` line is ERR.
        for line in lines.iter().filter(|l| op_of(l) == "mls_key_package_info") {
            assert_eq!(expect_of(line), "ERR:1", "{}", abbreviate(line));
        }
        Ok(())
    }

    #[test]
    fn ids_are_unique_per_op_and_the_count_matches() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut seen = BTreeSet::new();
        for line in &lines {
            let mut tokens = line.split(' ');
            let key = (
                tokens.next().unwrap_or_default(),
                tokens.next().unwrap_or_default(),
            );
            assert!(seen.insert(key), "{} {} appears twice", key.0, key.1);
        }
        assert_eq!(seen.len(), lines.len());
        Ok(())
    }
}

// ---- The pairing file --------------------------------------------------------------------------

mod pairing_file {
    use std::collections::{BTreeMap, BTreeSet};

    use lunecrypto::kem::mlkem1024;
    use lunecrypto::pairing::{self, OneTimeSecret, Responder, SavedKey};
    use lunecrypto::{Error, hash};
    use lunecrypto_testkit::cross_language;

    use super::{TestResult, abbreviate, bytes, check_line, expect_bytes, non_comment_lines};

    fn committed() -> Result<String, String> {
        let path = cross_language::pairing_path();
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    }

    #[test]
    fn the_pairing_file_is_what_the_library_writes() -> TestResult {
        let text = committed()?;
        let regenerated = cross_language::generate_pairing()?;
        assert!(
            regenerated == text,
            "the library no longer produces the committed pairing file (a format change, hard rule 9: bump the version)"
        );
        assert!(
            cross_language::generate_pairing()? == regenerated,
            "two runs of the producer differ"
        );
        assert!(
            text.len() <= 2 * 1024 * 1024,
            "the file is {} bytes",
            text.len()
        );
        assert!(text.ends_with('\n') && !text.ends_with("\n\n"));
        Ok(())
    }

    #[test]
    fn every_line_obeys_the_line_rule() -> TestResult {
        let text = committed()?;
        for (number, line) in text.lines().enumerate() {
            check_line(line).map_err(|e| format!("line {}: {e}", number + 1))?;
        }
        assert_ne!(non_comment_lines(&text).len(), 0);
        Ok(())
    }

    /// The `pairing_respond` op through the facade: `args` in the order of the file's header,
    /// without the kind.
    fn respond(kind: &str, args: &[Vec<u8>; 7]) -> Result<Vec<u8>, Error> {
        let [seed, message, psk, psk_id, context, transcript, peer_tag] = args;
        let responder = Responder::from_key(mlkem1024::DecapsulationKey::try_from_slice(seed)?);
        let exchange = if kind == "1" {
            let secret = OneTimeSecret::try_from_slice(psk)?;
            responder.respond(message, &secret, psk_id, context)?
        } else {
            let saved = SavedKey::try_from_slice(psk)?;
            responder.respond_reconnect(message, &saved, psk_id, context)?
        };
        let transcript: &[u8; 64] = transcript
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidParameter)?;
        let unconfirmed = exchange.bind_transcript(transcript)?;
        let mut out = unconfirmed.confirmation_tag().to_vec();
        let confirmed = unconfirmed.confirm(peer_tag)?;
        out.extend_from_slice(confirmed.send_key().expose_secret());
        out.extend_from_slice(confirmed.receive_key().expose_secret());
        out.extend_from_slice(confirmed.comparison_secret().expose_secret());
        out.extend_from_slice(confirmed.saved_key().expose_secret());
        Ok(out)
    }

    /// The Rust runner's own dispatcher for the pairing ops (the producer's is
    /// `cross_language::execute_pairing`).
    fn run_line(line: &str) -> TestResult {
        let tokens: Vec<&str> = line.split(' ').collect();
        let [op, _id, args @ .., expect] = tokens.as_slice() else {
            return Err("fewer than three tokens".to_string());
        };
        match (*op, args) {
            ("pairing_respond", [seed, kind, rest @ ..]) if rest.len() == 6 => {
                if !matches!(*kind, "1" | "2") {
                    return Err(format!("kind `{kind}`"));
                }
                let mut fields = vec![bytes(seed)?];
                for token in rest {
                    fields.push(bytes(token)?);
                }
                let fields: [Vec<u8>; 7] = fields
                    .try_into()
                    .map_err(|_| "not seven byte arguments".to_string())?;
                expect_bytes(expect, respond(kind, &fields))
            }
            ("rt_pairing", [psk_id, context]) => {
                if *expect != "OK" {
                    return Err(format!("a round trip expects OK, not {expect}"));
                }
                round_trip(&bytes(psk_id)?, &bytes(context)?)
                    .map_err(|e| format!("round trip failed: {e:?}"))
            }
            (op, args) => Err(format!("unknown op `{op}` with {} arguments", args.len())),
        }
    }

    /// Binds the hash of the message on both sides and exchanges the tags.
    fn finish(
        message: &[u8],
        initiator: pairing::Exchange,
        responder: pairing::Exchange,
    ) -> Result<(pairing::Confirmed, pairing::Confirmed), Error> {
        let transcript = hash::sha512::digest(message);
        let initiator = initiator.bind_transcript(&transcript)?;
        let responder = responder.bind_transcript(&transcript)?;
        let (initiator_tag, responder_tag) =
            (initiator.confirmation_tag(), responder.confirmation_tag());
        let initiator = initiator.confirm(&responder_tag)?;
        let responder = responder.confirm(&initiator_tag)?;
        assert_eq!(initiator.send_key(), responder.receive_key());
        assert_eq!(initiator.receive_key(), responder.send_key());
        assert_eq!(initiator.comparison_secret(), responder.comparison_secret());
        assert_eq!(initiator.saved_key(), responder.saved_key());
        Ok((initiator, responder))
    }

    /// The round trip of the file's header; every key and random byte from the OS generator.
    fn round_trip(psk_id: &[u8], context: &[u8]) -> Result<(), Error> {
        let secret = pairing::generate_one_time_secret()?;
        let first_pairing = || -> Result<_, Error> {
            let responder = Responder::generate()?;
            let (message, initiator) =
                pairing::initiate(&responder.public_key(), &secret, psk_id, context)?;
            Ok((responder, message, initiator))
        };
        let (responder, message, initiator) = first_pairing()?;
        let responder = responder.respond(&message, &secret, psk_id, context)?;
        let (first, peer) = finish(&message, initiator, responder)?;

        let responder = Responder::generate()?;
        let public = responder.public_key();
        let (message, initiator) =
            pairing::initiate_reconnect(&public, first.saved_key(), psk_id, context)?;
        let responder = responder.respond_reconnect(&message, peer.saved_key(), psk_id, context)?;
        finish(&message, initiator, responder)?;

        // A changed last byte of the message, then a changed tag: both refused at confirm.
        let (responder, mut message, initiator) = first_pairing()?;
        if let Some(byte) = message.last_mut() {
            *byte ^= 1;
        }
        let responder = responder.respond(&message, &secret, psk_id, context)?;
        let changed_message = finish(&message, initiator, responder).map(|_| ());

        let (responder, message, initiator) = first_pairing()?;
        let responder = responder.respond(&message, &secret, psk_id, context)?;
        let transcript = hash::sha512::digest(&message);
        let initiator = initiator.bind_transcript(&transcript)?;
        let mut tag = responder.bind_transcript(&transcript)?.confirmation_tag();
        if let Some(byte) = tag.first_mut() {
            *byte ^= 1;
        }
        let changed_tag = initiator.confirm(&tag).map(|_| ());

        assert_eq!(changed_message, Err(Error::Rejected));
        assert_eq!(changed_tag, Err(Error::Rejected));
        Ok(())
    }

    #[test]
    fn the_rust_runner_runs_every_case() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut ran = 0usize;
        let mut failures = Vec::new();
        for line in &lines {
            match run_line(line) {
                Ok(()) => ran += 1,
                Err(e) => {
                    let name: Vec<&str> = line.split(' ').take(2).collect();
                    failures.push(format!("{}: {e}", name.join(" ")));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} case(s) failed:\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert_eq!(ran, lines.len(), "ran {ran} of {} cases", lines.len());
        println!("pairing cases: {}", lines.len());
        Ok(())
    }

    fn op_of(line: &str) -> &str {
        line.split(' ').next().unwrap_or_default()
    }

    fn expect_of(line: &str) -> &str {
        line.rsplit(' ').next().unwrap_or_default()
    }

    /// The instrument checks: the runner must fail on an unknown op, a wrong token count, a
    /// wrong expectation and a wrong code.
    #[test]
    fn the_runner_fails_on_what_it_must() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let first_of = |ok: bool| -> Result<&str, String> {
            lines
                .iter()
                .copied()
                .find(|l| op_of(l) == "pairing_respond" && expect_of(l).starts_with("ERR:") != ok)
                .ok_or_else(|| "no `pairing_respond` line".to_string())
        };
        let replaced = |line: &str, expect: &str| {
            let mut tokens: Vec<&str> = line.split(' ').collect();
            tokens.pop();
            tokens.push(expect);
            tokens.join(" ")
        };
        let good = first_of(true)?;
        run_line(good)?;
        assert!(run_line(&good.replacen("pairing_respond", "pairing_respone", 1)).is_err());
        assert!(run_line(&format!("{good} aa")).is_err());
        assert!(run_line("pairing_respond only-two").is_err());
        assert!(run_line(&replaced(good, "00")).is_err());
        assert!(run_line(&replaced(good, "ERR:1")).is_err());
        let failing = first_of(false)?;
        run_line(failing)?;
        assert!(run_line(&replaced(failing, "ERR:3")).is_err());
        assert!(run_line(&replaced(failing, "00")).is_err());
        assert!(run_line("hash_sha256_digest id 00 00").is_err());
        assert!(run_line("rt_pairing id 64 - ERR:1").is_err());
        assert!(run_line("rt_pairing id 64 OK").is_err());
        // A round trip that cannot succeed (an empty psk_id) fails the line.
        assert!(run_line("rt_pairing id - - OK").is_err());
        Ok(())
    }

    #[test]
    fn every_op_appears_and_both_kinds_and_codes_are_covered() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut present: BTreeSet<&str> = BTreeSet::new();
        let mut codes: BTreeSet<&str> = BTreeSet::new();
        let mut positive: BTreeMap<&str, usize> = BTreeMap::new();
        for line in &lines {
            present.insert(op_of(line));
            if let Some(code) = expect_of(line).strip_prefix("ERR:") {
                assert_eq!(op_of(line), "pairing_respond", "{}", abbreviate(line));
                codes.insert(code);
            } else if op_of(line) == "pairing_respond" {
                *positive
                    .entry(line.split(' ').nth(3).unwrap_or_default())
                    .or_default() += 1;
            }
        }
        let known: BTreeSet<&str> = cross_language::PAIRING_OPS.iter().copied().collect();
        assert_eq!(known.len(), cross_language::PAIRING_OPS.len());
        assert_eq!(present, known, "the file's ops differ from PAIRING_OPS");
        let header: String = text
            .lines()
            .filter(|l| l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        for op in &known {
            assert!(header.contains(op), "the header does not document `{op}`");
        }
        assert_eq!(codes, BTreeSet::from(["1", "3"]));
        assert_eq!(positive, BTreeMap::from([("1", 3), ("2", 3)]));
        Ok(())
    }

    #[test]
    fn ids_are_unique_per_op_and_the_count_matches() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut seen = BTreeSet::new();
        for line in &lines {
            let mut tokens = line.split(' ');
            let key = (
                tokens.next().unwrap_or_default(),
                tokens.next().unwrap_or_default(),
            );
            assert!(seen.insert(key), "{} {} appears twice", key.0, key.1);
        }
        assert_eq!(seen.len(), lines.len());
        Ok(())
    }
}

// ---- The signature and MAC file ----------------------------------------------------------------

mod sign_mac_file {
    use std::collections::{BTreeMap, BTreeSet};

    use lunecrypto::Error;
    use lunecrypto::mac::{hmac_sha512, legacy_hmac_sha1};
    use lunecrypto::sign::{ecdsa_p256, mldsa44};
    use lunecrypto_testkit::cross_language;

    use super::{
        TestResult, abbreviate, bytes, check_line, expect_bytes, expect_status, non_comment_lines,
        refused,
    };

    fn committed() -> Result<String, String> {
        let path = cross_language::sign_mac_path();
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    }

    #[test]
    fn the_sign_mac_file_is_what_the_library_writes() -> TestResult {
        let text = committed()?;
        let regenerated = cross_language::generate_sign_mac()?;
        assert!(
            regenerated == text,
            "the library no longer produces the committed signature and MAC file (a format change, hard rule 9)"
        );
        assert!(
            cross_language::generate_sign_mac()? == regenerated,
            "two runs of the producer differ"
        );
        assert!(
            text.len() <= 2 * 1024 * 1024,
            "the file is {} bytes",
            text.len()
        );
        assert!(text.ends_with('\n') && !text.ends_with("\n\n"));
        Ok(())
    }

    #[test]
    fn every_line_obeys_the_line_rule() -> TestResult {
        let text = committed()?;
        for (number, line) in text.lines().enumerate() {
            check_line(line).map_err(|e| format!("line {}: {e}", number + 1))?;
        }
        assert_ne!(non_comment_lines(&text).len(), 0);
        Ok(())
    }

    /// Signs and verifies with keys from the OS generator, then the two one-bit changes.
    fn round_trip_of(
        sig: &[u8],
        msg: &[u8],
        verify: impl Fn(&[u8], &[u8]) -> Result<(), Error>,
    ) -> TestResult {
        verify(msg, sig).map_err(|e| format!("own signature refused: {e}"))?;
        let mut bad = sig.to_vec();
        if let Some(b) = bad.last_mut() {
            *b ^= 1;
        }
        refused(verify(msg, &bad), "flipped signature")?;
        let mut other = msg.to_vec();
        other.push(0);
        refused(verify(&other, sig), "altered message")
    }

    fn round_trip(op: &str, msg: &[u8]) -> TestResult {
        let error = |e: Error| e.to_string();
        if op == "rt_sign_mldsa44" {
            let key = mldsa44::generate_key().map_err(error)?;
            let public = mldsa44::verifying_key(&key);
            let sig = mldsa44::sign(&key, msg).map_err(error)?;
            round_trip_of(&sig, msg, |m, s| mldsa44::verify(&public, m, s))
        } else {
            let key = ecdsa_p256::generate_key().map_err(error)?;
            let public = ecdsa_p256::verifying_key(&key).map_err(error)?;
            let sig = ecdsa_p256::sign(&key, msg).map_err(error)?;
            round_trip_of(&sig, msg, |m, s| ecdsa_p256::verify(&public, m, s))
        }
    }

    /// The Rust runner's own dispatcher (the producer's is `cross_language::execute_sign_mac`).
    fn run_line(line: &str) -> TestResult {
        let tokens: Vec<&str> = line.split(' ').collect();
        let [op, _id, args @ .., expect] = tokens.as_slice() else {
            return Err("fewer than three tokens".to_string());
        };
        let args = args
            .iter()
            .map(|token| bytes(token))
            .collect::<Result<Vec<_>, _>>()?;
        match (*op, args.as_slice()) {
            ("mac_hmac_sha512_compute", [key, data]) => expect_bytes(
                expect,
                hmac_sha512::Key::try_from_slice(key)
                    .and_then(|k| hmac_sha512::compute(&k, data))
                    .map(|t| t.as_bytes().to_vec()),
            ),
            ("mac_hmac_sha512_verify", [key, data, tag]) => expect_status(
                expect,
                hmac_sha512::Key::try_from_slice(key)
                    .and_then(|k| hmac_sha512::verify(&k, data, tag)),
            ),
            ("mac_legacy_hmac_sha1_compute", [key, data]) => expect_bytes(
                expect,
                legacy_hmac_sha1::Key::try_from_slice(key)
                    .and_then(|k| legacy_hmac_sha1::compute(&k, data))
                    .map(|t| t.as_bytes().to_vec()),
            ),
            ("mac_legacy_hmac_sha1_verify", [key, data, tag]) => expect_status(
                expect,
                legacy_hmac_sha1::Key::try_from_slice(key)
                    .and_then(|k| legacy_hmac_sha1::verify(&k, data, tag)),
            ),
            ("sign_mldsa44_verifying_key", [seed]) => expect_bytes(
                expect,
                mldsa44::SigningKey::try_from_slice(seed)
                    .map(|k| mldsa44::verifying_key(&k).as_bytes().to_vec()),
            ),
            ("sign_mldsa44_verify", [key, msg, sig]) => expect_status(
                expect,
                mldsa44::VerifyingKey::try_from_slice(key)
                    .and_then(|k| mldsa44::verify(&k, msg, sig)),
            ),
            ("sign_ecdsa_p256_signing_key_import", [key]) => expect_status(
                expect,
                ecdsa_p256::SigningKey::try_from_slice(key).map(|_| ()),
            ),
            ("sign_ecdsa_p256_verifying_key_import", [key]) => expect_status(
                expect,
                ecdsa_p256::VerifyingKey::try_from_slice(key).map(|_| ()),
            ),
            ("sign_ecdsa_p256_verifying_key", [key]) => expect_bytes(
                expect,
                ecdsa_p256::SigningKey::try_from_slice(key)
                    .and_then(|k| ecdsa_p256::verifying_key(&k))
                    .map(|k| k.as_bytes().to_vec()),
            ),
            ("sign_ecdsa_p256_verify", [key, msg, sig]) => expect_status(
                expect,
                ecdsa_p256::VerifyingKey::try_from_slice(key)
                    .and_then(|k| ecdsa_p256::verify(&k, msg, sig)),
            ),
            (op @ ("rt_sign_mldsa44" | "rt_sign_ecdsa_p256"), [msg]) => {
                if *expect != "OK" {
                    return Err(format!("a round trip expects OK, not {expect}"));
                }
                round_trip(op, msg)
            }
            (op, args) => Err(format!("unknown op `{op}` with {} arguments", args.len())),
        }
    }

    #[test]
    fn the_rust_runner_runs_every_case() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut ran = 0usize;
        let mut failures = Vec::new();
        for line in &lines {
            match run_line(line) {
                Ok(()) => ran += 1,
                Err(e) => {
                    let name: Vec<&str> = line.split(' ').take(2).collect();
                    failures.push(format!("{}: {e}", name.join(" ")));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} case(s) failed:\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert_eq!(ran, lines.len(), "ran {ran} of {} cases", lines.len());
        println!("signature and MAC cases: {}", lines.len());
        Ok(())
    }

    fn op_of(line: &str) -> &str {
        line.split(' ').next().unwrap_or_default()
    }

    fn expect_of(line: &str) -> &str {
        line.rsplit(' ').next().unwrap_or_default()
    }

    /// The instrument checks: the runner must fail on an unknown op, a wrong token count, a
    /// wrong expectation and a wrong code.
    #[test]
    fn the_runner_fails_on_what_it_must() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let first_of = |ok: bool| -> Result<&str, String> {
            lines
                .iter()
                .copied()
                .find(|l| {
                    op_of(l) == "sign_ecdsa_p256_verify" && expect_of(l).starts_with("ERR:") != ok
                })
                .ok_or_else(|| "no `sign_ecdsa_p256_verify` line".to_string())
        };
        let replaced = |line: &str, expect: &str| {
            let mut tokens: Vec<&str> = line.split(' ').collect();
            tokens.pop();
            tokens.push(expect);
            tokens.join(" ")
        };
        let good = first_of(true)?;
        run_line(good)?;
        assert!(
            run_line(&good.replacen("sign_ecdsa_p256_verify", "sign_ecdsa_p256_verif", 1)).is_err()
        );
        assert!(run_line(&format!("{good} aa")).is_err());
        assert!(run_line("sign_ecdsa_p256_verify only-two").is_err());
        assert!(run_line(&replaced(good, "00")).is_err());
        assert!(run_line(&replaced(good, "ERR:1")).is_err());
        let failing = first_of(false)?;
        run_line(failing)?;
        assert!(run_line(&replaced(failing, "ERR:3")).is_err());
        assert!(run_line(&replaced(failing, "OK")).is_err());
        assert!(run_line("hash_sha256_digest id 00 00").is_err());
        assert!(run_line("rt_sign_mldsa44 id - ERR:1").is_err());
        Ok(())
    }

    #[test]
    fn every_op_appears_and_the_negatives_are_there() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let present: BTreeSet<&str> = lines.iter().map(|l| op_of(l)).collect();
        let known: BTreeSet<&str> = cross_language::SIGN_MAC_OPS.iter().copied().collect();
        assert_eq!(known.len(), cross_language::SIGN_MAC_OPS.len());
        assert_eq!(present, known, "the file's ops differ from SIGN_MAC_OPS");
        let header: String = text
            .lines()
            .filter(|l| l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        for op in &known {
            assert!(header.contains(op), "the header does not document `{op}`");
        }

        // The negatives the plan names, by op and case id, each expecting ERR:1.
        let outcomes: BTreeMap<(&str, &str), &str> = lines
            .iter()
            .map(|l| {
                let mut tokens = l.split(' ');
                let op = tokens.next().unwrap_or_default();
                let id = tokens.next().unwrap_or_default();
                ((op, id), expect_of(l))
            })
            .collect();
        let refused = [
            ("mac_hmac_sha512_compute", "empty-key"),
            ("mac_hmac_sha512_verify", "tag-truncate-1"),
            ("mac_hmac_sha512_verify", "wrong-message"),
            ("mac_hmac_sha512_verify", "wrong-key"),
            ("mac_legacy_hmac_sha1_compute", "empty-key"),
            ("mac_legacy_hmac_sha1_verify", "tag-truncate-1"),
            ("mac_legacy_hmac_sha1_verify", "wrong-message"),
            ("mac_legacy_hmac_sha1_verify", "wrong-key"),
            ("sign_mldsa44_verify", "wrong-message"),
            ("sign_mldsa44_verify", "wrong-key"),
            ("sign_ecdsa_p256_signing_key_import", "zero"),
            ("sign_ecdsa_p256_signing_key_import", "order"),
            ("sign_ecdsa_p256_verifying_key_import", "compressed-33"),
            (
                "sign_ecdsa_p256_verifying_key_import",
                "compressed-padded-65",
            ),
            ("sign_ecdsa_p256_verifying_key_import", "off-curve"),
            ("sign_ecdsa_p256_verify", "der-trailing-byte"),
            ("sign_ecdsa_p256_verify", "der-non-minimal-integer"),
            ("sign_ecdsa_p256_verify", "der-raw-64"),
            ("sign_ecdsa_p256_verify", "wrong-message"),
            ("sign_ecdsa_p256_verify", "wrong-key"),
        ];
        for case in refused {
            assert_eq!(outcomes.get(&case), Some(&"ERR:1"), "{case:?}");
        }
        let high_s = outcomes.iter().any(|((op, id), expect)| {
            *op == "sign_ecdsa_p256_verify" && id.starts_with("go-high-s-") && *expect == "OK"
        });
        assert!(high_s, "no accepted high-s signature");
        for line in &lines {
            let expect = expect_of(line);
            assert!(
                !expect.starts_with("ERR:") || expect == "ERR:1",
                "{}",
                abbreviate(line)
            );
        }
        Ok(())
    }

    #[test]
    fn ids_are_unique_per_op_and_the_count_matches() -> TestResult {
        let text = committed()?;
        let lines = non_comment_lines(&text);
        let mut seen = BTreeSet::new();
        for line in &lines {
            let mut tokens = line.split(' ');
            let key = (
                tokens.next().unwrap_or_default(),
                tokens.next().unwrap_or_default(),
            );
            assert!(seen.insert(key), "{} {} appears twice", key.0, key.1);
        }
        assert_eq!(seen.len(), lines.len());
        Ok(())
    }
}
