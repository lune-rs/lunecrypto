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
    assert!(!non_comment_lines(&text).is_empty());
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
        assert!(!non_comment_lines(&text).is_empty());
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
