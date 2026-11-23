//! The cross-language vector file (D63): `goldens/cross_language_v1.txt`, one case per line,
//! run by the Rust, C, Go and JS bindings.
//!
//! [`generate`] writes the file from the library alone: inputs come from `_with_rng` under
//! [`FixedRng`] seeds, the four format goldens' cases are reused, every negative case is a
//! mutation of a positive one, and **every expectation is what the facade returns** for
//! the line's arguments ([`execute`]). The only hand-written data are seeds, plaintexts,
//! contexts, mutation positions and the well-known low-order X25519 points.
//!
//! The file is frozen like the goldens (hard rule 9): `tests/cross_language.rs` asserts it
//! equals [`generate`] byte for byte, so a change of library behaviour fails there and is
//! never fixed by regenerating the file.
//!
//! `cargo run -p lunecrypto-testkit --bin write-cross-language` writes it.

use std::fmt::Write as _;
use std::path::PathBuf;

use lunecrypto::kem::{self, mlkem768, mlkem1024, xwing};
use lunecrypto::sign::{self, ed25519, mldsa65, mldsa87};
use lunecrypto::{Error, aead, hash, kdf, kex, mac, password, sealed};

use crate::goldens;
use crate::rng::FixedRng;

/// Where the committed file lives.
#[must_use]
pub fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/cross_language_v1.txt")
}

/// The comment header of the file: the line rules and every op, with its arguments and
/// expectation. Every runner reads it as the specification of its dispatcher.
const HEADER: &str = "\
# lunecrypto cross-language vectors, format v1 (D63). Frozen: a change of library behaviour
# is a format change (hard rule 9); never regenerate this file to make a runner pass.
# Written by `cargo run -p lunecrypto-testkit --bin write-cross-language` from the facade only.
#
# LINE RULES
#   A line starting with '#' is a comment (printable ASCII, no tab). Every other line is
#   tokens separated by single spaces, no leading or trailing space:
#       <op> <case-id> <arg>... <expect>
#   op: [a-z0-9_]+. case-id: [a-z0-9_-]+. A byte argument is lowercase hex, or '-' for no
#   bytes. A length or code is decimal. <expect> is lowercase hex ('-' for no bytes), OK, or
#   ERR:<decimal code>. A runner fails on an unknown op, a wrong token count, a mismatch,
#   and when the number of cases it ran differs from the number of non-comment lines.
#   Key arguments always have exactly the key's length (a typed key cannot be shorter).
#   ERR:1 is Rejected (every failure caused by bytes from a peer), ERR:3 is InvalidParameter
#   (a caller parameter: a kdf length above 8160). The runner compares the code only.
#
# DETERMINISTIC OPS (the runner calls the function and compares; a Rejected key or box is
# ERR:1)
#   aead_open | aead_xchacha20poly1305_open | aead_aes256gcm_open  <key> <box> <aad>  -> plaintext
#   hash_digest | hash_sha256_digest | hash_sha512_digest | hash_sha3_256_digest | hash_blake3_digest  <data>  -> digest
#   mac_compute | mac_hmac_sha256_compute  <key> <data>  -> tag     (key of at least one byte)
#   mac_verify | mac_hmac_sha256_verify  <key> <data> <tag>  -> OK
#   kdf_derive | kdf_hkdf_sha256_derive  <ikm> <salt> <info> <len>  -> okm
#   kdf_hkdf_sha256_extract  <ikm> <salt>  -> prk
#   kdf_hkdf_sha256_expand  <prk> <info> <len>  -> okm
#   password_verify | password_argon2id_verify  <password> <phc>  -> OK    (<phc> is the ASCII
#       PHC string as bytes; bytes that are not UTF-8 are ERR:1)
#   sign_verifying_key | sign_mldsa65_verifying_key | sign_mldsa87_verifying_key | sign_ed25519_verifying_key  <signing-key>  -> verifying key
#   sign_verify | sign_mldsa65_verify | sign_mldsa87_verify | sign_ed25519_verify  <verifying-key> <msg> <sig>  -> OK
#   sign_ed25519_sign  <signing-key> <msg>  -> signature     (deterministic; ML-DSA signs with fresh randomness)
#   kem_encapsulation_key | kem_xwing_encapsulation_key | kem_mlkem768_encapsulation_key | kem_mlkem1024_encapsulation_key  <decapsulation-key>  -> encapsulation key
#   kem_decapsulate | kem_xwing_decapsulate | kem_mlkem768_decapsulate | kem_mlkem1024_decapsulate  <decapsulation-key> <ciphertext>  -> shared secret
#       (a ciphertext of the right length that was altered is not an error: ML-KEM and
#       X-Wing return a different secret by implicit rejection; the expectation is that secret)
#   kex_public_key  <secret-key>  -> public key
#   kex_respond  <secret-key> <message> <context>  -> shared key
#   kex_x25519_public_key  <secret-key>  -> public key
#   kex_x25519_diffie_hellman  <secret-key> <peer-public-key>  -> shared secret (low-order peer points are ERR:1)
#   sealed_public_key  <secret-key>  -> public key
#   sealed_open  <secret-key> <box> <aad>  -> plaintext
#   error_message  <code>  -> the message text as hex, or '-' when the code has no message
#
# ROUND TRIPS (the runner draws every key and every random byte from its own OS generator;
# the line names only inputs; expect is always OK, meaning: sealing, signing, encapsulating,
# hashing or tagging succeeds, the other side accepts it and recovers the input, and a
# one-bit change of the sealed box, signature, message, tag or password hash is refused
# with ERR:1; for a KEM or kex a one-bit change of the ciphertext or message gives a
# different secret instead, because both return one by implicit rejection)
#   rt_aead | rt_aead_xchacha20poly1305 | rt_aead_aes256gcm  <plaintext> <aad>
#   rt_mac | rt_mac_hmac_sha256  <data>
#   rt_password | rt_password_argon2id  <password>
#   rt_sealed  <plaintext> <aad>
#   rt_sign | rt_sign_mldsa65 | rt_sign_mldsa87 | rt_sign_ed25519  <msg>
#   rt_kem | rt_kem_xwing | rt_kem_mlkem768 | rt_kem_mlkem1024  (no input)
#   rt_kex  <context>
#   rt_kex_x25519  (no input)
";

/// Every op of the file, in the order the header lists them. The test of the file checks
/// that each appears at least once; a runner implements all of them.
pub const OPS: &[&str] = &[
    "aead_open",
    "aead_xchacha20poly1305_open",
    "aead_aes256gcm_open",
    "hash_digest",
    "hash_sha256_digest",
    "hash_sha512_digest",
    "hash_sha3_256_digest",
    "hash_blake3_digest",
    "mac_compute",
    "mac_hmac_sha256_compute",
    "mac_verify",
    "mac_hmac_sha256_verify",
    "kdf_derive",
    "kdf_hkdf_sha256_derive",
    "kdf_hkdf_sha256_extract",
    "kdf_hkdf_sha256_expand",
    "password_verify",
    "password_argon2id_verify",
    "sign_verifying_key",
    "sign_mldsa65_verifying_key",
    "sign_mldsa87_verifying_key",
    "sign_ed25519_verifying_key",
    "sign_verify",
    "sign_mldsa65_verify",
    "sign_mldsa87_verify",
    "sign_ed25519_verify",
    "sign_ed25519_sign",
    "kem_encapsulation_key",
    "kem_xwing_encapsulation_key",
    "kem_mlkem768_encapsulation_key",
    "kem_mlkem1024_encapsulation_key",
    "kem_decapsulate",
    "kem_xwing_decapsulate",
    "kem_mlkem768_decapsulate",
    "kem_mlkem1024_decapsulate",
    "kex_public_key",
    "kex_respond",
    "kex_x25519_public_key",
    "kex_x25519_diffie_hellman",
    "sealed_public_key",
    "sealed_open",
    "error_message",
    "rt_aead",
    "rt_aead_xchacha20poly1305",
    "rt_aead_aes256gcm",
    "rt_mac",
    "rt_mac_hmac_sha256",
    "rt_password",
    "rt_password_argon2id",
    "rt_sealed",
    "rt_sign",
    "rt_sign_mldsa65",
    "rt_sign_mldsa87",
    "rt_sign_ed25519",
    "rt_kem",
    "rt_kem_xwing",
    "rt_kem_mlkem768",
    "rt_kem_mlkem1024",
    "rt_kex",
    "rt_kex_x25519",
];

// ---- Encoding helpers ---------------------------------------------------------------------

/// Bytes as a token: lowercase hex, or `-` for no bytes.
fn hx(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_string()
    } else {
        hex::encode(bytes)
    }
}

/// A byte token back to bytes.
fn unhex(token: &str) -> Result<Vec<u8>, String> {
    if token == "-" {
        return Ok(Vec::new());
    }
    hex::decode(token).map_err(|e| format!("bad hex token: {e}"))
}

fn number(token: &str) -> Result<usize, String> {
    token
        .parse::<usize>()
        .map_err(|e| format!("bad number token `{token}`: {e}"))
}

fn code(error: Error) -> String {
    format!("ERR:{}", error.code())
}

fn bytes_outcome(result: Result<Vec<u8>, Error>) -> String {
    result.map_or_else(code, |bytes| hx(&bytes))
}

fn status_outcome(result: Result<(), Error>) -> String {
    result.map_or_else(code, |()| "OK".to_string())
}

/// The arguments of a line, by position.
struct Args<'a>(&'a [String]);

impl Args<'_> {
    fn bytes(&self, index: usize) -> Result<Vec<u8>, String> {
        unhex(
            self.0
                .get(index)
                .ok_or_else(|| format!("missing argument {index}"))?,
        )
    }

    fn number(&self, index: usize) -> Result<usize, String> {
        number(
            self.0
                .get(index)
                .ok_or_else(|| format!("missing argument {index}"))?,
        )
    }

    /// Fails unless the line has exactly `count` arguments.
    fn arity(&self, op: &str, count: usize) -> Result<(), String> {
        if self.0.len() == count {
            Ok(())
        } else {
            Err(format!("{op}: {} arguments, want {count}", self.0.len()))
        }
    }
}

// ---- The producer's dispatcher: arguments in, the facade's answer out ----------------------

/// Per-algorithm functions for the families that repeat over modules with the same shape.
macro_rules! sign_ops {
    ($module:ident, $verifying_key:ident, $verify:ident) => {
        fn $verifying_key(key: &[u8]) -> Result<Vec<u8>, Error> {
            let key = $module::SigningKey::try_from_slice(key)?;
            Ok($module::verifying_key(&key).as_bytes().to_vec())
        }

        fn $verify(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
            let key = $module::VerifyingKey::try_from_slice(key)?;
            $module::verify(&key, msg, sig)
        }
    };
}

sign_ops!(sign, sign_default_verifying_key, sign_default_verify);
sign_ops!(mldsa65, sign_mldsa65_vk, sign_mldsa65_verify);
sign_ops!(mldsa87, sign_mldsa87_vk, sign_mldsa87_verify);
sign_ops!(ed25519, sign_ed25519_vk, sign_ed25519_verify);

macro_rules! kem_ops {
    ($module:ident, $encapsulation_key:ident, $decapsulate:ident) => {
        fn $encapsulation_key(key: &[u8]) -> Result<Vec<u8>, Error> {
            let key = $module::DecapsulationKey::try_from_slice(key)?;
            Ok($module::encapsulation_key(&key).as_bytes().to_vec())
        }

        fn $decapsulate(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
            let key = $module::DecapsulationKey::try_from_slice(key)?;
            $module::decapsulate(&key, ciphertext).map(|secret| secret.expose_secret().to_vec())
        }
    };
}

kem_ops!(kem, kem_default_ek, kem_default_decapsulate);
kem_ops!(xwing, kem_xwing_ek, kem_xwing_decapsulate);
kem_ops!(mlkem768, kem_mlkem768_ek, kem_mlkem768_decapsulate);
kem_ops!(mlkem1024, kem_mlkem1024_ek, kem_mlkem1024_decapsulate);

fn aead_open_default(key: &[u8], boxed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let key = aead::Key::try_from_slice(key)?;
    aead::open(&key, boxed, aad).map(|p| p.expose_secret().to_vec())
}

fn aead_open_xchacha(key: &[u8], boxed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let key = aead::xchacha20poly1305::Key::try_from_slice(key)?;
    aead::xchacha20poly1305::open(&key, boxed, aad).map(|p| p.expose_secret().to_vec())
}

fn aead_open_aes(key: &[u8], boxed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let key = aead::aes256gcm::Key::try_from_slice(key)?;
    aead::aes256gcm::open(&key, boxed, aad).map(|p| p.expose_secret().to_vec())
}

fn mac_key(key: &[u8]) -> Result<mac::Key, Error> {
    mac::Key::try_from_slice(key)
}

fn password_phc(phc: &[u8]) -> Result<&str, Error> {
    core::str::from_utf8(phc).map_err(|_| Error::Rejected)
}

/// The facade's answer for one line: `Ok(expect token)`, or `Err` if the line itself is
/// malformed (unknown op, wrong argument count, bad hex or number). This is the producer's
/// only source of expectations; the runner in `tests/cross_language.rs` has its own
/// dispatcher.
///
/// # Errors
///
/// A message if the line is malformed or names an op that has no deterministic form (the
/// `rt_*` ops).
#[allow(clippy::too_many_lines)] // one flat match over the op names, by design
pub fn execute(op: &str, args: &[String]) -> Result<String, String> {
    let a = Args(args);
    let outcome = match op {
        "aead_open" | "aead_xchacha20poly1305_open" | "aead_aes256gcm_open" => {
            a.arity(op, 3)?;
            let (key, boxed, aad) = (a.bytes(0)?, a.bytes(1)?, a.bytes(2)?);
            bytes_outcome(match op {
                "aead_open" => aead_open_default(&key, &boxed, &aad),
                "aead_xchacha20poly1305_open" => aead_open_xchacha(&key, &boxed, &aad),
                _ => aead_open_aes(&key, &boxed, &aad),
            })
        }
        "hash_digest"
        | "hash_sha256_digest"
        | "hash_sha512_digest"
        | "hash_sha3_256_digest"
        | "hash_blake3_digest" => {
            a.arity(op, 1)?;
            let data = a.bytes(0)?;
            match op {
                "hash_digest" => hx(&hash::digest(&data)),
                "hash_sha256_digest" => hx(&hash::sha256::digest(&data)),
                "hash_sha512_digest" => hx(&hash::sha512::digest(&data)),
                "hash_sha3_256_digest" => hx(&hash::sha3_256::digest(&data)),
                _ => hx(&hash::blake3::digest(&data)),
            }
        }
        "mac_compute" => {
            a.arity(op, 2)?;
            let data = a.bytes(1)?;
            bytes_outcome(
                mac_key(&a.bytes(0)?)
                    .and_then(|key| mac::compute(&key, &data))
                    .map(|tag| tag.as_bytes().to_vec()),
            )
        }
        "mac_hmac_sha256_compute" => {
            a.arity(op, 2)?;
            let data = a.bytes(1)?;
            bytes_outcome(
                mac_key(&a.bytes(0)?)
                    .and_then(|key| mac::hmac_sha256::compute(&key, &data))
                    .map(|tag| tag.as_bytes().to_vec()),
            )
        }
        "mac_verify" | "mac_hmac_sha256_verify" => {
            a.arity(op, 3)?;
            let (data, tag) = (a.bytes(1)?, a.bytes(2)?);
            status_outcome(mac_key(&a.bytes(0)?).and_then(|key| {
                if op == "mac_verify" {
                    mac::verify(&key, &data, &tag)
                } else {
                    mac::hmac_sha256::verify(&key, &data, &tag)
                }
            }))
        }
        "kdf_derive" | "kdf_hkdf_sha256_derive" => {
            a.arity(op, 4)?;
            let (ikm, salt, info, len) = (a.bytes(0)?, a.bytes(1)?, a.bytes(2)?, a.number(3)?);
            bytes_outcome(
                if op == "kdf_derive" {
                    kdf::derive(&ikm, &salt, &info, len)
                } else {
                    kdf::hkdf_sha256::derive(&ikm, &salt, &info, len)
                }
                .map(|okm| okm.expose_secret().to_vec()),
            )
        }
        "kdf_hkdf_sha256_extract" => {
            a.arity(op, 2)?;
            let prk = kdf::hkdf_sha256::extract(&a.bytes(0)?, &a.bytes(1)?);
            hx(prk.expose_secret())
        }
        "kdf_hkdf_sha256_expand" => {
            a.arity(op, 3)?;
            let (info, len) = (a.bytes(1)?, a.number(2)?);
            bytes_outcome(
                kdf::hkdf_sha256::Prk::try_from_slice(&a.bytes(0)?)
                    .and_then(|prk| kdf::hkdf_sha256::expand(&prk, &info, len))
                    .map(|okm| okm.expose_secret().to_vec()),
            )
        }
        "password_verify" | "password_argon2id_verify" => {
            a.arity(op, 2)?;
            let (pw, phc) = (a.bytes(0)?, a.bytes(1)?);
            status_outcome(password_phc(&phc).and_then(|phc| {
                if op == "password_verify" {
                    password::verify(&pw, phc)
                } else {
                    password::argon2id::verify(&pw, phc)
                }
            }))
        }
        "sign_verifying_key"
        | "sign_mldsa65_verifying_key"
        | "sign_mldsa87_verifying_key"
        | "sign_ed25519_verifying_key" => {
            a.arity(op, 1)?;
            let key = a.bytes(0)?;
            bytes_outcome(match op {
                "sign_verifying_key" => sign_default_verifying_key(&key),
                "sign_mldsa65_verifying_key" => sign_mldsa65_vk(&key),
                "sign_mldsa87_verifying_key" => sign_mldsa87_vk(&key),
                _ => sign_ed25519_vk(&key),
            })
        }
        "sign_verify" | "sign_mldsa65_verify" | "sign_mldsa87_verify" | "sign_ed25519_verify" => {
            a.arity(op, 3)?;
            let (key, msg, sig) = (a.bytes(0)?, a.bytes(1)?, a.bytes(2)?);
            status_outcome(match op {
                "sign_verify" => sign_default_verify(&key, &msg, &sig),
                "sign_mldsa65_verify" => sign_mldsa65_verify(&key, &msg, &sig),
                "sign_mldsa87_verify" => sign_mldsa87_verify(&key, &msg, &sig),
                _ => sign_ed25519_verify(&key, &msg, &sig),
            })
        }
        "sign_ed25519_sign" => {
            a.arity(op, 2)?;
            let msg = a.bytes(1)?;
            bytes_outcome(
                ed25519::SigningKey::try_from_slice(&a.bytes(0)?)
                    .and_then(|key| ed25519::sign(&key, &msg)),
            )
        }
        "kem_encapsulation_key"
        | "kem_xwing_encapsulation_key"
        | "kem_mlkem768_encapsulation_key"
        | "kem_mlkem1024_encapsulation_key" => {
            a.arity(op, 1)?;
            let key = a.bytes(0)?;
            bytes_outcome(match op {
                "kem_encapsulation_key" => kem_default_ek(&key),
                "kem_xwing_encapsulation_key" => kem_xwing_ek(&key),
                "kem_mlkem768_encapsulation_key" => kem_mlkem768_ek(&key),
                _ => kem_mlkem1024_ek(&key),
            })
        }
        "kem_decapsulate"
        | "kem_xwing_decapsulate"
        | "kem_mlkem768_decapsulate"
        | "kem_mlkem1024_decapsulate" => {
            a.arity(op, 2)?;
            let (key, ciphertext) = (a.bytes(0)?, a.bytes(1)?);
            bytes_outcome(match op {
                "kem_decapsulate" => kem_default_decapsulate(&key, &ciphertext),
                "kem_xwing_decapsulate" => kem_xwing_decapsulate(&key, &ciphertext),
                "kem_mlkem768_decapsulate" => kem_mlkem768_decapsulate(&key, &ciphertext),
                _ => kem_mlkem1024_decapsulate(&key, &ciphertext),
            })
        }
        "kex_public_key" => {
            a.arity(op, 1)?;
            bytes_outcome(
                kex::SecretKey::try_from_slice(&a.bytes(0)?)
                    .map(|key| kex::public_key(&key).as_bytes().to_vec()),
            )
        }
        "kex_respond" => {
            a.arity(op, 3)?;
            let (message, context) = (a.bytes(1)?, a.bytes(2)?);
            bytes_outcome(
                kex::SecretKey::try_from_slice(&a.bytes(0)?)
                    .and_then(|key| kex::respond(&key, &message, &context))
                    .map(|shared| shared.expose_secret().to_vec()),
            )
        }
        "kex_x25519_public_key" => {
            a.arity(op, 1)?;
            bytes_outcome(
                kex::x25519::SecretKey::try_from_slice(&a.bytes(0)?)
                    .map(|key| kex::x25519::public_key(&key).as_bytes().to_vec()),
            )
        }
        "kex_x25519_diffie_hellman" => {
            a.arity(op, 2)?;
            let peer = a.bytes(1)?;
            bytes_outcome(
                kex::x25519::SecretKey::try_from_slice(&a.bytes(0)?)
                    .and_then(|key| {
                        let peer = kex::x25519::PublicKey::try_from_slice(&peer)?;
                        kex::x25519::diffie_hellman(&key, &peer)
                    })
                    .map(|shared| shared.expose_secret().to_vec()),
            )
        }
        "sealed_public_key" => {
            a.arity(op, 1)?;
            bytes_outcome(
                sealed::SecretKey::try_from_slice(&a.bytes(0)?)
                    .map(|key| sealed::public_key(&key).as_bytes().to_vec()),
            )
        }
        "sealed_open" => {
            a.arity(op, 3)?;
            let (boxed, aad) = (a.bytes(1)?, a.bytes(2)?);
            bytes_outcome(
                sealed::SecretKey::try_from_slice(&a.bytes(0)?)
                    .and_then(|key| sealed::open(&key, &boxed, &aad))
                    .map(|p| p.expose_secret().to_vec()),
            )
        }
        "error_message" => {
            a.arity(op, 1)?;
            let code = i32::try_from(a.number(0)?).map_err(|e| format!("code: {e}"))?;
            Error::from_code(code).map_or_else(|| "-".to_string(), |e| hx(e.to_string().as_bytes()))
        }
        other => return Err(format!("`{other}` has no deterministic form")),
    };
    Ok(outcome)
}

// ---- The file builder ------------------------------------------------------------------

/// One case line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Case {
    op: String,
    id: String,
    args: Vec<String>,
    expect: String,
}

#[derive(Default)]
struct Builder {
    cases: Vec<Case>,
}

impl Builder {
    /// Adds a deterministic case; the expectation is the facade's answer.
    fn add(&mut self, op: &str, id: &str, args: &[&[u8]]) -> Result<String, String> {
        let tokens: Vec<String> = args.iter().map(|a| hx(a)).collect();
        self.add_tokens(op, id, tokens)
    }

    /// Like [`Builder::add`], with ready-made tokens (for decimal arguments).
    fn add_tokens(&mut self, op: &str, id: &str, args: Vec<String>) -> Result<String, String> {
        let expect = execute(op, &args).map_err(|e| format!("{op} {id}: {e}"))?;
        self.cases.push(Case {
            op: op.to_string(),
            id: id.to_string(),
            args,
            expect: expect.clone(),
        });
        Ok(expect)
    }

    /// Adds a case and requires the facade's answer to equal `want` (a positive case whose
    /// result is also known another way).
    fn add_expecting(
        &mut self,
        op: &str,
        id: &str,
        args: &[&[u8]],
        want: &[u8],
    ) -> Result<(), String> {
        let expect = self.add(op, id, args)?;
        if expect == hx(want) {
            Ok(())
        } else {
            Err(format!("{op} {id}: the facade disagrees with the golden"))
        }
    }

    /// Adds a case whose facade answer must be `OK` or a result (not an error).
    fn add_ok(&mut self, op: &str, id: &str, args: &[&[u8]]) -> Result<(), String> {
        let expect = self.add(op, id, args)?;
        if expect.starts_with("ERR:") {
            Err(format!(
                "{op} {id}: expected success, the facade said {expect}"
            ))
        } else {
            Ok(())
        }
    }

    /// Adds a case whose facade answer must be exactly `ERR:<want>`.
    fn add_err(&mut self, op: &str, id: &str, args: &[&[u8]], want: i32) -> Result<(), String> {
        let expect = self.add(op, id, args)?;
        if expect == format!("ERR:{want}") {
            Ok(())
        } else {
            Err(format!(
                "{op} {id}: expected ERR:{want}, the facade said {expect}"
            ))
        }
    }

    /// Adds a round-trip case: `OK` by definition.
    fn add_rt(&mut self, op: &str, id: &str, args: &[&[u8]]) {
        self.cases.push(Case {
            op: op.to_string(),
            id: id.to_string(),
            args: args.iter().map(|a| hx(a)).collect(),
            expect: "OK".to_string(),
        });
    }

    fn text(&self) -> String {
        let mut out = String::from(HEADER);
        for case in &self.cases {
            let _ = write!(out, "{} {}", case.op, case.id);
            for arg in &case.args {
                let _ = write!(out, " {arg}");
            }
            let _ = writeln!(out, " {}", case.expect);
        }
        out
    }
}

// ---- Deterministic inputs and mutations -------------------------------------------------------

/// Deterministic filler: byte `i` is `(i * 7 + salt) mod 256`.
fn fill(len: usize, salt: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 7 + salt) % 256).unwrap_or(0))
        .collect()
}

/// A `FixedRng` for case family `family`, variant `n`. The seeds differ from the goldens'
/// (`[i; 32]`), so no stream is shared with them.
fn rng(family: u8, n: u8) -> FixedRng {
    let mut seed = [0u8; 32];
    seed[0] = 0xC0;
    seed[1] = family;
    seed[2] = n;
    FixedRng::new(seed)
}

/// `bytes` with bit 0 of byte `index` flipped (unchanged if `index` is out of range).
fn flip(bytes: &[u8], index: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(byte) = out.get_mut(index) {
        *byte ^= 1;
    }
    out
}

fn truncate(bytes: &[u8], len: usize) -> Vec<u8> {
    bytes.iter().take(len).copied().collect()
}

fn append(bytes: &[u8], extra: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.push(extra);
    out
}

/// The mutations of one peer byte string: every one must be refused (or, for a KEM
/// ciphertext, decapsulate to a different secret).
fn mutations(bytes: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let last = bytes.len().saturating_sub(1);
    vec![
        ("flip-first", flip(bytes, 0)),
        ("flip-middle", flip(bytes, bytes.len() / 2)),
        ("flip-last", flip(bytes, last)),
        ("truncate-1", truncate(bytes, last)),
        ("truncate-4", truncate(bytes, 4)),
        ("empty", Vec::new()),
        ("trailing-byte", append(bytes, 0)),
    ]
}

fn lib<T>(result: Result<T, Error>) -> Result<T, String> {
    result.map_err(|e| format!("the library failed while generating inputs: {e}"))
}

// ---- The families -------------------------------------------------------------------------

fn aead_family(b: &mut Builder) -> Result<(), String> {
    let file = lib(goldens::generate())?;
    let unhexed = |text: &str| unhex(if text.is_empty() { "-" } else { text });
    for case in &file.cases {
        let op = match case.suite {
            1 => "aead_xchacha20poly1305_open",
            2 => "aead_aes256gcm_open",
            other => return Err(format!("golden {}: unknown suite {other}", case.id)),
        };
        let (key, aad, boxed, plaintext) = (
            unhexed(&case.key)?,
            unhexed(&case.aad)?,
            unhexed(&case.sealed)?,
            unhexed(&case.plaintext)?,
        );
        b.add_expecting(op, &case.id, &[&key, &boxed, &aad], &plaintext)?;
        // The default AEAD is XChaCha20-Poly1305.
        if case.suite == 1 {
            b.add_expecting("aead_open", &case.id, &[&key, &boxed, &aad], &plaintext)?;
        }
    }
    // Negatives, for each op, from the 64-byte plaintext with a 16-byte aad of each suite.
    for (op, suite_name) in [
        ("aead_open", "xchacha20poly1305"),
        ("aead_xchacha20poly1305_open", "xchacha20poly1305"),
        ("aead_aes256gcm_open", "aes256gcm"),
    ] {
        let wanted = format!("{suite_name}-pt64-aad16");
        let case = file
            .cases
            .iter()
            .find(|c| c.id == wanted)
            .ok_or_else(|| format!("no golden {wanted}"))?;
        let (key, aad, boxed) = (
            unhexed(&case.key)?,
            unhexed(&case.aad)?,
            unhexed(&case.sealed)?,
        );
        for (name, bad) in mutations(&boxed) {
            b.add_err(op, name, &[&key, &bad, &aad], 1)?;
        }
        // The nonce and the suite byte of the header, and the first ciphertext byte.
        b.add_err(op, "flip-suite", &[&key, &flip(&boxed, 1), &aad], 1)?;
        b.add_err(op, "flip-nonce", &[&key, &flip(&boxed, 4), &aad], 1)?;
        b.add_err(op, "wrong-aad", &[&key, &boxed, b""], 1)?;
        b.add_err(op, "wrong-aad-flipped", &[&key, &boxed, &flip(&aad, 0)], 1)?;
        let other_key = fill(32, 99);
        b.add_err(op, "wrong-key", &[&other_key, &boxed, &aad], 1)?;
    }
    Ok(())
}

fn hash_family(b: &mut Builder) -> Result<(), String> {
    // Lengths around the block sizes of SHA-256/BLAKE3 (64), SHA-512 (128) and SHA-3-256
    // (136), and one multi-block input.
    let lens = [
        0usize, 1, 3, 55, 56, 63, 64, 65, 111, 112, 128, 135, 136, 137, 1000,
    ];
    for op in [
        "hash_digest",
        "hash_sha256_digest",
        "hash_sha512_digest",
        "hash_sha3_256_digest",
        "hash_blake3_digest",
    ] {
        for len in lens {
            b.add_ok(op, &format!("len{len}"), &[&fill(len, 5)])?;
        }
        b.add_ok(op, "abc", &[b"abc"])?;
    }
    Ok(())
}

fn mac_family(b: &mut Builder) -> Result<(), String> {
    let generated = lib(mac::generate_key_with_rng(&mut rng(1, 0)))?;
    let keys: Vec<(&str, Vec<u8>)> = vec![
        ("key32", generated.expose_secret().to_vec()),
        ("key1", vec![0x4b]),
        ("key100", fill(100, 17)),
    ];
    for (compute, verify) in [
        ("mac_compute", "mac_verify"),
        ("mac_hmac_sha256_compute", "mac_hmac_sha256_verify"),
    ] {
        for (key_name, key) in &keys {
            for data_len in [0usize, 1, 64, 1000] {
                let data = fill(data_len, 31);
                let id = format!("{key_name}-data{data_len}");
                let tag = hex_to_bytes(&b.add(compute, &id, &[key, &data])?)?;
                b.add_ok(verify, &id, &[key, &data, &tag])?;
            }
        }
        // Negatives from the 32-byte key and a 64-byte message.
        let key = generated.expose_secret();
        let data = fill(64, 31);
        let tag = hex_to_bytes(&b.add(compute, "negatives-base", &[key, &data])?)?;
        for (name, bad) in mutations(&tag) {
            b.add_err(verify, &format!("tag-{name}"), &[key, &data, &bad], 1)?;
        }
        b.add_err(verify, "wrong-data", &[key, &flip(&data, 0), &tag], 1)?;
        b.add_err(verify, "wrong-key", &[&flip(key, 0), &data, &tag], 1)?;
        // A key of no bytes is not a key.
        b.add_err(compute, "empty-key", &[b"", &data], 1)?;
        b.add_err(verify, "empty-key", &[b"", &data, &tag], 1)?;
    }
    Ok(())
}

fn hex_to_bytes(token: &str) -> Result<Vec<u8>, String> {
    if token.starts_with("ERR:") {
        return Err(format!("expected bytes, got {token}"));
    }
    unhex(token)
}

/// A named `(label, ikm, salt, info)` input of the kdf cases.
type KdfInput<'a> = (&'a str, &'a [u8], &'a [u8], &'a [u8]);

fn kdf_family(b: &mut Builder) -> Result<(), String> {
    let ikm = fill(22, 1);
    let salt = fill(13, 2);
    let info = fill(10, 3);
    for op in ["kdf_derive", "kdf_hkdf_sha256_derive"] {
        let inputs: [KdfInput; 4] = [
            ("full", &ikm, &salt, &info),
            ("no-salt", &ikm, b"", &info),
            ("no-info", &ikm, &salt, b""),
            ("empty-ikm", b"", &salt, &info),
        ];
        for (name, ikm, salt, info) in inputs {
            for len in [0usize, 1, 32, 42, 8160] {
                b.add_tokens(
                    op,
                    &format!("{name}-len{len}"),
                    vec![hx(ikm), hx(salt), hx(info), len.to_string()],
                )?;
            }
        }
        for len in [8161usize, 100_000] {
            let expect = b.add_tokens(
                op,
                &format!("len{len}"),
                vec![hx(&ikm), hx(&salt), hx(&info), len.to_string()],
            )?;
            if expect != "ERR:3" {
                return Err(format!("{op} len{len}: expected ERR:3, got {expect}"));
            }
        }
    }
    for (name, ikm, salt) in [
        ("full", ikm.as_slice(), salt.as_slice()),
        ("no-salt", ikm.as_slice(), b"".as_slice()),
        ("empty-ikm", b"".as_slice(), salt.as_slice()),
    ] {
        let prk = hex_to_bytes(&b.add("kdf_hkdf_sha256_extract", name, &[ikm, salt])?)?;
        for len in [0usize, 1, 42, 8160] {
            b.add_tokens(
                "kdf_hkdf_sha256_expand",
                &format!("{name}-len{len}"),
                vec![hx(&prk), hx(&info), len.to_string()],
            )?;
        }
        if name == "full" {
            let expect = b.add_tokens(
                "kdf_hkdf_sha256_expand",
                "len8161",
                vec![hx(&prk), hx(&info), 8161.to_string()],
            )?;
            if expect != "ERR:3" {
                return Err(format!("expand len8161: expected ERR:3, got {expect}"));
            }
        }
    }
    Ok(())
}

fn password_family(b: &mut Builder) -> Result<(), String> {
    let file = lib(goldens::generate_password())?;
    let mut ascii: Option<(Vec<u8>, Vec<u8>)> = None;
    for case in &file.cases {
        let password = unhex(if case.password.is_empty() {
            "-"
        } else {
            &case.password
        })?;
        let phc = case.phc.as_bytes().to_vec();
        b.add_ok("password_verify", &case.id, &[&password, &phc])?;
        if case.id == "ascii" {
            b.add_ok("password_argon2id_verify", &case.id, &[&password, &phc])?;
            ascii = Some((password, phc));
        }
    }
    let (password, phc) = ascii.ok_or_else(|| "no ascii password golden".to_string())?;
    for op in ["password_verify", "password_argon2id_verify"] {
        b.add_err(op, "wrong-password", &[&flip(&password, 0), &phc], 1)?;
        b.add_err(op, "empty-password", &[b"", &phc], 1)?;
        // One character of the hash changed (a base64 character swapped for another).
        let mut bad_hash = phc.clone();
        if let Some(last) = bad_hash.last_mut() {
            *last = if *last == b'A' { b'B' } else { b'A' };
        }
        b.add_err(op, "wrong-hash", &[&password, &bad_hash], 1)?;
        b.add_err(
            op,
            "truncated-phc",
            &[&password, &truncate(&phc, phc.len() - 10)],
            1,
        )?;
        b.add_err(op, "empty-phc", &[&password, b""], 1)?;
        b.add_err(op, "not-a-phc-string", &[&password, b"not a phc string"], 1)?;
        b.add_err(op, "trailing-byte", &[&password, &append(&phc, b'A')], 1)?;
        // Bytes that are not UTF-8 are refused before any hashing.
        b.add_err(op, "not-utf8", &[&password, &[0xff, 0xfe, 0x24]], 1)?;
    }
    Ok(())
}

/// Signature families: verifying key, positive and negative verifies, from `FixedRng` keys.
fn sign_family(b: &mut Builder) -> Result<(), String> {
    let messages: [(&str, Vec<u8>); 3] = [
        ("empty-msg", Vec::new()),
        ("short-msg", b"attack at dawn".to_vec()),
        ("msg1000", fill(1000, 9)),
    ];
    macro_rules! mldsa {
        ($module:ident, $vk_op:literal, $verify_op:literal, $count:expr, $variant:expr) => {{
            let mut key_rng = rng(2, $variant);
            let key = lib($module::generate_key_with_rng(&mut key_rng))?;
            let other = lib($module::generate_key_with_rng(&mut rng(2, $variant + 8)))?;
            let (key_bytes, vk) = (
                key.expose_secret().to_vec(),
                $module::verifying_key(&key).as_bytes().to_vec(),
            );
            let other_vk = $module::verifying_key(&other).as_bytes().to_vec();
            b.add_ok($vk_op, "key0", &[&key_bytes])?;
            for (index, (name, msg)) in messages.iter().take($count).enumerate() {
                let n = u8::try_from(index).unwrap_or(0);
                let sig = lib($module::sign_with_rng(
                    &mut rng(3, $variant * 4 + n),
                    &key,
                    msg,
                ))?;
                b.add_ok($verify_op, name, &[&vk, msg, &sig])?;
                if index == 1 {
                    for (mutation, bad) in mutations(&sig) {
                        b.add_err($verify_op, &format!("sig-{mutation}"), &[&vk, msg, &bad], 1)?;
                    }
                    b.add_err($verify_op, "wrong-msg", &[&vk, &flip(msg, 0), &sig], 1)?;
                    b.add_err($verify_op, "wrong-key", &[&other_vk, msg, &sig], 1)?;
                }
            }
        }};
    }
    mldsa!(sign, "sign_verifying_key", "sign_verify", 2, 0);
    mldsa!(
        mldsa65,
        "sign_mldsa65_verifying_key",
        "sign_mldsa65_verify",
        3,
        1
    );
    mldsa!(
        mldsa87,
        "sign_mldsa87_verifying_key",
        "sign_mldsa87_verify",
        3,
        2
    );

    // Ed25519 is deterministic, so signing is a case of its own.
    let key = lib(ed25519::generate_key_with_rng(&mut rng(2, 3)))?;
    let other = lib(ed25519::generate_key_with_rng(&mut rng(2, 11)))?;
    let key_bytes = key.expose_secret().to_vec();
    let vk = ed25519::verifying_key(&key).as_bytes().to_vec();
    let other_vk = ed25519::verifying_key(&other).as_bytes().to_vec();
    b.add_ok("sign_ed25519_verifying_key", "key0", &[&key_bytes])?;
    b.add_ok(
        "sign_ed25519_verifying_key",
        "key1",
        &[other.expose_secret()],
    )?;
    for (name, msg) in &messages {
        let sig = hex_to_bytes(&b.add("sign_ed25519_sign", name, &[&key_bytes, msg])?)?;
        b.add_ok("sign_ed25519_verify", name, &[&vk, msg, &sig])?;
        if name == &"short-msg" {
            for (mutation, bad) in mutations(&sig) {
                b.add_err(
                    "sign_ed25519_verify",
                    &format!("sig-{mutation}"),
                    &[&vk, msg, &bad],
                    1,
                )?;
            }
            b.add_err(
                "sign_ed25519_verify",
                "wrong-msg",
                &[&vk, &flip(msg, 0), &sig],
                1,
            )?;
            b.add_err(
                "sign_ed25519_verify",
                "wrong-key",
                &[&other_vk, msg, &sig],
                1,
            )?;
            // A signature whose scalar half is not reduced (all 0xff) is refused.
            let mut malleated = sig.clone();
            for byte in malleated.iter_mut().skip(32) {
                *byte = 0xff;
            }
            b.add_err(
                "sign_ed25519_verify",
                "scalar-not-reduced",
                &[&vk, msg, &malleated],
                1,
            )?;
        }
    }
    Ok(())
}

fn kem_family(b: &mut Builder) -> Result<(), String> {
    macro_rules! kem_case {
        ($module:ident, $ek_op:literal, $dec_op:literal, $variant:expr) => {{
            let key = lib($module::generate_key_with_rng(&mut rng(4, $variant)))?;
            let other = lib($module::generate_key_with_rng(&mut rng(4, $variant + 8)))?;
            let key_bytes = key.expose_secret().to_vec();
            let ek = $module::encapsulation_key(&key);
            b.add_ok($ek_op, "key0", &[&key_bytes])?;
            b.add_ok($ek_op, "key1", &[other.expose_secret()])?;
            let (ciphertext, secret) =
                lib($module::encapsulate_with_rng(&mut rng(5, $variant), &ek))?;
            b.add_expecting(
                $dec_op,
                "valid",
                &[&key_bytes, &ciphertext],
                secret.expose_secret(),
            )?;
            // Implicit rejection: an altered ciphertext of the right length gives another secret.
            for (name, bad) in [
                ("flip-first", flip(&ciphertext, 0)),
                ("flip-middle", flip(&ciphertext, ciphertext.len() / 2)),
                (
                    "flip-last",
                    flip(&ciphertext, ciphertext.len().saturating_sub(1)),
                ),
            ] {
                b.add_ok($dec_op, name, &[&key_bytes, &bad])?;
            }
            b.add_ok($dec_op, "wrong-key", &[other.expose_secret(), &ciphertext])?;
            // A ciphertext of the wrong length is refused.
            for (name, bad) in [
                (
                    "truncate-1",
                    truncate(&ciphertext, ciphertext.len().saturating_sub(1)),
                ),
                ("truncate-4", truncate(&ciphertext, 4)),
                ("empty", Vec::new()),
                ("trailing-byte", append(&ciphertext, 0)),
            ] {
                b.add_err($dec_op, name, &[&key_bytes, &bad], 1)?;
            }
        }};
    }
    kem_case!(kem, "kem_encapsulation_key", "kem_decapsulate", 0);
    kem_case!(
        xwing,
        "kem_xwing_encapsulation_key",
        "kem_xwing_decapsulate",
        1
    );
    kem_case!(
        mlkem768,
        "kem_mlkem768_encapsulation_key",
        "kem_mlkem768_decapsulate",
        2
    );
    kem_case!(
        mlkem1024,
        "kem_mlkem1024_encapsulation_key",
        "kem_mlkem1024_decapsulate",
        3
    );
    Ok(())
}

#[allow(clippy::too_many_lines)] // golden-backed cases, then the X25519 cases
fn kex_family(b: &mut Builder) -> Result<(), String> {
    let file = lib(goldens::generate_kex())?;
    for case in &file.cases {
        let (key, public, message, context, shared) = (
            unhex(&case.key)?,
            unhex(&case.public_key)?,
            unhex(&case.message)?,
            unhex(if case.context.is_empty() {
                "-"
            } else {
                &case.context
            })?,
            unhex(&case.shared_key)?,
        );
        b.add_expecting("kex_public_key", &case.id, &[&key], &public)?;
        b.add_expecting(
            "kex_respond",
            &case.id,
            &[&key, &message, &context],
            &shared,
        )?;
    }
    let case = file
        .cases
        .iter()
        .find(|c| c.id == "ascii-context")
        .ok_or_else(|| "no ascii-context kex golden".to_string())?;
    let (key, message, context) = (
        unhex(&case.key)?,
        unhex(&case.message)?,
        unhex(&case.context)?,
    );
    // X-Wing decapsulation never fails on a message of the right length: an altered message,
    // another context or another key gives a different shared key (implicit rejection), and
    // only a message of the wrong length is refused.
    let valid = b.add("kex_respond", "valid-again", &[&key, &message, &context])?;
    let different = |b: &mut Builder, id: &str, args: &[&[u8]]| -> Result<(), String> {
        let expect = b.add("kex_respond", id, args)?;
        if expect.starts_with("ERR:") || expect == valid {
            Err(format!(
                "kex_respond {id}: expected a different key, got {expect}"
            ))
        } else {
            Ok(())
        }
    };
    for (name, bad) in mutations(&message) {
        if bad.len() == message.len() {
            different(b, name, &[&key, &bad, &context])?;
        } else {
            b.add_err("kex_respond", name, &[&key, &bad, &context], 1)?;
        }
    }
    different(b, "wrong-context", &[&key, &message, b""])?;
    different(
        b,
        "wrong-context-flipped",
        &[&key, &message, &flip(&context, 0)],
    )?;
    different(b, "wrong-key", &[&fill(32, 77), &message, &context])?;

    // X25519: two keys, both directions, and the low-order peer points.
    let first = lib(kex::x25519::generate_key_with_rng(&mut rng(6, 0)))?;
    let second = lib(kex::x25519::generate_key_with_rng(&mut rng(6, 1)))?;
    let (sk_a, sk_b) = (
        first.expose_secret().to_vec(),
        second.expose_secret().to_vec(),
    );
    let pk_a = kex::x25519::public_key(&first).as_bytes().to_vec();
    let pk_b = kex::x25519::public_key(&second).as_bytes().to_vec();
    b.add_expecting("kex_x25519_public_key", "first", &[&sk_a], &pk_a)?;
    b.add_expecting("kex_x25519_public_key", "second", &[&sk_b], &pk_b)?;
    let shared =
        hex_to_bytes(&b.add("kex_x25519_diffie_hellman", "first-second", &[&sk_a, &pk_b])?)?;
    b.add_expecting(
        "kex_x25519_diffie_hellman",
        "second-first",
        &[&sk_b, &pk_a],
        &shared,
    )?;
    // Well-known low-order points of Curve25519 (public constants): 0, 1, p - 1 (order 2)
    // and two of order 8.
    let low_order: [(&str, &str); 5] = [
        (
            "zero",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "one",
            "0100000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "p-minus-1",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ),
        (
            "order8-a",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        ),
        (
            "order8-b",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        ),
    ];
    for (name, point) in low_order {
        let point = unhex(point)?;
        b.add_err(
            "kex_x25519_diffie_hellman",
            &format!("low-order-{name}"),
            &[&sk_a, &point],
            1,
        )?;
    }
    Ok(())
}

fn sealed_family(b: &mut Builder) -> Result<(), String> {
    let file = lib(goldens::generate_sealed())?;
    for case in &file.cases {
        let (key, public, boxed, aad, plaintext) = (
            unhex(&case.key)?,
            unhex(&case.public_key)?,
            unhex(&case.sealed)?,
            unhex(if case.aad.is_empty() { "-" } else { &case.aad })?,
            unhex(if case.plaintext.is_empty() {
                "-"
            } else {
                &case.plaintext
            })?,
        );
        b.add_expecting("sealed_public_key", &case.id, &[&key], &public)?;
        b.add_expecting("sealed_open", &case.id, &[&key, &boxed, &aad], &plaintext)?;
    }
    let case = file
        .cases
        .iter()
        .find(|c| c.id == "ascii-with-aad")
        .ok_or_else(|| "no ascii-with-aad sealed golden".to_string())?;
    let (key, boxed, aad) = (unhex(&case.key)?, unhex(&case.sealed)?, unhex(&case.aad)?);
    for (name, bad) in mutations(&boxed) {
        b.add_err("sealed_open", name, &[&key, &bad, &aad], 1)?;
    }
    // The version byte, the suite id, and a byte of the encapsulated key.
    b.add_err(
        "sealed_open",
        "flip-suite",
        &[&key, &flip(&boxed, 2), &aad],
        1,
    )?;
    b.add_err(
        "sealed_open",
        "flip-enc",
        &[&key, &flip(&boxed, 40), &aad],
        1,
    )?;
    b.add_err("sealed_open", "wrong-aad", &[&key, &boxed, b""], 1)?;
    b.add_err(
        "sealed_open",
        "wrong-aad-flipped",
        &[&key, &boxed, &flip(&aad, 0)],
        1,
    )?;
    b.add_err(
        "sealed_open",
        "wrong-key",
        &[&fill(32, 55), &boxed, &aad],
        1,
    )?;
    Ok(())
}

fn error_family(b: &mut Builder) -> Result<(), String> {
    for code in [0u32, 1, 2, 3, 4, 255, 2_147_483_647] {
        b.add_tokens(
            "error_message",
            &format!("code{code}"),
            vec![code.to_string()],
        )?;
    }
    Ok(())
}

fn round_trips(b: &mut Builder) {
    let (empty, long) = (Vec::new(), fill(1000, 13));
    let (aad, short) = (fill(16, 11), b"round trip".to_vec());
    for op in [
        "rt_aead",
        "rt_aead_xchacha20poly1305",
        "rt_aead_aes256gcm",
        "rt_sealed",
    ] {
        b.add_rt(op, "pt0-aad0", &[&empty, &empty]);
        b.add_rt(op, "pt1000-aad16", &[&long, &aad]);
    }
    for op in ["rt_mac", "rt_mac_hmac_sha256"] {
        b.add_rt(op, "data0", &[&empty]);
        b.add_rt(op, "data1000", &[&long]);
    }
    for op in [
        "rt_sign",
        "rt_sign_mldsa65",
        "rt_sign_mldsa87",
        "rt_sign_ed25519",
    ] {
        b.add_rt(op, "msg0", &[&empty]);
        b.add_rt(op, "msg1000", &[&long]);
    }
    for op in [
        "rt_kem",
        "rt_kem_xwing",
        "rt_kem_mlkem768",
        "rt_kem_mlkem1024",
        "rt_kex_x25519",
    ] {
        b.add_rt(op, "once", &[]);
    }
    b.add_rt("rt_kex", "context0", &[&empty]);
    b.add_rt("rt_kex", "context16", &[&aad]);
    for op in ["rt_password", "rt_password_argon2id"] {
        b.add_rt(op, "pw0", &[&empty]);
        b.add_rt(op, "pw-ascii", &[&short]);
    }
}

/// The whole file text, produced by the library.
///
/// # Errors
///
/// A message if the library fails on an input it must accept, or if a positive case does not
/// give a success (the producer checks its own cases).
pub fn generate() -> Result<String, String> {
    let mut b = Builder::default();
    aead_family(&mut b)?;
    hash_family(&mut b)?;
    mac_family(&mut b)?;
    kdf_family(&mut b)?;
    password_family(&mut b)?;
    sign_family(&mut b)?;
    kem_family(&mut b)?;
    kex_family(&mut b)?;
    sealed_family(&mut b)?;
    error_family(&mut b)?;
    round_trips(&mut b);
    Ok(b.text())
}
