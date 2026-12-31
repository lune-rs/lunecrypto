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
//! `cargo run -p lunecrypto-testkit --bin write-cross-language` writes it, and the session
//! file (D78): `goldens/session_cross_language_v1.txt`, in the same line format, with its own
//! header and ops ([`generate_session`], [`execute_session`]). The first file stays frozen as
//! it is. Lines over a reply copy their inputs from the committed ratchet fixture (D80), so
//! the session file is a pure function of the committed files and the facade.
//!
//! The same command writes the pairing file, `goldens/pairing_cross_language_v1.txt`
//! ([`generate_pairing`], [`execute_pairing`]): the pairing goldens' cases from the responder's
//! side, their mutations, and a round-trip op for the runner's own initiator.
//!
//! It writes the signature and MAC file too, `goldens/sign_mac_cross_language_v1.txt`
//! ([`generate_sign_mac`], [`execute_sign_mac`]): ML-DSA-44, ES256, HMAC-SHA-512 and legacy
//! HMAC-SHA-1, from the Go standard library reference's values and the facade's answers.

use std::fmt::Write as _;
use std::path::PathBuf;

use lunecrypto::kem::{self, mlkem768, mlkem1024, xwing};
use lunecrypto::mls::{self, Processed};
use lunecrypto::session::{
    Account, Bundle, IdentityKey, Session, identity_fingerprint, message_session_id,
};
use lunecrypto::sign::{self, ed25519, mldsa65, mldsa87};
use lunecrypto::{Error, aead, hash, kdf, kex, mac, pairing, password, sealed};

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
        self.text_with(HEADER)
    }

    fn text_with(&self, header: &str) -> String {
        let mut out = String::from(header);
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

// ---- The session file (D78 rev 1) -------------------------------------------------------------

/// Where the committed session file lives.
#[must_use]
pub fn session_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/session_cross_language_v1.txt")
}

/// The comment header of the session file. The line rules are those of
/// `cross_language_v1.txt`; every runner reads this header as the specification of its dispatcher.
const SESSION_HEADER: &str = "\
# lunecrypto session cross-language vectors, format v1 (D78). Frozen: a change of library
# behaviour is a format change (hard rule 9; before M5 merges, D81); never regenerate this
# file to make a runner pass.
# Written by `cargo run -p lunecrypto-testkit --bin write-cross-language` from the facade
# (`lunecrypto::session`) and the committed goldens/session_ratchet_fixture_v1.json only.
#
# LINE RULES: the same as goldens/cross_language_v1.txt.
#       <op> <case-id> <arg>... <expect>
#   A byte argument is lowercase hex or '-' for no bytes; <expect> is lowercase hex, '-', OK or
#   ERR:<decimal code>. A runner fails on an unknown op, a wrong token count, a mismatch, and
#   when the number of cases it ran differs from the number of non-comment lines. Every ERR is
#   ERR:1 (Rejected): the runner compares the code only.
#
# DETERMINISTIC OPS (the runner calls the function and compares)
#   session_bundle_identity  <bundle>  -> the bundle's IdentityKey (65 bytes)
#       (Bundle::parse: the three signatures are checked; ERR:1 for any malformed bundle)
#   session_identity_fingerprint  <identity-key>  -> the 32-byte fingerprint
#       (IdentityKey::from_bytes then identity_fingerprint; ERR:1 unless 65 bytes starting 03)
#   session_message_session_id  <initial-message>  -> the 32-byte session id
#       (ERR:1 for anything but a well-formed initial message; the box is not opened)
#   session_account_accept  <account-envelope> <store-key> <initial-message>  -> the plaintext
#       (Account::import with the 32-byte store key, then Account::accept on the imported
#       account; every failure is ERR:1)
#   session_decrypt  <session-envelope> <store-key> <message>  -> the plaintext
#       (Session::import with the 32-byte store key, then Session::decrypt; every failure is
#       ERR:1)
#
# ROUND TRIP (the runner draws every key and every random byte from its own OS generator; the
# line names only the plaintext; expect is always OK, meaning: two fresh accounts; Bob makes two
# one-time bundles; Alice parses the first, trusts Bob's identity, initiates with the
# plaintext and sends two more messages; Bob accepts the LAST of the three and then decrypts
# the other two in reverse order, each equal to its plaintext; both sessions report the same
# session id; the accepted message is refused a second time; Bob replies and Alice decrypts it;
# a one-bit change of the reply is refused with ERR:1; then both sessions and Bob's account
# are exported under a fresh store key and imported, the restored sessions exchange one more
# message each way, and the restored account refuses the first message)
#   rt_session  <plaintext>
";

/// Every op of the session file, in the order the header lists them.
pub const SESSION_OPS: &[&str] = &[
    "session_bundle_identity",
    "session_identity_fingerprint",
    "session_message_session_id",
    "session_account_accept",
    "session_decrypt",
    "rt_session",
];

fn store_key(bytes: &[u8]) -> Result<aead::Key, Error> {
    aead::Key::try_from_slice(bytes)
}

/// The facade's answer for one line of the session file; see [`execute`].
///
/// # Errors
///
/// A message if the line is malformed or names an op that has no deterministic form
/// (`rt_session`).
pub fn execute_session(op: &str, args: &[String]) -> Result<String, String> {
    let a = Args(args);
    let outcome = match op {
        "session_bundle_identity" => {
            a.arity(op, 1)?;
            bytes_outcome(
                Bundle::parse(&a.bytes(0)?).map(|bundle| bundle.identity_key().as_bytes().to_vec()),
            )
        }
        "session_identity_fingerprint" => {
            a.arity(op, 1)?;
            bytes_outcome(
                IdentityKey::from_bytes(&a.bytes(0)?)
                    .map(|key| identity_fingerprint(&key).to_vec()),
            )
        }
        "session_message_session_id" => {
            a.arity(op, 1)?;
            bytes_outcome(message_session_id(&a.bytes(0)?).map(|id| id.to_vec()))
        }
        "session_account_accept" => {
            a.arity(op, 3)?;
            let (envelope, message) = (a.bytes(0)?, a.bytes(2)?);
            bytes_outcome(
                store_key(&a.bytes(1)?)
                    .and_then(|key| Account::import(&key, &envelope))
                    .and_then(|mut account| account.accept(&message))
                    .map(|accepted| accepted.plaintext.expose_secret().to_vec()),
            )
        }
        "session_decrypt" => {
            a.arity(op, 3)?;
            let (envelope, message) = (a.bytes(0)?, a.bytes(2)?);
            bytes_outcome(
                store_key(&a.bytes(1)?)
                    .and_then(|key| Session::import(&key, &envelope))
                    .and_then(|mut session| session.decrypt(&message))
                    .map(|plaintext| plaintext.expose_secret().to_vec()),
            )
        }
        other => return Err(format!("`{other}` has no deterministic form")),
    };
    Ok(outcome)
}

impl Builder {
    /// Adds a session-file case; the expectation is the facade's answer.
    fn add_session(&mut self, op: &str, id: &str, args: &[&[u8]]) -> Result<String, String> {
        let tokens: Vec<String> = args.iter().map(|a| hx(a)).collect();
        let expect = execute_session(op, &tokens).map_err(|e| format!("{op} {id}: {e}"))?;
        self.cases.push(Case {
            op: op.to_string(),
            id: id.to_string(),
            args: tokens,
            expect: expect.clone(),
        });
        Ok(expect)
    }

    fn session_expecting(
        &mut self,
        op: &str,
        id: &str,
        args: &[&[u8]],
        want: &[u8],
    ) -> Result<(), String> {
        let expect = self.add_session(op, id, args)?;
        if expect == hx(want) {
            Ok(())
        } else {
            Err(format!("{op} {id}: the facade disagrees with the golden"))
        }
    }

    fn session_err(&mut self, op: &str, id: &str, args: &[&[u8]]) -> Result<(), String> {
        let expect = self.add_session(op, id, args)?;
        if expect == "ERR:1" {
            Ok(())
        } else {
            Err(format!(
                "{op} {id}: expected ERR:1, the facade said {expect}"
            ))
        }
    }

    /// A case whose answer is not an error (a mutation the format cannot detect).
    fn session_not_err(&mut self, op: &str, id: &str, args: &[&[u8]]) -> Result<(), String> {
        let expect = self.add_session(op, id, args)?;
        if expect.starts_with("ERR:") {
            Err(format!(
                "{op} {id}: expected success, the facade said {expect}"
            ))
        } else {
            Ok(())
        }
    }
}

#[allow(clippy::too_many_lines)] // one flat list of cases per scenario, by design
fn session_family(b: &mut Builder, s: &goldens::SessionScenario, key: &[u8]) -> Result<(), String> {
    let sid = s.id.as_str();
    let h = |name: &str, text: &str| unhex(text).map_err(|e| format!("{sid} {name}: {e}"));
    let (bundle, bob_ik, alice_ik) = (
        h("bundle", &s.bundle)?,
        h("bob ik", &s.bob_identity_key)?,
        h("alice ik", &s.alice_identity_key)?,
    );
    let (m1, m2) = (
        h("m1", &s.initial_message_1)?,
        h("m2", &s.initial_message_2)?,
    );
    let (p1, p2) = (h("p1", &s.plaintext_1)?, h("p2", &s.plaintext_2)?);
    let session_id = h("id", &s.session_id)?;
    let env_before = h("env", &s.bob_account_envelope_before)?;
    let env_after = h("env", &s.bob_account_envelope_after_accept)?;
    let sess_accept = h("env", &s.bob_session_envelope_after_accept)?;
    let sess_second = h("env", &s.bob_session_envelope_after_second)?;
    let alice_env = h("env", &s.alice_session_envelope_before_receiving)?;
    let wrong_key = fill(32, 55);

    // The bundle.
    b.session_expecting("session_bundle_identity", sid, &[&bundle], &bob_ik)?;
    for (name, bad) in mutations(&bundle) {
        // The one-time prekey is the only unsigned part of a bundle: flipping the last byte
        // of a bundle that has one still parses.
        if name == "flip-last" && bundle.len() == 1909 {
            b.session_not_err("session_bundle_identity", &format!("{sid}-{name}"), &[&bad])?;
        } else {
            b.session_err("session_bundle_identity", &format!("{sid}-{name}"), &[&bad])?;
        }
    }
    // One flip inside each signed field: the identity key, its signature, the signed prekey
    // id, key and signature, the PQ prekey id and signature.
    for (name, at) in [
        ("flip-identity-ed25519", 10),
        ("flip-identity-x25519", 40),
        ("flip-identity-signature", 69),
        ("flip-spk-id", 135),
        ("flip-spk", 140),
        ("flip-spk-signature", 170),
        ("flip-pq-id", 236),
        ("flip-pqpk", 936),
        ("flip-pqpk-signature", 1807),
    ] {
        b.session_err(
            "session_bundle_identity",
            &format!("{sid}-{name}"),
            &[&flip(&bundle, at)],
        )?;
    }

    // Fingerprints and identity keys.
    for (who, ik, want) in [
        ("bob", &bob_ik, &s.bob_fingerprint),
        ("alice", &alice_ik, &s.alice_fingerprint),
    ] {
        b.session_expecting(
            "session_identity_fingerprint",
            &format!("{sid}-{who}"),
            &[ik],
            &h("fingerprint", want)?,
        )?;
    }
    b.session_err(
        "session_identity_fingerprint",
        &format!("{sid}-short"),
        &[&truncate(&bob_ik, 64)],
    )?;
    b.session_err(
        "session_identity_fingerprint",
        &format!("{sid}-long"),
        &[&append(&bob_ik, 0)],
    )?;
    b.session_err(
        "session_identity_fingerprint",
        &format!("{sid}-type-byte"),
        &[&flip(&bob_ik, 0)],
    )?;
    b.session_err(
        "session_identity_fingerprint",
        &format!("{sid}-empty"),
        &[&[]],
    )?;

    // Session ids.
    b.session_expecting(
        "session_message_session_id",
        &format!("{sid}-m1"),
        &[&m1],
        &session_id,
    )?;
    b.session_expecting(
        "session_message_session_id",
        &format!("{sid}-m2"),
        &[&m2],
        &session_id,
    )?;
    for (name, at) in [
        ("flip-version", 0),
        ("flip-suite", 2),
        ("flip-kind", 3),
        ("flip-ec-type", 133),
    ] {
        b.session_err(
            "session_message_session_id",
            &format!("{sid}-{name}"),
            &[&flip(&m1, at)],
        )?;
    }
    for (name, len) in [
        ("truncate-4", 4),
        ("truncate-ciphertext", 1000),
        ("truncate-header", 1742),
    ] {
        b.session_err(
            "session_message_session_id",
            &format!("{sid}-{name}"),
            &[&truncate(&m1, len)],
        )?;
    }
    b.session_err(
        "session_message_session_id",
        &format!("{sid}-empty"),
        &[&[]],
    )?;
    // The box is not opened: a change inside it still gives the id of the header.
    b.session_not_err(
        "session_message_session_id",
        &format!("{sid}-flip-box"),
        &[&flip(&m1, 1800)],
    )?;

    // Accept.
    b.session_expecting(
        "session_account_accept",
        &format!("{sid}-m1"),
        &[&env_before, key, &m1],
        &p1,
    )?;
    b.session_expecting(
        "session_account_accept",
        &format!("{sid}-m2"),
        &[&env_before, key, &m2],
        &p2,
    )?;
    for (name, message) in [("m1", &m1), ("m2", &m2)] {
        b.session_err(
            "session_account_accept",
            &format!("{sid}-{name}-after-accept"),
            &[&env_after, key, message],
        )?;
    }
    b.session_err(
        "session_account_accept",
        &format!("{sid}-wrong-key"),
        &[&env_before, &wrong_key, &m1],
    )?;
    for (name, bad) in mutations(&m1) {
        b.session_err(
            "session_account_accept",
            &format!("{sid}-m1-{name}"),
            &[&env_before, key, &bad],
        )?;
    }
    for (name, at) in [
        ("flip-version", 0),
        ("flip-kind", 3),
        ("flip-identity-signature", 69),
        ("flip-identity-key", 40),
        ("flip-ephemeral", 134),
        ("flip-ciphertext", 270),
        ("flip-spk-id", 1737),
        ("flip-pq-id", 1741),
        ("flip-opk-flag", 1742),
        ("flip-box-header", 1750),
        ("flip-box-nonce", 1760),
        ("flip-box-ciphertext", 1800),
    ] {
        b.session_err(
            "session_account_accept",
            &format!("{sid}-m1-{name}"),
            &[&env_before, key, &flip(&m1, at)],
        )?;
    }
    for (name, bad) in mutations(&env_before) {
        b.session_err(
            "session_account_accept",
            &format!("{sid}-envelope-{name}"),
            &[&bad, key, &m1],
        )?;
    }
    b.session_err(
        "session_account_accept",
        &format!("{sid}-session-envelope"),
        &[&sess_accept, key, &m1],
    )?;
    b.session_err(
        "session_account_accept",
        &format!("{sid}-envelope-as-message"),
        &[&env_before, key, &env_before],
    )?;

    // Decrypt.
    b.session_expecting(
        "session_decrypt",
        &format!("{sid}-bob-m2"),
        &[&sess_accept, key, &m2],
        &p2,
    )?;
    b.session_err(
        "session_decrypt",
        &format!("{sid}-bob-m1-again"),
        &[&sess_accept, key, &m1],
    )?;
    b.session_err(
        "session_decrypt",
        &format!("{sid}-bob-m2-again"),
        &[&sess_second, key, &m2],
    )?;
    b.session_err(
        "session_decrypt",
        &format!("{sid}-wrong-key"),
        &[&sess_accept, &wrong_key, &m2],
    )?;
    for (name, bad) in mutations(&m2) {
        b.session_err(
            "session_decrypt",
            &format!("{sid}-m2-{name}"),
            &[&sess_accept, key, &bad],
        )?;
    }
    for (name, bad) in mutations(&sess_accept) {
        b.session_err(
            "session_decrypt",
            &format!("{sid}-envelope-{name}"),
            &[&bad, key, &m2],
        )?;
    }
    b.session_err(
        "session_decrypt",
        &format!("{sid}-account-envelope"),
        &[&env_before, key, &m2],
    )?;
    // Alice cannot open her own initial message: only the responder accepts one.
    b.session_err(
        "session_decrypt",
        &format!("{sid}-alice-own-message"),
        &[&alice_env, key, &m2],
    )?;
    Ok(())
}

fn session_fixture_family(
    b: &mut Builder,
    fixture: &goldens::RatchetFixture,
    first_scenario: &goldens::SessionScenario,
    scenario_key: &[u8],
) -> Result<(), String> {
    let h = |name: &str, text: &str| unhex(text).map_err(|e| format!("fixture {name}: {e}"));
    let key = h("store key", &fixture.store_key)?;
    let (alice_before, reply, reply_plain) = (
        h("alice envelope", &fixture.alice_envelope_before_receiving)?,
        h("reply", &fixture.bob_reply)?,
        h("reply plaintext", &fixture.reply_plaintext)?,
    );
    let (bob_env, next, next_plain) = (
        h("bob envelope", &fixture.bob_envelope)?,
        h("next", &fixture.alice_next)?,
        h("next plaintext", &fixture.next_plaintext)?,
    );
    b.session_expecting(
        "session_decrypt",
        "fixture-reply",
        &[&alice_before, &key, &reply],
        &reply_plain,
    )?;
    b.session_expecting(
        "session_decrypt",
        "fixture-next",
        &[&bob_env, &key, &next],
        &next_plain,
    )?;
    for (name, bad) in mutations(&reply) {
        b.session_err(
            "session_decrypt",
            &format!("fixture-reply-{name}"),
            &[&alice_before, &key, &bad],
        )?;
    }
    for (name, bad) in mutations(&next) {
        b.session_err(
            "session_decrypt",
            &format!("fixture-next-{name}"),
            &[&bob_env, &key, &bad],
        )?;
    }
    b.session_err(
        "session_decrypt",
        "fixture-reply-on-bob",
        &[&bob_env, &key, &reply],
    )?;
    b.session_err(
        "session_decrypt",
        "fixture-next-on-alice",
        &[&alice_before, &key, &next],
    )?;
    // A normal message is not an initial message: no id, and no accept.
    b.session_err(
        "session_message_session_id",
        "fixture-normal-message",
        &[&reply],
    )?;
    let env_before = unhex(&first_scenario.bob_account_envelope_before)?;
    b.session_err(
        "session_account_accept",
        "fixture-normal-message",
        &[&env_before, scenario_key, &reply],
    )?;
    Ok(())
}

fn session_round_trips(b: &mut Builder) {
    b.add_rt("rt_session", "pt1", &[b"x"]);
    b.add_rt("rt_session", "pt1000", &[&fill(1000, 13)]);
}

/// The whole session file text, produced by the library from the committed goldens.
///
/// # Errors
///
/// A message if the library fails on an input it must accept, if a positive case does not give
/// a success, or if the ratchet fixture is missing.
pub fn generate_session() -> Result<String, String> {
    let file = lib(goldens::generate_session())?;
    let fixture = goldens::load_ratchet_fixture()?;
    let key = unhex(&file.store_key)?;
    let mut b = Builder::default();
    for scenario in &file.scenarios {
        session_family(&mut b, scenario, &key)?;
    }
    let first = file
        .scenarios
        .first()
        .ok_or_else(|| "no session scenario".to_string())?;
    session_fixture_family(&mut b, &fixture, first, &key)?;
    session_round_trips(&mut b);
    Ok(b.text_with(SESSION_HEADER))
}

// ---- The MLS file (D97 rev 2) ------------------------------------------------------------------

/// Where the committed MLS file lives.
#[must_use]
pub fn mls_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/mls_cross_language_v1.txt")
}

/// The comment header of the MLS file. The line rules are those of `cross_language_v1.txt`;
/// every runner reads this header as the specification of its dispatcher.
const MLS_HEADER: &str = "\
# lunecrypto MLS cross-language vectors, format v1 (D97). Frozen: a change of library behaviour
# is a format change (hard rule 9); never regenerate this file to make a runner pass.
# Written by `cargo run -p lunecrypto-testkit --bin write-cross-language` from the facade
# (`lunecrypto::mls`), the committed goldens/mls_v1.json and the committed
# goldens/mls_fixture_v1.json only.
#
# LINE RULES: the same as goldens/cross_language_v1.txt.
#       <op> <case-id> <arg>... <expect>
#   A byte argument is lowercase hex or '-' for no bytes; <expect> is lowercase hex, '-', OK or
#   ERR:<decimal code>. A runner fails on an unknown op, a wrong token count, a mismatch, and
#   when the number of cases it ran differs from the number of non-comment lines. Every ERR is
#   ERR:1 (Rejected): the runner compares the code only.
#
# NO BYTE OF AN MLS OBJECT IS COMPARED. Key packages, Welcomes, commits, application messages
# and envelopes depend on openmls's clock and, on native targets, on rayon's scheduling, so two
# runs never produce equal bytes (D95 rev 2). Every MLS byte string in this file was recorded
# once in goldens/mls_fixture_v1.json (or is a mutation of one) and is only ever read. The
# fixture's key package is not given unmodified: its lifetime ends 84 days after it was
# recorded, so only its mutations, which never parse, are lines.
#
# DETERMINISTIC OPS (the runner calls the function and compares)
#   mls_member_fingerprint  <identity> <ed25519-public-key>  -> the 32-byte fingerprint
#       (SHA-256 over \"lunecrypto-mls-member-v1\" || u32be(len identity) || identity ||
#       u16be(0x0807) || key; the key has exactly 32 bytes; the identity is any bytes)
#   mls_key_package_info  <key-package>  -> the 32-byte fingerprint of the key package's member
#       (parse and validate the key package: wire format, both signatures, lifetime, version,
#       suite, Basic credential with an Ed25519 key; ERR:1 for any failure)
#   mls_group_process  <group-envelope> <store-key> <message>  -> plaintext or epoch authenticator
#       (Group::import with the 32-byte store key, then Group::process of the message. An
#       application message gives its plaintext. A commit is merged with no verified
#       fingerprints, which a commit that adds a member or changes a key refuses, and gives
#       the new epoch's authenticator (32 bytes). A proposal is ERR:1. Every failure,
#       including an import failure, is ERR:1)
#
# ROUND TRIP (the runner draws every key and every random byte from its own OS generator; the
# line names only the plaintext; expect is always OK, meaning: Alice creates a group, parses
# Bob's and Carol's key packages, trusts each by its own fingerprint and adds both in one
# commit; both join through the Welcome with Alice's fingerprint and see the same epoch
# authenticator; each member sends three messages, built from the plaintext and a counter, and
# the other two read them; a one-bit change of a message is refused with ERR:1; Alice removes
# Carol, Bob merges the commit and Carol learns she is out; Bob updates his key and Alice
# merges it; Alice's and Bob's groups and clients are exported under a fresh key and imported,
# and the restored groups exchange one more message each way)
#   rt_mls  <plaintext>
";

/// Every op of the MLS file, in the order the header lists them.
pub const MLS_OPS: &[&str] = &[
    "mls_member_fingerprint",
    "mls_key_package_info",
    "mls_group_process",
    "rt_mls",
];

fn mls_group_process(envelope: &[u8], key: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let key = aead::Key::try_from_slice(key)?;
    let mut group = mls::Group::import(&key, envelope)?;
    match group.process(message)? {
        Processed::Application { plaintext, .. } => Ok(plaintext.expose_secret().to_vec()),
        Processed::Commit(_) => {
            group.merge_staged(&[])?;
            Ok(group.epoch_authenticator())
        }
        Processed::Proposal { .. } => Err(Error::Rejected),
    }
}

/// The facade's answer for one line of the MLS file; see [`execute`].
///
/// # Errors
///
/// A message if the line is malformed or names an op that has no deterministic form
/// (`rt_mls`).
pub fn execute_mls(op: &str, args: &[String]) -> Result<String, String> {
    let a = Args(args);
    let outcome = match op {
        "mls_member_fingerprint" => {
            a.arity(op, 2)?;
            let identity = a.bytes(0)?;
            let key: [u8; 32] = a
                .bytes(1)?
                .as_slice()
                .try_into()
                .map_err(|_| format!("{op}: the public key is not 32 bytes"))?;
            bytes_outcome(mls::member_fingerprint(&identity, &key).map(|f| f.to_vec()))
        }
        "mls_key_package_info" => {
            a.arity(op, 1)?;
            bytes_outcome(
                mls::parse_key_package(&a.bytes(0)?).map(|info| info.fingerprint().to_vec()),
            )
        }
        "mls_group_process" => {
            a.arity(op, 3)?;
            bytes_outcome(mls_group_process(&a.bytes(0)?, &a.bytes(1)?, &a.bytes(2)?))
        }
        other => return Err(format!("`{other}` has no deterministic form")),
    };
    Ok(outcome)
}

impl Builder {
    /// Adds an MLS-file case; the expectation is the facade's answer.
    fn add_mls(&mut self, op: &str, id: &str, args: &[&[u8]]) -> Result<String, String> {
        let tokens: Vec<String> = args.iter().map(|a| hx(a)).collect();
        let expect = execute_mls(op, &tokens).map_err(|e| format!("{op} {id}: {e}"))?;
        self.cases.push(Case {
            op: op.to_string(),
            id: id.to_string(),
            args: tokens,
            expect: expect.clone(),
        });
        Ok(expect)
    }

    fn mls_expecting(
        &mut self,
        op: &str,
        id: &str,
        args: &[&[u8]],
        want: &[u8],
    ) -> Result<(), String> {
        let expect = self.add_mls(op, id, args)?;
        if expect == hx(want) {
            Ok(())
        } else {
            Err(format!(
                "{op} {id}: the facade disagrees with the recorded value"
            ))
        }
    }

    fn mls_err(&mut self, op: &str, id: &str, args: &[&[u8]]) -> Result<(), String> {
        let expect = self.add_mls(op, id, args)?;
        if expect == "ERR:1" {
            Ok(())
        } else {
            Err(format!(
                "{op} {id}: expected ERR:1, the facade said {expect}"
            ))
        }
    }
}

/// The ways a recorded message, key package or envelope is mutated into a refused one. Each
/// name is applied by [`goldens::mls_mutation`].
const MLS_LINE_MUTATIONS: &[&str] = &[
    "flip-format",
    "flip-body-first",
    "flip-middle",
    "flip-last",
    "truncate-1",
    "truncate-header",
    "empty",
    "trailing-byte",
];

#[allow(clippy::too_many_lines)] // one flat list of cases, by design
fn mls_family(b: &mut Builder, fixture: &goldens::MlsFixture) -> Result<(), String> {
    let goldens_file = lib(goldens::generate_mls())?;
    let h = |name: &str, text: &str| unhex(text).map_err(|e| format!("fixture {name}: {e}"));
    let mutated = |bytes: &[u8], name: &str| goldens::mls_mutation(bytes, name);
    let key = h("store key", &fixture.store_key)?;

    for case in &goldens_file.fingerprints {
        let (identity, signature_key, fingerprint) = (
            unhex(&case.identity)?,
            unhex(&case.signature_key)?,
            unhex(&case.fingerprint)?,
        );
        b.mls_expecting(
            "mls_member_fingerprint",
            &case.id,
            &[&identity, &signature_key],
            &fingerprint,
        )?;
    }

    // The unused key package of the fixture, in mutations only (it expires).
    let key_package = h("bob key package", &fixture.bob_key_package)?;
    for name in MLS_LINE_MUTATIONS {
        b.mls_err(
            "mls_key_package_info",
            &format!("fixture-key-package-{name}"),
            &[&mutated(&key_package, name)?],
        )?;
    }

    let (alice_env, bob_env, carol_env) = (
        h("alice envelope", &fixture.alice_group_envelope)?,
        h("bob envelope", &fixture.bob_group_envelope)?,
        h("carol envelope", &fixture.carol_group_envelope)?,
    );
    let (alice_msg, alice_plain) = (
        h("alice message", &fixture.alice_message)?,
        h("alice plaintext", &fixture.alice_message_plaintext)?,
    );
    let (carol_msg, carol_plain) = (
        h("carol message", &fixture.carol_message)?,
        h("carol plaintext", &fixture.carol_message_plaintext)?,
    );
    let (update, update_auth) = (
        h("update commit", &fixture.update_commit)?,
        h("update authenticator", &fixture.update_authenticator)?,
    );
    let (removal, removal_auth) = (
        h("remove commit", &fixture.remove_commit)?,
        h("removal authenticator", &fixture.removal_authenticator)?,
    );
    let bob_after_removal = h(
        "bob after removal",
        &fixture.bob_group_envelope_after_removal,
    )?;
    let process = "mls_group_process";

    // Application messages of epoch 1, read by every other member.
    b.mls_expecting(
        process,
        "fixture-alice-message-on-bob",
        &[&bob_env, &key, &alice_msg],
        &alice_plain,
    )?;
    b.mls_expecting(
        process,
        "fixture-alice-message-on-carol",
        &[&carol_env, &key, &alice_msg],
        &alice_plain,
    )?;
    b.mls_expecting(
        process,
        "fixture-carol-message-on-alice",
        &[&alice_env, &key, &carol_msg],
        &carol_plain,
    )?;
    b.mls_expecting(
        process,
        "fixture-carol-message-on-bob",
        &[&bob_env, &key, &carol_msg],
        &carol_plain,
    )?;
    // Two commits made from epoch 1: each member who merges one reaches the recorded epoch.
    b.mls_expecting(
        process,
        "fixture-update-on-bob",
        &[&bob_env, &key, &update],
        &update_auth,
    )?;
    b.mls_expecting(
        process,
        "fixture-update-on-alice",
        &[&alice_env, &key, &update],
        &update_auth,
    )?;
    b.mls_expecting(
        process,
        "fixture-removal-on-bob",
        &[&bob_env, &key, &removal],
        &removal_auth,
    )?;

    // Refused: a member's own message, a changed message, the wrong envelope, key or epoch.
    b.mls_err(
        process,
        "fixture-own-message",
        &[&alice_env, &key, &alice_msg],
    )?;
    for name in MLS_LINE_MUTATIONS {
        b.mls_err(
            process,
            &format!("fixture-alice-message-{name}"),
            &[&bob_env, &key, &mutated(&alice_msg, name)?],
        )?;
    }
    for name in ["flip-last", "truncate-1", "empty"] {
        b.mls_err(
            process,
            &format!("fixture-update-{name}"),
            &[&bob_env, &key, &mutated(&update, name)?],
        )?;
    }
    let wrong_key = goldens::mls_mutation(&key, "flip-last")?;
    b.mls_err(
        process,
        "fixture-wrong-store-key",
        &[&bob_env, &wrong_key, &alice_msg],
    )?;
    for name in [
        "empty",
        "truncate-header",
        "flip-kind",
        "flip-last",
        "trailing-byte",
    ] {
        b.mls_err(
            process,
            &format!("fixture-envelope-{name}"),
            &[&mutated(&bob_env, name)?, &key, &alice_msg],
        )?;
    }
    let client_env = h("alice client envelope", &fixture.alice_client_envelope)?;
    b.mls_err(
        process,
        "fixture-client-envelope-as-group",
        &[&client_env, &key, &alice_msg],
    )?;
    // After the removal commit Bob is in epoch 2: epoch-1 messages, including every message of
    // the removed member, and a second copy of the commit, are refused.
    b.mls_err(
        process,
        "fixture-removed-member-message",
        &[&bob_after_removal, &key, &carol_msg],
    )?;
    b.mls_err(
        process,
        "fixture-epoch-1-message-at-epoch-2",
        &[&bob_after_removal, &key, &alice_msg],
    )?;
    b.mls_err(
        process,
        "fixture-update-at-epoch-2",
        &[&bob_after_removal, &key, &update],
    )?;
    Ok(())
}

fn mls_round_trips(b: &mut Builder) {
    b.add_rt("rt_mls", "pt1", &[b"x"]);
    b.add_rt("rt_mls", "pt1000", &[&fill(1000, 17)]);
}

/// The whole MLS file text, produced by the library from the committed goldens and fixture.
///
/// # Errors
///
/// A message if the library fails on an input it must accept, if a positive case does not
/// give the recorded result, or if the MLS fixture is missing.
pub fn generate_mls() -> Result<String, String> {
    let fixture = goldens::load_mls_fixture()?;
    let mut b = Builder::default();
    mls_family(&mut b, &fixture)?;
    mls_round_trips(&mut b);
    Ok(b.text_with(MLS_HEADER))
}

// ---- The pairing file -------------------------------------------------------------------------

/// Where the committed pairing file lives.
#[must_use]
pub fn pairing_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/pairing_cross_language_v1.txt")
}

/// The comment header of the pairing file. The line rules are those of
/// `cross_language_v1.txt`; every runner reads this header as the specification of its dispatcher.
const PAIRING_HEADER: &str = "\
# lunecrypto pairing cross-language vectors, format v1. Frozen: a change of library behaviour
# is a format change (hard rule 9); never regenerate this file to make a runner pass.
# Written by `cargo run -p lunecrypto-testkit --bin write-cross-language` from the facade
# (`lunecrypto::pairing`) and the pairing goldens (goldens/pairing_v1.json).
#
# LINE RULES: the same as goldens/cross_language_v1.txt.
#       <op> <case-id> <arg>... <expect>
#   A byte argument is lowercase hex or '-' for no bytes; <kind> is decimal; <expect> is
#   lowercase hex, OK or ERR:<decimal code>. A runner fails on an unknown op, a wrong token
#   count, a mismatch, and when the number of cases it ran differs from the number of
#   non-comment lines. ERR:1 is Rejected, ERR:3 is InvalidParameter (a psk_id outside 1 to 255
#   bytes, or a context over 65000 bytes). The runner compares the code only.
#
# DETERMINISTIC OP (the runner calls the functions and compares)
#   pairing_respond  <key-seed> <kind> <message> <psk> <psk-id> <context> <transcript-hash>
#                    <peer-tag>  -> own tag (32) | send key (32) | receive key (32)
#                                   | comparison secret (32) | saved key (48)
#       <key-seed> is the responder's 64-byte ML-KEM-1024 seed (Responder::from_key), <psk>
#       48 bytes, <transcript-hash> 64 bytes. <kind> 1 takes the psk as the one-time secret
#       (respond), 2 as the saved key (respond_reconnect); <kind> is the function to call, not
#       the message's kind byte. Then bind_transcript and confirm(<peer-tag>). The keys, the
#       tag and the secrets are the responder's. The first failing call gives the ERR.
#
# ROUND TRIP (the runner draws every key and every random byte from its own OS generator;
# the line names only inputs; expect is always OK, meaning: with a fresh one-time secret and
# responder, initiate and respond with the line's psk_id and context, both sides bind the
# SHA-512 of the message and exchange tags, both confirm; each side's send key equals the
# other's receive key, and the comparison secrets and saved keys are equal; a reconnect with
# the saved keys and a new responder confirms the same way; an exchange with a one-bit change
# in the last byte of the message gives ERR:1 at confirm, and so does a tag with one changed
# bit)
#   rt_pairing  <psk-id> <context>
";

/// Every op of the pairing file, in the order the header lists them.
pub const PAIRING_OPS: &[&str] = &["pairing_respond", "rt_pairing"];

/// The arguments of one `pairing_respond` line.
#[derive(Clone)]
struct PairingLine {
    seed: Vec<u8>,
    kind: u8,
    message: Vec<u8>,
    psk: Vec<u8>,
    psk_id: Vec<u8>,
    context: Vec<u8>,
    hash: Vec<u8>,
    peer_tag: Vec<u8>,
}

impl PairingLine {
    fn tokens(&self) -> Vec<String> {
        vec![
            hx(&self.seed),
            self.kind.to_string(),
            hx(&self.message),
            hx(&self.psk),
            hx(&self.psk_id),
            hx(&self.context),
            hx(&self.hash),
            hx(&self.peer_tag),
        ]
    }

    /// A copy with one field changed.
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut out = self.clone();
        change(&mut out);
        out
    }
}

/// What the responder derives for `line`: own tag, send key, receive key, comparison secret,
/// saved key, concatenated.
fn pairing_respond(line: &PairingLine, hash: &[u8; 64]) -> Result<Vec<u8>, Error> {
    let key = mlkem1024::DecapsulationKey::try_from_slice(&line.seed)?;
    let responder = pairing::Responder::from_key(key);
    let (message, psk_id, context) = (&line.message, &line.psk_id, &line.context);
    let exchange = if line.kind == 1 {
        let secret = pairing::OneTimeSecret::try_from_slice(&line.psk)?;
        responder.respond(message, &secret, psk_id, context)?
    } else {
        let saved = pairing::SavedKey::try_from_slice(&line.psk)?;
        responder.respond_reconnect(message, &saved, psk_id, context)?
    };
    let unconfirmed = exchange.bind_transcript(hash)?;
    let tag = unconfirmed.confirmation_tag();
    let confirmed = unconfirmed.confirm(&line.peer_tag)?;
    Ok([
        tag.as_slice(),
        confirmed.send_key().expose_secret(),
        confirmed.receive_key().expose_secret(),
        confirmed.comparison_secret().expose_secret(),
        confirmed.saved_key().expose_secret(),
    ]
    .concat())
}

/// The facade's answer for one line of the pairing file; see [`execute`].
///
/// # Errors
///
/// A message if the line is malformed or names an op that has no deterministic form
/// (`rt_pairing`).
pub fn execute_pairing(op: &str, args: &[String]) -> Result<String, String> {
    let a = Args(args);
    match op {
        "pairing_respond" => {
            a.arity(op, 8)?;
            let kind = match a.number(1)? {
                1 => 1,
                2 => 2,
                other => return Err(format!("{op}: kind {other}")),
            };
            let line = PairingLine {
                seed: a.bytes(0)?,
                kind,
                message: a.bytes(2)?,
                psk: a.bytes(3)?,
                psk_id: a.bytes(4)?,
                context: a.bytes(5)?,
                hash: a.bytes(6)?,
                peer_tag: a.bytes(7)?,
            };
            let hash: [u8; 64] = line
                .hash
                .as_slice()
                .try_into()
                .map_err(|_| format!("{op}: the transcript hash is not 64 bytes"))?;
            Ok(bytes_outcome(pairing_respond(&line, &hash)))
        }
        other => Err(format!("`{other}` has no deterministic form")),
    }
}

impl Builder {
    /// Adds a `pairing_respond` case and requires the facade's answer to equal `want`.
    fn pairing(&mut self, id: &str, line: &PairingLine, want: &str) -> Result<(), String> {
        let op = "pairing_respond";
        let args = line.tokens();
        let expect = execute_pairing(op, &args).map_err(|e| format!("{op} {id}: {e}"))?;
        if expect != want {
            return Err(format!(
                "{op} {id}: the facade's answer is not the expected one"
            ));
        }
        self.cases.push(Case {
            op: op.to_string(),
            id: id.to_string(),
            args,
            expect,
        });
        Ok(())
    }
}

/// A golden as a `pairing_respond` line and the answer the golden records.
fn pairing_golden_line(case: &goldens::PairingCase) -> Result<(PairingLine, String), String> {
    let line = PairingLine {
        seed: unhex(&case.responder_key_seed)?,
        kind: case.kind,
        message: unhex(&case.message)?,
        psk: unhex(&case.psk)?,
        psk_id: unhex(&case.psk_id)?,
        context: unhex(&case.context)?,
        hash: unhex(&case.transcript_hash)?,
        peer_tag: unhex(&case.initiator_tag)?,
    };
    // The responder sends with the responder key and receives with the initiator key.
    let want = [
        &case.responder_tag,
        &case.responder_key,
        &case.initiator_key,
        &case.comparison_secret,
        &case.saved_key,
    ]
    .map(String::as_str)
    .concat();
    Ok((line, want))
}

#[allow(clippy::too_many_lines)] // one flat list of cases, by design
fn pairing_family(b: &mut Builder) -> Result<(), String> {
    let file = lib(goldens::generate_pairing())?;
    for case in &file.cases {
        let (line, want) = pairing_golden_line(case)?;
        b.pairing(&case.id, &line, &want)?;
    }
    let golden = |id: &str| -> Result<(PairingLine, goldens::PairingCase), String> {
        let case = file
            .cases
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| format!("no pairing golden `{id}`"))?;
        Ok((pairing_golden_line(case)?.0, case.clone()))
    };
    let (first, first_case) = golden("first-basic")?;
    let (again, _) = golden("reconnect-a")?;

    // Header bytes: version, the two suite bytes, kind.
    for (name, at) in [
        ("version", 0),
        ("suite-high", 1),
        ("suite-low", 2),
        ("kind", 3),
    ] {
        let line = first.with(|l| l.message = flip(&l.message, at));
        b.pairing(&format!("header-{name}"), &line, "ERR:1")?;
    }
    // Length, and the encapsulated key.
    for (name, message) in mutations(&first.message) {
        let line = first.with(|l| l.message = message);
        b.pairing(&format!("message-{name}"), &line, "ERR:1")?;
    }
    let line = first.with(|l| l.message = flip(&l.message, 4));
    b.pairing("message-flip-enc-first", &line, "ERR:1")?;

    // Every other input the two sides must share, and the responder's own key.
    let changes: [(&str, PairingLine); 9] = [
        ("wrong-key-seed", first.with(|l| l.seed = flip(&l.seed, 0))),
        ("wrong-psk-first", first.with(|l| l.psk = flip(&l.psk, 0))),
        ("wrong-psk-last", first.with(|l| l.psk = flip(&l.psk, 47))),
        (
            "wrong-psk-id",
            first.with(|l| l.psk_id = flip(&l.psk_id, 0)),
        ),
        (
            "wrong-psk-id-longer",
            first.with(|l| l.psk_id = append(&l.psk_id, 0)),
        ),
        (
            "wrong-context",
            first.with(|l| l.context = flip(&l.context, 0)),
        ),
        (
            "wrong-context-longer",
            first.with(|l| l.context = append(&l.context, 0)),
        ),
        (
            "wrong-hash-first",
            first.with(|l| l.hash = flip(&l.hash, 0)),
        ),
        (
            "wrong-hash-last",
            first.with(|l| l.hash = flip(&l.hash, 63)),
        ),
    ];
    for (id, line) in &changes {
        b.pairing(id, line, "ERR:1")?;
    }

    // The peer tag: any change, any length, and the responder's own tag reflected.
    for (name, tag) in mutations(&first.peer_tag) {
        let line = first.with(|l| l.peer_tag = tag);
        b.pairing(&format!("tag-{name}"), &line, "ERR:1")?;
    }
    let own = unhex(&first_case.responder_tag)?;
    b.pairing("tag-reflected", &first.with(|l| l.peer_tag = own), "ERR:1")?;

    // A peer in the other flow: refused by the header, and with the kind byte patched, at
    // confirm.
    let patched = |line: &PairingLine, kind: u8| {
        line.with(|l| {
            l.kind = kind;
            if let Some(byte) = l.message.get_mut(3) {
                *byte = kind;
            }
        })
    };
    b.pairing("first-as-reconnect", &first.with(|l| l.kind = 2), "ERR:1")?;
    b.pairing("first-patched-as-reconnect", &patched(&first, 2), "ERR:1")?;
    b.pairing("reconnect-as-first", &again.with(|l| l.kind = 1), "ERR:1")?;
    b.pairing("reconnect-patched-as-first", &patched(&again, 1), "ERR:1")?;
    let line = again.with(|l| l.psk = flip(&l.psk, 0));
    b.pairing("reconnect-wrong-saved-key", &line, "ERR:1")?;

    // The caller's bounds, checked before the message is looked at.
    for (id, psk_id) in [("psk-id-0", 0), ("psk-id-256", 256)] {
        let line = first.with(|l| l.psk_id = fill(psk_id, 3));
        b.pairing(id, &line, "ERR:3")?;
    }
    let line = first.with(|l| l.context = fill(65_001, 5));
    b.pairing("context-65001", &line, "ERR:3")?;
    let line = first.with(|l| {
        l.psk_id = Vec::new();
        l.message = Vec::new();
    });
    b.pairing("psk-id-0-empty-message", &line, "ERR:3")?;
    Ok(())
}

fn pairing_round_trips(b: &mut Builder) {
    b.add_rt("rt_pairing", "psk-id-1-context0", &[b"d", &[]]);
    b.add_rt(
        "rt_pairing",
        "psk-id-255-context1000",
        &[&fill(255, 19), &fill(1000, 23)],
    );
}

/// The whole pairing file text, produced by the library.
///
/// # Errors
///
/// A message if the library fails on an input it must accept, or gives an answer that is not
/// the golden's or the expected error.
pub fn generate_pairing() -> Result<String, String> {
    let mut b = Builder::default();
    pairing_family(&mut b)?;
    pairing_round_trips(&mut b);
    Ok(b.text_with(PAIRING_HEADER))
}

// ---- The signature and MAC file -----------------------------------------------------------------

/// Where the committed signature and MAC file lives.
#[must_use]
pub fn sign_mac_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/sign_mac_cross_language_v1.txt")
}

/// The Go reference's committed output (`reference/sign_mac_v1`, Go standard library only).
const SIGN_MAC_REFERENCE: &str = include_str!("../reference/sign_mac_v1.out.json");

/// The comment header of the signature and MAC file. The line rules are those of
/// `cross_language_v1.txt`; every runner reads this header as the specification of its dispatcher.
const SIGN_MAC_HEADER: &str = "\
# lunecrypto signature and MAC cross-language vectors, format v1: ML-DSA-44, ES256 (ECDSA P-256
# with SHA-256), HMAC-SHA-512 and legacy HMAC-SHA-1. Frozen: a change of library behaviour is a
# format change (hard rule 9); never regenerate this file to make a runner pass.
# Written by `cargo run -p lunecrypto-testkit --bin write-cross-language` from the facade and the
# output of the Go standard library reference (reference/sign_mac_v1.out.json).
#
# LINE RULES: the same as goldens/cross_language_v1.txt.
#       <op> <case-id> <arg>... <expect>
#   A byte argument is lowercase hex or '-' for no bytes; <expect> is lowercase hex, OK or
#   ERR:<decimal code>. A runner fails on an unknown op, a wrong token count, a mismatch, and
#   when the number of cases it ran differs from the number of non-comment lines. ERR:1 is
#   Rejected. The runner compares the code only.
#   Keys are raw bytes: an ML-DSA-44 signing key is its 32-byte seed; an ES256 signing key is
#   the 32-byte scalar, big-endian; an ES256 verifying key is the 65-byte point 04 || x || y; an
#   ES256 signature is DER. An HMAC key has at least one byte.
#   C's keys are structs of the exact length. A verifying-key import line of another length is
#   refused by the type: the C runner answers ERR:1 without a library call.
#
# DETERMINISTIC OPS (the runner calls the function and compares)
#   mac_hmac_sha512_compute  <key> <data>  -> tag (64)
#   mac_hmac_sha512_verify  <key> <data> <tag>  -> OK
#   mac_legacy_hmac_sha1_compute  <key> <data>  -> tag (20)
#   mac_legacy_hmac_sha1_verify  <key> <data> <tag>  -> OK
#   sign_mldsa44_verifying_key  <signing-key>  -> verifying key (1312)
#   sign_mldsa44_verify  <verifying-key> <msg> <sig>  -> OK
#   sign_ecdsa_p256_signing_key_import  <signing-key>  -> OK
#   sign_ecdsa_p256_verifying_key_import  <verifying-key>  -> OK
#   sign_ecdsa_p256_verifying_key  <signing-key>  -> verifying key (65)
#   sign_ecdsa_p256_verify  <verifying-key> <msg> <sig>  -> OK    (either form of s is accepted)
#
# ROUND TRIPS (the runner draws every key and every random byte from its own OS generator; the
# line names only inputs; expect is always OK, meaning: signing succeeds, the other side accepts
# it, and a one-bit change of the signature or the message is refused with ERR:1)
#   rt_sign_mldsa44  <msg>
#   rt_sign_ecdsa_p256  <msg>
";

/// Every op of the signature and MAC file, in the order the header lists them.
pub const SIGN_MAC_OPS: &[&str] = &[
    "mac_hmac_sha512_compute",
    "mac_hmac_sha512_verify",
    "mac_legacy_hmac_sha1_compute",
    "mac_legacy_hmac_sha1_verify",
    "sign_mldsa44_verifying_key",
    "sign_mldsa44_verify",
    "sign_ecdsa_p256_signing_key_import",
    "sign_ecdsa_p256_verifying_key_import",
    "sign_ecdsa_p256_verifying_key",
    "sign_ecdsa_p256_verify",
    "rt_sign_mldsa44",
    "rt_sign_ecdsa_p256",
];

/// The facade's answer for one line of the signature and MAC file; see [`execute`].
///
/// # Errors
///
/// A message if the line is malformed or names an op that has no deterministic form (a round
/// trip).
pub fn execute_sign_mac(op: &str, args: &[String]) -> Result<String, String> {
    let a = Args(args);
    let outcome =
        match op {
            "mac_hmac_sha512_compute" => {
                a.arity(op, 2)?;
                let (key, data) = (a.bytes(0)?, a.bytes(1)?);
                bytes_outcome(mac::hmac_sha512::Key::try_from_slice(&key).and_then(|k| {
                    mac::hmac_sha512::compute(&k, &data).map(|t| t.as_bytes().to_vec())
                }))
            }
            "mac_hmac_sha512_verify" => {
                a.arity(op, 3)?;
                let (key, data, tag) = (a.bytes(0)?, a.bytes(1)?, a.bytes(2)?);
                status_outcome(
                    mac::hmac_sha512::Key::try_from_slice(&key)
                        .and_then(|k| mac::hmac_sha512::verify(&k, &data, &tag)),
                )
            }
            "mac_legacy_hmac_sha1_compute" => {
                a.arity(op, 2)?;
                let (key, data) = (a.bytes(0)?, a.bytes(1)?);
                bytes_outcome(
                    mac::legacy_hmac_sha1::Key::try_from_slice(&key).and_then(|k| {
                        mac::legacy_hmac_sha1::compute(&k, &data).map(|t| t.as_bytes().to_vec())
                    }),
                )
            }
            "mac_legacy_hmac_sha1_verify" => {
                a.arity(op, 3)?;
                let (key, data, tag) = (a.bytes(0)?, a.bytes(1)?, a.bytes(2)?);
                status_outcome(
                    mac::legacy_hmac_sha1::Key::try_from_slice(&key)
                        .and_then(|k| mac::legacy_hmac_sha1::verify(&k, &data, &tag)),
                )
            }
            "sign_mldsa44_verifying_key" => {
                a.arity(op, 1)?;
                let key = a.bytes(0)?;
                bytes_outcome(
                    sign::mldsa44::SigningKey::try_from_slice(&key)
                        .map(|k| sign::mldsa44::verifying_key(&k).as_bytes().to_vec()),
                )
            }
            "sign_mldsa44_verify" => {
                a.arity(op, 3)?;
                let (key, msg, sig) = (a.bytes(0)?, a.bytes(1)?, a.bytes(2)?);
                status_outcome(
                    sign::mldsa44::VerifyingKey::try_from_slice(&key)
                        .and_then(|k| sign::mldsa44::verify(&k, &msg, &sig)),
                )
            }
            "sign_ecdsa_p256_signing_key_import" => {
                a.arity(op, 1)?;
                let key = a.bytes(0)?;
                status_outcome(sign::ecdsa_p256::SigningKey::try_from_slice(&key).map(|_| ()))
            }
            "sign_ecdsa_p256_verifying_key_import" => {
                a.arity(op, 1)?;
                let key = a.bytes(0)?;
                status_outcome(sign::ecdsa_p256::VerifyingKey::try_from_slice(&key).map(|_| ()))
            }
            "sign_ecdsa_p256_verifying_key" => {
                a.arity(op, 1)?;
                let key = a.bytes(0)?;
                bytes_outcome(
                    sign::ecdsa_p256::SigningKey::try_from_slice(&key)
                        .and_then(|k| sign::ecdsa_p256::verifying_key(&k))
                        .map(|vk| vk.as_bytes().to_vec()),
                )
            }
            "sign_ecdsa_p256_verify" => {
                a.arity(op, 3)?;
                let (key, msg, sig) = (a.bytes(0)?, a.bytes(1)?, a.bytes(2)?);
                status_outcome(
                    sign::ecdsa_p256::VerifyingKey::try_from_slice(&key)
                        .and_then(|k| sign::ecdsa_p256::verify(&k, &msg, &sig)),
                )
            }
            other => return Err(format!("`{other}` has no deterministic form")),
        };
    Ok(outcome)
}

/// The Go reference's output; see `reference/sign_mac_v1/main.go`.
#[derive(serde::Deserialize)]
struct SignMacReference {
    order: String,
    hmac: Vec<HmacReference>,
    mldsa44: Vec<MldsaReference>,
    es256: Vec<Es256Reference>,
}

#[derive(serde::Deserialize)]
struct HmacReference {
    id: String,
    alg: String,
    key: String,
    data: String,
    tag: String,
}

#[derive(serde::Deserialize)]
struct MldsaReference {
    id: String,
    seed: String,
    verifying_key: String,
    message: String,
    signature: String,
}

#[derive(serde::Deserialize)]
struct Es256Reference {
    id: String,
    signing_key: String,
    verifying_key: String,
    message: String,
    signature: String,
    high_s: bool,
}

impl Builder {
    /// Adds a case of the signature and MAC file and requires the facade's answer to equal
    /// `want`.
    fn sign_mac(&mut self, op: &str, id: &str, args: &[&[u8]], want: &str) -> Result<(), String> {
        let args: Vec<String> = args.iter().map(|a| hx(a)).collect();
        let expect = execute_sign_mac(op, &args).map_err(|e| format!("{op} {id}: {e}"))?;
        if expect != want {
            return Err(format!(
                "{op} {id}: the facade's answer is not the expected one"
            ));
        }
        self.cases.push(Case {
            op: op.to_string(),
            id: id.to_string(),
            args,
            expect,
        });
        Ok(())
    }
}

/// The compute and verify cases of one HMAC: the reference's tags, then every refusal.
fn hmac_cases(b: &mut Builder, file: &SignMacReference, alg: &str) -> Result<(), String> {
    let prefix = if alg == "sha1" {
        "mac_legacy_hmac_sha1"
    } else {
        "mac_hmac_sha512"
    };
    let (compute, verify) = (format!("{prefix}_compute"), format!("{prefix}_verify"));
    for case in file.hmac.iter().filter(|c| c.alg == alg) {
        let (key, data, tag) = (unhex(&case.key)?, unhex(&case.data)?, unhex(&case.tag)?);
        b.sign_mac(&compute, &case.id, &[&key, &data], &hx(&tag))?;
        b.sign_mac(&verify, &case.id, &[&key, &data, &tag], "OK")?;
    }
    let case = file
        .hmac
        .iter()
        .find(|c| c.alg == alg && c.id == "jefe")
        .ok_or_else(|| format!("no {alg} HMAC reference `jefe`"))?;
    let (key, data, tag) = (unhex(&case.key)?, unhex(&case.data)?, unhex(&case.tag)?);
    b.sign_mac(&compute, "empty-key", &[&[], &data], "ERR:1")?;
    b.sign_mac(&verify, "empty-key", &[&[], &data, &tag], "ERR:1")?;
    for (name, bad) in mutations(&tag) {
        b.sign_mac(
            &verify,
            &format!("tag-{name}"),
            &[&key, &data, &bad],
            "ERR:1",
        )?;
    }
    let short = truncate(&tag, tag.len().saturating_sub(4));
    b.sign_mac(
        &verify,
        "tag-truncate-to-len-4",
        &[&key, &data, &short],
        "ERR:1",
    )?;
    let other = flip(&data, 0);
    b.sign_mac(&verify, "wrong-message", &[&key, &other, &tag], "ERR:1")?;
    let other = flip(&key, 0);
    b.sign_mac(&verify, "wrong-key", &[&other, &data, &tag], "ERR:1")?;
    Ok(())
}

/// The ML-DSA-44 cases: the reference's keys and signatures, the library's signatures of the
/// same messages (the reference's check mode verifies them), then every refusal.
fn mldsa44_cases(b: &mut Builder, file: &SignMacReference) -> Result<(), String> {
    let (verifying_key, verify) = ("sign_mldsa44_verifying_key", "sign_mldsa44_verify"); // gitleaks:allow (op names, not keys)
    for (n, case) in (0u8..).zip(&file.mldsa44) {
        let (seed, vk) = (unhex(&case.seed)?, unhex(&case.verifying_key)?);
        let (msg, sig) = (unhex(&case.message)?, unhex(&case.signature)?);
        b.sign_mac(verifying_key, &case.id, &[&seed], &hx(&vk))?;
        b.sign_mac(verify, &format!("go-{}", case.id), &[&vk, &msg, &sig], "OK")?;
        let key = lib(sign::mldsa44::SigningKey::try_from_slice(&seed))?;
        let ours = lib(sign::mldsa44::sign_with_rng(&mut rng(40, n), &key, &msg))?;
        b.sign_mac(
            verify,
            &format!("lib-{}", case.id),
            &[&vk, &msg, &ours],
            "OK",
        )?;
    }
    let (first, last) = file
        .mldsa44
        .get(1)
        .zip(file.mldsa44.last())
        .ok_or("too few ML-DSA-44 reference cases")?;
    let vk = unhex(&first.verifying_key)?;
    let (msg, sig) = (unhex(&first.message)?, unhex(&first.signature)?);
    for (name, bad) in mutations(&sig) {
        b.sign_mac(verify, &format!("sig-{name}"), &[&vk, &msg, &bad], "ERR:1")?;
    }
    let other = flip(&msg, 0);
    b.sign_mac(verify, "wrong-message", &[&vk, &other, &sig], "ERR:1")?;
    let other = unhex(&last.verifying_key)?;
    b.sign_mac(verify, "wrong-key", &[&other, &msg, &sig], "ERR:1")?;
    Ok(())
}

/// The two integers of a short-form DER `Ecdsa-Sig-Value`, as their content bytes.
fn der_integers(sig: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let bad = || "a reference signature is not short-form DER".to_string();
    let [0x30, _, 0x02, r_len, rest @ ..] = sig else {
        return Err(bad());
    };
    let (r, rest) = rest.split_at_checked(usize::from(*r_len)).ok_or_else(bad)?;
    let [0x02, s_len, s @ ..] = rest else {
        return Err(bad());
    };
    if s.len() != usize::from(*s_len) {
        return Err(bad());
    }
    Ok((r.to_vec(), s.to_vec()))
}

/// A SEQUENCE of two INTEGERs with exactly these content bytes (short-form lengths).
fn der_sequence(r: &[u8], s: &[u8]) -> Result<Vec<u8>, String> {
    let length = |n: usize| u8::try_from(n).map_err(|e| e.to_string());
    let mut body = vec![0x02, length(r.len())?];
    body.extend_from_slice(r);
    body.extend_from_slice(&[0x02, length(s.len())?]);
    body.extend_from_slice(s);
    let mut out = vec![0x30, length(body.len())?];
    out.extend(body);
    Ok(out)
}

/// An integer's content bytes as 32 big-endian bytes.
fn scalar_bytes(integer: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = integer.iter().copied().skip_while(|&b| b == 0).collect();
    let mut out = vec![0; 32usize.saturating_sub(digits.len())];
    out.extend(digits);
    out
}

/// Encodings of one good signature that are not strict DER (or not DER at all).
fn der_negatives(sig: &[u8]) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    let (r, s) = der_integers(sig)?;
    let padded = [&[0u8][..], &r].concat();
    let raw = [scalar_bytes(&r), scalar_bytes(&s)].concat();
    let body = sig.get(2..).unwrap_or_default();
    let length = u8::try_from(body.len()).map_err(|e| e.to_string())?;
    let long_form = [&[0x30, 0x81, length][..], body].concat();
    let longer = length.checked_add(1).ok_or("signature too long")?;
    let inner = [&[0x30, longer][..], body, &[0]].concat();
    Ok(vec![
        ("trailing-byte", append(sig, 0)),
        ("trailing-byte-inside", inner),
        ("non-minimal-integer", der_sequence(&padded, &s)?),
        ("long-form-length", long_form),
        ("raw-64", raw),
    ])
}

/// The ES256 cases: key import, the reference's keys and signatures (both forms of s), the
/// library's signatures of the same messages, then every refusal.
fn es256_cases(b: &mut Builder, file: &SignMacReference) -> Result<(), String> {
    let import_private = "sign_ecdsa_p256_signing_key_import";
    let import_public = "sign_ecdsa_p256_verifying_key_import";
    let (verifying_key, verify) = ("sign_ecdsa_p256_verifying_key", "sign_ecdsa_p256_verify");
    for (n, case) in (0u8..).zip(&file.es256) {
        let (d, vk) = (unhex(&case.signing_key)?, unhex(&case.verifying_key)?);
        let (msg, sig) = (unhex(&case.message)?, unhex(&case.signature)?);
        b.sign_mac(verifying_key, &case.id, &[&d], &hx(&vk))?;
        let form = if case.high_s { "high-s" } else { "low-s" };
        b.sign_mac(
            verify,
            &format!("go-{form}-{}", case.id),
            &[&vk, &msg, &sig],
            "OK",
        )?;
        let key = lib(sign::ecdsa_p256::SigningKey::try_from_slice(&d))?;
        let ours = lib(sign::ecdsa_p256::sign_with_rng(&mut rng(41, n), &key, &msg))?;
        b.sign_mac(
            verify,
            &format!("lib-{}", case.id),
            &[&vk, &msg, &ours],
            "OK",
        )?;
    }
    if !file.es256.iter().any(|c| c.high_s) || !file.es256.iter().any(|c| !c.high_s) {
        return Err("the ES256 reference does not cover both forms of s".to_string());
    }

    let (first, last) = file
        .es256
        .get(1)
        .zip(file.es256.last())
        .ok_or("too few ES256 reference cases")?;
    let (d, vk) = (unhex(&first.signing_key)?, unhex(&first.verifying_key)?);
    let (msg, sig) = (unhex(&first.message)?, unhex(&first.signature)?);

    // Private-key import: 1 to n - 1.
    let order = unhex(&file.order)?;
    let mut below = order.clone();
    if let Some(byte) = below.last_mut() {
        *byte = byte.checked_sub(1).ok_or("the order ends in zero")?;
    }
    b.sign_mac(import_private, "good", &[&d], "OK")?;
    b.sign_mac(import_private, "order-minus-1", &[&below], "OK")?;
    b.sign_mac(import_private, "zero", &[&[0; 32]], "ERR:1")?;
    b.sign_mac(import_private, "order", &[&order], "ERR:1")?;
    b.sign_mac(verifying_key, "zero", &[&[0; 32]], "ERR:1")?;

    // Public-key import: a point on the curve, uncompressed.
    let x = vk.get(1..33).ok_or("a short reference public key")?;
    let parity = if vk.last().is_some_and(|y| y & 1 == 1) {
        3
    } else {
        2
    };
    let compressed = [&[parity][..], x].concat();
    let mut compressed_padded = compressed.clone();
    compressed_padded.resize(65, 0);
    let off_curve = flip(&vk, 64);
    let mut zero_point = vec![0; 65];
    if let Some(byte) = zero_point.first_mut() {
        *byte = 4;
    }
    b.sign_mac(import_public, "good", &[&vk], "OK")?;
    for (id, bad) in [
        ("compressed-33", &compressed),
        ("compressed-padded-65", &compressed_padded),
        ("off-curve", &off_curve),
        ("zero-point", &zero_point),
    ] {
        b.sign_mac(import_public, id, &[bad], "ERR:1")?;
    }

    for (name, bad) in der_negatives(&sig)? {
        b.sign_mac(verify, &format!("der-{name}"), &[&vk, &msg, &bad], "ERR:1")?;
    }
    for (name, bad) in mutations(&sig) {
        b.sign_mac(verify, &format!("sig-{name}"), &[&vk, &msg, &bad], "ERR:1")?;
    }
    let other = flip(&msg, 0);
    b.sign_mac(verify, "wrong-message", &[&vk, &other, &sig], "ERR:1")?;
    let other = unhex(&last.verifying_key)?;
    b.sign_mac(verify, "wrong-key", &[&other, &msg, &sig], "ERR:1")?;
    Ok(())
}

/// The whole signature and MAC file text, produced by the library and the Go reference.
///
/// # Errors
///
/// A message if the library fails on an input it must accept, or gives an answer that is not
/// the reference's or the expected error.
pub fn generate_sign_mac() -> Result<String, String> {
    let file: SignMacReference = serde_json::from_str(SIGN_MAC_REFERENCE)
        .map_err(|e| format!("reference/sign_mac_v1.out.json: {e}"))?;
    let mut b = Builder::default();
    hmac_cases(&mut b, &file, "sha512")?;
    hmac_cases(&mut b, &file, "sha1")?;
    mldsa44_cases(&mut b, &file)?;
    es256_cases(&mut b, &file)?;
    b.add_rt("rt_sign_mldsa44", "empty", &[&[]]);
    b.add_rt("rt_sign_mldsa44", "msg-1000", &[&fill(1000, 31)]);
    b.add_rt("rt_sign_ecdsa_p256", "empty", &[&[]]);
    b.add_rt("rt_sign_ecdsa_p256", "msg-1000", &[&fill(1000, 37)]);
    Ok(b.text_with(SIGN_MAC_HEADER))
}
