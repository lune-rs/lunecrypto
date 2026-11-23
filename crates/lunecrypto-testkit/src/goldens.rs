//! The goldens: files the library wrote under [`FixedRng`], frozen.
//!
//! - AEAD box v1 (D37): positive cases for both suites, from [`generate`], in
//!   `goldens/aead_box_v1.json`; `reference/aead_box_v1.py` recomputes every box
//!   independently.
//! - Password PHC v1 (D50): the PHC strings `password::hash_with_rng` writes for a few
//!   passwords, from [`generate_password`], in `goldens/password_phc_v1.json`;
//!   `reference/password_phc.py` verifies each with libsodium and writes libsodium-made
//!   strings that the library must accept.
//!
//! - Sealed box v1 (D52, D56): boxes `sealed::seal_with_rng` writes, from
//!   [`generate_sealed`], in `goldens/sealed_box_v1.json`.
//! - kex v1 (D53, D56): the `(message, key)` pairs `kex::initiate_with_rng` writes, from
//!   [`generate_kex`], in `goldens/kex_v1.json`. `reference/oneshot_v1/` (Go, standard
//!   library `crypto/hpke`) opens every sealed golden, reproduces every kex golden, and
//!   writes boxes and kex pairs of its own for the library to accept.
//!
//! `cargo run -p lunecrypto-testkit --bin write-goldens` writes all four files. They are
//! **frozen**: a test failure against one means the format changed, which needs a version
//! bump (hard rule 9), never a regeneration.
//!
//! Nothing here is typed by hand: keys and nonces are drawn from `FixedRng` seed `i` (32
//! bytes of the value `i`), plaintexts and aads are filled by a fixed formula, and boxes
//! come from the library.

use std::path::PathBuf;

use lunecrypto::aead::{aes256gcm, xchacha20poly1305};
use lunecrypto::password;
use lunecrypto::{kex, sealed};
use lunecrypto_core::Error;
use serde::Deserialize;

use crate::rng::FixedRng;

/// Plaintext lengths of the goldens.
const PLAINTEXT_LENS: [usize; 4] = [0, 1, 64, 1000];
/// Aad lengths of the goldens: none, and 16 bytes.
const AAD_LENS: [usize; 2] = [0, 16];

/// One golden case; every byte string is lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Case {
    /// A stable name: suite, plaintext length, aad length.
    pub id: String,
    /// The suite id written in the box header (1 XChaCha20-Poly1305, 2 AES-256-GCM).
    pub suite: u16,
    /// The `FixedRng` seed: the key is its first 32 bytes, the nonce the next ones.
    pub seed: String,
    /// The 32-byte key drawn from the stream.
    pub key: String,
    /// The additional authenticated data.
    pub aad: String,
    /// The plaintext.
    pub plaintext: String,
    /// The nonce drawn from the stream after the key (24 or 12 bytes).
    pub nonce: String,
    /// The resulting box: `0x01 ‖ suite ‖ nonce ‖ ciphertext ‖ tag`.
    #[serde(rename = "box")]
    pub sealed: String,
}

/// The goldens file: a format name and the cases.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct File {
    /// Always `aead_box_v1`.
    pub format: String,
    /// The cases, in generation order.
    pub cases: Vec<Case>,
}

/// Where the goldens file lives.
#[must_use]
pub fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/aead_box_v1.json")
}

/// Deterministic filler: byte `i` is `(i * 7 + salt) mod 256`.
fn fill(len: usize, salt: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 7 + salt) % 256).unwrap_or(0))
        .collect()
}

fn seed_for(index: usize) -> [u8; 32] {
    [u8::try_from(index).unwrap_or(u8::MAX); 32]
}

/// Generates every golden case with the library.
///
/// # Errors
///
/// [`Error`] if the library fails (it must not under [`FixedRng`]).
pub fn generate() -> Result<File, Error> {
    let mut cases = Vec::new();
    for (suite, name) in [(1u16, "xchacha20poly1305"), (2, "aes256gcm")] {
        for pt_len in PLAINTEXT_LENS {
            for aad_len in AAD_LENS {
                let index = cases.len();
                let (seed, plaintext, aad) = (seed_for(index), fill(pt_len, 3), fill(aad_len, 11));
                let mut rng = FixedRng::new(seed);
                let (key, sealed, nonce_len) = if suite == 1 {
                    let key = xchacha20poly1305::generate_key_with_rng(&mut rng)?;
                    let sealed =
                        xchacha20poly1305::seal_with_rng(&mut rng, &key, &plaintext, &aad)?;
                    (key.expose_secret().to_vec(), sealed, 24)
                } else {
                    let key = aes256gcm::generate_key_with_rng(&mut rng)?;
                    let sealed = aes256gcm::seal_with_rng(&mut rng, &key, &plaintext, &aad)?;
                    (key.expose_secret().to_vec(), sealed, 12)
                };
                let nonce = sealed.get(3..3 + nonce_len).ok_or(Error::Rejected)?;
                cases.push(Case {
                    id: format!("{name}-pt{pt_len}-aad{aad_len}"),
                    suite,
                    seed: hex::encode(seed),
                    key: hex::encode(key),
                    aad: hex::encode(aad),
                    plaintext: hex::encode(plaintext),
                    nonce: hex::encode(nonce),
                    sealed: hex::encode(&sealed),
                });
            }
        }
    }
    Ok(File {
        format: "aead_box_v1".to_string(),
        cases,
    })
}

/// The note written on the `key` line. The default gitleaks rules flag every 32-byte hex
/// key; JSON has no comments, so the marker rides on the same line as the key.
const KEY_NOTE: &str = "FixedRng test key, not a secret; gitleaks:allow";

fn json(text: &str) -> Result<String, String> {
    serde_json::to_string(text).map_err(|e| e.to_string())
}

/// The file text: JSON, one member per line (the key line also carries a note that marks it as a test key) and a
/// trailing newline. Byte-stable for equal input.
///
/// # Errors
///
/// A message if a string cannot be serialized.
pub fn to_text(file: &File) -> Result<String, String> {
    let mut cases = Vec::new();
    for case in &file.cases {
        cases.push(format!(
            "    {{\n      \"id\": {},\n      \"suite\": {},\n      \"seed\": {},\n      \"key\": {}, \"key_note\": {},\n      \"aad\": {},\n      \"plaintext\": {},\n      \"nonce\": {},\n      \"box\": {}\n    }}",
            json(&case.id)?,
            case.suite,
            json(&case.seed)?,
            json(&case.key)?,
            json(KEY_NOTE)?,
            json(&case.aad)?,
            json(&case.plaintext)?,
            json(&case.nonce)?,
            json(&case.sealed)?,
        ));
    }
    Ok(format!(
        "{{\n  \"format\": {},\n  \"cases\": [\n{}\n  ]\n}}\n",
        json(&file.format)?,
        cases.join(",\n")
    ))
}

/// One password golden.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasswordCase {
    /// A stable name for the password.
    pub id: String,
    /// The `FixedRng` seed: the salt is its first 16 bytes.
    pub seed: String,
    /// The password, lowercase hex.
    pub password: String,
    /// The PHC string the library wrote.
    pub phc: String,
}

/// The password goldens file: a format name and the cases.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PasswordFile {
    /// Always `password_phc_v1`.
    pub format: String,
    /// The cases, in generation order.
    pub cases: Vec<PasswordCase>,
}

/// Where the password goldens file lives.
#[must_use]
pub fn password_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/password_phc_v1.json")
}

/// The passwords of the goldens: empty, ASCII, non-ASCII UTF-8, and 64 bytes that are not
/// UTF-8.
fn golden_passwords() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", Vec::new()),
        ("ascii", b"correct horse battery staple".to_vec()),
        ("non-ascii", "pässwörd ✓ 密码".as_bytes().to_vec()),
        ("binary-64", fill(64, 200)),
    ]
}

/// Generates every password golden with the library (default parameters).
///
/// # Errors
///
/// [`Error`] if the library fails (it must not under [`FixedRng`]).
pub fn generate_password() -> Result<PasswordFile, Error> {
    let mut cases = Vec::new();
    for (index, (id, password)) in golden_passwords().into_iter().enumerate() {
        let seed = seed_for(index);
        let phc = password::hash_with_rng(&mut FixedRng::new(seed), &password)?;
        cases.push(PasswordCase {
            id: id.to_string(),
            seed: hex::encode(seed),
            password: hex::encode(password),
            phc,
        });
    }
    Ok(PasswordFile {
        format: "password_phc_v1".to_string(),
        cases,
    })
}

/// The note written on the `password` line: gitleaks flags hex test passwords as keys.
const PASSWORD_NOTE: &str = "test password, not a secret; gitleaks:allow";

/// The password file text: JSON, one member per line (the password line also carries a
/// note that marks it as a test password) and a trailing newline. Byte-stable for equal
/// input.
///
/// # Errors
///
/// A message if a string cannot be serialized.
pub fn password_to_text(file: &PasswordFile) -> Result<String, String> {
    let mut cases = Vec::new();
    for case in &file.cases {
        cases.push(format!(
            "    {{\n      \"id\": {},\n      \"seed\": {},\n      \"password\": {}, \"password_note\": {},\n      \"phc\": {}\n    }}",
            json(&case.id)?,
            json(&case.seed)?,
            json(&case.password)?,
            json(PASSWORD_NOTE)?,
            json(&case.phc)?,
        ));
    }
    Ok(format!(
        "{{\n  \"format\": {},\n  \"cases\": [\n{}\n  ]\n}}\n",
        json(&file.format)?,
        cases.join(",\n")
    ))
}

/// The note written on the key lines of the HPKE goldens (see [`KEY_NOTE`]).
const SEED_NOTE: &str = "FixedRng test key, not a secret; gitleaks:allow";

/// One sealed box golden; every byte string is lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SealedCase {
    /// A stable name for the case.
    pub id: String,
    /// The `FixedRng` seed: the key is its first 32 bytes, then the seal draws 32 more.
    pub seed: String,
    /// The recipient's 32-byte X-Wing key seed, drawn from the stream.
    pub key: String,
    /// The recipient's public key (1216 bytes) the box was sealed to.
    pub public_key: String,
    /// The additional authenticated data.
    pub aad: String,
    /// The plaintext.
    pub plaintext: String,
    /// The sealed box: `0x01 ‖ 0x0003 ‖ enc ‖ ciphertext ‖ tag`.
    #[serde(rename = "box")]
    pub sealed: String,
}

/// The sealed box goldens file: a format name and the cases.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SealedFile {
    /// Always `sealed_box_v1`.
    pub format: String,
    /// The cases, in generation order.
    pub cases: Vec<SealedCase>,
}

/// Where the sealed box goldens file lives.
#[must_use]
pub fn sealed_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/sealed_box_v1.json")
}

/// The sealed box goldens: empty plaintext and AAD, short ASCII with an AAD, 1 KiB, and
/// non-ASCII UTF-8.
fn sealed_inputs() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    vec![
        ("empty-pt-empty-aad", Vec::new(), Vec::new()),
        (
            "ascii-with-aad",
            b"attack at dawn".to_vec(),
            b"context v1".to_vec(),
        ),
        ("pt1024-aad16", fill(1024, 3), fill(16, 11)),
        (
            "utf8",
            "grüße, 世界 ✓ 🔐".as_bytes().to_vec(),
            "ünïcode aad ✓".as_bytes().to_vec(),
        ),
    ]
}

/// Generates every sealed box golden with the library: the key from the stream first, then
/// the seal, both from one [`FixedRng`] per case.
///
/// # Errors
///
/// [`Error`] if the library fails (it must not under [`FixedRng`]).
pub fn generate_sealed() -> Result<SealedFile, Error> {
    let mut cases = Vec::new();
    for (index, (id, plaintext, aad)) in sealed_inputs().into_iter().enumerate() {
        let seed = seed_for(0x40 + index);
        let mut rng = FixedRng::new(seed);
        let key = sealed::generate_key_with_rng(&mut rng)?;
        let public = sealed::public_key(&key);
        let boxed = sealed::seal_with_rng(&mut rng, &public, &plaintext, &aad)?;
        cases.push(SealedCase {
            id: id.to_string(),
            seed: hex::encode(seed),
            key: hex::encode(key.expose_secret()),
            public_key: hex::encode(public.as_bytes()),
            aad: hex::encode(aad),
            plaintext: hex::encode(plaintext),
            sealed: hex::encode(boxed),
        });
    }
    Ok(SealedFile {
        format: "sealed_box_v1".to_string(),
        cases,
    })
}

/// The sealed box file text: JSON, one member per line (the key line carries a note that
/// marks it as a test key) and a trailing newline. Byte-stable for equal input.
///
/// # Errors
///
/// A message if a string cannot be serialized.
pub fn sealed_to_text(file: &SealedFile) -> Result<String, String> {
    let mut cases = Vec::new();
    for case in &file.cases {
        cases.push(format!(
            "    {{\n      \"id\": {},\n      \"seed\": {},\n      \"key\": {}, \"key_note\": {},\n      \"public_key\": {},\n      \"aad\": {},\n      \"plaintext\": {},\n      \"box\": {}\n    }}",
            json(&case.id)?,
            json(&case.seed)?,
            json(&case.key)?,
            json(SEED_NOTE)?,
            json(&case.public_key)?,
            json(&case.aad)?,
            json(&case.plaintext)?,
            json(&case.sealed)?,
        ));
    }
    Ok(format!(
        "{{\n  \"format\": {},\n  \"cases\": [\n{}\n  ]\n}}\n",
        json(&file.format)?,
        cases.join(",\n")
    ))
}

/// One kex golden; every byte string is lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct KexCase {
    /// A stable name for the case.
    pub id: String,
    /// The `FixedRng` seed: the responder's key is its first 32 bytes, then the initiator
    /// draws 32 more.
    pub seed: String,
    /// The responder's 32-byte X-Wing key seed, drawn from the stream.
    pub key: String,
    /// The responder's public key (1216 bytes) the initiator started to.
    pub public_key: String,
    /// The `context` both sides pass.
    pub context: String,
    /// The message the initiator sends: the 1120-byte X-Wing ciphertext.
    pub message: String,
    /// The 32-byte key both sides derive.
    pub shared_key: String,
}

/// The kex goldens file: a format name and the cases.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct KexFile {
    /// Always `kex_v1`.
    pub format: String,
    /// The cases, in generation order.
    pub cases: Vec<KexCase>,
}

/// Where the kex goldens file lives.
#[must_use]
pub fn kex_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/kex_v1.json")
}

/// The kex goldens' contexts: empty, ASCII, and 300 bytes.
fn kex_contexts() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty-context", Vec::new()),
        (
            "ascii-context",
            b"lunecrypto example v1 | alice | bob".to_vec(),
        ),
        ("context-300", fill(300, 5)),
    ]
}

/// Generates every kex golden with the library: the key from the stream first, then the
/// initiation, both from one [`FixedRng`] per case.
///
/// # Errors
///
/// [`Error`] if the library fails (it must not under [`FixedRng`]).
pub fn generate_kex() -> Result<KexFile, Error> {
    let mut cases = Vec::new();
    for (index, (id, context)) in kex_contexts().into_iter().enumerate() {
        let seed = seed_for(0x60 + index);
        let mut rng = FixedRng::new(seed);
        let key = kex::generate_key_with_rng(&mut rng)?;
        let public = kex::public_key(&key);
        let (message, shared) = kex::initiate_with_rng(&mut rng, &public, &context)?;
        cases.push(KexCase {
            id: id.to_string(),
            seed: hex::encode(seed),
            key: hex::encode(key.expose_secret()),
            public_key: hex::encode(public.as_bytes()),
            context: hex::encode(context),
            message: hex::encode(message),
            shared_key: hex::encode(shared.expose_secret()),
        });
    }
    Ok(KexFile {
        format: "kex_v1".to_string(),
        cases,
    })
}

/// The kex file text: JSON, one member per line (the key lines carry a note that marks
/// them as test keys) and a trailing newline. Byte-stable for equal input.
///
/// # Errors
///
/// A message if a string cannot be serialized.
pub fn kex_to_text(file: &KexFile) -> Result<String, String> {
    let mut cases = Vec::new();
    for case in &file.cases {
        cases.push(format!(
            "    {{\n      \"id\": {},\n      \"seed\": {},\n      \"key\": {}, \"key_note\": {},\n      \"public_key\": {},\n      \"context\": {},\n      \"message\": {},\n      \"shared_key\": {}, \"shared_key_note\": {}\n    }}",
            json(&case.id)?,
            json(&case.seed)?,
            json(&case.key)?,
            json(SEED_NOTE)?,
            json(&case.public_key)?,
            json(&case.context)?,
            json(&case.message)?,
            json(&case.shared_key)?,
            json(SEED_NOTE)?,
        ));
    }
    Ok(format!(
        "{{\n  \"format\": {},\n  \"cases\": [\n{}\n  ]\n}}\n",
        json(&file.format)?,
        cases.join(",\n")
    ))
}
