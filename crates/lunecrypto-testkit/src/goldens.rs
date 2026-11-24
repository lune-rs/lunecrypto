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
//! - Session v1 (M5, D75 rev 1): the session objects of suite `0x0004` that the facade writes
//!   under `FixedRng` before any ratchet activation, from [`generate_session`], in
//!   `goldens/session_v1.json`. `reference/pqxdh_v1.py` (step 7) recomputes them from the
//!   published specs and `docs/guide/formats.md`. Everything after a side's first send
//!   following a receive draws from the operating system inside the ratchet crate, so it
//!   cannot be reproduced: [`record_ratchet_fixture`] records those objects once into
//!   `goldens/session_ratchet_fixture_v1.json` (D80), which is only ever decrypted.
//!
//! `cargo run -p lunecrypto-testkit --bin write-goldens` writes the first five files. They are
//! **frozen**: a test failure against one means the format changed, which needs a version
//! bump (hard rule 9), never a regeneration (before M5 merges, D81 applies to the two
//! session files).
//!
//! Nothing here is typed by hand: keys and nonces are drawn from `FixedRng` seed `i` (32
//! bytes of the value `i`), plaintexts and aads are filled by a fixed formula, and boxes
//! come from the library.

use std::path::PathBuf;

use lunecrypto::aead::{aes256gcm, xchacha20poly1305};
use lunecrypto::password;
use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity, identity_fingerprint};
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
            json(KEY_NOTE)?,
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
            json(KEY_NOTE)?,
            json(&case.public_key)?,
            json(&case.context)?,
            json(&case.message)?,
            json(&case.shared_key)?,
            json(KEY_NOTE)?,
        ));
    }
    Ok(format!(
        "{{\n  \"format\": {},\n  \"cases\": [\n{}\n  ]\n}}\n",
        json(&file.format)?,
        cases.join(",\n")
    ))
}

// ---- Session v1 (M5) ---------------------------------------------------------------------

/// The `FixedRng` seed bytes of the session scenarios: `0x80 + scenario * 0x10 + role`.
const SESSION_SEED_BASE: usize = 0x80;
/// The seed byte of the session store key (an `aead::Key` drawn from the stream).
const SESSION_STORE_SEED: usize = 0x7f;
/// The seed bytes of the ratchet fixture's draws.
const RATCHET_SEED_BASE: usize = 0xa0;

/// The PQXDH KDF info string (formats.md, session section).
const SESSION_INFO: &[u8] = b"lunecrypto-pqxdh-v1_CURVE25519_SHA-256_ML-KEM-1024";
/// HKDF-Expand info of the initial-box key.
const SESSION_LABEL_INITIAL_AEAD: &[u8] = b"lunecrypto-pqxdh-v1 initial-aead";
/// HKDF-Expand info of the Olm root key.
const SESSION_LABEL_OLM_ROOT: &[u8] = b"lunecrypto-pqxdh-v1 olm-root";
/// Olm's `KDF_RK` info.
const SESSION_OLM_RATCHET: &[u8] = b"OLM_RATCHET";

/// One session golden scenario: one bundle, the initial messages Alice sent before any
/// reply, and Bob's and Alice's states around them. Every byte string is lowercase hex;
/// every value is a function of the three `FixedRng` seeds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SessionScenario {
    /// `one-time` (a bundle with an `OPK`) or `last-resort` (no `OPK`).
    pub id: String,
    /// The `FixedRng` seed of Bob's account (identity, prekeys, the one-time bundle).
    pub bob_seed: String,
    /// The `FixedRng` seed of Alice's account, her session and her box nonces.
    pub alice_seed: String,
    /// The `FixedRng` seed of the envelope nonces.
    pub envelope_seed: String,
    /// Bob's `IdentityKey` (65 bytes).
    pub bob_identity_key: String,
    /// Alice's `IdentityKey` (65 bytes).
    pub alice_identity_key: String,
    /// `identity_fingerprint(bob_identity_key)`.
    pub bob_fingerprint: String,
    /// `identity_fingerprint(alice_identity_key)`.
    pub alice_fingerprint: String,
    /// The bundle Alice started from.
    pub bundle: String,
    /// Alice's first initial message.
    pub initial_message_1: String,
    /// Its plaintext.
    pub plaintext_1: String,
    /// Alice's second initial message (sent before any reply), same session.
    pub initial_message_2: String,
    /// Its plaintext.
    pub plaintext_2: String,
    /// The session id both sides compute.
    pub session_id: String,
    /// Bob's account envelope before he accepted anything.
    pub bob_account_envelope_before: String,
    /// Bob's account envelope after accepting `initial_message_1`.
    pub bob_account_envelope_after_accept: String,
    /// Bob's session envelope straight after accepting `initial_message_1`.
    pub bob_session_envelope_after_accept: String,
    /// Bob's session envelope after he also decrypted `initial_message_2`.
    pub bob_session_envelope_after_second: String,
    /// Alice's session envelope after sending both messages and before receiving anything.
    pub alice_session_envelope_before_receiving: String,
    /// Test-only: Bob's X25519 identity secret.
    pub bob_identity_dh: String,
    /// Test-only: the secret of the signed prekey the bundle names.
    pub bob_spk: String,
    /// Test-only: the 64-byte ML-KEM-1024 seed of the PQ prekey the bundle names.
    pub bob_pq_seed: String,
    /// Test-only: the secret of the one-time prekey, empty for the last-resort bundle.
    pub bob_opk: String,
    /// Test-only: `SK`.
    pub sk: String,
    /// Test-only: `k0`, the initial box key.
    pub k0: String,
    /// Test-only: the Olm root key `R`.
    pub r: String,
    /// Test-only: `R1`, the root key after Alice's `KDF_RK` step.
    pub r1: String,
    /// Test-only: `C1`, Alice's first chain key.
    pub c1: String,
}

/// The session goldens file: a format name, the store key and the scenarios.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SessionFile {
    /// Always `session_v1`.
    pub format: String,
    /// The key every envelope of the file is sealed under (drawn from `FixedRng`).
    pub store_key: String,
    /// The scenarios, in generation order.
    pub scenarios: Vec<SessionScenario>,
}

/// Where the session goldens file lives.
#[must_use]
pub fn session_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/session_v1.json")
}

/// Where the ratchet fixture lives.
#[must_use]
pub fn ratchet_fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/session_ratchet_fixture_v1.json")
}

/// The store key of the session goldens.
///
/// # Errors
///
/// [`Error`] if the library fails (it must not under [`FixedRng`]).
pub fn session_store_key() -> Result<lunecrypto::aead::Key, Error> {
    lunecrypto::aead::generate_key_with_rng(&mut FixedRng::new(seed_for(SESSION_STORE_SEED)))
}

/// A cursor over bytes the producer itself wrote or opened; any shortfall is `Rejected`.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Rejected)?;
        self.0 = tail;
        Ok(head)
    }

    fn u16(&mut self) -> Result<usize, Error> {
        let bytes: [u8; 2] = self.take(2)?.try_into().map_err(|_| Error::Rejected)?;
        Ok(usize::from(u16::from_be_bytes(bytes)))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let bytes: [u8; 4] = self.take(4)?.try_into().map_err(|_| Error::Rejected)?;
        Ok(u32::from_be_bytes(bytes))
    }
}

/// Bob's private keys as stored in an account envelope (formats.md, account inner layout).
struct AccountSecrets {
    identity_dh: Vec<u8>,
    /// `(spk_id, secret, pq_id, pq_seed)` per generation.
    generations: Vec<(u32, Vec<u8>, u32, Vec<u8>)>,
    one_time_ec: Vec<(u32, Vec<u8>)>,
    one_time_pq: Vec<(u32, Vec<u8>)>,
}

/// Opens an account envelope and reads its inner layout, in this crate's own words (an
/// independent reading of the layout the formats page states).
fn read_account_envelope(
    key: &lunecrypto::aead::Key,
    envelope: &[u8],
) -> Result<AccountSecrets, Error> {
    let (header, boxed) = envelope.split_at_checked(4).ok_or(Error::Rejected)?;
    if header != [0x01, 0x00, 0x04, 0x05] {
        return Err(Error::Rejected);
    }
    let inner = lunecrypto::aead::open(key, boxed, header)?;
    let mut c = Cursor(inner.expose_secret());
    c.take(32)?; // identity signing seed
    let identity_dh = c.take(32)?.to_vec();
    c.take(64)?; // identity self-signature
    c.take(4)?; // next_id
    let mut generations = Vec::new();
    for _ in 0..c.u16()? {
        let spk_id = c.u32()?;
        let spk = c.take(32)?.to_vec();
        c.take(64)?;
        let pq_id = c.u32()?;
        let pq = c.take(64)?.to_vec();
        c.take(64)?;
        for _ in 0..c.u16()? {
            c.take(32)?; // replay entry
        }
        generations.push((spk_id, spk, pq_id, pq));
    }
    let mut one_time_ec = Vec::new();
    for _ in 0..c.u16()? {
        let id = c.u32()?;
        one_time_ec.push((id, c.take(32)?.to_vec()));
    }
    let mut one_time_pq = Vec::new();
    for _ in 0..c.u16()? {
        let id = c.u32()?;
        one_time_pq.push((id, c.take(64)?.to_vec()));
    }
    if !c.0.is_empty() {
        return Err(Error::Rejected);
    }
    Ok(AccountSecrets {
        identity_dh,
        generations,
        one_time_ec,
        one_time_pq,
    })
}

/// The intermediates of one handshake, recomputed from Bob's secrets and the first message.
struct Intermediates {
    bob_spk: Vec<u8>,
    bob_pq_seed: Vec<u8>,
    bob_opk: Vec<u8>,
    sk: Vec<u8>,
    k0: Vec<u8>,
    r: Vec<u8>,
    r1: Vec<u8>,
    c1: Vec<u8>,
}

fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    let key = lunecrypto::mac::Key::try_from_slice(key)?;
    Ok(lunecrypto::mac::compute(&key, data)?.as_bytes().to_vec())
}

/// Checks the 8-byte MAC of an Olm v1 message sent as the `index`-th message of the first
/// chain `c1` (Olm: message key `HMAC(ck, 0x01)`, next chain key `HMAC(ck, 0x02)`, cipher keys
/// `HKDF(salt = 0, ikm = message key, info = "OLM_KEYS", 80)` with the MAC key at 32..64, MAC
/// `HMAC(mac key, message without MAC)[..8]`).
fn check_olm_mac(c1: &[u8], index: usize, inner: &[u8]) -> Result<(), Error> {
    let mut chain = c1.to_vec();
    for _ in 0..index {
        chain = hmac(&chain, &[0x02])?;
    }
    let message_key = hmac(&chain, &[0x01])?;
    let expanded = lunecrypto::kdf::derive(&message_key, &[0u8], b"OLM_KEYS", 80)?;
    let mac_key = expanded
        .expose_secret()
        .get(32..64)
        .ok_or(Error::Rejected)?;
    let body_len = inner.len().checked_sub(8).ok_or(Error::Rejected)?;
    let (body, mac) = inner.split_at_checked(body_len).ok_or(Error::Rejected)?;
    let expected = hmac(mac_key, body)?;
    if expected.get(..8) == Some(mac) {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}

/// An initial message cut into its fields (formats.md: header 4, IK_A 65, signature 64,
/// EK_A 33, CT 1568, spk_id 4, pq_id 4, opk_flag 1, [opk_id 4], box).
struct InitialParts<'a> {
    ik_a: &'a [u8],
    ek_a: &'a [u8],
    ct: &'a [u8],
    spk_id: u32,
    pq_id: u32,
    opk_id: Option<u32>,
    before_box: &'a [u8],
    boxed: &'a [u8],
}

fn split_initial(message: &[u8]) -> Result<InitialParts<'_>, Error> {
    let mut c = Cursor(message);
    c.take(4)?;
    let ik_a = c.take(65)?;
    c.take(64)?;
    let ek_a = c.take(33)?;
    let ct = c.take(1568)?;
    let spk_id = c.u32()?;
    let pq_id = c.u32()?;
    let opk_id = match c.take(1)? {
        [0] => None,
        [1] => Some(c.u32()?),
        _ => return Err(Error::Rejected),
    };
    let before_box_len = message
        .len()
        .checked_sub(c.0.len())
        .ok_or(Error::Rejected)?;
    Ok(InitialParts {
        ik_a,
        ek_a,
        ct,
        spk_id,
        pq_id,
        opk_id,
        before_box: message.get(..before_box_len).ok_or(Error::Rejected)?,
        boxed: c.0,
    })
}

/// Opens the initial box with `k0` under `IK_A ‖ IK_B ‖ EncodeKEM(PQPK_B) ‖ before_box`.
fn open_initial(
    k0: &lunecrypto::aead::Key,
    bob_identity: &[u8],
    pq_public: &[u8],
    parts: &InitialParts<'_>,
) -> Result<Vec<u8>, Error> {
    let aad = [
        parts.ik_a,
        bob_identity,
        &[0x02],
        pq_public,
        parts.before_box,
    ]
    .concat();
    Ok(lunecrypto::aead::open(k0, parts.boxed, &aad)?
        .expose_secret()
        .to_vec())
}

/// Recomputes `SK`, `k0`, `R`, `R1` and `C1` of the handshake in `first` from Bob's
/// secrets and checks them against the library: `k0` must open both initial boxes, and `C1`
/// must verify the MAC of the two Olm messages inside (chain indexes 0 and 1).
fn recompute_intermediates(
    key: &lunecrypto::aead::Key,
    bob_identity: &[u8],
    account_envelope: &[u8],
    first: &[u8],
    second: &[u8],
) -> Result<Intermediates, Error> {
    use lunecrypto::kex::x25519::{PublicKey, SecretKey, diffie_hellman};

    let secrets = read_account_envelope(key, account_envelope)?;
    let parts = split_initial(first)?;
    let generation = secrets
        .generations
        .iter()
        .find(|g| g.0 == parts.spk_id)
        .ok_or(Error::Rejected)?;
    let spk = generation.1.clone();
    let pq_seed = secrets
        .one_time_pq
        .iter()
        .find(|p| p.0 == parts.pq_id)
        .map(|p| p.1.clone())
        .or_else(|| {
            secrets
                .generations
                .iter()
                .find(|g| g.2 == parts.pq_id)
                .map(|g| g.3.clone())
        })
        .ok_or(Error::Rejected)?;
    let opk = match parts.opk_id {
        Some(id) => Some(
            secrets
                .one_time_ec
                .iter()
                .find(|o| o.0 == id)
                .map(|o| o.1.clone())
                .ok_or(Error::Rejected)?,
        ),
        None => None,
    };

    let ek_a = PublicKey::try_from_slice(parts.ek_a.get(1..).ok_or(Error::Rejected)?)?;
    let ik_a_x = PublicKey::try_from_slice(parts.ik_a.get(33..).ok_or(Error::Rejected)?)?;
    let dh =
        |sk: &SecretKey, pk: &PublicKey| diffie_hellman(sk, pk).map(|s| s.expose_secret().to_vec());
    let spk_secret = SecretKey::try_from_slice(&spk)?;
    let mut ikm = vec![0xFFu8; 32];
    ikm.extend(dh(&spk_secret, &ik_a_x)?); // DH1 = X25519(IK_A, SPK_B)
    ikm.extend(dh(
        &SecretKey::try_from_slice(&secrets.identity_dh)?,
        &ek_a,
    )?); // DH2 = (EK_A, IK_B)
    ikm.extend(dh(&spk_secret, &ek_a)?); // DH3 = (EK_A, SPK_B)
    if let Some(opk) = &opk {
        ikm.extend(dh(&SecretKey::try_from_slice(opk)?, &ek_a)?); // DH4 = (EK_A, OPK_B)
    }
    let pq = lunecrypto::kem::mlkem1024::DecapsulationKey::try_from_slice(&pq_seed)?;
    ikm.extend_from_slice(lunecrypto::kem::mlkem1024::decapsulate(&pq, parts.ct)?.expose_secret());
    let sk = lunecrypto::kdf::derive(&ikm, &[0u8; 32], SESSION_INFO, 32)?;
    let prk = lunecrypto::kdf::hkdf_sha256::Prk::try_from_slice(sk.expose_secret())?;
    let k0 = lunecrypto::kdf::hkdf_sha256::expand(&prk, SESSION_LABEL_INITIAL_AEAD, 32)?;
    let r = lunecrypto::kdf::hkdf_sha256::expand(&prk, SESSION_LABEL_OLM_ROOT, 32)?;

    let k0_key = lunecrypto::aead::Key::try_from_slice(k0.expose_secret())?;
    let pq_public = lunecrypto::kem::mlkem1024::encapsulation_key(&pq);
    let inner = open_initial(&k0_key, bob_identity, pq_public.as_bytes(), &parts)?;
    // The inner Olm message: version 3, then field 0x0A (ratchet key, 32 bytes).
    let ratchet_key = match inner.as_slice() {
        [3, 0x0A, 0x20, rest @ ..] => rest.get(..32).ok_or(Error::Rejected)?,
        _ => return Err(Error::Rejected),
    };
    let a_public = PublicKey::try_from_slice(ratchet_key)?;
    // (R1 || C1) = HKDF(salt = R, ikm = X25519(SPK_B, a), info = "OLM_RATCHET", 64).
    let okm = lunecrypto::kdf::derive(
        &dh(&spk_secret, &a_public)?,
        r.expose_secret(),
        SESSION_OLM_RATCHET,
        64,
    )?;
    let (r1, c1) = okm
        .expose_secret()
        .split_at_checked(32)
        .ok_or(Error::Rejected)?;
    check_olm_mac(c1, 0, &inner)?;
    let second = open_initial(
        &k0_key,
        bob_identity,
        pq_public.as_bytes(),
        &split_initial(second)?,
    )?;
    check_olm_mac(c1, 1, &second)?;
    Ok(Intermediates {
        bob_spk: spk,
        bob_pq_seed: pq_seed,
        bob_opk: opk.unwrap_or_default(),
        sk: sk.expose_secret().to_vec(),
        k0: k0.expose_secret().to_vec(),
        r: r.expose_secret().to_vec(),
        r1: r1.to_vec(),
        c1: c1.to_vec(),
    })
}

fn session_plaintext(n: usize) -> Vec<u8> {
    match n {
        1 => b"hello bob, this is the first message".to_vec(),
        _ => fill(40, 17),
    }
}

/// One scenario: the facade under three `FixedRng` streams.
fn session_scenario(
    id: &str,
    with_opk: bool,
    slot: usize,
    key: &lunecrypto::aead::Key,
) -> Result<SessionScenario, Error> {
    let (bob_seed, alice_seed, envelope_seed) = (
        seed_for(SESSION_SEED_BASE + slot * 0x10),
        seed_for(SESSION_SEED_BASE + slot * 0x10 + 1),
        seed_for(SESSION_SEED_BASE + slot * 0x10 + 2),
    );
    let (mut bob_rng, mut alice_rng, mut env_rng) = (
        FixedRng::new(bob_seed),
        FixedRng::new(alice_seed),
        FixedRng::new(envelope_seed),
    );
    let mut bob = Account::generate_with_rng(&mut bob_rng)?;
    let bundle = if with_opk {
        bob.bundles_with_rng(&mut bob_rng, 1)?
            .into_iter()
            .next()
            .ok_or(Error::Rejected)?
    } else {
        bob.last_resort_bundle()
    };
    let bob_envelope_before = bob.export_with_rng(&mut env_rng, key)?;
    let alice = Account::generate_with_rng(&mut alice_rng)?;
    let parsed = Bundle::parse(&bundle)?;
    let trusted = TrustedIdentity::from_verified(*parsed.identity_key());
    let (plaintext_1, plaintext_2) = (session_plaintext(1), session_plaintext(2));
    let (mut alice_session, message_1) =
        Session::initiate_with_rng(&mut alice_rng, &alice, &parsed, &trusted, &plaintext_1)?;
    let message_2 = alice_session.encrypt_with_rng(&mut alice_rng, &plaintext_2)?;
    let alice_envelope = alice_session.export_with_rng(&mut env_rng, key)?;

    let accepted = bob.accept(&message_1)?;
    if accepted.plaintext.expose_secret() != plaintext_1 || accepted.peer != *alice.identity_key() {
        return Err(Error::Rejected);
    }
    let bob_envelope_after = bob.export_with_rng(&mut env_rng, key)?;
    let mut bob_session = accepted.session;
    let bob_session_after_accept = bob_session.export_with_rng(&mut env_rng, key)?;
    if bob_session.decrypt(&message_2)?.expose_secret() != plaintext_2 {
        return Err(Error::Rejected);
    }
    let bob_session_after_second = bob_session.export_with_rng(&mut env_rng, key)?;

    let inter = recompute_intermediates(
        key,
        bob.identity_key().as_bytes(),
        &bob_envelope_before,
        &message_1,
        &message_2,
    )?;
    let bob_account_secrets = read_account_envelope(key, &bob_envelope_before)?;
    Ok(SessionScenario {
        id: id.to_string(),
        bob_seed: hex::encode(bob_seed),
        alice_seed: hex::encode(alice_seed),
        envelope_seed: hex::encode(envelope_seed),
        bob_identity_key: hex::encode(bob.identity_key().as_bytes()),
        alice_identity_key: hex::encode(alice.identity_key().as_bytes()),
        bob_fingerprint: hex::encode(identity_fingerprint(bob.identity_key())),
        alice_fingerprint: hex::encode(identity_fingerprint(alice.identity_key())),
        bundle: hex::encode(&bundle),
        initial_message_1: hex::encode(&message_1),
        plaintext_1: hex::encode(&plaintext_1),
        initial_message_2: hex::encode(&message_2),
        plaintext_2: hex::encode(&plaintext_2),
        session_id: hex::encode(bob_session.session_id()),
        bob_account_envelope_before: hex::encode(&bob_envelope_before),
        bob_account_envelope_after_accept: hex::encode(&bob_envelope_after),
        bob_session_envelope_after_accept: hex::encode(&bob_session_after_accept),
        bob_session_envelope_after_second: hex::encode(&bob_session_after_second),
        alice_session_envelope_before_receiving: hex::encode(&alice_envelope),
        bob_identity_dh: hex::encode(bob_account_secrets.identity_dh),
        bob_spk: hex::encode(inter.bob_spk),
        bob_pq_seed: hex::encode(inter.bob_pq_seed),
        bob_opk: hex::encode(inter.bob_opk),
        sk: hex::encode(inter.sk),
        k0: hex::encode(inter.k0),
        r: hex::encode(inter.r),
        r1: hex::encode(inter.r1),
        c1: hex::encode(inter.c1),
    })
}

/// Generates the session goldens with the facade under `FixedRng`.
///
/// # Errors
///
/// [`Error`] if the library fails (it must not under [`FixedRng`]), or if an intermediate the
/// producer recomputes does not agree with the library (`k0` opening a box, `C1` verifying an
/// Olm MAC).
pub fn generate_session() -> Result<SessionFile, Error> {
    let key = session_store_key()?;
    Ok(SessionFile {
        format: "session_v1".to_string(),
        store_key: hex::encode(key.expose_secret()),
        scenarios: vec![
            session_scenario("one-time", true, 0, &key)?,
            session_scenario("last-resort", false, 1, &key)?,
        ],
    })
}

/// The session file text: JSON, one member per line; every line that holds a test secret
/// (or a public key the secret scanner mistakes for one) carries the note that marks it. Byte-stable for equal input.
///
/// # Errors
///
/// A message if a string cannot be serialized.
pub fn session_to_text(file: &SessionFile) -> Result<String, String> {
    let note = json(KEY_NOTE)?;
    let mut scenarios = Vec::new();
    for s in &file.scenarios {
        let plain = |name: &str, value: &str| -> Result<String, String> {
            Ok(format!("      {}: {},\n", json(name)?, json(value)?))
        };
        let secret = |name: &str, value: &str| -> Result<String, String> {
            Ok(format!(
                "      {}: {}, \"{name}_note\": {note},\n",
                json(name)?,
                json(value)?
            ))
        };
        let mut text = String::from("    {\n");
        text.push_str(&plain("id", &s.id)?);
        text.push_str(&plain("bob_seed", &s.bob_seed)?);
        text.push_str(&plain("alice_seed", &s.alice_seed)?);
        text.push_str(&plain("envelope_seed", &s.envelope_seed)?);
        text.push_str(&secret("bob_identity_key", &s.bob_identity_key)?);
        text.push_str(&secret("alice_identity_key", &s.alice_identity_key)?);
        text.push_str(&plain("bob_fingerprint", &s.bob_fingerprint)?);
        text.push_str(&plain("alice_fingerprint", &s.alice_fingerprint)?);
        text.push_str(&plain("bundle", &s.bundle)?);
        text.push_str(&plain("initial_message_1", &s.initial_message_1)?);
        text.push_str(&plain("plaintext_1", &s.plaintext_1)?);
        text.push_str(&plain("initial_message_2", &s.initial_message_2)?);
        text.push_str(&plain("plaintext_2", &s.plaintext_2)?);
        text.push_str(&plain("session_id", &s.session_id)?);
        text.push_str(&plain(
            "bob_account_envelope_before",
            &s.bob_account_envelope_before,
        )?);
        text.push_str(&plain(
            "bob_account_envelope_after_accept",
            &s.bob_account_envelope_after_accept,
        )?);
        text.push_str(&plain(
            "bob_session_envelope_after_accept",
            &s.bob_session_envelope_after_accept,
        )?);
        text.push_str(&plain(
            "bob_session_envelope_after_second",
            &s.bob_session_envelope_after_second,
        )?);
        text.push_str(&plain(
            "alice_session_envelope_before_receiving",
            &s.alice_session_envelope_before_receiving,
        )?);
        text.push_str(&secret("bob_identity_dh", &s.bob_identity_dh)?);
        text.push_str(&secret("bob_spk", &s.bob_spk)?);
        text.push_str(&secret("bob_pq_seed", &s.bob_pq_seed)?);
        text.push_str(&secret("bob_opk", &s.bob_opk)?);
        text.push_str(&secret("sk", &s.sk)?);
        text.push_str(&secret("k0", &s.k0)?);
        text.push_str(&secret("r", &s.r)?);
        text.push_str(&secret("r1", &s.r1)?);
        text.push_str("      \"c1\": ");
        text.push_str(&json(&s.c1)?);
        text.push_str(", \"c1_note\": ");
        text.push_str(&note);
        text.push_str("\n    }");
        scenarios.push(text);
    }
    Ok(format!(
        "{{\n  \"format\": {},\n  \"store_key\": {}, \"store_key_note\": {note},\n  \"scenarios\": [\n{}\n  ]\n}}\n",
        json(&file.format)?,
        json(&file.store_key)?,
        scenarios.join(",\n")
    ))
}

// ---- The ratchet fixture (D80) -----------------------------------------------------------

/// The recorded-once objects of the first replies: they depend on randomness the ratchet
/// crate draws from the operating system, so they are checked by decrypting, never by
/// comparing with a fresh run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RatchetFixture {
    /// Always `session_ratchet_fixture_v1`.
    pub format: String,
    /// The key every envelope below is sealed under.
    pub store_key: String,
    /// Alice's session envelope after sending her first message, before receiving.
    pub alice_envelope_before_receiving: String,
    /// Bob's first reply (a normal message), decryptable by the envelope above.
    pub bob_reply: String,
    /// The reply's plaintext.
    pub reply_plaintext: String,
    /// Alice's session envelope after decrypting the reply.
    pub alice_envelope_after_reply: String,
    /// Alice's next message (a normal message), sent after the envelope above was taken.
    pub alice_next: String,
    /// Its plaintext.
    pub next_plaintext: String,
    /// Bob's session envelope after sending the reply, which decrypts `alice_next`.
    pub bob_envelope: String,
}

/// Runs the first exchange through the facade (everything the library draws comes from
/// `FixedRng`; the ratchet crate draws its ratchet keys from the operating system) and
/// returns the objects of D80. Two runs differ: that is the point of the fixture.
///
/// # Errors
///
/// [`Error`] if the library fails.
pub fn record_ratchet_fixture() -> Result<RatchetFixture, Error> {
    let key = session_store_key()?;
    let mut bob_rng = FixedRng::new(seed_for(RATCHET_SEED_BASE));
    let mut alice_rng = FixedRng::new(seed_for(RATCHET_SEED_BASE + 1));
    let mut env_rng = FixedRng::new(seed_for(RATCHET_SEED_BASE + 2));
    let mut bob = Account::generate_with_rng(&mut bob_rng)?;
    let bundle = bob
        .bundles_with_rng(&mut bob_rng, 1)?
        .into_iter()
        .next()
        .ok_or(Error::Rejected)?;
    let alice = Account::generate_with_rng(&mut alice_rng)?;
    let parsed = Bundle::parse(&bundle)?;
    let trusted = TrustedIdentity::from_verified(*parsed.identity_key());
    let (mut alice_session, first) = Session::initiate_with_rng(
        &mut alice_rng,
        &alice,
        &parsed,
        &trusted,
        b"hello bob, this is the first message",
    )?;
    let alice_before = alice_session.export_with_rng(&mut env_rng, &key)?;
    let mut bob_session = bob.accept(&first)?.session;
    let reply_plaintext = b"hello alice, this is bob's first reply".to_vec();
    let bob_reply = bob_session.encrypt_with_rng(&mut bob_rng, &reply_plaintext)?;
    let bob_envelope = bob_session.export_with_rng(&mut env_rng, &key)?;
    if alice_session.decrypt(&bob_reply)?.expose_secret() != reply_plaintext {
        return Err(Error::Rejected);
    }
    let alice_after = alice_session.export_with_rng(&mut env_rng, &key)?;
    let next_plaintext = b"and this is alice's next message".to_vec();
    let alice_next = alice_session.encrypt_with_rng(&mut alice_rng, &next_plaintext)?;
    Ok(RatchetFixture {
        format: "session_ratchet_fixture_v1".to_string(),
        store_key: hex::encode(key.expose_secret()),
        alice_envelope_before_receiving: hex::encode(alice_before),
        bob_reply: hex::encode(bob_reply),
        reply_plaintext: hex::encode(reply_plaintext),
        alice_envelope_after_reply: hex::encode(alice_after),
        alice_next: hex::encode(alice_next),
        next_plaintext: hex::encode(next_plaintext),
        bob_envelope: hex::encode(bob_envelope),
    })
}

/// Reads the committed ratchet fixture (a producer of the session cross-language file takes it
/// as an input: its objects cannot be regenerated, D80).
///
/// # Errors
///
/// A message if the file is missing or malformed.
pub fn load_ratchet_fixture() -> Result<RatchetFixture, String> {
    let path = ratchet_fixture_path();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The ratchet fixture file text (same shape rules as the other goldens).
///
/// # Errors
///
/// A message if a string cannot be serialized.
pub fn ratchet_fixture_to_text(file: &RatchetFixture) -> Result<String, String> {
    let note = json(KEY_NOTE)?;
    Ok(format!(
        "{{\n  \"format\": {},\n  \"store_key\": {}, \"store_key_note\": {note},\n  \"alice_envelope_before_receiving\": {},\n  \"bob_reply\": {},\n  \"reply_plaintext\": {},\n  \"alice_envelope_after_reply\": {},\n  \"alice_next\": {},\n  \"next_plaintext\": {},\n  \"bob_envelope\": {}\n}}\n",
        json(&file.format)?,
        json(&file.store_key)?,
        json(&file.alice_envelope_before_receiving)?,
        json(&file.bob_reply)?,
        json(&file.reply_plaintext)?,
        json(&file.alice_envelope_after_reply)?,
        json(&file.alice_next)?,
        json(&file.next_plaintext)?,
        json(&file.bob_envelope)?,
    ))
}
