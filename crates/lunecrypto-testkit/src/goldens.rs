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
//! - MLS v1 (M6, D95 rev 2, D97): `goldens/mls_v1.json` holds only what a deterministic producer
//!   writes: member fingerprints, the envelope headers, and negative parser cases that name a
//!   mutation of recorded bytes. [`generate_mls`] writes it; `reference/mls_fingerprint_v1.py`
//!   recomputes every fingerprint. Every other MLS object (key packages, commits, Welcomes,
//!   messages, envelopes) depends on openmls's clock and on rayon's scheduling, so none is
//!   compared byte for byte: [`record_mls_fixture`] records them once into
//!   `goldens/mls_fixture_v1.json`, which is only ever imported and processed.
//!
//! - Pairing message v1 (suite `0x0006`): first pairings and reconnects run through
//!   `lunecrypto::pairing` under `FixedRng`, from [`generate_pairing`], in
//!   `goldens/pairing_v1.json`. Two independent references, `reference/pairing_v1/` (Go,
//!   standard library only, with its own RFC 9180 PSK key schedule) and
//!   `reference/pairing_v1_hpkejs/` (hpke-js), recompute every output and write exchanges of
//!   their own for the library to accept.
//!
//! `cargo run -p lunecrypto-testkit --bin write-goldens` writes seven of the files (every one
//! but the two recorded fixtures). They are
//! **frozen**: a test failure against one means the format changed, which needs a version
//! bump (hard rule 9), never a regeneration (before M5 merges, D81 applies to the two
//! session files).
//!
//! Nothing here is typed by hand: keys and nonces are drawn from `FixedRng` seed `i` (32
//! bytes of the value `i`), plaintexts and aads are filled by a fixed formula, and boxes
//! come from the library.

use std::path::PathBuf;

use lunecrypto::aead::{aes256gcm, xchacha20poly1305};
use lunecrypto::hash::sha512;
use lunecrypto::mls::{self, Processed, TrustedKeyPackage};
use lunecrypto::pairing;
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

// ---- MLS (M6): fingerprints, headers, negative parser cases (D97) ------------------------

/// The `FixedRng` seed index of the MLS clients, and the one of the store key.
const MLS_SEED_BASE: usize = 0xd0;
const MLS_STORE_SEED: usize = 0xcf;

/// Where the MLS goldens file lives.
#[must_use]
pub fn mls_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/mls_v1.json")
}

/// Where the MLS fixture lives.
#[must_use]
pub fn mls_fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/mls_fixture_v1.json")
}

/// The store key of the MLS fixture: every envelope in it is sealed under this key.
///
/// # Errors
///
/// [`Error`] if the library fails (it must not under [`FixedRng`]).
pub fn mls_store_key() -> Result<lunecrypto::aead::Key, Error> {
    lunecrypto::aead::generate_key_with_rng(&mut FixedRng::new(seed_for(MLS_STORE_SEED)))
}

/// One fingerprint case: the member fingerprint of `identity` and `signature_key`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MlsFingerprintCase {
    /// A name.
    pub id: String,
    /// Where the key came from: `formula` (a fixed byte pattern) or `client` (the signing key
    /// of an MLS client generated under the `FixedRng` seed `seed`).
    pub source: String,
    /// The `FixedRng` seed of a `client` case; empty for a `formula` case.
    pub seed: String,
    /// The application identity (hex).
    pub identity: String,
    /// The Ed25519 public key (32 bytes, hex).
    pub signature_key: String,
    /// The fingerprint the library computes (32 bytes, hex).
    pub fingerprint: String,
}

/// The envelope header of one kind: `0x01 ‖ 0x0005 ‖ kind`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MlsHeaderCase {
    /// `client` or `group`.
    pub kind: String,
    /// The four header bytes (hex).
    pub header: String,
}

/// A parser case that names a mutation of recorded fixture bytes: the mutated bytes are never
/// stored, so the file stays small and holds nothing a run produced.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MlsNegativeCase {
    /// A name.
    pub id: String,
    /// The fixture field whose bytes are mutated (`alice_client_envelope`, ...).
    pub source: String,
    /// The mutation, by [`mls_mutation`]'s names.
    pub mutation: String,
    /// The importer the mutated bytes go to: `client` or `group`.
    pub import_as: String,
    /// `ERR:1` (Rejected).
    pub expect: String,
}

/// The MLS goldens file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MlsFile {
    /// Always `mls_v1`.
    pub format: String,
    /// The fingerprint cases.
    pub fingerprints: Vec<MlsFingerprintCase>,
    /// The envelope headers.
    pub headers: Vec<MlsHeaderCase>,
    /// The negative parser cases.
    pub negatives: Vec<MlsNegativeCase>,
}

/// The mutation names of the negative parser cases, in file order.
pub const MLS_MUTATIONS: &[&str] = &[
    "flip-format",
    "flip-suite-high",
    "flip-suite-low",
    "flip-kind",
    "flip-body-first",
    "flip-middle",
    "flip-last",
    "truncate-1",
    "truncate-3",
    "truncate-header",
    "empty",
    "trailing-byte",
];

/// `bytes` mutated as `name` says (see [`MLS_MUTATIONS`]).
///
/// # Errors
///
/// A message if `name` is not a mutation.
pub fn mls_mutation(bytes: &[u8], name: &str) -> Result<Vec<u8>, String> {
    let flip = |index: usize| {
        let mut out = bytes.to_vec();
        if let Some(byte) = out.get_mut(index) {
            *byte ^= 1;
        }
        out
    };
    let truncate = |len: usize| bytes.iter().take(len).copied().collect::<Vec<u8>>();
    let last = bytes.len().saturating_sub(1);
    Ok(match name {
        "flip-format" => flip(0),
        "flip-suite-high" => flip(1),
        "flip-suite-low" => flip(2),
        "flip-kind" => flip(3),
        "flip-body-first" => flip(4),
        "flip-middle" => flip(bytes.len() / 2),
        "flip-last" => flip(last),
        "truncate-1" => truncate(last),
        "truncate-3" => truncate(3),
        "truncate-header" => truncate(4),
        "empty" => Vec::new(),
        "trailing-byte" => {
            let mut out = bytes.to_vec();
            out.push(0);
            out
        }
        other => return Err(format!("`{other}` is not an MLS mutation")),
    })
}

/// A byte pattern of `len` bytes: byte `i` is `(i * 5 + salt) mod 256`.
fn mls_pattern(len: usize, salt: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 5 + salt) % 256).unwrap_or(0))
        .collect()
}

/// The fixture fields the negative cases mutate, with the importer each goes to.
const MLS_NEGATIVE_SOURCES: &[(&str, &str)] = &[
    ("alice_client_envelope", "client"),
    ("alice_group_envelope", "group"),
];

/// Generates the MLS goldens with the library. The negative cases only name fixture fields,
/// so the committed fixture is not read here.
///
/// # Errors
///
/// [`Error`] if the library fails (it must not under [`FixedRng`]).
pub fn generate_mls() -> Result<MlsFile, Error> {
    let mut fingerprints = Vec::new();
    for (id, identity, key) in [
        ("one-byte-identity-zero-key", vec![0x61], vec![0u8; 32]),
        ("alice-ff-key", b"alice".to_vec(), vec![0xffu8; 32]),
        ("empty-identity", Vec::new(), mls_pattern(32, 1)),
        ("bob-pattern-key", b"bob".to_vec(), mls_pattern(32, 7)),
        ("max-identity", mls_pattern(1024, 3), mls_pattern(32, 9)),
        (
            "non-ascii-identity",
            "carol \u{e9}\u{4e2d}".as_bytes().to_vec(),
            mls_pattern(32, 200),
        ),
    ] {
        let key32: [u8; 32] = key.as_slice().try_into().map_err(|_| Error::Rejected)?;
        let fingerprint = mls::member_fingerprint(&identity, &key32)?;
        fingerprints.push(MlsFingerprintCase {
            id: id.to_string(),
            source: "formula".to_string(),
            seed: String::new(),
            identity: hex::encode(&identity),
            signature_key: hex::encode(key),
            fingerprint: hex::encode(fingerprint),
        });
    }
    for (n, identity) in [
        (0usize, &b"alice"[..]),
        (1, &b"bob"[..]),
        (2, &b"a\x00b"[..]),
    ] {
        let seed = seed_for(MLS_SEED_BASE + 8 + n);
        let mut rng = FixedRng::new(seed);
        let client = mls::Client::generate_with_rng(&mut rng, identity)?;
        let group = mls::Group::create_with_rng(&mut rng, &client)?;
        let member = group.members()?.into_iter().next().ok_or(Error::Rejected)?;
        // The two ways to the fingerprint agree, whatever the key is.
        let fingerprint = client.fingerprint()?;
        if fingerprint != mls::member_fingerprint(identity, member.signature_key())?
            || fingerprint != member.fingerprint()
        {
            return Err(Error::Rejected);
        }
        fingerprints.push(MlsFingerprintCase {
            id: format!("client-{n}"),
            source: "client".to_string(),
            seed: hex::encode(seed),
            identity: hex::encode(identity),
            signature_key: hex::encode(member.signature_key()),
            fingerprint: hex::encode(fingerprint),
        });
    }

    // The header of each kind, read from a real export of a client and of a group.
    let key = mls_store_key()?;
    let mut rng = FixedRng::new(seed_for(MLS_SEED_BASE + 11));
    let client = mls::Client::generate_with_rng(&mut rng, b"header")?;
    let group = mls::Group::create_with_rng(&mut rng, &client)?;
    let mut headers = Vec::new();
    for (kind, envelope) in [
        ("client", client.export_with_rng(&mut rng, &key)?),
        ("group", group.export_with_rng(&mut rng, &key)?),
    ] {
        let header = envelope.get(..4).ok_or(Error::Rejected)?;
        headers.push(MlsHeaderCase {
            kind: kind.to_string(),
            header: hex::encode(header),
        });
    }

    // Every mutation of a recorded envelope is refused by its importer; so is each envelope
    // given to the importer of the other kind.
    let mut negatives = Vec::new();
    for (source, import_as) in MLS_NEGATIVE_SOURCES {
        for mutation in MLS_MUTATIONS {
            negatives.push(MlsNegativeCase {
                id: format!("{source}-{mutation}"),
                source: (*source).to_string(),
                mutation: (*mutation).to_string(),
                import_as: (*import_as).to_string(),
                expect: "ERR:1".to_string(),
            });
        }
        let other = if *import_as == "client" {
            "group"
        } else {
            "client"
        };
        negatives.push(MlsNegativeCase {
            id: format!("{source}-as-{other}"),
            source: (*source).to_string(),
            mutation: "none".to_string(),
            import_as: other.to_string(),
            expect: "ERR:1".to_string(),
        });
    }
    Ok(MlsFile {
        format: "mls_v1".to_string(),
        fingerprints,
        headers,
        negatives,
    })
}

/// The MLS goldens file text: JSON, one member per line, the public-key lines carrying the
/// note that marks them for the secret scanner. Byte-stable for equal input.
///
/// # Errors
///
/// A message if a string cannot be serialized.
pub fn mls_to_text(file: &MlsFile) -> Result<String, String> {
    let note = json("public Ed25519 key of a test client, not a secret; gitleaks:allow")?;
    let mut fingerprints = Vec::new();
    for c in &file.fingerprints {
        fingerprints.push(format!(
            "    {{\n      \"id\": {},\n      \"source\": {},\n      \"seed\": {},\n      \"identity\": {},\n      \"signature_key\": {}, \"signature_key_note\": {note},\n      \"fingerprint\": {}\n    }}",
            json(&c.id)?,
            json(&c.source)?,
            json(&c.seed)?,
            json(&c.identity)?,
            json(&c.signature_key)?,
            json(&c.fingerprint)?,
        ));
    }
    let mut headers = Vec::new();
    for h in &file.headers {
        headers.push(format!(
            "    {{ \"kind\": {}, \"header\": {} }}",
            json(&h.kind)?,
            json(&h.header)?,
        ));
    }
    let mut negatives = Vec::new();
    for n in &file.negatives {
        negatives.push(format!(
            "    {{ \"id\": {}, \"source\": {}, \"mutation\": {}, \"import_as\": {}, \"expect\": {} }}",
            json(&n.id)?,
            json(&n.source)?,
            json(&n.mutation)?,
            json(&n.import_as)?,
            json(&n.expect)?,
        ));
    }
    Ok(format!(
        "{{\n  \"format\": {},\n  \"fingerprints\": [\n{}\n  ],\n  \"headers\": [\n{}\n  ],\n  \"negatives\": [\n{}\n  ]\n}}\n",
        json(&file.format)?,
        fingerprints.join(",\n"),
        headers.join(",\n"),
        negatives.join(",\n"),
    ))
}

// ---- The MLS fixture (D95 rev 2, D97) ----------------------------------------------------

/// The recorded-once objects of a three-member group: key packages' clock, rayon's update-path
/// order and the group state's `added_at` make every run's bytes differ, so these are checked
/// by importing and processing, never by comparing with a fresh run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MlsFixture {
    /// Always `mls_fixture_v1`.
    pub format: String,
    /// The key every envelope below is sealed under.
    pub store_key: String,
    /// The suite id of the group (3).
    pub suite: u16,
    /// The group id (hex).
    pub group_id: String,
    /// The three application identities (hex).
    pub alice_identity: String,
    /// See `alice_identity`.
    pub bob_identity: String,
    /// See `alice_identity`.
    pub carol_identity: String,
    /// The three member fingerprints (hex).
    pub alice_fingerprint: String,
    /// See `alice_fingerprint`.
    pub bob_fingerprint: String,
    /// See `alice_fingerprint`.
    pub carol_fingerprint: String,
    /// Carol's leaf index in the group.
    pub carol_leaf_index: u32,
    /// The unused key packages left in Bob's and Carol's clients after they joined.
    pub bob_key_packages_left: usize,
    /// See `bob_key_packages_left`.
    pub carol_key_packages_left: usize,
    /// The key package Bob left unused (hex): its lifetime is 84 days from the recording, so no
    /// test or vector line expects it to parse; only its mutations, which never do.
    pub bob_key_package: String,
    /// The three client envelopes after the joins.
    pub alice_client_envelope: String,
    /// See `alice_client_envelope`.
    pub bob_client_envelope: String,
    /// See `alice_client_envelope`.
    pub carol_client_envelope: String,
    /// The three group envelopes at epoch 1, taken before anyone sent a message.
    pub alice_group_envelope: String,
    /// See `alice_group_envelope`.
    pub bob_group_envelope: String,
    /// See `alice_group_envelope`.
    pub carol_group_envelope: String,
    /// The epoch authenticator of epoch 1 (hex).
    pub epoch1_authenticator: String,
    /// Alice's application message at epoch 1 and its plaintext.
    pub alice_message: String,
    /// See `alice_message`.
    pub alice_message_plaintext: String,
    /// Carol's application message at epoch 1 and its plaintext.
    pub carol_message: String,
    /// See `carol_message`.
    pub carol_message_plaintext: String,
    /// Carol's self-update commit made from epoch 1, with her group envelope while it is
    /// pending, and the epoch authenticator every member reaches by merging it.
    pub update_commit: String,
    /// See `update_commit`.
    pub carol_group_envelope_pending_update: String,
    /// See `update_commit`.
    pub update_authenticator: String,
    /// Alice's commit removing Carol, made from epoch 1, with her group envelope while it is
    /// pending, Bob's envelope after he merged it, and the epoch authenticator of epoch 2.
    pub remove_commit: String,
    /// See `remove_commit`.
    pub alice_group_envelope_pending_removal: String,
    /// See `remove_commit`.
    pub bob_group_envelope_after_removal: String,
    /// See `remove_commit`.
    pub removal_authenticator: String,
}

fn hx(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(bytes)
}

fn mls_application(group: &mut mls::Group, message: &[u8]) -> Result<Vec<u8>, Error> {
    match group.process(message)? {
        Processed::Application { plaintext, .. } => Ok(plaintext.expose_secret().to_vec()),
        Processed::Proposal { .. } | Processed::Commit(_) => Err(Error::Rejected),
    }
}

/// Processes `commit` and merges it; no fingerprint list is needed for an update or a removal.
fn mls_apply(group: &mut mls::Group, commit: &[u8]) -> Result<(), Error> {
    match group.process(commit)? {
        Processed::Commit(_) => group.merge_staged(&[]),
        Processed::Application { .. } | Processed::Proposal { .. } => Err(Error::Rejected),
    }
}

/// Records the MLS fixture through the facade: three members, an application message from two
/// of them, and two competing commits from epoch 1 (an update and a removal).
///
/// Everything the library draws comes from `FixedRng`, but openmls reads the clock and draws
/// update-path nodes in rayon's order, so two runs differ: that is the point of the fixture.
///
/// # Errors
///
/// [`Error`] if the library fails.
#[allow(clippy::too_many_lines)] // one flat recording, by design
pub fn record_mls_fixture() -> Result<MlsFixture, Error> {
    let key = mls_store_key()?;
    let mut rng_a = FixedRng::new(seed_for(MLS_SEED_BASE));
    let mut rng_b = FixedRng::new(seed_for(MLS_SEED_BASE + 1));
    let mut rng_c = FixedRng::new(seed_for(MLS_SEED_BASE + 2));
    let mut env = FixedRng::new(seed_for(MLS_SEED_BASE + 3));
    let alice = mls::Client::generate_with_rng(&mut rng_a, b"alice")?;
    let mut bob = mls::Client::generate_with_rng(&mut rng_b, b"bob")?;
    let mut carol = mls::Client::generate_with_rng(&mut rng_c, b"carol")?;
    // In an application these come from a directory; the fixture reads them off the clients.
    let (alice_fp, bob_fp, carol_fp) = (
        alice.fingerprint()?,
        bob.fingerprint()?,
        carol.fingerprint()?,
    );
    // Bob keeps one key package unused, so his client envelope holds a store that is not empty.
    let bob_packages = bob.key_packages_with_rng(&mut rng_b, 2)?;
    let carol_packages = carol.key_packages_with_rng(&mut rng_c, 1)?;
    let trusted = |package: Option<&Vec<u8>>, fingerprint: &[u8; 32]| {
        let bytes = package.ok_or(Error::Rejected)?;
        TrustedKeyPackage::verify(mls::parse_key_package(bytes)?, fingerprint)
    };
    let mut alice_group = mls::Group::create_with_rng(&mut rng_a, &alice)?;
    let out = alice_group.add_with_rng(
        &mut rng_a,
        &[
            trusted(bob_packages.first(), &bob_fp)?,
            trusted(carol_packages.first(), &carol_fp)?,
        ],
    )?;
    alice_group.confirm_commit()?;
    let welcome = out.welcome().ok_or(Error::Rejected)?.to_vec();
    let mut bob_group = bob
        .join_with_rng(&mut rng_b, &welcome)?
        .accept(&mut bob, &alice_fp)?;
    let mut carol_group = carol
        .join_with_rng(&mut rng_c, &welcome)?
        .accept(&mut carol, &alice_fp)?;
    let epoch1_authenticator = alice_group.epoch_authenticator();
    if bob_group.epoch_authenticator() != epoch1_authenticator
        || carol_group.epoch_authenticator() != epoch1_authenticator
    {
        return Err(Error::Rejected);
    }
    let carol_leaf_index = carol_group.leaf_index();

    // Everything below is exported at epoch 1, before anyone sends: the envelopes are the
    // states the messages and commits are processed from.
    let alice_client_envelope = alice.export_with_rng(&mut env, &key)?;
    let bob_client_envelope = bob.export_with_rng(&mut env, &key)?;
    let carol_client_envelope = carol.export_with_rng(&mut env, &key)?;
    let alice_group_envelope = alice_group.export_with_rng(&mut env, &key)?;
    let bob_group_envelope = bob_group.export_with_rng(&mut env, &key)?;
    let carol_group_envelope = carol_group.export_with_rng(&mut env, &key)?;

    let alice_plain = b"hello bob and carol, this is alice at epoch 1".to_vec();
    let alice_message = alice_group.encrypt_with_rng(&mut rng_a, &alice_plain)?;
    let carol_plain = b"hello alice and bob, this is carol at epoch 1".to_vec();
    let carol_message = carol_group.encrypt_with_rng(&mut rng_c, &carol_plain)?;
    if mls_application(&mut bob_group, &alice_message)? != alice_plain
        || mls_application(&mut carol_group, &alice_message)? != alice_plain
        || mls_application(&mut alice_group, &carol_message)? != carol_plain
        || mls_application(&mut bob_group, &carol_message)? != carol_plain
    {
        return Err(Error::Rejected);
    }

    // Branch A: Carol updates her leaf key; her envelope is taken while the commit is pending.
    let update = carol_group.self_update_with_rng(&mut rng_c)?;
    let carol_group_envelope_pending_update = carol_group.export_with_rng(&mut env, &key)?;
    carol_group.confirm_commit()?;
    // Branch B: Alice removes Carol from the same epoch; Bob merges it.
    let removal = alice_group.remove_with_rng(&mut rng_a, &[carol_leaf_index])?;
    let alice_group_envelope_pending_removal = alice_group.export_with_rng(&mut env, &key)?;
    // The epoch-1 states the branches continue from are the envelopes above, not the live
    // groups (which already sent messages and committed): import them for the authenticators.
    let imported = |envelope: &[u8]| mls::Group::import(&key, envelope);
    let mut bob_a = imported(&bob_group_envelope)?;
    mls_apply(&mut bob_a, update.commit())?;
    let update_authenticator = bob_a.epoch_authenticator();
    let mut bob_b = imported(&bob_group_envelope)?;
    mls_apply(&mut bob_b, removal.commit())?;
    let removal_authenticator = bob_b.epoch_authenticator();
    let bob_group_envelope_after_removal = bob_b.export_with_rng(&mut env, &key)?;
    if update_authenticator == removal_authenticator {
        return Err(Error::Rejected);
    }

    Ok(MlsFixture {
        format: "mls_fixture_v1".to_string(),
        store_key: hx(key.expose_secret()),
        suite: 3,
        group_id: hx(alice_group.group_id()),
        alice_identity: hx(b"alice"),
        bob_identity: hx(b"bob"),
        carol_identity: hx(b"carol"),
        alice_fingerprint: hx(alice_fp),
        bob_fingerprint: hx(bob_fp),
        carol_fingerprint: hx(carol_fp),
        carol_leaf_index,
        bob_key_packages_left: bob.key_package_count(),
        bob_key_package: hx(bob_packages.get(1).ok_or(Error::Rejected)?),
        carol_key_packages_left: carol.key_package_count(),
        alice_client_envelope: hx(alice_client_envelope),
        bob_client_envelope: hx(bob_client_envelope),
        carol_client_envelope: hx(carol_client_envelope),
        alice_group_envelope: hx(alice_group_envelope),
        bob_group_envelope: hx(bob_group_envelope),
        carol_group_envelope: hx(carol_group_envelope),
        epoch1_authenticator: hx(epoch1_authenticator),
        alice_message: hx(alice_message),
        alice_message_plaintext: hx(alice_plain),
        carol_message: hx(carol_message),
        carol_message_plaintext: hx(carol_plain),
        update_commit: hx(update.commit()),
        carol_group_envelope_pending_update: hx(carol_group_envelope_pending_update),
        update_authenticator: hx(update_authenticator),
        remove_commit: hx(removal.commit()),
        alice_group_envelope_pending_removal: hx(alice_group_envelope_pending_removal),
        bob_group_envelope_after_removal: hx(bob_group_envelope_after_removal),
        removal_authenticator: hx(removal_authenticator),
    })
}

/// Reads the committed MLS fixture (the producers of the MLS goldens and of the MLS
/// cross-language file take it as an input: its objects cannot be regenerated).
///
/// # Errors
///
/// A message if the file is missing or malformed.
pub fn load_mls_fixture() -> Result<MlsFixture, String> {
    let path = mls_fixture_path();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The MLS fixture file text (one member per line; the key and key-like lines carry the note
/// that marks them for the secret scanner).
///
/// # Errors
///
/// A message if a string cannot be serialized.
pub fn mls_fixture_to_text(f: &MlsFixture) -> Result<String, String> {
    let note = json(KEY_NOTE)?;
    let mut lines = vec![
        format!("  \"format\": {}", json(&f.format)?),
        format!(
            "  \"store_key\": {}, \"store_key_note\": {note}",
            json(&f.store_key)?
        ),
        format!("  \"suite\": {}", f.suite),
    ];
    let texts: [(&str, &str); 26] = [
        ("group_id", &f.group_id),
        ("bob_key_package", &f.bob_key_package),
        ("alice_identity", &f.alice_identity),
        ("bob_identity", &f.bob_identity),
        ("carol_identity", &f.carol_identity),
        ("alice_fingerprint", &f.alice_fingerprint),
        ("bob_fingerprint", &f.bob_fingerprint),
        ("carol_fingerprint", &f.carol_fingerprint),
        ("alice_client_envelope", &f.alice_client_envelope),
        ("bob_client_envelope", &f.bob_client_envelope),
        ("carol_client_envelope", &f.carol_client_envelope),
        ("alice_group_envelope", &f.alice_group_envelope),
        ("bob_group_envelope", &f.bob_group_envelope),
        ("carol_group_envelope", &f.carol_group_envelope),
        ("epoch1_authenticator", &f.epoch1_authenticator),
        ("alice_message", &f.alice_message),
        ("alice_message_plaintext", &f.alice_message_plaintext),
        ("carol_message", &f.carol_message),
        ("carol_message_plaintext", &f.carol_message_plaintext),
        ("update_commit", &f.update_commit),
        (
            "carol_group_envelope_pending_update",
            &f.carol_group_envelope_pending_update,
        ),
        ("update_authenticator", &f.update_authenticator),
        ("remove_commit", &f.remove_commit),
        (
            "alice_group_envelope_pending_removal",
            &f.alice_group_envelope_pending_removal,
        ),
        (
            "bob_group_envelope_after_removal",
            &f.bob_group_envelope_after_removal,
        ),
        ("removal_authenticator", &f.removal_authenticator),
    ];
    // The epoch authenticators are public values for an out-of-band comparison; the name makes
    // the secret scanner mistake them for keys, so their lines carry the marker.
    let authenticator_note = json("public epoch authenticator, not a secret; gitleaks:allow")?;
    for (name, value) in texts {
        if name.ends_with("_authenticator") {
            lines.push(format!(
                "  {}: {}, \"{name}_note\": {authenticator_note}",
                json(name)?,
                json(value)?
            ));
        } else {
            lines.push(format!("  {}: {}", json(name)?, json(value)?));
        }
    }
    lines.insert(3, format!("  \"carol_leaf_index\": {}", f.carol_leaf_index));
    lines.insert(
        4,
        format!("  \"bob_key_packages_left\": {}", f.bob_key_packages_left),
    );
    lines.insert(
        5,
        format!(
            "  \"carol_key_packages_left\": {}",
            f.carol_key_packages_left
        ),
    );
    Ok(format!("{{\n{}\n}}\n", lines.join(",\n")))
}

// ---- Pairing message v1 ------------------------------------------------------------------

/// Kind byte of a first pairing in the pairing message.
const PAIRING_FIRST: u8 = 1;
/// Kind byte of a reconnect.
const PAIRING_RECONNECT: u8 = 2;

/// One pairing golden: the inputs of an exchange and everything both sides derive. Every
/// byte string is lowercase hex. The two references write their lists in this shape too.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PairingCase {
    /// A stable name for the case.
    pub id: String,
    /// The message's kind byte: 1 first pairing, 2 reconnect.
    pub kind: u8,
    /// The responder's 64-byte ML-KEM-1024 key seed.
    pub responder_key_seed: String,
    /// The responder's public key (1568 bytes).
    pub public_key: String,
    /// The 48-byte pre-shared secret: the one-time secret, or the saved key on a reconnect.
    pub psk: String,
    /// The `psk_id` both sides pass.
    pub psk_id: String,
    /// The `context` both sides pass.
    pub context: String,
    /// The initiator's 1572-byte message.
    pub message: String,
    /// The 64-byte transcript hash both sides bind.
    pub transcript_hash: String,
    /// The 32-byte key from the initiator to the responder.
    pub initiator_key: String,
    /// The 32-byte key from the responder to the initiator.
    pub responder_key: String,
    /// The initiator's confirmation tag.
    pub initiator_tag: String,
    /// The responder's confirmation tag.
    pub responder_tag: String,
    /// The 32-byte comparison secret.
    pub comparison_secret: String,
    /// The 48-byte saved key.
    pub saved_key: String,
}

/// The pairing goldens file: a format name and the cases.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PairingFile {
    /// Always `pairing_v1`.
    pub format: String,
    /// The cases, in generation order.
    pub cases: Vec<PairingCase>,
}

/// Where the pairing goldens file lives.
#[must_use]
pub fn pairing_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("goldens/pairing_v1.json")
}

/// The inputs of one pairing golden.
struct PairingInputs<'a> {
    id: &'a str,
    kind: u8,
    psk: &'a [u8],
    psk_id: Vec<u8>,
    context: Vec<u8>,
}

/// Runs one exchange through the facade under `FixedRng`: the responder's key is the first
/// 64 bytes of the stream, then the initiation draws from the same stream. Both sides must
/// agree, or this is [`Error::Rejected`].
fn pairing_case(index: usize, inputs: PairingInputs<'_>) -> Result<PairingCase, Error> {
    let mut rng = FixedRng::new(seed_for(0x30 + index));
    let key = lunecrypto::kem::mlkem1024::generate_key_with_rng(&mut rng)?;
    let key_seed = key.expose_secret().to_vec();
    let public = lunecrypto::kem::mlkem1024::encapsulation_key(&key);
    let responder = pairing::Responder::from_key(key);
    let hash = sha512::digest(format!("lunecrypto pairing golden transcript {index}").as_bytes());
    let PairingInputs {
        id,
        kind,
        psk,
        psk_id,
        context,
    } = inputs;
    let (message, initiator, responder) = if kind == PAIRING_FIRST {
        let secret = pairing::OneTimeSecret::try_from_slice(psk)?;
        let (message, initiator) =
            pairing::initiate_with_rng(&mut rng, &public, &secret, &psk_id, &context)?;
        let responder = responder.respond(&message, &secret, &psk_id, &context)?;
        (message, initiator, responder)
    } else {
        let saved = pairing::SavedKey::try_from_slice(psk)?;
        let (message, initiator) =
            pairing::initiate_reconnect_with_rng(&mut rng, &public, &saved, &psk_id, &context)?;
        let responder = responder.respond_reconnect(&message, &saved, &psk_id, &context)?;
        (message, initiator, responder)
    };
    let initiator = initiator.bind_transcript(&hash)?;
    let responder = responder.bind_transcript(&hash)?;
    let (initiator_tag, responder_tag) =
        (initiator.confirmation_tag(), responder.confirmation_tag());
    let initiator = initiator.confirm(&responder_tag)?;
    let responder = responder.confirm(&initiator_tag)?;
    let agree = initiator.send_key().expose_secret() == responder.receive_key().expose_secret()
        && initiator.receive_key().expose_secret() == responder.send_key().expose_secret()
        && initiator.comparison_secret() == responder.comparison_secret()
        && initiator.saved_key() == responder.saved_key();
    if !agree {
        return Err(Error::Rejected);
    }
    Ok(PairingCase {
        id: id.to_string(),
        kind,
        responder_key_seed: hex::encode(key_seed),
        public_key: hex::encode(public.as_bytes()),
        psk: hex::encode(psk),
        psk_id: hex::encode(psk_id),
        context: hex::encode(context),
        message: hex::encode(message),
        transcript_hash: hex::encode(hash),
        initiator_key: hex::encode(initiator.send_key().expose_secret()),
        responder_key: hex::encode(initiator.receive_key().expose_secret()),
        initiator_tag: hex::encode(initiator_tag),
        responder_tag: hex::encode(responder_tag),
        comparison_secret: hex::encode(initiator.comparison_secret().expose_secret()),
        saved_key: hex::encode(initiator.saved_key().expose_secret()),
    })
}

/// Generates every pairing golden with the library: three first pairings (a short and the
/// longest `psk_id`, an empty and a long context), two reconnects whose pre-shared key is the
/// saved key of the first case, and one reconnect with the saved key of the first of those (a
/// rotation).
///
/// # Errors
///
/// [`Error`] if the library fails (it must not under [`FixedRng`]).
pub fn generate_pairing() -> Result<PairingFile, Error> {
    let mut cases: Vec<PairingCase> = Vec::new();
    let firsts: [(&str, Vec<u8>, Vec<u8>); 3] = [
        (
            "first-basic",
            b"device-1".to_vec(),
            b"lunecrypto example v1 | device a | device b".to_vec(),
        ),
        ("first-psk-id-1-empty-context", b"d".to_vec(), Vec::new()),
        ("first-psk-id-255-long-context", fill(255, 9), fill(1000, 5)),
    ];
    for (id, psk_id, context) in firsts {
        let index = cases.len();
        let psk = fill(48, 17 + index);
        cases.push(pairing_case(
            index,
            PairingInputs {
                id,
                kind: PAIRING_FIRST,
                psk: &psk,
                psk_id,
                context,
            },
        )?);
    }
    // (id, the case whose saved key is the PSK, psk_id, context)
    let reconnects: [(&str, usize, &[u8], &[u8]); 3] = [
        ("reconnect-a", 0, b"device-1", b"lunecrypto example v1"),
        ("reconnect-b", 0, b"device-1", b"lunecrypto example v1"),
        ("reconnect-rotated", 3, b"device-2", b""),
    ];
    for (id, from, psk_id, context) in reconnects {
        let index = cases.len();
        let saved = cases.get(from).ok_or(Error::Rejected)?;
        let psk = hex::decode(&saved.saved_key).map_err(|_| Error::Rejected)?;
        cases.push(pairing_case(
            index,
            PairingInputs {
                id,
                kind: PAIRING_RECONNECT,
                psk: &psk,
                psk_id: psk_id.to_vec(),
                context: context.to_vec(),
            },
        )?);
    }
    Ok(PairingFile {
        format: "pairing_v1".to_string(),
        cases,
    })
}

/// The pairing file text: JSON, one member per line (the secret lines carry a note that
/// marks them as test keys) and a trailing newline. Byte-stable for equal input.
///
/// # Errors
///
/// A message if a string cannot be serialized.
pub fn pairing_to_text(file: &PairingFile) -> Result<String, String> {
    let note = json(KEY_NOTE)?;
    let mut cases = Vec::new();
    for case in &file.cases {
        let members = [
            ("responder_key_seed", &case.responder_key_seed, true),
            ("public_key", &case.public_key, false),
            ("psk", &case.psk, true),
            ("psk_id", &case.psk_id, false),
            ("context", &case.context, false),
            ("message", &case.message, false),
            ("transcript_hash", &case.transcript_hash, false),
            ("initiator_key", &case.initiator_key, true),
            ("responder_key", &case.responder_key, true),
            ("initiator_tag", &case.initiator_tag, false),
            ("responder_tag", &case.responder_tag, false),
            ("comparison_secret", &case.comparison_secret, true),
            ("saved_key", &case.saved_key, true),
        ];
        let mut lines = vec![
            format!("      \"id\": {}", json(&case.id)?),
            format!("      \"kind\": {}", case.kind),
        ];
        for (name, value, secret) in members {
            let mut line = format!("      {}: {}", json(name)?, json(value)?);
            if secret {
                line = format!("{line}, \"{name}_note\": {note}");
            }
            lines.push(line);
        }
        cases.push(format!("    {{\n{}\n    }}", lines.join(",\n")));
    }
    Ok(format!(
        "{{\n  \"format\": {},\n  \"cases\": [\n{}\n  ]\n}}\n",
        json(&file.format)?,
        cases.join(",\n")
    ))
}
