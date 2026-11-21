//! The AEAD box v1 goldens: positive cases for both suites, produced by the library under
//! [`FixedRng`] (D37).
//!
//! `cargo run -p lunecrypto-testkit --bin write-goldens` writes
//! `goldens/aead_box_v1.json` from [`generate`]. The file is **frozen**: a test failure
//! against it means the format changed, which needs a version bump (hard rule 9), never a
//! regeneration. `reference/aead_box_v1.py` recomputes every box independently.
//!
//! Nothing here is typed by hand: keys and nonces are drawn from `FixedRng` seed `i` (32
//! bytes of the value `i`), plaintexts and aads are filled by a fixed formula, and boxes
//! come from the library.

use std::path::PathBuf;

use lunecrypto::aead::{aes256gcm, xchacha20poly1305};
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
