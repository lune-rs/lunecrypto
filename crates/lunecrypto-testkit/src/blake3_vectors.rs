//! Runner over the vendored BLAKE3 test vectors (`test_vectors.json`, BLAKE3-team/BLAKE3
//! at the pinned commit; D49).
//!
//! Each case gives an input length and three extended outputs: `hash`, `keyed_hash` and
//! `derive_key`. The input is a repeating sequence of the 251 bytes 0, 1, ..., 250 (the
//! file's `_comment`). lunecrypto offers the unkeyed hash only, so the runner compares the
//! first 32 bytes of `hash` (the file asks for that check, too) and counts `keyed_hash` and
//! `derive_key` as not offered. It ends by checking its totals against the case count.

use lunecrypto_core::hash::Hash;
use serde::Deserialize;

/// What the runner did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Blake3Totals {
    /// Cases whose first 32 bytes of `hash` were compared.
    pub hash_matched: usize,
    /// `keyed_hash` outputs present but not run (no keyed mode offered).
    pub keyed_hash_not_offered: usize,
    /// `derive_key` outputs present but not run (no key-derivation mode offered).
    pub derive_key_not_offered: usize,
}

#[derive(Deserialize)]
struct File {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    input_len: usize,
    hash: String,
    keyed_hash: String,
    derive_key: String,
}

/// The test input of `len` bytes: 0, 1, ..., 250, 0, 1, ...
fn input(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap_or_default())
        .collect()
}

/// Runs the BLAKE3 vector file against `H` (a 32-byte hash).
///
/// # Errors
///
/// A message naming the failing case, or the disagreeing totals.
pub fn run_blake3<H: Hash>(json: &str) -> Result<Blake3Totals, String> {
    let file: File =
        serde_json::from_str(json).map_err(|e| format!("cannot parse the vector file: {e}"))?;
    let mut totals = Blake3Totals::default();
    for case in &file.cases {
        let extended = hex::decode(&case.hash)
            .map_err(|e| format!("input_len {}: hash is not hex: {e}", case.input_len))?;
        let expected = extended.get(..32).ok_or_else(|| {
            format!(
                "input_len {}: hash is shorter than 32 bytes",
                case.input_len
            )
        })?;
        if H::digest(&input(case.input_len)).as_ref() != expected {
            return Err(format!(
                "input_len {}: digest differs from the first 32 bytes of hash",
                case.input_len
            ));
        }
        totals.hash_matched += 1;
        // The other two outputs must be well-formed hex of at least 32 bytes.
        for (name, value) in [
            ("keyed_hash", &case.keyed_hash),
            ("derive_key", &case.derive_key),
        ] {
            let decoded = hex::decode(value)
                .map_err(|e| format!("input_len {}: {name} is not hex: {e}", case.input_len))?;
            if decoded.len() < 32 {
                return Err(format!(
                    "input_len {}: {name} is shorter than 32 bytes",
                    case.input_len
                ));
            }
        }
        totals.keyed_hash_not_offered += 1;
        totals.derive_key_not_offered += 1;
    }
    if file.cases.is_empty()
        || totals.hash_matched != file.cases.len()
        || totals.keyed_hash_not_offered != file.cases.len()
        || totals.derive_key_not_offered != file.cases.len()
    {
        return Err(format!(
            "totals disagree: the file holds {} cases, the runner handled {totals:?}",
            file.cases.len()
        ));
    }
    Ok(totals)
}
