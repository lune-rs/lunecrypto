//! The hash contract suite.

use lunecrypto_core::hash::Hash;

use super::{ensure, ensure_eq, flipped, pattern};

/// Runs the hash contract for `H`, whose digest is `output_len` bytes.
///
/// Covers: the digest length; determinism; messages of length 0..=64 (empty included, no
/// panic) all give distinct digests; and flipping any single byte of a 64-byte message
/// changes the digest.
///
/// # Errors
///
/// A message naming the first failed check.
pub fn hash<H: Hash>(output_len: usize) -> Result<(), String> {
    let mut seen: Vec<Vec<u8>> = Vec::new();
    for len in 0..=64usize {
        let message = pattern(len, 11);
        let digest = H::digest(&message).as_ref().to_vec();
        ensure_eq!(digest.len(), output_len, "digest length for {len} bytes");
        let again = H::digest(&message);
        ensure_eq!(
            again.as_ref(),
            digest.as_slice(),
            "determinism for {len} bytes"
        );
        ensure!(
            !seen.contains(&digest),
            "the digest of {len} bytes repeats an earlier one"
        );
        seen.push(digest);
    }
    let message = pattern(64, 12);
    let base = H::digest(&message).as_ref().to_vec();
    for index in 0..message.len() {
        ensure!(
            H::digest(&flipped(&message, index, 1)).as_ref() != base.as_slice(),
            "flipping byte {index} did not change the digest"
        );
    }
    Ok(())
}
