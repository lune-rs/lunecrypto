//! BLAKE3 over the `blake3` crate (`pure` feature: no C or assembly). The only module that
//! names `blake3`. The adapter is the default 32-byte output of the unkeyed hash.

use lunecrypto_core::hash::Hash;

/// BLAKE3 (unkeyed hash mode): 32-byte digest, the first 32 bytes of the extendable output.
///
/// Implements the core [`Hash`] SPI.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::Blake3;
/// use lunecrypto_core::hash::Hash;
///
/// assert_eq!(Blake3::digest(b"abc"), lunecrypto::hash::blake3::digest(b"abc"));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Blake3;

impl Hash for Blake3 {
    type Output = [u8; 32];

    fn digest(data: &[u8]) -> Self::Output {
        blake3::hash(data).into()
    }
}

#[cfg(test)]
mod tests {
    use super::Blake3;
    use lunecrypto_core::hash::Hash as _;

    // Known answers come from the vendored BLAKE3 vectors (`tests/blake3_vectors.rs`);
    // these are property tests that need no labelled output.
    #[test]
    fn deterministic_and_input_dependent() {
        assert_eq!(Blake3::digest(b"abc"), Blake3::digest(b"abc"));
        assert_ne!(Blake3::digest(b"abc"), Blake3::digest(b"abd"));
        assert_ne!(Blake3::digest(b"abc"), Blake3::digest(b""));
    }
}
