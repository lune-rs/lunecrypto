//! SHA3-256 over the `sha3` crate. The only module that names `sha3`.

use lunecrypto_core::hash::Hash;
use sha3::Digest as _;

/// SHA3-256 (FIPS 202): 32-byte digest.
///
/// Implements the core [`Hash`] SPI.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::Sha3_256;
/// use lunecrypto_core::hash::Hash;
///
/// assert_eq!(Sha3_256::digest(b"abc"), lunecrypto::hash::sha3_256::digest(b"abc"));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Sha3_256;

impl Hash for Sha3_256 {
    type Output = [u8; 32];

    fn digest(data: &[u8]) -> Self::Output {
        sha3::Sha3_256::digest(data).into()
    }
}

#[cfg(test)]
mod tests {
    use super::Sha3_256;
    use lunecrypto_core::hash::Hash as _;

    // Known answers come from the vendored ACVP vectors (`tests/acvp_sha3.rs`); these are
    // property tests that need no labelled output.
    #[test]
    fn deterministic_and_input_dependent() {
        assert_eq!(Sha3_256::digest(b"abc"), Sha3_256::digest(b"abc"));
        assert_ne!(Sha3_256::digest(b"abc"), Sha3_256::digest(b"abd"));
        assert_ne!(Sha3_256::digest(b"abc"), Sha3_256::digest(b""));
    }
}
