//! The hash backend trait (SPI).

/// One hash function implemented by a backend (SPI). Associated functions only.
///
/// The output length is fixed by [`Hash::Output`], a byte array, so no backend can
/// disagree about it.
pub trait Hash {
    /// The digest, a fixed-size byte array (`[u8; 32]` for SHA-256).
    type Output: AsRef<[u8]> + Copy;

    /// Hashes `data` in one call.
    fn digest(data: &[u8]) -> Self::Output;
}
