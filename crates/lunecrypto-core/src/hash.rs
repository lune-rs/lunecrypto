//! The hash backend trait (SPI).
//!
//! # When to use
//!
//! Implement [`Hash`] when writing a backend adapter for a hash function.
//!
//! # When not to use
//!
//! Applications do not call this trait: use `lunecrypto::hash`.
//!
//! # Examples
//!
//! ```
//! // Applications reach the SPI through the facade.
//! let digest = lunecrypto::hash::digest(b"abc");
//! assert_eq!(digest.len(), 32);
//! ```

/// One hash function implemented by a backend (SPI). Associated functions only.
///
/// The output length is fixed by [`Hash::Output`], a byte array, so no backend can
/// disagree about it.
///
/// # Examples
///
/// ```
/// // The facade's `hash` functions call this trait on the backend's SHA-2 types.
/// assert_eq!(lunecrypto::hash::sha512::digest(b"abc").len(), 64);
/// ```
pub trait Hash {
    /// The digest, a fixed-size byte array (`[u8; 32]` for SHA-256).
    type Output: AsRef<[u8]> + Copy;

    /// Hashes `data` in one call.
    ///
    /// # Examples
    ///
    /// ```
    /// // `lunecrypto::hash::digest` is this function on the SHA-256 backend type.
    /// assert_eq!(
    ///     lunecrypto::hash::digest(b"abc"),
    ///     lunecrypto::hash::sha256::digest(b"abc")
    /// );
    /// ```
    fn digest(data: &[u8]) -> Self::Output;
}
