//! The randomness source trait.

use crate::Error;

/// A fallible source of cryptographically secure random bytes.
///
/// Object-safe, so every function that draws randomness takes `&mut dyn Rng` (D29).
/// The production implementation is the backend's `OsRng`.
pub trait Rng {
    /// Fills `dest` entirely with random bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the source failed. `dest` must then be treated as unfilled.
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error>;
}
