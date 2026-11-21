//! The randomness source trait.
//!
//! # When to use
//!
//! Implement [`Rng`] to inject a deterministic or failing source into a `_with_rng`
//! function in a test, or take `&mut dyn Rng` in a function that draws randomness.
//!
//! # When not to use
//!
//! Do not implement it to wrap a weak source in production; the backend's `OsRng` is
//! the production source.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::rng::{OsRng, Rng};
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let mut bytes = [0u8; 8];
//! OsRng.try_fill_bytes(&mut bytes)?;
//! # Ok(())
//! # }
//! ```

use crate::Error;

/// A fallible source of cryptographically secure random bytes.
///
/// Object-safe, so every function that draws randomness takes `&mut dyn Rng` (D29).
/// The production implementation is the backend's `OsRng`.
///
/// # Examples
///
/// ```
/// use lunecrypto::{Error, aead};
/// use lunecrypto::rng::Rng;
///
/// /// A deterministic source for tests: counts up from a start byte.
/// struct Counter(u8);
///
/// impl Rng for Counter {
///     fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
///         for byte in dest {
///             *byte = self.0;
///             self.0 = self.0.wrapping_add(1);
///         }
///         Ok(())
///     }
/// }
///
/// # fn main() -> Result<(), Error> {
/// let key = aead::generate_key_with_rng(&mut Counter(0))?;
/// assert_eq!(key.expose_secret().get(..3), Some(&[0u8, 1, 2][..]));
/// # Ok(())
/// # }
/// ```
pub trait Rng {
    /// Fills `dest` entirely with random bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the source failed. `dest` must then be treated as unfilled. A
    /// source should return exactly this error; callers in lunecrypto report any error from
    /// a source as `Error::Rng` anyway, so a failed draw never surfaces as another code.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::rng::{OsRng, Rng};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let mut nonce = [0u8; 24];
    /// OsRng.try_fill_bytes(&mut nonce)?;
    /// # Ok(())
    /// # }
    /// ```
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error>;
}
