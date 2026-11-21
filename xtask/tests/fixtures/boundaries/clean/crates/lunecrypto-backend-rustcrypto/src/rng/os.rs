//! The operating-system randomness source (`getrandom`).

use lunecrypto_core::{Error, Rng};

/// The production [`Rng`]: the operating system's cryptographically secure random
/// number generator, through the `getrandom` crate (the browser's `crypto.getRandomValues`
/// on `wasm32-unknown-unknown`).
///
/// # Errors
///
/// [`Rng::try_fill_bytes`] returns [`Error::Rng`] for every `getrandom` failure; the
/// buffer must then be treated as unfilled.
///
/// # Security
///
/// The source of every generated key and nonce. A failure is surfaced, never replaced by
/// a weaker source.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::{OsRng, Rng};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let mut seed = [0u8; 32];
/// OsRng.try_fill_bytes(&mut seed)?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

impl Rng for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(dest).map_err(|_| Error::Rng)
    }
}

#[cfg(test)]
mod tests {
    use super::OsRng;
    use lunecrypto_core::Rng;

    #[test]
    fn fills_and_differs() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        assert_eq!(OsRng.try_fill_bytes(&mut a), Ok(()));
        assert_eq!(OsRng.try_fill_bytes(&mut b), Ok(()));
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
        assert_eq!(OsRng.try_fill_bytes(&mut []), Ok(()));
    }
}
