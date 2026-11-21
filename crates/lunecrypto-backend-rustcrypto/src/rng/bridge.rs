//! The bridge from a core [`Rng`] to a vendor `rand_core` generator.
//!
//! Vendor APIs that need a `rand_core` generator (ML-KEM and X-Wing key generation in
//! M2/M3) cannot take a core `&mut dyn Rng`, and core must not name a vendor trait. The
//! bridge draws a 32-byte seed from the core `Rng`, once, and seeds a ChaCha20 generator
//! with it. The core `Rng` is the only entropy source: a failure there is an
//! [`Error::Rng`] before any vendor call, and a deterministic test `Rng` gives a
//! reproducible generator.
//!
//! Shipped before its first consumer so that the M1 review judges it: the `expect` below
//! stops compiling once a consumer exists, which forces its removal.

use chacha20::rand_core::SeedableRng as _;
use lunecrypto_core::{Error, Rng, Secret};

/// The vendor generator handed to vendor APIs that need `rand_core` traits.
pub(crate) type BridgeRng = chacha20::ChaCha20Rng;

/// Draws a 32-byte seed from `rng` and returns a generator seeded with it.
///
/// Consumes exactly 32 bytes from `rng`. The seed buffer is zeroized on drop, on the
/// error path too; the generator zeroizes its own state on drop.
///
/// # Errors
///
/// [`Error::Rng`] if `rng` failed.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "first consumer: M2 ml-kem/x-wing")
)]
pub(crate) fn seeded(rng: &mut dyn Rng) -> Result<BridgeRng, Error> {
    let seed = Secret::<32>::generate(rng)?;
    // `from_seed` takes the seed by value; the by-value copy is the vendor's to wipe.
    Ok(BridgeRng::from_seed(*seed.expose_secret()))
}

#[cfg(test)]
mod tests {
    use super::seeded;
    use chacha20::rand_core::Rng as _;
    use lunecrypto_core::{Error, Rng};

    /// A deterministic `Rng` that counts the bytes it hands out.
    struct Counter {
        next: u8,
        drawn: usize,
    }

    impl Counter {
        const fn starting_at(next: u8) -> Self {
            Self { next, drawn: 0 }
        }
    }

    impl Rng for Counter {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            for byte in dest {
                *byte = self.next;
                self.next = self.next.wrapping_add(1);
                self.drawn += 1;
            }
            Ok(())
        }
    }

    struct Failing;

    impl Rng for Failing {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(Error::Rng)
        }
    }

    /// An `Rng` that fails with a variant other than `Error::Rng`.
    struct FailsWith(Error);

    impl Rng for FailsWith {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(self.0)
        }
    }

    #[test]
    fn any_rng_failure_is_error_rng() {
        for error in [Error::Rejected, Error::InvalidParameter] {
            assert!(matches!(seeded(&mut FailsWith(error)), Err(Error::Rng)));
        }
    }

    fn first_64(rng: &mut impl Rng) -> Result<[u8; 64], Error> {
        let mut generator = seeded(rng)?;
        let mut out = [0u8; 64];
        generator.fill_bytes(&mut out);
        Ok(out)
    }

    #[test]
    fn a_failing_rng_gives_rng_error() {
        assert!(matches!(seeded(&mut Failing), Err(Error::Rng)));
    }

    #[test]
    fn equal_seeds_equal_output_different_seeds_different_output() {
        let a = first_64(&mut Counter::starting_at(7));
        let b = first_64(&mut Counter::starting_at(7));
        let c = first_64(&mut Counter::starting_at(8));
        assert!(a.is_ok());
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, Ok([0u8; 64]));
    }

    #[test]
    fn consumes_exactly_32_bytes() {
        let mut rng = Counter::starting_at(0);
        assert!(seeded(&mut rng).is_ok());
        assert_eq!(rng.drawn, 32);
    }
}
