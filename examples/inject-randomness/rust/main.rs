//! Task `inject-randomness`: a deterministic or failing random source, for tests.

use lunecrypto::rng::Rng;
use lunecrypto::{Error, aead};

/// A deterministic source: counts up from a start byte. Never use one in production.
struct Counter(u8);

impl Rng for Counter {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for byte in dest {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

/// A source that always fails, to test the `Error::Rng` path.
struct Broken;

impl Rng for Broken {
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Rng)
    }
}

fn main() -> Result<(), Error> {
    // The same Rng stream gives the same key and the same box.
    let key = aead::generate_key_with_rng(&mut Counter(0))?;
    let first = aead::seal_with_rng(&mut Counter(100), &key, b"hello", b"")?;
    let second = aead::seal_with_rng(&mut Counter(100), &key, b"hello", b"")?;
    assert_eq!(first, second);

    // A failing source surfaces as `Error::Rng`, and nothing is encrypted.
    assert_eq!(
        aead::seal_with_rng(&mut Broken, &key, b"hello", b"").map(|_| ()),
        Err(Error::Rng)
    );
    println!("inject-randomness: ok");
    Ok(())
}
