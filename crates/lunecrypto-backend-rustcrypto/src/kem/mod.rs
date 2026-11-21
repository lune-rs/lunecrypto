//! KEM adapters.

pub(crate) mod mlkem;
pub(crate) mod xwing;

/// Checks shared by the KEM adapters' unit tests.
#[cfg(test)]
mod order {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;

    use lunecrypto_core::kem::{Kem, KemKey};
    use lunecrypto_core::{Error, PublicKeyBytes, Rng};

    /// Hands out counting bytes and records how many.
    struct Counter {
        next: u8,
        drawn: usize,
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

    /// Fails with the given error, whichever variant it is.
    struct FailsWith(Error);

    impl Rng for FailsWith {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(self.0)
        }
    }

    /// The `encapsulate` ordering contract: the key check runs first (an invalid key is
    /// `Rejected` and draws nothing), then the draw (a failing `Rng` is `Error::Rng`, whatever
    /// it returned), and a valid key with a working `Rng` draws exactly 32 bytes (the bridge
    /// seed).
    pub(super) fn encapsulate_order<K: Kem>(key: &K::DecapsulationKey) -> Result<(), String> {
        let ek_len = <K::DecapsulationKey as KemKey>::ENCAPSULATION_KEY_LEN;
        let valid = K::encapsulation_key(key);
        // Every byte 0xff makes every 12-bit coefficient 4095, which is not reduced mod q.
        let invalid = K::EncapsulationKey::try_from_slice(&vec![0xffu8; ek_len])
            .map_err(|e| format!("length: {e}"))?;

        let mut rng = Counter { next: 0, drawn: 0 };
        if K::encapsulate(&invalid, &mut rng).err() != Some(Error::Rejected) || rng.drawn != 0 {
            return Err(format!(
                "an invalid key must be Rejected with nothing drawn, drew {}",
                rng.drawn
            ));
        }
        for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
            if K::encapsulate(&valid, &mut FailsWith(error)).err() != Some(Error::Rng) {
                return Err(format!(
                    "a valid key with an Rng failing as {error:?} must be Rng"
                ));
            }
            if K::encapsulate(&invalid, &mut FailsWith(error)).err() != Some(Error::Rejected) {
                return Err(format!(
                    "an invalid key with an Rng failing as {error:?} must be Rejected"
                ));
            }
        }
        let mut rng = Counter { next: 0, drawn: 0 };
        K::encapsulate(&valid, &mut rng).map_err(|e| format!("encapsulate: {e}"))?;
        if rng.drawn != 32 {
            return Err(format!("encapsulate drew {} bytes, expected 32", rng.drawn));
        }
        Ok(())
    }
}
