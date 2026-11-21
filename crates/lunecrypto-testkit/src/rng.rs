//! Deterministic and failing [`Rng`]s for tests.

use std::fmt;

use lunecrypto::hash::sha256;
use lunecrypto_core::{Error, Rng};

/// A deterministic [`Rng`] that streams SHA-256 blocks.
///
/// # Frozen algorithm
///
/// Block `i` (counting from 0) is `SHA-256(seed ‖ i as u64 big-endian)`. The output is
/// the blocks concatenated, read as a stream: a request of any size, or several requests
/// that add up to the same size, return the same bytes. **This algorithm must never
/// change**: the AEAD box goldens (`goldens/aead_box_v1.json`) and their independent
/// Python reference derive their nonces from it.
pub struct FixedRng {
    seed: [u8; 32],
    block: u64,
    buffer: [u8; 32],
    /// Bytes of `buffer` already handed out; 32 means the buffer is spent.
    used: usize,
}

impl FixedRng {
    /// A stream for `seed`, starting at block 0.
    #[must_use]
    pub const fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            block: 0,
            buffer: [0u8; 32],
            used: 32,
        }
    }

    fn refill(&mut self) {
        let mut input = [0u8; 40];
        for (dst, src) in input.iter_mut().zip(self.seed.iter()) {
            *dst = *src;
        }
        for (dst, src) in input.iter_mut().skip(32).zip(self.block.to_be_bytes()) {
            *dst = src;
        }
        self.buffer = sha256::digest(&input);
        self.block = self.block.wrapping_add(1);
        self.used = 0;
    }
}

impl fmt::Debug for FixedRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedRng")
            .field("block", &self.block)
            .finish_non_exhaustive()
    }
}

impl Rng for FixedRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for byte in dest {
            if self.used >= self.buffer.len() {
                self.refill();
            }
            if let Some(next) = self.buffer.get(self.used) {
                *byte = *next;
            }
            self.used += 1;
        }
        Ok(())
    }
}

/// An [`Rng`] that always fails with [`Error::Rng`], leaving the buffer untouched.
#[derive(Debug, Clone, Copy, Default)]
pub struct FailingRng;

impl Rng for FailingRng {
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Rng)
    }
}

/// Wraps an [`Rng`] and counts the bytes it delivers (failed requests count nothing).
#[derive(Debug)]
pub struct CountingRng<R> {
    inner: R,
    delivered: usize,
}

impl<R: Rng> CountingRng<R> {
    /// Wraps `inner`, with a count of 0.
    #[must_use]
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            delivered: 0,
        }
    }

    /// The number of bytes delivered so far.
    #[must_use]
    pub const fn delivered(&self) -> usize {
        self.delivered
    }
}

impl<R: Rng> Rng for CountingRng<R> {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.inner.try_fill_bytes(dest)?;
        self.delivered = self.delivered.saturating_add(dest.len());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{CountingRng, FailingRng, FixedRng};
    use lunecrypto_core::{Error, Rng};

    fn stream(seed: [u8; 32], chunks: &[usize]) -> Result<Vec<u8>, Error> {
        let mut rng = FixedRng::new(seed);
        let mut out = Vec::new();
        for len in chunks {
            let mut chunk = vec![0u8; *len];
            rng.try_fill_bytes(&mut chunk)?;
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    fn hex(bytes: &[u8]) -> String {
        hex::encode(bytes)
    }

    /// Known answers from an independent producer: Python's `hashlib.sha256` over
    /// `seed ‖ i.to_bytes(8, "big")` (run once; the command is in the step-5 notes).
    #[test]
    fn blocks_match_the_frozen_algorithm() -> Result<(), Error> {
        let zero = stream([0u8; 32], &[96])?;
        let blocks: Vec<String> = zero.chunks(32).map(hex).collect();
        assert_eq!(
            blocks,
            [
                "2c34ce1df23b838c5abf2a7f6437cca3d3067ed509ff25f11df6b11b582b51eb",
                "08e00266fff0aacc64974f22a53622a7dc458ac1b5fd446ae7c99a4a99a564e6",
                "975674ca076421782e993e85324e31cfcd295f0cabbff7a0ec07845f23c5e9d8",
            ]
        );
        let counted: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        assert_eq!(
            hex(&stream(counted, &[32])?),
            "a9d6e500293a88bd38cbe213d07ab71f8cb2258552072a01bdf1c40be527f4d0"
        );
        Ok(())
    }

    #[test]
    fn stream_is_independent_of_request_sizes() -> Result<(), Error> {
        let seed = [9u8; 32];
        let whole = stream(seed, &[200])?;
        for chunks in [
            &[1usize; 200][..],
            &[31, 1, 33, 135],
            &[0, 64, 0, 136],
            &[199, 1],
        ] {
            assert_eq!(stream(seed, chunks)?, whole, "{chunks:?}");
        }
        assert_ne!(stream([1u8; 32], &[32])?, stream([2u8; 32], &[32])?);
        Ok(())
    }

    #[test]
    fn failing_rng_fails_and_leaves_the_buffer() {
        let mut buffer = [7u8; 4];
        assert_eq!(FailingRng.try_fill_bytes(&mut buffer), Err(Error::Rng));
        assert_eq!(buffer, [7u8; 4]);
    }

    #[test]
    fn counting_rng_counts_delivered_bytes() -> Result<(), Error> {
        let mut rng = CountingRng::new(FixedRng::new([0u8; 32]));
        rng.try_fill_bytes(&mut [0u8; 5])?;
        rng.try_fill_bytes(&mut [0u8; 0])?;
        rng.try_fill_bytes(&mut [0u8; 40])?;
        assert_eq!(rng.delivered(), 45);
        let mut failing = CountingRng::new(FailingRng);
        assert_eq!(failing.try_fill_bytes(&mut [0u8; 8]), Err(Error::Rng));
        assert_eq!(failing.delivered(), 0);
        Ok(())
    }
}
