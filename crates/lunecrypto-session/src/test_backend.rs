//! Unit-test support: the session primitives over the real backend, and a failing `Rng`
//! (`tests/support/mod.rs` is the integration tests' copy; the boundary check forbids
//! `#[path]`, so the two cannot share one file).

#![allow(unreachable_pub, dead_code)]

use lunecrypto_backend_rustcrypto as backend;
use lunecrypto_core::{Error, Rng};

/// The production algorithm set over `lunecrypto-backend-rustcrypto`.
#[derive(Debug)]
pub struct Rustcrypto;

impl super::Primitives for Rustcrypto {
    type X25519 = backend::X25519;
    type MlKem1024 = backend::MlKem1024;
    type Ed25519 = backend::Ed25519;
    type HkdfSha256 = backend::HkdfSha256;
    type XChaCha20Poly1305 = backend::XChaCha20Poly1305;
    type Sha256 = backend::Sha256;
}

/// An `Rng` that fails after handing out `budget` bytes.
#[derive(Debug)]
pub struct FailAfter {
    pub budget: usize,
    pub inner: lunecrypto_testkit::rng::FixedRng,
}

impl Rng for FailAfter {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        if dest.len() > self.budget {
            return Err(Error::Rejected);
        }
        self.budget -= dest.len();
        self.inner.try_fill_bytes(dest)
    }
}
