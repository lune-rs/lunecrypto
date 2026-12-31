//! Contract suites: tests generic over the core SPI traits.
//!
//! A backend's integration test instantiates each suite for its own types (see
//! `crates/lunecrypto-backend-rustcrypto/tests/contract.rs`), so every backend is held to
//! the same behaviour: round trips, every tampered byte refused, wrong lengths refused,
//! empty and small inputs, and no panic. A suite returns `Err` naming the first failed
//! check.
//!
//! Pattern for M2: a new SPI trait gets one suite function here, written against the
//! trait only, and one line in the backend's `tests/contract.rs`.

mod aead;
mod ecdsa_p256;
mod hash;
mod hkdf;
mod hpke_psk;
mod kem;
mod kex;
mod mac;
mod password;
mod sealed;
mod sign;

pub use aead::{aead, aead_spi};
pub use ecdsa_p256::ecdsa_p256;
pub use hash::hash;
pub use hkdf::hkdf;
pub use hpke_psk::hpke_psk;
pub use kem::kem;
pub use kex::kex;
pub use mac::mac;
pub use password::password;
pub use sealed::sealed;
pub use sign::{SignRandomness, sign};

/// Returns `Err(message)` from the enclosing function unless the condition holds.
macro_rules! ensure {
    ($cond:expr, $($fmt:tt)+) => {
        if !$cond {
            return Err(format!($($fmt)+));
        }
    };
}

/// Returns `Err` unless the two values are equal.
macro_rules! ensure_eq {
    ($left:expr, $right:expr, $($fmt:tt)+) => {{
        let (left, right) = (&$left, &$right);
        if left != right {
            return Err(format!("{}: {:?} != {:?}", format!($($fmt)+), left, right));
        }
    }};
}

pub(crate) use {ensure, ensure_eq};

/// Deterministic filler bytes of length `len`, different for each `salt`.
pub(crate) fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            u8::try_from(i % 251)
                .unwrap_or(0)
                .wrapping_mul(31)
                .wrapping_add(salt)
        })
        .collect()
}

/// Flips `mask` in the byte at `index` of a copy of `bytes`.
pub(crate) fn flipped(bytes: &[u8], index: usize, mask: u8) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    if let Some(byte) = copy.get_mut(index) {
        *byte ^= mask;
    }
    copy
}
