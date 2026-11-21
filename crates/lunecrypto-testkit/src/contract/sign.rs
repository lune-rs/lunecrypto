//! The signature contract suite.

use lunecrypto_core::sign::{SignatureKey, SignatureScheme};
use lunecrypto_core::{Error, PublicKeyBytes, Rng};

use super::{ensure, ensure_eq, flipped, pattern};
use crate::rng::{FailingRng, FixedRng};

/// Whether a signature scheme draws randomness when it signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignRandomness {
    /// Signs deterministically and must never touch the `Rng` (Ed25519).
    None,
    /// Signs hedged and draws from the `Rng` (ML-DSA, D45).
    Hedged,
}

/// An `Rng` that fails every request and counts how many it saw, including empty ones.
struct NeverDraw {
    calls: usize,
}

impl Rng for NeverDraw {
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
        self.calls = self.calls.saturating_add(1);
        Err(Error::Rng)
    }
}

/// Runs the signature contract for `S`. `make_key(b)` builds a signing key from the seed
/// byte `b`; different bytes must give different keys. `randomness` says whether the
/// scheme draws when it signs.
///
/// Covers: sign then verify for an empty and a 1 MiB message, with the signature and
/// verifying-key lengths from the key facts; a flipped bit in the signature (first,
/// middle, last byte) or in the message is `Rejected`; a signature of every length
/// `0..=SIGNATURE_LEN + 1` but the right one is `Rejected`; another key's verifying key
/// is `Rejected`; verifying-key bytes of a wrong length are `Rejected` at
/// `try_from_slice` and the right ones round-trip; a failing `Rng` is `Error::Rng` for a
/// hedged scheme, and a deterministic scheme signs with an `Rng` it never calls.
///
/// # Errors
///
/// A message naming the first failed check.
pub fn sign<S: SignatureScheme>(
    make_key: fn(u8) -> S::SigningKey,
    randomness: SignRandomness,
) -> Result<(), String> {
    let key = make_key(1);
    let other = make_key(2);
    let sig_len = <S::SigningKey as SignatureKey>::SIGNATURE_LEN;
    let vk_len = <S::SigningKey as SignatureKey>::VERIFYING_KEY_LEN;
    let vk = S::verifying_key(&key);
    let other_vk = S::verifying_key(&other);
    ensure_eq!(vk.as_bytes().len(), vk_len, "verifying key length");
    ensure!(vk != other_vk, "two seeds gave the same verifying key");

    let mut rng = FixedRng::new([3u8; 32]);
    let big = pattern(1 << 20, 9);
    for msg in [&[][..], big.as_slice()] {
        let sig = S::sign(&key, msg, b"", &mut rng)
            .map_err(|e| format!("sign {} bytes: {e}", msg.len()))?;
        ensure_eq!(sig.len(), sig_len, "signature length, {} bytes", msg.len());
        ensure_eq!(
            S::verify(&vk, msg, b"", &sig),
            Ok(()),
            "verify {} bytes",
            msg.len()
        );
        ensure_eq!(
            S::verify(&other_vk, msg, b"", &sig),
            Err(Error::Rejected),
            "other key, {} bytes",
            msg.len()
        );
        if !msg.is_empty() {
            ensure_eq!(
                S::verify(&vk, &flipped(msg, 0, 1), b"", &sig),
                Err(Error::Rejected),
                "flipped message bit"
            );
        }
    }

    let msg = pattern(100, 4);
    let sig = S::sign(&key, &msg, b"", &mut rng).map_err(|e| e.to_string())?;
    ensure_eq!(
        S::verify(&vk, b"other message", b"", &sig),
        Err(Error::Rejected),
        "other message"
    );
    for index in [0, sig_len / 2, sig_len.saturating_sub(1)] {
        for mask in [0x01u8, 0x80] {
            ensure_eq!(
                S::verify(&vk, &msg, b"", &flipped(&sig, index, mask)),
                Err(Error::Rejected),
                "signature byte {index} flipped by {mask:#04x}"
            );
        }
    }
    for len in (0..=sig_len + 1).filter(|len| *len != sig_len) {
        // A prefix of the right signature (truncated or, past it, padded with zeros).
        let mut candidate = sig.clone();
        candidate.resize(len, 0);
        ensure_eq!(
            S::verify(&vk, &msg, b"", &candidate),
            Err(Error::Rejected),
            "signature of {len} bytes"
        );
    }

    for len in (0..=vk_len + 1).filter(|len| *len != vk_len) {
        let mut bytes = vk.as_bytes().to_vec();
        bytes.resize(len, 0);
        ensure_eq!(
            S::VerifyingKey::try_from_slice(&bytes).map(|_| ()),
            Err(Error::Rejected),
            "verifying key of {len} bytes"
        );
    }
    let parsed = S::VerifyingKey::try_from_slice(vk.as_bytes()).map_err(|e| e.to_string())?;
    ensure!(parsed == vk, "verifying key does not round-trip");

    match randomness {
        SignRandomness::Hedged => {
            ensure_eq!(
                S::sign(&key, &msg, b"", &mut FailingRng),
                Err(Error::Rng),
                "failing Rng"
            );
        }
        SignRandomness::None => {
            let mut never = NeverDraw { calls: 0 };
            let sig = S::sign(&key, &msg, b"", &mut never)
                .map_err(|e| format!("sign with an Rng that is never called: {e}"))?;
            ensure_eq!(never.calls, 0, "Rng calls of a deterministic scheme");
            ensure_eq!(
                S::verify(&vk, &msg, b"", &sig),
                Ok(()),
                "verify a signature made without the Rng"
            );
        }
    }
    Ok(())
}
