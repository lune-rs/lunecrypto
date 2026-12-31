//! Ed25519 over the `ed25519-dalek` crate. The only module that names it.
//!
//! The secret key is the 32-byte RFC 8032 seed (D40): the vendor `SigningKey` is rebuilt
//! from it for every call and dropped (the vendor zeroizes it on drop). Verification is
//! strict (D47): `verify_strict` also refuses a small-order `R` or `A`, and a non-canonical
//! `S`.

use alloc::vec::Vec;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use lunecrypto_core::sign::{Ed25519SigningKey, Ed25519VerifyingKey, SignatureScheme};
use lunecrypto_core::{Error, Rng};

/// Ed25519 (RFC 8032, pure, empty context): 32-byte seed, 32-byte verifying key, 64-byte
/// signature.
///
/// Implements the core [`SignatureScheme`] SPI. Signing is deterministic and draws nothing
/// from the `Rng`; a non-empty context is [`Error::InvalidParameter`] when signing
/// (Ed25519ctx is a different algorithm) and never verifies. Verification is strict (D47).
///
/// NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027;
/// ML-DSA is the replacement.
///
/// # Security
///
/// Takes key material. Vendor errors are mapped to core errors without detail.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::Ed25519;
/// use lunecrypto_core::Error;
/// use lunecrypto_core::sign::{Ed25519SigningKey, SignatureScheme};
///
/// # fn main() -> Result<(), Error> {
/// let key = Ed25519SigningKey::generate(&mut OsRng)?;
/// let verifying_key = Ed25519::verifying_key(&key);
/// let signature = Ed25519::sign(&key, b"hello", b"", &mut OsRng)?;
/// assert_eq!(signature.len(), 64);
/// assert_eq!(Ed25519::verify(&verifying_key, b"hello", b"", &signature), Ok(()));
/// assert_eq!(
///     Ed25519::sign(&key, b"hello", b"ctx", &mut OsRng),
///     Err(Error::InvalidParameter)
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Ed25519;

impl SignatureScheme for Ed25519 {
    type SigningKey = Ed25519SigningKey; // gitleaks:allow (a type name, not a key)
    type VerifyingKey = Ed25519VerifyingKey; // gitleaks:allow (a type name, not a key)

    fn verifying_key(key: &Self::SigningKey) -> Self::VerifyingKey {
        let vendor = SigningKey::from_bytes(key.expose_secret());
        Ed25519VerifyingKey::from_bytes(vendor.verifying_key().to_bytes())
    }

    fn sign(
        key: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        _rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        if !ctx.is_empty() {
            return Err(Error::InvalidParameter);
        }
        let vendor = SigningKey::from_bytes(key.expose_secret());
        // `try_sign` has no failure path for a key this library holds; if the vendor ever
        // adds one it is `Rejected`, never a fabricated signature.
        vendor
            .try_sign(msg)
            .map(|signature| signature.to_bytes().to_vec())
            .map_err(|_| Error::Rejected)
    }

    fn verify(key: &Self::VerifyingKey, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        if !ctx.is_empty() {
            return Err(Error::Rejected);
        }
        let bytes = <&[u8; 64]>::try_from(sig).map_err(|_| Error::Rejected)?;
        let vendor = VerifyingKey::from_bytes(key.as_bytes()).map_err(|_| Error::Rejected)?;
        vendor
            .verify_strict(msg, &Signature::from_bytes(bytes))
            .map_err(|_| Error::Rejected)
    }
}

#[cfg(test)]
mod tests {
    use super::Ed25519;
    use lunecrypto_core::sign::{Ed25519SigningKey, SignatureScheme as _};
    use lunecrypto_core::{Error, Rng};

    struct Never;

    impl Rng for Never {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(Error::Rng)
        }
    }

    // Verification known answers come from the vendored Wycheproof vectors
    // (`tests/wycheproof_ed25519.rs`); these are property tests that need no labelled output.
    // Signing and seed -> public key known answers come from libsodium through the testkit
    // reference (`lunecrypto-testkit/tests/ed25519_reference.rs`); a hand-typed RFC vector
    // is refused (D20, D49).
    #[test]
    fn signing_is_deterministic_and_never_draws() {
        let key = Ed25519SigningKey::from_bytes([5u8; 32]);
        let first = Ed25519::sign(&key, b"m", b"", &mut Never);
        assert_eq!(first, Ed25519::sign(&key, b"m", b"", &mut Never));
        assert_ne!(first, Ed25519::sign(&key, b"n", b"", &mut Never));
    }

    #[test]
    fn a_context_is_refused_when_signing_and_never_verifies() {
        let key = Ed25519SigningKey::from_bytes([5u8; 32]);
        assert_eq!(
            Ed25519::sign(&key, b"m", b"c", &mut Never),
            Err(Error::InvalidParameter)
        );
        let vk = Ed25519::verifying_key(&key);
        let signature = Ed25519::sign(&key, b"m", b"", &mut Never).unwrap_or_default();
        assert_eq!(Ed25519::verify(&vk, b"m", b"", &signature), Ok(()));
        assert_eq!(
            Ed25519::verify(&vk, b"m", b"c", &signature),
            Err(Error::Rejected)
        );
    }
}
