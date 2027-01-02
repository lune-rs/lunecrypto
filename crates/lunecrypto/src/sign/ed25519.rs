//! Ed25519 (RFC 8032): a classical signature with 32-byte keys and 64-byte signatures.
//!
//! Signing is deterministic and draws no randomness, so there is no `sign_with_rng`.
//! Verification is strict: it also refuses a small-order public key or `R`, and a
//! signature whose `S` is not in canonical form. Signatures are the standard 64-byte
//! encoding (`R ‖ S`) and keys the standard 32-byte encodings, so they interoperate with
//! any Ed25519 implementation that signs with the empty context.
//!
//! NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027.
//! ML-DSA ([`sign`](crate::sign)) is the replacement: use it for anything new. Session and group
//! identities are Ed25519 too and cannot use it yet: see `docs/guide/security.md`, "Moving
//! sessions and groups off Ed25519".
//!
//! # When to use
//!
//! When size matters (tokens, QR codes, constrained links) or when a verifier you do not
//! control accepts only Ed25519 (interop, existing protocols).
//!
//! # When not to use
//!
//! Not where the signature must resist a quantum computer: Ed25519 is not post-quantum.
//! Not to authenticate between two parties who share a key (use [`mac`](crate::mac)).
//! Not to meet a requirement for an audited implementation: the `ed25519-dalek` crate
//! underneath is not shown to be audited at the version in use (see `docs/guide/security.md`).
//!
//! # Examples
//!
//! ```
//! use lunecrypto::Error;
//! use lunecrypto::sign::ed25519;
//!
//! # fn main() -> Result<(), Error> {
//! let key = ed25519::generate_key()?;
//! let verifying_key = ed25519::verifying_key(&key);
//! let signature = ed25519::sign(&key, b"hello")?;
//! assert_eq!(signature.len(), 64);
//! assert_eq!(ed25519::verify(&verifying_key, b"hello", &signature), Ok(()));
//! // Any change to the message or the signature is refused, with no further detail.
//! assert_eq!(ed25519::verify(&verifying_key, b"hullo", &signature), Err(Error::Rejected));
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use lunecrypto_backend_rustcrypto::Ed25519 as Backend;
use lunecrypto_core::sign::SignatureScheme as _;

use crate::Error;
use crate::rng::{OsRng, Rng};

/// An Ed25519 signing key: its 32-byte seed (RFC 8032), zeroized on drop, with a redacted
/// `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. [`SigningKey::expose_secret`] exports the raw seed: do not log it or
/// store it unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ed25519;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ed25519::SigningKey::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type SigningKey = lunecrypto_core::sign::Ed25519SigningKey;

/// An Ed25519 verifying key: its 32-byte encoding. Public data. Only its length is checked
/// when it is built; [`verify`] refuses a key that is not a valid curve point.
///
/// # Security
///
/// Public data, safe to share and log. A key from an untrusted source proves only who
/// holds the matching signing key if you know whose key it is.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ed25519;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ed25519::generate_key()?;
/// let verifying_key = ed25519::verifying_key(&key);
/// let copy = ed25519::VerifyingKey::try_from_slice(verifying_key.as_bytes())?;
/// assert_eq!(copy, verifying_key);
/// # Ok(())
/// # }
/// ```
pub type VerifyingKey = lunecrypto_core::sign::Ed25519VerifyingKey;

/// Generates a fresh random signing key from the operating system's randomness.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed; no key is
/// returned then.
///
/// # Security
///
/// Returns key material. Store it somewhere protected; never log it.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ed25519;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ed25519::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key() -> Result<SigningKey, Error> {
    generate_key_with_rng(&mut OsRng)
}

/// [`generate_key`] with an injected randomness source (for tests).
///
/// # Errors
///
/// [`Error::Rng`] if `rng` failed, whatever error it returned.
///
/// # Security
///
/// Returns key material. The key is only as good as `rng`: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto::sign::ed25519;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ed25519::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<SigningKey, Error> {
    SigningKey::generate(rng)
}

/// The verifying key that matches `key`.
///
/// # Security
///
/// Takes key material and returns public data.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ed25519;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ed25519::generate_key()?;
/// assert_eq!(ed25519::verifying_key(&key), ed25519::verifying_key(&key));
/// assert_eq!(ed25519::verifying_key(&key).as_bytes().len(), 32);
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn verifying_key(key: &SigningKey) -> VerifyingKey {
    Backend::verifying_key(key)
}

/// Signs `msg` with `key` and returns the 64-byte signature (`R ‖ S`, RFC 8032, empty
/// context). Signing is deterministic: the same key and message give the same signature.
///
/// # Errors
///
/// [`Error::Rejected`] if the backend fails on a key this library holds; this is
/// unreachable in practice and never produces a placeholder signature.
///
/// # Security
///
/// Takes key material. The signature is not secret.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ed25519;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ed25519::generate_key()?;
/// let signature = ed25519::sign(&key, b"hello")?;
/// assert_eq!(signature, ed25519::sign(&key, b"hello")?);
/// # Ok(())
/// # }
/// ```
pub fn sign(key: &SigningKey, msg: &[u8]) -> Result<Vec<u8>, Error> {
    // Ed25519 draws nothing; the SPI takes an `Rng` that this scheme never calls.
    Backend::sign(key, msg, b"", &mut OsRng)
}

/// Verifies that `sig` is a signature of `msg` under `key`, strictly: a small-order key
/// or `R`, a non-canonical `S` and a signature of the wrong length are all refused.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure and nothing more: a signature of the wrong
/// length, a verifying key that is not a valid point, a changed message or signature, or
/// a signature by another key. The error never says which check failed.
///
/// # Security
///
/// Takes a verifying key and untrusted input. A signature proves who signed only if the
/// verifying key is known to belong to that signer.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::sign::ed25519;
///
/// # fn main() -> Result<(), Error> {
/// let key = ed25519::generate_key()?;
/// let signature = ed25519::sign(&key, b"hello")?;
/// let other = ed25519::generate_key()?;
/// assert_eq!(ed25519::verify(&ed25519::verifying_key(&key), b"hello", &signature), Ok(()));
/// assert_eq!(
///     ed25519::verify(&ed25519::verifying_key(&other), b"hello", &signature),
///     Err(Error::Rejected)
/// );
/// # Ok(())
/// # }
/// ```
pub fn verify(key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    Backend::verify(key, msg, b"", sig)
}
