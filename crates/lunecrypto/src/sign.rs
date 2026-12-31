//! Digital signatures: prove that data came from the holder of a signing key, to anyone who
//! has the matching verifying key.
//!
//! The functions of this module are **ML-DSA-65** (FIPS 204), a post-quantum signature
//! (the default). Know these five things before you rely on it:
//!
//! 1. The default is post-quantum: it is designed to resist a quantum computer, where
//!    Ed25519 is not.
//! 2. Its implementation, the `ml-dsa` crate, has never been independently audited (see
//!    `docs/guide/security.md`).
//! 3. A signature is 3309 bytes and a verifying key 1952 bytes, against 64 and 32 for
//!    Ed25519.
//! 4. Pick [`ed25519`] instead when size matters (tokens, QR codes, constrained links),
//!    when a verifier you do not control accepts only Ed25519 (interop, existing protocols,
//!    classical-only verifiers), or when an audited classical implementation is required.
//!    NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027;
//!    ML-DSA is the replacement.
//! 5. There is no hybrid signature in this version.
//!
//! [`mldsa65`] is the explicit form of the default, [`mldsa87`] the security category 5
//! variant, [`mldsa44`] the smallest and weakest variant (category 2, for protocols that name
//! it), [`ed25519`] the classical signature, and [`ecdsa_p256`] is ES256, for compatibility
//! with protocols that require it only. ML-DSA signatures made here are the standard FIPS 204
//! encoding with the empty context.
//!
//! # When to use
//!
//! When a party that does not share a secret with you must be able to check who made a
//! message: signed tokens, release artifacts, protocol handshakes.
//!
//! # When not to use
//!
//! Not when both sides share a key (use [`mac`](crate::mac): it is smaller and faster), not
//! to hide data (use [`aead`](crate::aead)), and not in the cases of point 4 above.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::sign;
//! # use lunecrypto_core::sign::{MlDsa65SigningKey, SignatureKey};
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = sign::generate_key()?;
//! let signature = sign::sign(&key, b"release v1")?;
//! assert_eq!(sign::verify(&sign::verifying_key(&key), b"release v1", &signature), Ok(()));
//! // Sizes come from the algorithm's facts: 3309-byte signatures, 1952-byte verifying keys.
//! assert_eq!(signature.len(), 3309);
//! assert_eq!(sign::verifying_key(&key).as_bytes().len(), 1952);
//! # assert_eq!(signature.len(), MlDsa65SigningKey::SIGNATURE_LEN);
//! # assert_eq!(sign::verifying_key(&key).as_bytes().len(), MlDsa65SigningKey::VERIFYING_KEY_LEN);
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use crate::Error;
use crate::rng::Rng;

pub mod ecdsa_p256;
pub mod ed25519;
pub mod mldsa44;
pub mod mldsa65;
pub mod mldsa87;

/// The default signing key: an ML-DSA-65 key (its 32-byte seed), zeroized on drop, with a
/// redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. `SigningKey::expose_secret` exports the raw seed: do not log it or store it
/// unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sign::SigningKey::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # let _: &sign::mldsa65::SigningKey = &key;
/// # Ok(())
/// # }
/// ```
pub type SigningKey = mldsa65::SigningKey;

/// The default verifying key: an ML-DSA-65 key (1952 bytes). Public data. Only its length is
/// checked when it is built; [`verify`] checks the rest.
///
/// # Security
///
/// Public data, safe to share and log. A signature proves who signed only if the verifying
/// key is known to belong to that signer.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sign::generate_key()?;
/// let verifying_key = sign::verifying_key(&key);
/// assert_eq!(sign::VerifyingKey::try_from_slice(verifying_key.as_bytes())?, verifying_key);
/// # Ok(())
/// # }
/// ```
pub type VerifyingKey = mldsa65::VerifyingKey;

/// Generates a fresh random ML-DSA-65 signing key from the operating system's randomness.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed; no key is returned
/// then.
///
/// # Security
///
/// Returns key material. Store it somewhere protected; never log it.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sign::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key() -> Result<SigningKey, Error> {
    mldsa65::generate_key()
}

/// [`generate_key`] with an injected randomness source (for tests).
///
/// # Errors
///
/// [`Error::Rng`] if `rng` failed, whatever error it returned.
///
/// # Security
///
/// Returns key material. The key is only as good as `rng`: use
/// [`OsRng`](crate::rng::OsRng) outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto::sign;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sign::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<SigningKey, Error> {
    mldsa65::generate_key_with_rng(rng)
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
/// use lunecrypto::sign;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sign::generate_key()?;
/// assert_eq!(sign::verifying_key(&key), sign::verifying_key(&key));
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn verifying_key(key: &SigningKey) -> VerifyingKey {
    mldsa65::verifying_key(key)
}

/// Signs `msg` with `key` using ML-DSA-65 (FIPS 204, empty context) and returns the
/// signature (3309 bytes). Signing is hedged: fresh randomness from the operating system is
/// mixed into every signature, so two signatures of the same message differ and both verify.
///
/// # Errors
///
/// - [`Error::Rng`] if the operating system's randomness source failed; nothing is signed
///   then.
/// - [`Error::Rejected`] if the backend fails on a key this library holds; this is
///   unreachable in practice and never produces a placeholder signature.
///
/// # Security
///
/// Takes key material. The signature is not secret.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sign::generate_key()?;
/// let signature = sign::sign(&key, b"hello")?;
/// assert_eq!(sign::verify(&sign::verifying_key(&key), b"hello", &signature), Ok(()));
/// # Ok(())
/// # }
/// ```
pub fn sign(key: &SigningKey, msg: &[u8]) -> Result<Vec<u8>, Error> {
    mldsa65::sign(key, msg)
}

/// [`sign`] with an injected randomness source (for tests): 32 bytes are drawn from `rng`.
/// The same `rng` stream gives the same signature.
///
/// # Errors
///
/// - [`Error::Rng`] if `rng` failed, whatever error it returned; nothing is signed then.
/// - [`Error::Rejected`] as for [`sign`].
///
/// # Security
///
/// Takes key material. A predictable `rng` removes the hedge: use
/// [`OsRng`](crate::rng::OsRng) outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto::sign;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sign::generate_key()?;
/// let signature = sign::sign_with_rng(&mut OsRng, &key, b"hello")?;
/// assert_eq!(sign::verify(&sign::verifying_key(&key), b"hello", &signature), Ok(()));
/// # Ok(())
/// # }
/// ```
pub fn sign_with_rng(rng: &mut dyn Rng, key: &SigningKey, msg: &[u8]) -> Result<Vec<u8>, Error> {
    mldsa65::sign_with_rng(rng, key, msg)
}

/// Verifies that `sig` is an ML-DSA-65 signature of `msg` under `key` (FIPS 204, empty
/// context).
///
/// # Errors
///
/// [`Error::Rejected`] for every failure and nothing more: a signature of the wrong length
/// or that does not decode, a changed message or signature, or a signature by another key.
/// The error never says which check failed.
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
/// use lunecrypto::sign;
///
/// # fn main() -> Result<(), Error> {
/// let key = sign::generate_key()?;
/// let signature = sign::sign(&key, b"hello")?;
/// let verifying_key = sign::verifying_key(&key);
/// assert_eq!(sign::verify(&verifying_key, b"hullo", &signature), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn verify(key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    mldsa65::verify(key, msg, sig)
}
