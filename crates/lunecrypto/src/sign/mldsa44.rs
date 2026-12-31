//! ML-DSA-44 (FIPS 204): the smallest post-quantum signature of the three.
//!
//! ML-DSA-44 is the NIST-standardized lattice signature at security category 2: the smallest and
//! weakest of the three ML-DSA parameter sets. The seed is 32 bytes, the verifying key 1312
//! bytes and the signature 2420 bytes. It has the same functions as
//! [`mldsa65`](crate::sign::mldsa65). Its COSE algorithm number is -48 (RFC 9964).
//!
//! The `ml-dsa` crate it runs on has never been independently audited (see
//! `docs/guide/security.md`). Signing is hedged (FIPS 204's randomized variant): it draws fresh
//! randomness for every signature, so there is a `sign_with_rng` twin.
//!
//! # When to use
//!
//! For protocols that name ML-DSA-44, such as a passkey credential with COSE algorithm -48.
//!
//! # When not to use
//!
//! Not as a default, and not when you choose the algorithm yourself: the default is
//! [`mldsa65`](crate::sign::mldsa65), which is stronger. Not where size matters (use
//! [`ed25519`](crate::sign::ed25519)), and not where an audited classical implementation is
//! required. NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after
//! 2027; ML-DSA is the replacement. There is no hybrid signature in this version.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::sign::mldsa44;
//! # use lunecrypto_core::sign::{MlDsa44SigningKey, MlDsa44VerifyingKey, SignatureKey};
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = mldsa44::generate_key()?;
//! let verifying_key = mldsa44::verifying_key(&key);
//! let signature = mldsa44::sign(&key, b"release v1")?;
//! assert_eq!(mldsa44::verify(&verifying_key, b"release v1", &signature), Ok(()));
//! # assert_eq!(signature.len(), MlDsa44SigningKey::SIGNATURE_LEN);
//! # assert_eq!(verifying_key.as_bytes().len(), MlDsa44SigningKey::VERIFYING_KEY_LEN);
//! # let _: &MlDsa44VerifyingKey = &verifying_key;
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use lunecrypto_backend_rustcrypto::MlDsa44 as Backend;
use lunecrypto_core::sign::SignatureScheme as _;

use crate::Error;
use crate::rng::{OsRng, Rng};

/// An ML-DSA-44 signing key: its 32-byte seed `ξ` (FIPS 204), zeroized on drop, with a
/// redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. [`SigningKey::expose_secret`] exports the raw seed: do not log it or store
/// it unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::mldsa44;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mldsa44::SigningKey::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type SigningKey = lunecrypto_core::sign::MlDsa44SigningKey;

/// An ML-DSA-44 verifying key: its 1312-byte encoding (FIPS 204). Public data. Only its
/// length is checked when it is built; [`verify`] checks the rest.
///
/// # Security
///
/// Public data, safe to share and log. A signature proves who signed only if the verifying
/// key is known to belong to that signer.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::mldsa44;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mldsa44::generate_key()?;
/// let verifying_key = mldsa44::verifying_key(&key);
/// let copy = mldsa44::VerifyingKey::try_from_slice(verifying_key.as_bytes())?;
/// assert_eq!(copy, verifying_key);
/// # Ok(())
/// # }
/// ```
pub type VerifyingKey = lunecrypto_core::sign::MlDsa44VerifyingKey;

/// Generates a fresh random signing key from the operating system's randomness.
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
/// use lunecrypto::sign::mldsa44;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mldsa44::generate_key()?;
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
/// use lunecrypto::sign::mldsa44;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mldsa44::generate_key_with_rng(&mut OsRng)?;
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
/// use lunecrypto::sign::mldsa44;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mldsa44::generate_key()?;
/// assert_eq!(mldsa44::verifying_key(&key), mldsa44::verifying_key(&key));
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn verifying_key(key: &SigningKey) -> VerifyingKey {
    Backend::verifying_key(key)
}

/// Signs `msg` with `key` (FIPS 204, empty context) and returns the signature (2420
/// bytes). Signing is hedged: it mixes fresh randomness from the operating system into every
/// signature, so two signatures of the same message differ and both verify.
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
/// use lunecrypto::sign::mldsa44;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mldsa44::generate_key()?;
/// let verifying_key = mldsa44::verifying_key(&key);
/// let first = mldsa44::sign(&key, b"hello")?;
/// let second = mldsa44::sign(&key, b"hello")?;
/// assert_ne!(first, second);
/// assert_eq!(mldsa44::verify(&verifying_key, b"hello", &first), Ok(()));
/// assert_eq!(mldsa44::verify(&verifying_key, b"hello", &second), Ok(()));
/// # Ok(())
/// # }
/// ```
pub fn sign(key: &SigningKey, msg: &[u8]) -> Result<Vec<u8>, Error> {
    sign_with_rng(&mut OsRng, key, msg)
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
/// Takes key material. A predictable `rng` removes the hedge (signing falls back to what the
/// key and message alone determine): use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto::sign::mldsa44;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mldsa44::generate_key()?;
/// let signature = mldsa44::sign_with_rng(&mut OsRng, &key, b"hello")?;
/// assert_eq!(mldsa44::verify(&mldsa44::verifying_key(&key), b"hello", &signature), Ok(()));
/// # Ok(())
/// # }
/// ```
pub fn sign_with_rng(rng: &mut dyn Rng, key: &SigningKey, msg: &[u8]) -> Result<Vec<u8>, Error> {
    Backend::sign(key, msg, b"", rng)
}

/// Verifies that `sig` is a signature of `msg` under `key` (FIPS 204, empty context).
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
/// use lunecrypto::sign::mldsa44;
///
/// # fn main() -> Result<(), Error> {
/// let key = mldsa44::generate_key()?;
/// let verifying_key = mldsa44::verifying_key(&key);
/// let signature = mldsa44::sign(&key, b"hello")?;
/// assert_eq!(mldsa44::verify(&verifying_key, b"hullo", &signature), Err(Error::Rejected));
/// assert_eq!(mldsa44::verify(&verifying_key, b"hello", &signature[1..]), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn verify(key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    Backend::verify(key, msg, b"", sig)
}
