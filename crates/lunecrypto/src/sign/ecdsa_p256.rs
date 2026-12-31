//! ES256 (ECDSA over P-256 with SHA-256, COSE algorithm -7), for compatibility only. NIST
//! deprecated P-256 on 2026-12-30 and disallows new signatures with it after 2027: use ES256
//! only for a protocol that requires it, such as a `WebAuthn` passkey, and ML-DSA
//! ([`sign`](crate::sign)) for anything new. **Not for new designs.**
//!
//! # Security
//!
//! Read this before you use it:
//!
//! 1. Use it only when the other side requires ES256. For your own protocol use
//!    [`sign`](crate::sign) (ML-DSA-65).
//! 2. The `p256` and `ecdsa` crates underneath have never been independently audited (see
//!    `docs/guide/security.md`).
//! 3. It is not post-quantum.
//! 4. Constant-time behaviour is a goal of the vendor, not something proven.
//! 5. The vendor leaves nonce material (the RFC 6979 generator state and the nonce bytes) in
//!    memory after signing. Someone who reads it can compute the private key.
//! 6. A signature is not a unique identifier: the same message has many valid signatures, and
//!    both halves of `s` are accepted. Never use a signature as a key, a nonce or a
//!    replay marker.
//! 7. The private key is kept in one heap block that is wiped on drop. Copies on the stack,
//!    including the vendor's, are not wiped.
//!
//! The private key is 32 bytes (the scalar, big-endian), the public key 65 bytes
//! (`04 || x || y`, with [`VerifyingKey::x`] and [`VerifyingKey::y`] for COSE), the signature
//! a DER `Ecdsa-Sig-Value` of at most [`MAX_SIGNATURE_LEN`] bytes, as `WebAuthn` requires.
//! Signing is hedged: fresh randomness is mixed into the RFC 6979 nonce. Compressed points,
//! raw 64-byte signatures, PKCS#8 and ECDH are not offered.
//!
//! The application owns everything around the signature: which algorithm identifier goes with
//! which key, and the protocol's own checks (for passkeys: origin, challenge, user presence
//! and the signature counter).
//!
//! # When to use
//!
//! When a protocol you do not control requires ES256.
//!
//! # When not to use
//!
//! For any new design, or when the signature must resist a quantum computer.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::Error;
//! use lunecrypto::sign::ecdsa_p256;
//!
//! # fn main() -> Result<(), Error> {
//! let key = ecdsa_p256::generate_key()?;
//! let verifying_key = ecdsa_p256::verifying_key(&key)?;
//! let signature = ecdsa_p256::sign(&key, b"challenge")?;
//! assert!(signature.len() <= ecdsa_p256::MAX_SIGNATURE_LEN);
//! assert_eq!(ecdsa_p256::verify(&verifying_key, b"challenge", &signature), Ok(()));
//! // Any change to the message or the signature is refused, with no further detail.
//! assert_eq!(
//!     ecdsa_p256::verify(&verifying_key, b"other", &signature),
//!     Err(Error::Rejected)
//! );
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use lunecrypto_backend_rustcrypto::EcdsaP256 as Backend;
use lunecrypto_core::ecdsa_p256::{
    EcdsaP256Scheme as _, EcdsaP256SigningKey, EcdsaP256VerifyingKey,
};

use crate::Error;
use crate::rng::{OsRng, Rng};

/// The longest signature [`sign`] returns, in bytes.
///
/// # Examples
///
/// ```
/// assert_eq!(lunecrypto::sign::ecdsa_p256::MAX_SIGNATURE_LEN, 72);
/// ```
pub const MAX_SIGNATURE_LEN: usize = lunecrypto_core::ecdsa_p256::MAX_SIGNATURE_LEN;

/// An ES256 private key: the 32-byte scalar, checked when it is loaded, zeroized on drop, with
/// a redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. [`SigningKey::expose_secret`](EcdsaP256SigningKey::expose_secret) exports the
/// raw scalar: do not log it or store it unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ecdsa_p256;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ecdsa_p256::SigningKey::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type SigningKey = EcdsaP256SigningKey<Backend>;

/// An ES256 public key: the uncompressed point, checked when it is built. Public data.
///
/// # Security
///
/// Public data, safe to share and log. A signature proves who signed only if the verifying
/// key is known to belong to that signer.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ecdsa_p256;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ecdsa_p256::generate_key()?;
/// let verifying_key = ecdsa_p256::verifying_key(&key)?;
/// let copy = ecdsa_p256::VerifyingKey::try_from_slice(verifying_key.as_bytes())?;
/// assert_eq!(copy, verifying_key);
/// # Ok(())
/// # }
/// ```
pub type VerifyingKey = EcdsaP256VerifyingKey<Backend>;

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
/// use lunecrypto::sign::ecdsa_p256;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ecdsa_p256::generate_key()?;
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
/// [`Error::Rng`] if `rng` failed, whatever error it returned, or gave only values that are
/// not valid keys nine times in a row.
///
/// # Security
///
/// Returns key material. The key is only as good as `rng`: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto::sign::ecdsa_p256;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ecdsa_p256::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<SigningKey, Error> {
    SigningKey::generate(rng)
}

/// The verifying key that matches `key`.
///
/// # Errors
///
/// [`Error::Rejected`] if the backend refuses a key it has checked when it was loaded. This
/// is unreachable for a key this library holds.
///
/// # Security
///
/// Takes key material and returns public data.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ecdsa_p256;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ecdsa_p256::generate_key()?;
/// assert_eq!(ecdsa_p256::verifying_key(&key)?.as_bytes().len(), 65);
/// # Ok(())
/// # }
/// ```
pub fn verifying_key(key: &SigningKey) -> Result<VerifyingKey, Error> {
    Backend::verifying_key(key)
}

/// Signs the SHA-256 hash of `msg` with `key` and returns a DER signature of at most
/// [`MAX_SIGNATURE_LEN`] bytes with a low `s`. Signing is hedged: fresh randomness from the
/// operating system is mixed into every signature, so two signatures of the same message
/// differ and both verify.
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
/// Takes key material. The signature is not secret, and it is not unique.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ecdsa_p256;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ecdsa_p256::generate_key()?;
/// let signature = ecdsa_p256::sign(&key, b"hello")?;
/// assert_ne!(signature, ecdsa_p256::sign(&key, b"hello")?);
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
/// Takes key material. A predictable `rng` removes the hedge: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto::sign::ecdsa_p256;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ecdsa_p256::generate_key()?;
/// let signature = ecdsa_p256::sign_with_rng(&mut OsRng, &key, b"hello")?;
/// let verifying_key = ecdsa_p256::verifying_key(&key)?;
/// assert_eq!(ecdsa_p256::verify(&verifying_key, b"hello", &signature), Ok(()));
/// # Ok(())
/// # }
/// ```
pub fn sign_with_rng(rng: &mut dyn Rng, key: &SigningKey, msg: &[u8]) -> Result<Vec<u8>, Error> {
    Backend::sign(key, msg, rng)
}

/// Verifies that `sig` is a DER ES256 signature of `msg` under `key`. A high and a low `s`
/// are both accepted, because authenticators may emit either.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure and nothing more: a signature that is not strict DER
/// (a raw 64-byte signature included), a value out of range, a changed message or signature,
/// or a signature by another key. The error never says which check failed.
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
/// use lunecrypto::sign::ecdsa_p256;
///
/// # fn main() -> Result<(), Error> {
/// let key = ecdsa_p256::generate_key()?;
/// let other = ecdsa_p256::verifying_key(&ecdsa_p256::generate_key()?)?;
/// let signature = ecdsa_p256::sign(&key, b"hello")?;
/// assert_eq!(ecdsa_p256::verify(&other, b"hello", &signature), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn verify(key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    Backend::verify(key, msg, sig)
}
