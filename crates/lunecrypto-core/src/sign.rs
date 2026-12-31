//! Signature keys and the signature backend trait (SPI).
//!
//! A signing key is its standard seed (D40): Ed25519 32 bytes (RFC 8032), ML-DSA 32 bytes
//! `ξ` (FIPS 204). A verifying key is its standard encoding, checked for length only; the
//! backend validates it when it verifies. The algorithm facts (seed, verifying key and
//! signature lengths) are associated consts of the signing key type, behind the sealed
//! [`SignatureKey`] trait (D30). Backends implement [`SignatureScheme`] on a unit struct.
//!
//! NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027;
//! ML-DSA is the replacement.
//!
//! # When to use
//!
//! To read the facts of a signature key type ([`SignatureKey`]), or to write a backend
//! adapter that implements [`SignatureScheme`].
//!
//! # When not to use
//!
//! Applications do not call [`SignatureScheme`]: use `lunecrypto::sign`. Core examples
//! read the key facts only, because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::sign::{Ed25519SigningKey, MlDsa65SigningKey, SignatureKey};
//!
//! assert_eq!(Ed25519SigningKey::SIGNATURE_LEN, 64);
//! assert_eq!(MlDsa65SigningKey::SIGNATURE_LEN, 3309);
//! ```

use alloc::vec::Vec;

use crate::secret::{fixed_key, public_key};
use crate::{Error, PublicKeyBytes, Rng, sealed};

/// The facts of one signature algorithm, carried by its signing key type. Sealed: only
/// core defines signature key types.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::sign::{MlDsa87SigningKey, SignatureKey};
///
/// assert_eq!(MlDsa87SigningKey::SEED_LEN, 32);
/// assert_eq!(MlDsa87SigningKey::VERIFYING_KEY_LEN, 2592);
/// ```
pub trait SignatureKey: sealed::Sealed {
    /// Length in bytes of the signing key (its seed).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::sign::{Ed25519SigningKey, SignatureKey};
    ///
    /// assert_eq!(Ed25519SigningKey::SEED_LEN, 32);
    /// ```
    const SEED_LEN: usize;
    /// Length in bytes of the verifying key's encoding.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::sign::{MlDsa65SigningKey, SignatureKey};
    ///
    /// assert_eq!(MlDsa65SigningKey::VERIFYING_KEY_LEN, 1952);
    /// ```
    const VERIFYING_KEY_LEN: usize;
    /// Length in bytes of a signature.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::sign::{MlDsa87SigningKey, SignatureKey};
    ///
    /// assert_eq!(MlDsa87SigningKey::SIGNATURE_LEN, 4627);
    /// ```
    const SIGNATURE_LEN: usize;

    /// The raw seed bytes, `SEED_LEN` long.
    ///
    /// # Security
    ///
    /// Exports the raw signing key. Meant for backends; do not log it or store it
    /// unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::sign::{Ed25519SigningKey, SignatureKey};
    ///
    /// let key = Ed25519SigningKey::from_bytes([1u8; 32]);
    /// assert_eq!(SignatureKey::expose_secret(&key).len(), Ed25519SigningKey::SEED_LEN);
    /// ```
    fn expose_secret(&self) -> &[u8];
}

/// One signature algorithm implemented by a backend (SPI). Associated functions only: a
/// backend holds no state.
///
/// Error mapping (D41): wrong-length or undecodable key or signature bytes and a failed
/// verification are [`Error::Rejected`]; a failed `Rng` is [`Error::Rng`]; a caller-chosen
/// parameter out of range (the context) is [`Error::InvalidParameter`].
///
/// # Examples
///
/// ```
/// // Applications sign through `lunecrypto::sign`; the SPI fixes the sizes.
/// use lunecrypto_core::sign::{Ed25519SigningKey, SignatureKey};
///
/// assert_eq!(Ed25519SigningKey::VERIFYING_KEY_LEN, 32);
/// ```
pub trait SignatureScheme {
    /// The core signing key type, which fixes the algorithm.
    type SigningKey: SignatureKey;
    /// The core verifying key type of the same algorithm.
    type VerifyingKey: PublicKeyBytes;

    /// The verifying key of `key`.
    ///
    /// Infallible: every vendor derivation from a seed is infallible (D41).
    ///
    /// # Security
    ///
    /// Takes key material; returns public data.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::sign::{MlDsa65SigningKey, MlDsa65VerifyingKey, SignatureKey};
    ///
    /// let encoding = MlDsa65VerifyingKey::from_bytes([0u8; 1952]);
    /// assert_eq!(encoding.as_bytes().len(), MlDsa65SigningKey::VERIFYING_KEY_LEN);
    /// ```
    fn verifying_key(key: &Self::SigningKey) -> Self::VerifyingKey;

    /// Signs `msg` under the context string `ctx` and returns a signature of
    /// `SIGNATURE_LEN` bytes.
    ///
    /// A scheme that signs deterministically (Ed25519) draws nothing from `rng`; a hedged
    /// one (ML-DSA, D45) draws its randomness from it.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `ctx` is not supported: Ed25519 accepts only an
    ///   empty context (Ed25519ctx is a different algorithm); ML-DSA accepts at most 255
    ///   bytes. Checked before anything else.
    /// - [`Error::Rng`] if `rng` failed, whatever error it returned.
    /// - [`Error::Rejected`] if the backend fails on a key this library holds (unreachable
    ///   in practice). Never a placeholder signature.
    ///
    /// # Security
    ///
    /// Takes key material.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::sign::{Ed25519SigningKey, SignatureKey};
    ///
    /// // A signature always has exactly this length.
    /// assert_eq!(Ed25519SigningKey::SIGNATURE_LEN, 64);
    /// ```
    fn sign(
        key: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error>;

    /// Verifies `sig` over `msg` under the context string `ctx`.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure: a signature of the wrong length or that
    /// does not decode, a verifying key that does not decode or is refused by the
    /// algorithm's checks, an unsupported context, or a signature that does not verify.
    ///
    /// # Security
    ///
    /// Takes a key; the signature and message come from outside and may be hostile.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::sign::{MlDsa87SigningKey, SignatureKey};
    ///
    /// // A signature of any other length is refused before it is decoded.
    /// assert_eq!(MlDsa87SigningKey::SIGNATURE_LEN, 4627);
    /// ```
    fn verify(key: &Self::VerifyingKey, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error>;
}

fixed_key! {
    /// An Ed25519 signing key: its 32-byte seed (RFC 8032).
    Ed25519SigningKey, 32, "lunecrypto::sign::ed25519::SigningKey"
}

fixed_key! {
    /// An ML-DSA-44 signing key: its 32-byte seed `ξ` (FIPS 204).
    MlDsa44SigningKey, 32, "lunecrypto::sign::mldsa44::SigningKey"
}

fixed_key! {
    /// An ML-DSA-65 signing key: its 32-byte seed `ξ` (FIPS 204).
    MlDsa65SigningKey, 32, "lunecrypto::sign::mldsa65::SigningKey"
}

fixed_key! {
    /// An ML-DSA-87 signing key: its 32-byte seed `ξ` (FIPS 204).
    MlDsa87SigningKey, 32, "lunecrypto::sign::mldsa87::SigningKey"
}

public_key! {
    /// An Ed25519 verifying key: its 32-byte encoding (RFC 8032).
    Ed25519VerifyingKey, 32, "lunecrypto::sign::ed25519::VerifyingKey"
}

public_key! {
    /// An ML-DSA-44 verifying key: its 1312-byte encoding (FIPS 204).
    MlDsa44VerifyingKey, 1312, "lunecrypto::sign::mldsa44::VerifyingKey"
}

public_key! {
    /// An ML-DSA-65 verifying key: its 1952-byte encoding (FIPS 204).
    MlDsa65VerifyingKey, 1952, "lunecrypto::sign::mldsa65::VerifyingKey"
}

public_key! {
    /// An ML-DSA-87 verifying key: its 2592-byte encoding (FIPS 204).
    MlDsa87VerifyingKey, 2592, "lunecrypto::sign::mldsa87::VerifyingKey"
}

impl sealed::Sealed for Ed25519SigningKey {}
impl sealed::Sealed for MlDsa44SigningKey {}
impl sealed::Sealed for MlDsa65SigningKey {}
impl sealed::Sealed for MlDsa87SigningKey {}

impl SignatureKey for Ed25519SigningKey {
    const SEED_LEN: usize = 32;
    const VERIFYING_KEY_LEN: usize = 32;
    const SIGNATURE_LEN: usize = 64;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl SignatureKey for MlDsa44SigningKey {
    const SEED_LEN: usize = 32;
    const VERIFYING_KEY_LEN: usize = 1312;
    const SIGNATURE_LEN: usize = 2420;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl SignatureKey for MlDsa65SigningKey {
    const SEED_LEN: usize = 32;
    const VERIFYING_KEY_LEN: usize = 1952;
    const SIGNATURE_LEN: usize = 3309;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl SignatureKey for MlDsa87SigningKey {
    const SEED_LEN: usize = 32;
    const VERIFYING_KEY_LEN: usize = 2592;
    const SIGNATURE_LEN: usize = 4627;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
