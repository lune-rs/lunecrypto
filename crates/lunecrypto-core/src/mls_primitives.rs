//! The primitive bundle of the MLS provider (D100): one trait whose associated types are
//! the core-trait implementations that MLS cipher suites `0x0001`
//! (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`) and `0x0003`
//! (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`) need.
//!
//! NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027;
//! ML-DSA is the replacement, which MLS here does not offer (`docs/guide/security.md`, "Moving
//! sessions and groups off Ed25519").
//!
//! `lunecrypto-mls` sees only core: its provider is generic over [`MlsPrimitives`], and
//! the facade (the only crate that picks a backend) instantiates it with the backend's
//! bundle (`lunecrypto_backend_rustcrypto::RustCryptoMls`). The key types fix every
//! algorithm except the hash, whose output type is all the trait can pin.
//!
//! # When to use
//!
//! In a core-only crate that runs MLS over an injected backend, or to write a backend's
//! bundle.
//!
//! # When not to use
//!
//! Applications do not use it: MLS is `lunecrypto::mls`. Every primitive in the bundle is
//! hazmat (caller nonces, raw HPKE); the safe interfaces are the facade's.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::MlsPrimitives;
//! use lunecrypto_core::aead::{AeadKey, ChaCha20Poly1305Key};
//!
//! // Code over the bundle names only core traits.
//! fn nonce_len<P: MlsPrimitives>() -> usize {
//!     <<P::ChaCha20Poly1305 as lunecrypto_core::aead::Aead>::Key as AeadKey>::NONCE_LEN
//! }
//! assert_eq!(<ChaCha20Poly1305Key as AeadKey>::NONCE_LEN, 12);
//! ```

use crate::aead::{Aead, Aes128GcmKey, ChaCha20Poly1305Key};
use crate::hash::Hash;
use crate::hpke_suite::DeriveKeyPair;
use crate::kdf::{Hkdf, HkdfSha256Prk};
use crate::kex::{X25519PublicKey, X25519SecretKey};
use crate::mac::{HmacSha256Key, Mac};
use crate::sign::{Ed25519SigningKey, Ed25519VerifyingKey, SignatureScheme};

/// The primitives of MLS cipher suites `0x0001` and `0x0003`, as core-trait
/// implementations (D100). A backend implements it once, on a unit struct.
///
/// Each associated type must be a correct implementation of the named algorithm: the MLS
/// provider trusts every one of them. Not every crate under lunecrypto's own backend is shown
/// to be independently audited at the version in use (see `docs/guide/security.md`). The key
/// types pin the algorithm of every entry except [`Sha256`](Self::Sha256), which only its
/// 32-byte output pins; a bundle must name SHA-256 there.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::MlsPrimitives;
/// use lunecrypto_core::hash::Hash;
///
/// // A function over the bundle, as the MLS provider is.
/// fn digest<P: MlsPrimitives>(data: &[u8]) -> [u8; 32] {
///     P::Sha256::digest(data)
/// }
/// assert_eq!(lunecrypto::hash::digest(b"abc").len(), 32);
/// ```
pub trait MlsPrimitives {
    /// SHA-256 (FIPS 180-4).
    type Sha256: Hash<Output = [u8; 32]>;
    /// HMAC-SHA-256 (RFC 2104).
    type HmacSha256: Mac<Key = HmacSha256Key, Tag = [u8; 32]>;
    /// HKDF-SHA-256 (RFC 5869).
    type HkdfSha256: Hkdf<Prk = HkdfSha256Prk>;
    /// ChaCha20-Poly1305 (RFC 8439, 12-byte nonce); the AEAD of suite `0x0003`.
    type ChaCha20Poly1305: Aead<Key = ChaCha20Poly1305Key>;
    /// AES-128-GCM (NIST SP 800-38D, 12-byte nonce); the AEAD of suite `0x0001`.
    type Aes128Gcm: Aead<Key = Aes128GcmKey>;
    /// HPKE DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305 (RFC 9180, KEM
    /// `0x0020`, KDF `0x0001`, AEAD `0x0003`), with `DeriveKeyPair`; suite `0x0003`.
    type HpkeX25519ChaCha20Poly1305: DeriveKeyPair<DecapsulationKey = X25519SecretKey, EncapsulationKey = X25519PublicKey>;
    /// HPKE DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM (RFC 9180, KEM
    /// `0x0020`, KDF `0x0001`, AEAD `0x0001`), with `DeriveKeyPair`; suite `0x0001`.
    type HpkeX25519Aes128Gcm: DeriveKeyPair<DecapsulationKey = X25519SecretKey, EncapsulationKey = X25519PublicKey>;
    /// Ed25519 (RFC 8032, pure, empty context), strict verification (D47).
    type Ed25519: SignatureScheme<SigningKey = Ed25519SigningKey, VerifyingKey = Ed25519VerifyingKey>;
}
