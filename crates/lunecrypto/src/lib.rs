//! lunecrypto — cryptography that is hard to misuse: encryption, hashing, passwords,
//! post-quantum signatures and key exchange, with optional end-to-end sessions and MLS groups.
//!
//! A thin, opinionated wrapper over established cryptography crates. This crate is
//! the only one an application imports: it re-exports the error and secret types and
//! offers one safe function per task. Every function that draws randomness has a
//! `_with_rng` twin that takes an injected [`rng::Rng`] (for tests); the plain form
//! uses the operating system's [`rng::OsRng`].
//!
//! Paths such as `docs/guide/security.md` in these docs are files of the
//! [lunecrypto repository](https://github.com/lune-rs/lunecrypto).
//!
//! | Task | Module | Start with |
//! |---|---|---|
//! | Encrypt and authenticate data | [`aead`] | [`aead::seal`] / [`aead::open`] |
//! | Hash data | [`hash`] | [`hash::digest`] |
//! | Authenticate a message with a shared key | [`mac`] | [`mac::compute`] / [`mac::verify`] |
//! | Derive keys from a secret | [`kdf`] | [`kdf::derive`] |
//! | Store and check a password (Argon2id) | [`password`] | [`password::hash`] / [`password::verify`] |
//! | Encrypt a message to someone's public key (HPKE with X-Wing, hybrid post-quantum) | [`sealed`] | [`sealed::seal`] / [`sealed::open`] |
//! | Agree a key between two parties with a context (HPKE with X-Wing, hybrid post-quantum) | [`kex`] | [`kex::initiate`] / [`kex::respond`] |
//! | Send a raw shared secret to a public key (X-Wing, hybrid post-quantum; for protocol builders) | [`kem`] | [`kem::encapsulate`] / [`kem::decapsulate`] |
//! | Sign data with a key pair (ML-DSA-65; Ed25519 in [`sign::ed25519`]) | [`sign`] | [`sign::sign`] / [`sign::verify`] |
//! | Agree a shared secret with raw X25519 (only where a protocol names it) | [`kex`] | [`kex::x25519`] |
//! | Pair two devices that share a 48-byte secret, and reconnect them later (ML-KEM-1024) | [`pairing`] | [`pairing::initiate`] / [`pairing::Responder`] |
//! | Keep an end-to-end encrypted conversation going with someone who may be offline (PQXDH, X25519 and ML-KEM-1024, then the Olm Double Ratchet; feature `session`) | `session` | `session::Account` / `session::Session` |
//! | Keep an end-to-end encrypted group conversation going as members join and leave (MLS, RFC 9420, X25519 and Ed25519, not post-quantum; feature `mls`) | `mls` | `mls::Client` / `mls::Group` |
//! | Inject randomness in tests | [`rng`] | [`rng::Rng`] |
//!
//! # The default signature
//!
//! [`sign::sign`] is ML-DSA-65 (FIPS 204), a post-quantum signature. The default is
//! post-quantum; its implementation, the `ml-dsa` crate, has never been independently audited
//! (see `docs/guide/security.md`); its signatures are 3309 bytes and verifying keys 1952
//! bytes, against 64 and 32 for Ed25519. Pick [`sign::ed25519`] instead when size matters
//! (tokens, QR codes, constrained links) or when a verifier you do not control accepts only
//! Ed25519 (interop, existing protocols, classical-only verifiers). NIST deprecated Ed25519 on
//! 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement. There
//! is no hybrid signature in this version.
//!
//! # When to use
//!
//! Always, for application code: import only from `lunecrypto`. The defaults are the
//! recommended algorithms; the explicit submodules (`aead::aes256gcm`, `hash::sha512`,
//! …) exist for protocols that name an algorithm.
//!
//! # When not to use
//!
//! Do not reach into `lunecrypto-core` or the backend crate from application code, and
//! do not pick nonces yourself: the facade has no caller-chosen nonce anywhere.
//!
//! # Examples
//!
//! ```
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = lunecrypto::aead::generate_key()?;
//! let sealed = lunecrypto::aead::seal(&key, b"attack at dawn", b"context")?;
//! let opened = lunecrypto::aead::open(&key, &sealed, b"context")?;
//! assert_eq!(opened.expose_secret(), b"attack at dawn");
//! # Ok(())
//! # }
//! ```
#![no_std]
extern crate alloc;

pub mod aead;
pub mod hash;
pub mod kdf;
pub mod kem;
pub mod kex;
pub mod mac;
#[cfg(feature = "mls")]
pub mod mls;
pub mod pairing;
pub mod password;
pub mod rng;
pub mod sealed;
#[cfg(feature = "session")]
pub mod session;
pub mod sign;

pub use lunecrypto_core::{Error, Secret, SecretVec};
