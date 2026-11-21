//! Digital signatures: prove that data came from the holder of a signing key, to anyone
//! who has the matching verifying key.
//!
//! This release has [`ed25519`]: the classical signature (RFC 8032), with 32-byte keys
//! and 64-byte signatures, verified strictly. The post-quantum ML-DSA signatures and the
//! default `sign::sign` / `sign::verify` functions are added in the same release by a
//! later step, and this page will be rewritten with them; until then there is no
//! top-level function here.
//!
//! # When to use
//!
//! When a party that does not share a secret with you must be able to check who made a
//! message: signed tokens, release artifacts, protocol handshakes.
//!
//! # When not to use
//!
//! Not when both sides share a key (use [`mac`](crate::mac): it is smaller and faster),
//! not to hide data (use [`aead`](crate::aead)), and not where a post-quantum signature is
//! required: Ed25519 is not post-quantum.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::sign::ed25519;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = ed25519::generate_key()?;
//! let signature = ed25519::sign(&key, b"release v1")?;
//! assert_eq!(ed25519::verify(&ed25519::verifying_key(&key), b"release v1", &signature), Ok(()));
//! # Ok(())
//! # }
//! ```

pub mod ed25519;
