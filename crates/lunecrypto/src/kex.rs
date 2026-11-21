//! Key agreement: two parties, each with a secret key and the other's public key, compute
//! the same shared secret.
//!
//! This release offers the raw Diffie-Hellman function [`x25519`] only. There are no
//! top-level default functions yet: a general, hybrid post-quantum key exchange arrives
//! in the next milestone (M3). A raw shared secret is not a key: pass it through
//! [`kdf::derive`](crate::kdf::derive), together with both public keys, before using it.
//!
//! # When to use
//!
//! When a protocol names X25519 (RFC 7748) and you implement the Diffie-Hellman step.
//!
//! # When not to use
//!
//! Not to protect data at rest, not as a complete protocol (it authenticates nobody: an
//! attacker who swaps the public keys sits in the middle), and not where the key
//! exchange must resist a quantum computer: X25519 does not.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::kex::x25519;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let alice = x25519::generate_key()?;
//! let bob = x25519::generate_key()?;
//! let shared = x25519::diffie_hellman(&alice, &x25519::public_key(&bob))?;
//! assert_eq!(shared, x25519::diffie_hellman(&bob, &x25519::public_key(&alice))?);
//! # Ok(())
//! # }
//! ```

pub mod x25519;
