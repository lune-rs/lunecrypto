//! X25519 (RFC 7748): Diffie-Hellman on Curve25519 with 32-byte keys.
//!
//! The shared secret is the raw 32-byte output. A peer key of small order, which would
//! force an all-zero shared secret, is refused. Keys are the standard 32-byte encodings,
//! so they interoperate with any X25519 implementation.
//!
//! # When to use
//!
//! When a protocol names X25519 and you implement its Diffie-Hellman step.
//!
//! # When not to use
//!
//! Not as a complete key exchange (it authenticates nobody), not to use the output
//! directly as a key (derive keys with [`kdf::derive`](crate::kdf::derive)), and not
//! where the exchange must resist a quantum computer.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::kex::x25519;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let alice = x25519::generate_key()?;
//! let bob = x25519::generate_key()?;
//! let ab = x25519::diffie_hellman(&alice, &x25519::public_key(&bob))?;
//! let ba = x25519::diffie_hellman(&bob, &x25519::public_key(&alice))?;
//! assert_eq!(ab, ba);
//! # Ok(())
//! # }
//! ```

use lunecrypto_backend_rustcrypto::X25519 as Backend;
use lunecrypto_core::kex::KeyAgreement as _;

use crate::rng::{OsRng, Rng};
use crate::{Error, Secret};

/// An X25519 secret key: its 32-byte encoding (RFC 7748), zeroized on drop, with a
/// redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. [`SecretKey::expose_secret`] exports the raw bytes: do not log them or
/// store them unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::kex::x25519;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = x25519::SecretKey::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type SecretKey = lunecrypto_core::kex::X25519SecretKey;

/// An X25519 public key: its 32-byte encoding. Public data. Only its length is checked
/// when it is built.
///
/// # Security
///
/// Public data, safe to share and log. A key from the other party proves nothing about
/// who that party is.
///
/// # Examples
///
/// ```
/// use lunecrypto::kex::x25519;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = x25519::generate_key()?;
/// let public = x25519::public_key(&key);
/// assert_eq!(x25519::PublicKey::try_from_slice(public.as_bytes())?, public);
/// # Ok(())
/// # }
/// ```
pub type PublicKey = lunecrypto_core::kex::X25519PublicKey;

/// Generates a fresh random secret key from the operating system's randomness.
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
/// use lunecrypto::kex::x25519;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = x25519::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key() -> Result<SecretKey, Error> {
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
/// use lunecrypto::kex::x25519;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = x25519::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<SecretKey, Error> {
    SecretKey::generate(rng)
}

/// The public key that matches `key`.
///
/// # Security
///
/// Takes key material and returns public data.
///
/// # Examples
///
/// ```
/// use lunecrypto::kex::x25519;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = x25519::generate_key()?;
/// assert_eq!(x25519::public_key(&key), x25519::public_key(&key));
/// assert_eq!(x25519::public_key(&key).as_bytes().len(), 32);
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn public_key(key: &SecretKey) -> PublicKey {
    Backend::public_key(key)
}

/// Computes the 32-byte shared secret of your secret key and the other party's public
/// key. Both sides get the same secret.
///
/// # Errors
///
/// [`Error::Rejected`] if `peer` has small order, which would force an all-zero shared
/// secret. The error says no more.
///
/// # Security
///
/// Takes key material and a public key from outside; returns a secret, zeroized on drop.
/// The output is not a key: derive keys from it with [`kdf::derive`](crate::kdf::derive),
/// binding both public keys, and authenticate the peer's public key by other means.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::kex::x25519;
///
/// # fn main() -> Result<(), Error> {
/// let alice = x25519::generate_key()?;
/// let bob = x25519::generate_key()?;
/// let shared = x25519::diffie_hellman(&alice, &x25519::public_key(&bob))?;
/// assert_eq!(shared.expose_secret().len(), 32);
/// // The all-zero public key has small order and is refused.
/// let zero = x25519::PublicKey::from_bytes([0u8; 32]);
/// assert_eq!(x25519::diffie_hellman(&alice, &zero).map(|_| ()), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn diffie_hellman(key: &SecretKey, peer: &PublicKey) -> Result<Secret<32>, Error> {
    Backend::agree(key, peer)
}
