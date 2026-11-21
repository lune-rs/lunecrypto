//! Key encapsulation: send a fresh shared secret to the holder of a public key.
//!
//! The functions of this module use X-Wing, a hybrid of X25519 and ML-KEM-768 that stays
//! secure if either is broken (the default). [`mlkem768`] and [`mlkem1024`] are the plain
//! ML-KEM (FIPS 203) forms, for protocols that name them. The receiver generates a key pair
//! and publishes the [`EncapsulationKey`]; the sender calls [`encapsulate`] and sends the
//! ciphertext; the receiver calls [`decapsulate`]; both now hold the same 32-byte
//! [`SharedSecret`].
//!
//! A ciphertext that was modified does not make [`decapsulate`] fail: it yields an unrelated
//! secret (implicit rejection), so the mismatch shows up when the secret is used. Always
//! use the secret through an AEAD or a KDF.
//!
//! X-Wing's specification is an individual Internet-Draft, and the `x-wing` and `ml-kem`
//! crates are not independently audited (see `docs/guide/security.md`). If the draft changes
//! the algorithm's bytes, that is a new suite identifier, never a silent change here.
//!
//! # When to use
//!
//! To establish a shared secret with someone who published an encapsulation key, with
//! protection against a future quantum computer.
//!
//! # When not to use
//!
//! Not to authenticate the other party (a key says nothing about who holds it), and not to
//! encrypt data directly: derive keys from the secret with [`kdf::derive`](crate::kdf::derive).
//!
//! # Examples
//!
//! ```
//! use lunecrypto::kem;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! // The receiver generates a key pair and publishes the encapsulation key.
//! let key = kem::generate_key()?;
//! let public = kem::encapsulation_key(&key);
//! // The sender creates a secret and a ciphertext for it.
//! let (ciphertext, sender_secret) = kem::encapsulate(&public)?;
//! // The receiver recovers the same secret.
//! assert_eq!(kem::decapsulate(&key, &ciphertext)?, sender_secret);
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use crate::Error;
use crate::rng::Rng;

pub mod mlkem1024;
pub mod mlkem768;
pub mod xwing;

/// The default decapsulation key: an X-Wing key (a 32-byte seed), zeroized on drop, with a
/// redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. `DecapsulationKey::expose_secret` exports the raw seed: do not log it or
/// store it unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::kem;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kem::DecapsulationKey::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type DecapsulationKey = xwing::DecapsulationKey;

/// The default encapsulation key: an X-Wing key (1216 bytes). Public data. Only its length
/// is checked when it is built; [`encapsulate`] refuses a key that is not valid.
///
/// # Security
///
/// Public data, safe to share and log. A key from an untrusted source proves nothing about
/// who holds the matching decapsulation key.
///
/// # Examples
///
/// ```
/// use lunecrypto::kem;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kem::generate_key()?;
/// let public = kem::encapsulation_key(&key);
/// assert_eq!(kem::EncapsulationKey::try_from_slice(public.as_bytes())?, public);
/// # Ok(())
/// # }
/// ```
pub type EncapsulationKey = xwing::EncapsulationKey;

/// The 32-byte shared secret, zeroized on drop, with a redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material: derive keys from it with [`kdf::derive`](crate::kdf::derive).
///
/// # Examples
///
/// ```
/// use lunecrypto::kem;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kem::generate_key()?;
/// let (_, secret): (_, kem::SharedSecret) = kem::encapsulate(&kem::encapsulation_key(&key))?;
/// assert_eq!(secret.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type SharedSecret = xwing::SharedSecret;

/// Generates a fresh random X-Wing decapsulation key from the operating system's
/// randomness.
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
/// use lunecrypto::kem;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kem::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key() -> Result<DecapsulationKey, Error> {
    xwing::generate_key()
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
/// use lunecrypto::kem;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kem::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<DecapsulationKey, Error> {
    xwing::generate_key_with_rng(rng)
}

/// The encapsulation key that matches `key`.
///
/// # Security
///
/// Takes key material and returns public data.
///
/// # Examples
///
/// ```
/// use lunecrypto::kem;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kem::generate_key()?;
/// assert_eq!(kem::encapsulation_key(&key).as_bytes().len(), 1216);
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn encapsulation_key(key: &DecapsulationKey) -> EncapsulationKey {
    xwing::encapsulation_key(key)
}

/// Creates a fresh shared secret and the ciphertext (1120 bytes) that carries it to the
/// holder of the matching decapsulation key. Send the ciphertext; keep the secret.
///
/// # Errors
///
/// - [`Error::Rejected`] if `key` is not a valid encapsulation key, checked before any
///   randomness is drawn.
/// - [`Error::Rng`] if the operating system's randomness source failed; nothing is
///   encapsulated then.
///
/// # Security
///
/// Takes a public key from outside and returns a secret, zeroized on drop. The ciphertext
/// is not secret. Derive keys from the secret with [`kdf::derive`](crate::kdf::derive).
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::kem;
///
/// # fn main() -> Result<(), Error> {
/// let key = kem::generate_key()?;
/// let (ciphertext, secret) = kem::encapsulate(&kem::encapsulation_key(&key))?;
/// assert_eq!(ciphertext.len(), 1120);
/// assert_eq!(kem::decapsulate(&key, &ciphertext)?, secret);
/// # Ok(())
/// # }
/// ```
pub fn encapsulate(key: &EncapsulationKey) -> Result<(Vec<u8>, SharedSecret), Error> {
    xwing::encapsulate(key)
}

/// [`encapsulate`] with an injected randomness source (for tests): exactly 32 bytes are
/// drawn from `rng`, after the key check.
///
/// # Errors
///
/// - [`Error::Rejected`] if `key` is not a valid encapsulation key (checked first).
/// - [`Error::Rng`] if `rng` failed, whatever error it returned.
///
/// # Security
///
/// Takes a public key from outside and returns a secret. A predictable `rng` makes the
/// secret predictable: use [`OsRng`](crate::rng::OsRng) outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::kem;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = kem::generate_key()?;
/// let (ciphertext, secret) = kem::encapsulate_with_rng(&mut OsRng, &kem::encapsulation_key(&key))?;
/// assert_eq!(kem::decapsulate(&key, &ciphertext)?, secret);
/// # Ok(())
/// # }
/// ```
pub fn encapsulate_with_rng(
    rng: &mut dyn Rng,
    key: &EncapsulationKey,
) -> Result<(Vec<u8>, SharedSecret), Error> {
    xwing::encapsulate_with_rng(rng, key)
}

/// Recovers the shared secret from a ciphertext made by [`encapsulate`] for the matching
/// encapsulation key.
///
/// A ciphertext of the right length that was modified, or made for another key, does not
/// give an error: it gives a different, unpredictable secret (implicit rejection). Always
/// use the secret through an AEAD or a KDF, so that a mismatch shows up there as `Rejected`.
///
/// # Errors
///
/// [`Error::Rejected`] if `ciphertext` does not have exactly 1120 bytes. It says no more.
///
/// # Security
///
/// Takes key material and untrusted input; returns a secret, zeroized on drop. Success does
/// not prove that the ciphertext was made for this key.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::kem;
///
/// # fn main() -> Result<(), Error> {
/// let key = kem::generate_key()?;
/// let (mut ciphertext, secret) = kem::encapsulate(&kem::encapsulation_key(&key))?;
/// ciphertext[0] ^= 1;
/// assert_ne!(kem::decapsulate(&key, &ciphertext)?, secret);
/// assert_eq!(kem::decapsulate(&key, &ciphertext[1..]).map(|_| ()), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn decapsulate(key: &DecapsulationKey, ciphertext: &[u8]) -> Result<SharedSecret, Error> {
    xwing::decapsulate(key, ciphertext)
}
