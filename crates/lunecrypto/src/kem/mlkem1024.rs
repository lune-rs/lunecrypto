//! ML-KEM-1024 (FIPS 203): a post-quantum key encapsulation mechanism at the highest security
//!
//! category. ML-KEM-1024 is the NIST-standardized lattice KEM at security category 5. The seed
//! is 64 bytes, the encapsulation key 1568 bytes and the ciphertext 1568 bytes.
//!
//! It is not hybrid: it relies on the lattice problem alone, and the `ml-kem` crate has not
//! been independently audited (see `docs/guide/security.md`).
//!
//! The key pair is generated once; the encapsulation key is public, and anyone who has it can
//! create a shared secret that only the holder of the decapsulation key can recover.
//!
//! A ciphertext that was modified does not raise an error when decapsulated: it yields an
//! unrelated secret (implicit rejection), so use the secret through an AEAD or a KDF.
//!
//! # When to use
//!
//! When a protocol or standard names ML-KEM-1024, or a policy demands security category 5.
//!
//! # When not to use
//!
//! Not as a default (the default [`kem`](crate::kem) is X-Wing, which also holds if ML-KEM is
//! broken), not to authenticate the other party, and not to encrypt data directly.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::kem::mlkem1024;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = mlkem1024::generate_key()?;
//! let (ciphertext, secret) = mlkem1024::encapsulate(&mlkem1024::encapsulation_key(&key))?;
//! assert_eq!(ciphertext.len(), 1568);
//! assert_eq!(mlkem1024::decapsulate(&key, &ciphertext)?, secret);
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use lunecrypto_backend_rustcrypto::MlKem1024 as Backend;
use lunecrypto_core::kem::Kem as _;

use crate::rng::{OsRng, Rng};
use crate::{Error, Secret};

/// The ML-KEM-1024 decapsulation key: its 64-byte seed, zeroized on drop, with a
/// redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. [`DecapsulationKey::expose_secret`] exports the raw seed: do not log it or
/// store it unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::kem::mlkem1024;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mlkem1024::DecapsulationKey::try_from_slice(&[7u8; 64])?;
/// assert_eq!(key.expose_secret().len(), 64);
/// # Ok(())
/// # }
/// ```
pub type DecapsulationKey = lunecrypto_core::kem::MlKem1024DecapsulationKey;

/// The ML-KEM-1024 encapsulation key: 1568 bytes. Public data. Only its length is checked
/// when it is built; [`encapsulate`] refuses a key that fails the full validation.
///
/// # Security
///
/// Public data, safe to share and log. A key from an untrusted source proves nothing about
/// who holds the matching decapsulation key.
///
/// # Examples
///
/// ```
/// use lunecrypto::kem::mlkem1024;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mlkem1024::generate_key()?;
/// let public = mlkem1024::encapsulation_key(&key);
/// assert_eq!(mlkem1024::EncapsulationKey::try_from_slice(public.as_bytes())?, public);
/// # Ok(())
/// # }
/// ```
pub type EncapsulationKey = lunecrypto_core::kem::MlKem1024EncapsulationKey;

/// The 32-byte shared secret, zeroized on drop, with a redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. It is not yet a key for a particular use: derive keys from it with
/// [`kdf::derive`](crate::kdf::derive), or use it directly as an AEAD key only if nothing
/// else does.
///
/// # Examples
///
/// ```
/// use lunecrypto::kem::mlkem1024;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mlkem1024::generate_key()?;
/// let (_, secret) = mlkem1024::encapsulate(&mlkem1024::encapsulation_key(&key))?;
/// let secret: mlkem1024::SharedSecret = secret;
/// assert_eq!(secret.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type SharedSecret = Secret<32>;

/// Generates a fresh random decapsulation key from the operating system's randomness.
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
/// use lunecrypto::kem::mlkem1024;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mlkem1024::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 64);
/// # Ok(())
/// # }
/// ```
pub fn generate_key() -> Result<DecapsulationKey, Error> {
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
/// use lunecrypto::kem::mlkem1024;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mlkem1024::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 64);
/// # Ok(())
/// # }
/// ```
pub fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<DecapsulationKey, Error> {
    DecapsulationKey::generate(rng)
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
/// use lunecrypto::kem::mlkem1024;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mlkem1024::generate_key()?;
/// assert_eq!(mlkem1024::encapsulation_key(&key), mlkem1024::encapsulation_key(&key));
/// assert_eq!(mlkem1024::encapsulation_key(&key).as_bytes().len(), 1568);
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn encapsulation_key(key: &DecapsulationKey) -> EncapsulationKey {
    Backend::encapsulation_key(key)
}

/// Creates a fresh shared secret and the ciphertext that carries it to the holder of the
/// matching decapsulation key. Send the ciphertext (1568 bytes); keep the secret.
///
/// # Errors
///
/// - [`Error::Rejected`] if `key` is not a valid encapsulation key. The key is checked
///   first, before any randomness is drawn.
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
/// use lunecrypto::kem::mlkem1024;
///
/// # fn main() -> Result<(), Error> {
/// let key = mlkem1024::generate_key()?;
/// let (ciphertext, secret) = mlkem1024::encapsulate(&mlkem1024::encapsulation_key(&key))?;
/// assert_eq!(mlkem1024::decapsulate(&key, &ciphertext)?, secret);
/// // A key of the right length that is not a valid key is refused.
/// let bad = mlkem1024::EncapsulationKey::from_bytes([0xff; 1568]);
/// assert_eq!(mlkem1024::encapsulate(&bad).map(|_| ()), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn encapsulate(key: &EncapsulationKey) -> Result<(Vec<u8>, SharedSecret), Error> {
    encapsulate_with_rng(&mut OsRng, key)
}

/// [`encapsulate`] with an injected randomness source (for tests): exactly 32 bytes are
/// drawn from `rng`, after the key check.
///
/// # Errors
///
/// - [`Error::Rejected`] if `key` is not a valid encapsulation key (checked first, so an
///   invalid key gives `Rejected` even when `rng` would fail).
/// - [`Error::Rng`] if `rng` failed, whatever error it returned.
///
/// # Security
///
/// Takes a public key from outside and returns a secret. A predictable `rng` makes the
/// secret predictable: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::kem::mlkem1024;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mlkem1024::generate_key()?;
/// let (ciphertext, secret) =
///     mlkem1024::encapsulate_with_rng(&mut OsRng, &mlkem1024::encapsulation_key(&key))?;
/// assert_eq!(mlkem1024::decapsulate(&key, &ciphertext)?, secret);
/// # Ok(())
/// # }
/// ```
pub fn encapsulate_with_rng(
    rng: &mut dyn Rng,
    key: &EncapsulationKey,
) -> Result<(Vec<u8>, SharedSecret), Error> {
    Backend::encapsulate(key, rng)
}

/// Recovers the shared secret from a ciphertext made by [`encapsulate`] for the matching
/// encapsulation key.
///
/// A ciphertext of the right length that was modified, or made for another key, does not
/// give an error: it gives a different, unpredictable secret (implicit rejection). The
/// parties then fail later, when the secrets are used. Always use the secret through an AEAD
/// or a KDF, so that a mismatch shows up there as `Rejected`.
///
/// # Errors
///
/// [`Error::Rejected`] if `ciphertext` does not have exactly 1568 bytes. It says no more.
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
/// use lunecrypto::kem::mlkem1024;
///
/// # fn main() -> Result<(), Error> {
/// let key = mlkem1024::generate_key()?;
/// let (mut ciphertext, secret) = mlkem1024::encapsulate(&mlkem1024::encapsulation_key(&key))?;
/// assert_eq!(mlkem1024::decapsulate(&key, &ciphertext)?, secret);
/// // A modified ciphertext gives a different secret, not an error.
/// ciphertext[0] ^= 1;
/// assert_ne!(mlkem1024::decapsulate(&key, &ciphertext)?, secret);
/// // A ciphertext of the wrong length is refused.
/// assert_eq!(mlkem1024::decapsulate(&key, &ciphertext[1..]).map(|_| ()), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn decapsulate(key: &DecapsulationKey, ciphertext: &[u8]) -> Result<SharedSecret, Error> {
    Backend::decapsulate(key, ciphertext)
}
