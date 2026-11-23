//! X-Wing: a hybrid key encapsulation mechanism (X25519 and ML-KEM-768), the default.
//!
//! X-Wing combines X25519 and ML-KEM-768 so that the shared secret stays safe if either one is
//! broken: it resists a quantum computer through ML-KEM and keeps the classical security of
//! X25519 should ML-KEM fall. The seed is 32 bytes, the encapsulation key 1216 bytes and the
//! ciphertext 1120 bytes.
//!
//! Its specification, draft-connolly-cfrg-xwing-kem, is still an individual Internet-Draft, and
//! the `x-wing` and `ml-kem` crates it runs on have not been independently audited (see
//! `docs/guide/security.md`). A later revision of the draft that changes the bytes is a new
//! algorithm identifier in the suite registry, never a silent change to this one.
//!
//! Most callers want [`sealed`](crate::sealed) (encrypt to a public key) or
//! [`kex`](crate::kex) (agree a key), which use this key type through HPKE. Use a separate
//! key for raw KEM use: the secret [`decapsulate`] returns is the very secret HPKE derives
//! every `sealed` and `kex` key from for the same ciphertext, so a raw secret that is misused
//! or disclosed exposes those too. `sealed` and `kex` may share one key.
//!
//! The key pair is generated once; the encapsulation key is public, and anyone who has it can
//! create a shared secret that only the holder of the decapsulation key can recover.
//!
//! A ciphertext that was modified does not raise an error when decapsulated: it yields an
//! unrelated secret (implicit rejection), so use the secret through an AEAD or a KDF.
//!
//! # When to use
//!
//! To establish a shared secret with someone who has published an encapsulation key, with
//! protection against a future quantum computer: key transport, the key-agreement step of a
//! protocol you design. This is the default KEM.
//!
//! # When not to use
//!
//! Not when a protocol names ML-KEM alone (use [`mlkem768`](crate::kem::mlkem768) or
//! [`mlkem1024`](crate::kem::mlkem1024)), not to authenticate the other party (it proves
//! nothing about who holds the key), and not to encrypt data directly (derive an AEAD key from
//! the secret).
//!
//! # Examples
//!
//! ```
//! use lunecrypto::kem::xwing;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = xwing::generate_key()?;
//! let (ciphertext, secret) = xwing::encapsulate(&xwing::encapsulation_key(&key))?;
//! assert_eq!(ciphertext.len(), 1120);
//! assert_eq!(xwing::decapsulate(&key, &ciphertext)?, secret);
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use lunecrypto_backend_rustcrypto::XWing as Backend;
use lunecrypto_core::kem::Kem as _;

use crate::rng::{OsRng, Rng};
use crate::{Error, Secret};

/// The X-Wing decapsulation key: its 32-byte seed, zeroized on drop, with a
/// redacted `Debug` and no `Clone`.
///
/// # Security
///
/// Key material. [`DecapsulationKey::expose_secret`] exports the raw seed: do not log it or
/// store it unprotected. Use a separate key for raw KEM use, not the one that serves
/// [`sealed`](crate::sealed) and [`kex`](crate::kex): [`decapsulate`] returns the very secret
/// HPKE derives their keys from.
///
/// # Examples
///
/// ```
/// use lunecrypto::kem::xwing;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xwing::DecapsulationKey::try_from_slice(&[7u8; 32])?;
/// assert_eq!(key.expose_secret().len(), 32);
/// # Ok(())
/// # }
/// ```
pub type DecapsulationKey = lunecrypto_core::kem::XWingDecapsulationKey;

/// The X-Wing encapsulation key: 1216 bytes. Public data. Only its length is checked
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
/// use lunecrypto::kem::xwing;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xwing::generate_key()?;
/// let public = xwing::encapsulation_key(&key);
/// assert_eq!(xwing::EncapsulationKey::try_from_slice(public.as_bytes())?, public);
/// # Ok(())
/// # }
/// ```
pub type EncapsulationKey = lunecrypto_core::kem::XWingEncapsulationKey;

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
/// use lunecrypto::kem::xwing;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xwing::generate_key()?;
/// let (_, secret) = xwing::encapsulate(&xwing::encapsulation_key(&key))?;
/// let secret: xwing::SharedSecret = secret;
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
/// use lunecrypto::kem::xwing;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xwing::generate_key()?;
/// assert_eq!(key.expose_secret().len(), 32);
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
/// use lunecrypto::kem::xwing;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xwing::generate_key_with_rng(&mut OsRng)?;
/// assert_eq!(key.expose_secret().len(), 32);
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
/// use lunecrypto::kem::xwing;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xwing::generate_key()?;
/// assert_eq!(xwing::encapsulation_key(&key), xwing::encapsulation_key(&key));
/// assert_eq!(xwing::encapsulation_key(&key).as_bytes().len(), 1216);
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn encapsulation_key(key: &DecapsulationKey) -> EncapsulationKey {
    Backend::encapsulation_key(key)
}

/// Creates a fresh shared secret and the ciphertext that carries it to the holder of the
/// matching decapsulation key. Send the ciphertext (1120 bytes); keep the secret.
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
/// use lunecrypto::kem::xwing;
///
/// # fn main() -> Result<(), Error> {
/// let key = xwing::generate_key()?;
/// let (ciphertext, secret) = xwing::encapsulate(&xwing::encapsulation_key(&key))?;
/// assert_eq!(xwing::decapsulate(&key, &ciphertext)?, secret);
/// // A key of the right length that is not a valid key is refused.
/// let bad = xwing::EncapsulationKey::from_bytes([0xff; 1216]);
/// assert_eq!(xwing::encapsulate(&bad).map(|_| ()), Err(Error::Rejected));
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
/// use lunecrypto::kem::xwing;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = xwing::generate_key()?;
/// let (ciphertext, secret) =
///     xwing::encapsulate_with_rng(&mut OsRng, &xwing::encapsulation_key(&key))?;
/// assert_eq!(xwing::decapsulate(&key, &ciphertext)?, secret);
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
/// use lunecrypto::kem::xwing;
///
/// # fn main() -> Result<(), Error> {
/// let key = xwing::generate_key()?;
/// let (mut ciphertext, secret) = xwing::encapsulate(&xwing::encapsulation_key(&key))?;
/// assert_eq!(xwing::decapsulate(&key, &ciphertext)?, secret);
/// // A modified ciphertext gives a different secret, not an error.
/// ciphertext[0] ^= 1;
/// assert_ne!(xwing::decapsulate(&key, &ciphertext)?, secret);
/// // A ciphertext of the wrong length is refused.
/// assert_eq!(xwing::decapsulate(&key, &ciphertext[1..]).map(|_| ()), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn decapsulate(key: &DecapsulationKey, ciphertext: &[u8]) -> Result<SharedSecret, Error> {
    Backend::decapsulate(key, ciphertext)
}
