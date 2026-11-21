//! Argon2id (RFC 9106, version 0x13), explicitly: the same function set as the
//! [`password`](crate::password) root, which delegates here.
//!
//! [`hash`] writes a standard PHC string with lunecrypto's defaults: m = 19456 KiB,
//! t = 2, p = 1, a 16-byte random salt and a 32-byte output
//! (`$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`). [`verify`] accepts strings from other
//! Argon2id producers (libsodium, the reference implementation, other libraries) that fit
//! these rules, and refuses everything else before any hashing:
//!
//! - at most 256 bytes; identifier exactly `argon2id`; `v=19` present;
//! - parameters exactly `m`, `t` and `p`, each once, in any order, as plain decimals (digits
//!   only: no sign, no leading zero); no `keyid` or `data`;
//! - 8·p ≤ m ≤ 262144 KiB (256 MiB), 1 ≤ t ≤ 16, 1 ≤ p ≤ 16;
//! - salt 8 to 48 bytes and hash 16 to 64 bytes, in canonical unpadded standard base64.
//!
//! # When to use
//!
//! When the task names Argon2id, or to make explicit which algorithm a stored string
//! holds. Otherwise call the [`password`](crate::password) root: it is the same algorithm.
//!
//! # When not to use
//!
//! Not for strings from argon2i, argon2d, bcrypt, scrypt or PBKDF2 (all refused), and not to
//! derive an encryption key from a password: this returns a storable string, not a key.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::password::argon2id;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let stored = argon2id::hash(b"correct horse battery staple")?;
//! assert!(stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
//! assert!(argon2id::verify(b"correct horse battery staple", &stored).is_ok());
//! # Ok(())
//! # }
//! ```

use alloc::string::String;

use lunecrypto_backend_rustcrypto::Argon2id as Backend;
use lunecrypto_core::Secret;
use lunecrypto_core::password::{Argon2Params, PasswordHash as _, VerifyBounds};

use crate::Error;
use crate::rng::{OsRng, Rng};

/// Hashes `password` for storage with a fresh random salt from the operating system's
/// randomness. Returns the PHC string to store (about 100 ASCII characters).
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed; nothing is hashed
/// then. [`Error::InvalidParameter`] for a password longer than 2^32 − 1 bytes, or if the
/// working memory (about 19 MiB) cannot be reserved.
///
/// # Security
///
/// Takes a password, which is not kept. The string holds no secret that helps an
/// attacker beyond a brute-force search, which the costs make slow: store it as is.
///
/// # Examples
///
/// ```
/// use lunecrypto::password::argon2id;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let first = argon2id::hash(b"hunter2")?;
/// // A fresh salt each time: the same password gives a different string.
/// assert_ne!(first, argon2id::hash(b"hunter2")?);
/// # Ok(())
/// # }
/// ```
pub fn hash(password: &[u8]) -> Result<String, Error> {
    hash_with_rng(&mut OsRng, password)
}

/// [`hash`] with an injected randomness source (for tests): the salt is the first 16
/// bytes drawn from `rng`.
///
/// # Errors
///
/// [`Error::Rng`] if `rng` failed, whatever error it returned; nothing is hashed then.
/// [`Error::InvalidParameter`] for a password longer than 2^32 − 1 bytes, or if the working
/// memory (about 19 MiB) cannot be reserved.
///
/// # Security
///
/// Takes a password. A predictable `rng` repeats salts, which lets an attacker attack many
/// stored strings at once: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::password::argon2id;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let stored = argon2id::hash_with_rng(&mut OsRng, b"hunter2")?;
/// assert!(argon2id::verify(b"hunter2", &stored).is_ok());
/// # Ok(())
/// # }
/// ```
pub fn hash_with_rng(rng: &mut dyn Rng, password: &[u8]) -> Result<String, Error> {
    // Drawn first: a failing source stops here, before any hashing.
    let salt = Secret::<16>::generate(rng)?;
    Backend::hash(password, salt.expose_secret(), &Argon2Params::DEFAULT)
}

/// Checks `password` against a stored PHC string `phc`.
///
/// The string is parsed and checked against the rules of this module before any
/// hashing; the costs it names are used only within those bounds, and the result is
/// compared in constant time. `phc` is a `&str`, so a string that is not UTF-8 cannot
/// reach this function: decode stored bytes first and treat a decoding failure as a
/// failed check.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure and nothing more: a wrong password, a malformed
/// string, another algorithm, or costs or lengths outside the bounds. The error never says
/// which.
///
/// # Security
///
/// Takes a password and untrusted input. The stored string cannot choose the algorithm
/// or demand more than 256 MiB and 16 passes; a verifier serving many requests should
/// still limit how many run at once.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::password::argon2id;
///
/// # fn main() -> Result<(), Error> {
/// let stored = argon2id::hash(b"hunter2")?;
/// assert_eq!(argon2id::verify(b"hunter2", &stored), Ok(()));
/// assert_eq!(argon2id::verify(b"hunter3", &stored), Err(Error::Rejected));
/// // A string for another variant is refused without hashing.
/// let argon2i = stored.replacen("$argon2id$", "$argon2i$", 1);
/// assert_eq!(argon2id::verify(b"hunter2", &argon2i), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn verify(password: &[u8], phc: &str) -> Result<(), Error> {
    Backend::verify(password, phc, &VerifyBounds::DEFAULT)
}
