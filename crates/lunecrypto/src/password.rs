//! Password hashing: store a password so that it can be checked later, but not read back.
//!
//! The functions of this module use Argon2id (RFC 9106) with m = 19456 KiB, t = 2, p = 1
//! (OWASP's first recommendation) and a fresh 16-byte random salt, and write a standard
//! PHC string (`$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`) that other Argon2id
//! implementations read. [`argon2id`] is the explicit form with the same functions; its
//! docs list exactly which stored strings [`verify`] accepts.
//!
//! # When to use
//!
//! To store user passwords (or PINs, passphrases) and check a login attempt against the
//! stored string.
//!
//! # When not to use
//!
//! Not to derive an encryption key from a password (this returns a string to store, not a
//! key), not for high-entropy secrets such as API keys or tokens (a fast
//! [`hash`](crate::hash) or a [`mac`](crate::mac) is enough), and not to check strings
//! from bcrypt, scrypt, PBKDF2, argon2i or argon2d (all refused).
//!
//! # Examples
//!
//! ```
//! use lunecrypto::Error;
//! use lunecrypto::password;
//!
//! # fn main() -> Result<(), Error> {
//! let stored = password::hash(b"correct horse battery staple")?;
//! // Store `stored` (an ASCII string); at login:
//! assert_eq!(password::verify(b"correct horse battery staple", &stored), Ok(()));
//! assert_eq!(password::verify(b"wrong", &stored), Err(Error::Rejected));
//! # Ok(())
//! # }
//! ```

use alloc::string::String;

use crate::Error;
use crate::rng::Rng;

pub mod argon2id;

/// Hashes `password` for storage with Argon2id and a fresh random salt from the operating
/// system's randomness. Returns the PHC string to store.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed; nothing is hashed
/// then. [`Error::InvalidParameter`] for a password longer than 2^32 − 1 bytes, or if the
/// working memory (about 19 MiB) cannot be reserved.
///
/// # Security
///
/// Takes a password, which is not kept. Store the returned string as is; it is slow to
/// brute-force by design (about 19 MiB of memory per attempt).
///
/// # Examples
///
/// ```
/// use lunecrypto::password;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let stored = password::hash(b"hunter2")?;
/// assert!(stored.starts_with("$argon2id$v=19$"));
/// # Ok(())
/// # }
/// ```
pub fn hash(password: &[u8]) -> Result<String, Error> {
    argon2id::hash(password)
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
/// Takes a password. A predictable `rng` repeats salts: use
/// [`OsRng`](crate::rng::OsRng) outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::password;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let stored = password::hash_with_rng(&mut OsRng, b"hunter2")?;
/// assert!(password::verify(b"hunter2", &stored).is_ok());
/// # Ok(())
/// # }
/// ```
pub fn hash_with_rng(rng: &mut dyn Rng, password: &[u8]) -> Result<String, Error> {
    argon2id::hash_with_rng(rng, password)
}

/// Checks `password` against a stored PHC string, such as one [`hash`] returned.
///
/// The string is parsed and bounded before any hashing (rules in [`argon2id`]); the
/// result is compared in constant time. `phc` is a `&str`, so non-UTF-8 input cannot reach
/// this function: treat a failure to decode stored bytes as a failed check.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure and nothing more: a wrong password, a malformed
/// string, another algorithm, or costs or lengths outside the bounds.
///
/// # Security
///
/// Takes a password and untrusted input. The stored string cannot choose the algorithm or
/// demand more than 256 MiB and 16 passes.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::password;
///
/// # fn main() -> Result<(), Error> {
/// let stored = password::hash(b"hunter2")?;
/// assert_eq!(password::verify(b"hunter2", &stored), Ok(()));
/// assert_eq!(password::verify(b"hunter2", "$2b$12$not-argon2"), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn verify(password: &[u8], phc: &str) -> Result<(), Error> {
    argon2id::verify(password, phc)
}
