//! Password hashing parameters and the password-hash backend trait (SPI).
//!
//! The algorithm is Argon2id, version 0x13, written and read as a standard PHC string
//! (`$argon2id$v=19$m=…,t=…,p=…$<salt>$<hash>`), with a 16-byte salt and a 32-byte
//! output (D43). [`Argon2Params`] picks the cost when hashing; [`VerifyBounds`] limits
//! the cost a stored string may ask for when verifying.
//!
//! # When to use
//!
//! To read the default parameters and bounds, or to write a backend adapter that
//! implements [`PasswordHash`].
//!
//! # When not to use
//!
//! Applications do not call [`PasswordHash`]: use `lunecrypto::password`, which draws the
//! salt. Core examples read the parameters only, because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::password::{Argon2Params, VerifyBounds};
//!
//! assert_eq!(Argon2Params::DEFAULT.m_kib, 19456);
//! assert!(Argon2Params::DEFAULT.m_kib <= VerifyBounds::DEFAULT.max_m_kib);
//! ```

use alloc::string::String;

use crate::Error;

/// Argon2id cost parameters for hashing.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::password::Argon2Params;
///
/// let params = Argon2Params::DEFAULT;
/// assert_eq!((params.m_kib, params.t, params.p), (19456, 2, 1));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (`m`); at least `8 · p`.
    pub m_kib: u32,
    /// Number of passes (`t`); at least 1.
    pub t: u32,
    /// Degree of parallelism (`p`, lanes); at least 1.
    pub p: u32,
}

impl Argon2Params {
    /// The defaults (D43): m = 19456 KiB, t = 2, p = 1 (OWASP's first recommendation).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::password::Argon2Params;
    ///
    /// assert_eq!(Argon2Params::DEFAULT.t, 2);
    /// assert_eq!(Argon2Params::DEFAULT.p, 1);
    /// ```
    pub const DEFAULT: Self = Self {
        m_kib: 19456,
        t: 2,
        p: 1,
    };
}

/// Limits on the PHC strings that verification accepts (D43). A stored string is data,
/// not a caller-chosen parameter: one outside these limits is refused before any hashing,
/// so a hostile string cannot pick the algorithm or exhaust memory.
///
/// Fixed rules that are not fields: identifier exactly `argon2id`, `v=19` present,
/// parameters exactly `m`, `t` and `p` (each once, any order, decimal), `m ≥ 8 · p`,
/// `t ≥ 1`, `p ≥ 1`.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::password::VerifyBounds;
///
/// let strict = VerifyBounds { max_m_kib: 65536, ..VerifyBounds::DEFAULT };
/// assert_eq!(strict.max_phc_len, 256);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyBounds {
    /// Longest accepted PHC string, in bytes.
    pub max_phc_len: usize,
    /// Largest accepted memory cost `m`, in KiB.
    pub max_m_kib: u32,
    /// Largest accepted number of passes `t`.
    pub max_t: u32,
    /// Largest accepted parallelism `p`.
    pub max_p: u32,
    /// Shortest accepted salt, in bytes (decoded).
    pub min_salt_len: usize,
    /// Longest accepted salt, in bytes (decoded).
    pub max_salt_len: usize,
    /// Shortest accepted hash output, in bytes (decoded).
    pub min_hash_len: usize,
    /// Longest accepted hash output, in bytes (decoded).
    pub max_hash_len: usize,
}

impl VerifyBounds {
    /// The default bounds (D43): string ≤ 256 bytes, m ≤ 262144 KiB (256 MiB),
    /// t ≤ 16, p ≤ 16, salt 8–48 bytes, hash 16–64 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::password::VerifyBounds;
    ///
    /// let bounds = VerifyBounds::DEFAULT;
    /// assert_eq!((bounds.max_m_kib, bounds.max_t, bounds.max_p), (262_144, 16, 16));
    /// assert_eq!((bounds.min_salt_len, bounds.max_salt_len), (8, 48));
    /// assert_eq!((bounds.min_hash_len, bounds.max_hash_len), (16, 64));
    /// ```
    pub const DEFAULT: Self = Self {
        max_phc_len: 256,
        max_m_kib: 262_144,
        max_t: 16,
        max_p: 16,
        min_salt_len: 8,
        max_salt_len: 48,
        min_hash_len: 16,
        max_hash_len: 64,
    };
}

/// Argon2id password hashing implemented by a backend (SPI). Associated functions only.
///
/// # Examples
///
/// ```
/// // Applications hash through `lunecrypto::password`, which draws the salt.
/// use lunecrypto_core::password::Argon2Params;
///
/// assert_eq!(Argon2Params::DEFAULT.m_kib, 19456);
/// ```
pub trait PasswordHash {
    /// Hashes `password` with `salt` under `params` and returns the PHC string
    /// `$argon2id$v=19$m=<m>,t=<t>,p=<p>$<salt>$<hash>` (32-byte output, unpadded
    /// standard base64).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `params` is out of the range the backend accepts
    /// (`t = 0`, `p = 0` or `m_kib < 8 · p` at least).
    ///
    /// # Security
    ///
    /// The salt must be fresh and random for each password; the facade draws it from the
    /// `Rng`. Takes the password, which it does not keep.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::password::Argon2Params;
    ///
    /// let cheap = Argon2Params { m_kib: 64, t: 1, p: 1 };
    /// assert!(cheap.m_kib >= 8 * cheap.p);
    /// ```
    fn hash(password: &[u8], salt: &[u8; 16], params: &Argon2Params) -> Result<String, Error>;

    /// Checks `password` against the stored PHC string `phc`.
    ///
    /// The string's parameters are parsed and checked against `bounds` and the fixed
    /// rules of [`VerifyBounds`] before any hashing; the output is compared in constant
    /// time.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure: a malformed string, one outside `bounds` or
    /// the fixed rules, or a wrong password.
    ///
    /// # Security
    ///
    /// `phc` is stored data and may be hostile; `bounds` caps the work it can demand.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::password::VerifyBounds;
    ///
    /// // Verification refuses strings longer than this before parsing them.
    /// assert_eq!(VerifyBounds::DEFAULT.max_phc_len, 256);
    /// ```
    fn verify(password: &[u8], phc: &str, bounds: &VerifyBounds) -> Result<(), Error>;
}
