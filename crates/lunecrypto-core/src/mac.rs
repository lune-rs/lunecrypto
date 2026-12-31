//! MAC keys and the MAC backend trait (SPI).
//!
//! # When to use
//!
//! To read the facts of a MAC key type ([`MacKey`]), or to write a backend adapter that
//! implements [`Mac`].
//!
//! # When not to use
//!
//! Applications do not call [`Mac`]: use `lunecrypto::mac`. Core examples run through the
//! facade because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::mac::{HmacSha256Key, MacKey};
//!
//! assert_eq!(HmacSha256Key::TAG_LEN, 32);
//! ```

use core::fmt;

use subtle::ConstantTimeEq as _;

use crate::{Error, Rng, SecretVec, sealed};

/// The facts of one MAC algorithm, carried by its key type. Sealed: only core defines
/// MAC key types.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::mac::{HmacSha256Key, MacKey};
///
/// assert_eq!(HmacSha256Key::TAG_LEN, 32);
/// ```
pub trait MacKey: sealed::Sealed {
    /// Tag length in bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::mac::{HmacSha256Key, MacKey};
    ///
    /// assert_eq!(HmacSha256Key::TAG_LEN, 32);
    /// ```
    const TAG_LEN: usize;

    /// The raw key bytes.
    ///
    /// # Security
    ///
    /// Exports the raw key. Meant for backends; do not log it or store it unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::mac::{HmacSha256Key, MacKey};
    ///
    /// let key = HmacSha256Key::from_bytes([1u8; 32]);
    /// assert_eq!(MacKey::expose_secret(&key).len(), 32);
    /// ```
    fn expose_secret(&self) -> &[u8];
}

/// One MAC algorithm implemented by a backend (SPI). Associated functions only.
///
/// # Examples
///
/// ```
/// // The facade's `mac` functions call this trait on the backend's HMAC type.
/// use lunecrypto::mac;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = mac::generate_key()?;
/// let tag = mac::compute(&key, b"message")?;
/// mac::verify(&key, b"message", tag.as_bytes())?;
/// # Ok(())
/// # }
/// ```
pub trait Mac {
    /// The core key type, which fixes the algorithm.
    type Key: MacKey;
    /// The tag, a byte array of `Self::Key::TAG_LEN` bytes.
    type Tag: AsRef<[u8]> + Copy;

    /// Computes the tag of `data`.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the backend refuses the key bytes. Never returns a
    /// placeholder tag on failure (D39).
    ///
    /// # Security
    ///
    /// Takes key material. Compare tags only through [`Mac::verify`] or a constant-time
    /// comparison.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = mac::hmac_sha256::Key::try_from_slice(b"key")?;
    /// let tag = mac::hmac_sha256::compute(&key, b"data")?;
    /// assert_eq!(tag.as_bytes().len(), 32);
    /// # Ok(())
    /// # }
    /// ```
    fn compute(key: &Self::Key, data: &[u8]) -> Result<Self::Tag, Error>;

    /// Checks `tag` against the tag of `data`, in constant time.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if `tag` is not exactly `TAG_LEN` bytes or does not match.
    ///
    /// # Security
    ///
    /// Takes key material. A truncated tag is refused, never compared as a prefix.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::{Error, mac};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let key = mac::generate_key()?;
    /// let tag = mac::compute(&key, b"data")?;
    /// assert_eq!(mac::verify(&key, b"data", &tag.as_bytes()[..16]), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    fn verify(key: &Self::Key, data: &[u8], tag: &[u8]) -> Result<(), Error>;
}

/// An HMAC-SHA-256 key: any length of at least one byte; [`HmacSha256Key::generate`]
/// makes 32.
///
/// # Security
///
/// Key material: zeroized on drop, `Debug` is redacted, no `Clone`, `Copy` or
/// `Display`, constant-time equality.
///
/// # Examples
///
/// ```
/// use lunecrypto::mac::hmac_sha256::Key;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = Key::try_from_slice(b"any length of at least one byte")?;
/// assert_eq!(format!("{key:?}"), "HmacSha256Key([redacted])");
/// # Ok(())
/// # }
/// ```
pub struct HmacSha256Key(SecretVec);

impl HmacSha256Key {
    /// Length in bytes of a generated key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::hmac_sha256::Key;
    ///
    /// assert_eq!(Key::GENERATED_LEN, 32);
    /// ```
    pub const GENERATED_LEN: usize = 32;

    /// Wraps a 32-byte key.
    ///
    /// # Security
    ///
    /// The array is copied in; the caller's copy is not zeroized.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::hmac_sha256::Key;
    ///
    /// assert_eq!(Key::from_bytes([1u8; 32]).expose_secret().len(), 32);
    /// ```
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretVec::from_slice(&bytes))
    }

    /// Copies key bytes of any non-zero length from a slice.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the slice is empty.
    ///
    /// # Security
    ///
    /// The source slice is not zeroized; that stays the caller's job.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mac::hmac_sha256::Key;
    ///
    /// assert!(Key::try_from_slice(b"k").is_ok());
    /// assert_eq!(Key::try_from_slice(b"").map(|_| ()), Err(Error::Rejected));
    /// ```
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::Rejected);
        }
        Ok(Self(SecretVec::from_slice(bytes)))
    }

    /// Generates a fresh 32-byte key from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed, whatever error it returned.
    ///
    /// # Security
    ///
    /// The key is only as good as `rng`; use the backend's `OsRng` outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::hmac_sha256::Key;
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = Key::generate(&mut OsRng)?;
    /// assert_eq!(key.expose_secret().len(), 32);
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut key = SecretVec::zeroed(Self::GENERATED_LEN);
        // Any failed draw is `Error::Rng`, whatever error the injected `Rng` returned.
        rng.try_fill_bytes(key.expose_secret_mut())
            .map_err(|_| Error::Rng)?;
        Ok(Self(key))
    }

    /// The raw key bytes.
    ///
    /// # Security
    ///
    /// Exports the raw key. Do not log it or store it unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::hmac_sha256::Key;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = Key::try_from_slice(b"key")?;
    /// assert_eq!(key.expose_secret(), b"key");
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl fmt::Debug for HmacSha256Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("HmacSha256Key").field(&self.0).finish()
    }
}

impl PartialEq for HmacSha256Key {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.expose_secret().ct_eq(other.0.expose_secret()))
    }
}

impl Eq for HmacSha256Key {}

// The inner `SecretVec` zeroizes on drop.
impl zeroize::ZeroizeOnDrop for HmacSha256Key {}

impl sealed::Sealed for HmacSha256Key {}

impl MacKey for HmacSha256Key {
    const TAG_LEN: usize = 32;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

/// An HMAC-SHA-512 key: any length of at least one byte; [`HmacSha512Key::generate`]
/// makes 64.
///
/// # Security
///
/// Key material: zeroized on drop, `Debug` is redacted, no `Clone`, `Copy` or
/// `Display`, constant-time equality.
///
/// # Examples
///
/// ```
/// use lunecrypto::mac::hmac_sha512::Key;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = Key::try_from_slice(b"any length of at least one byte")?;
/// assert_eq!(format!("{key:?}"), "HmacSha512Key([redacted])");
/// # Ok(())
/// # }
/// ```
pub struct HmacSha512Key(SecretVec);

impl HmacSha512Key {
    /// Length in bytes of a generated key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::hmac_sha512::Key;
    ///
    /// assert_eq!(Key::GENERATED_LEN, 64);
    /// ```
    pub const GENERATED_LEN: usize = 64;

    /// Wraps a 64-byte key.
    ///
    /// # Security
    ///
    /// The array is copied in; the caller's copy is not zeroized.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::hmac_sha512::Key;
    ///
    /// assert_eq!(Key::from_bytes([1u8; 64]).expose_secret().len(), 64);
    /// ```
    #[must_use]
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(SecretVec::from_slice(&bytes))
    }

    /// Copies key bytes of any non-zero length from a slice. A key longer than the
    /// 128-byte block is hashed by HMAC (RFC 2104), never refused.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the slice is empty.
    ///
    /// # Security
    ///
    /// The source slice is not zeroized; that stays the caller's job.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mac::hmac_sha512::Key;
    ///
    /// assert!(Key::try_from_slice(b"k").is_ok());
    /// assert_eq!(Key::try_from_slice(b"").map(|_| ()), Err(Error::Rejected));
    /// ```
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::Rejected);
        }
        Ok(Self(SecretVec::from_slice(bytes)))
    }

    /// Generates a fresh 64-byte key from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed, whatever error it returned.
    ///
    /// # Security
    ///
    /// The key is only as good as `rng`; use the backend's `OsRng` outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::hmac_sha512::Key;
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = Key::generate(&mut OsRng)?;
    /// assert_eq!(key.expose_secret().len(), 64);
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut key = SecretVec::zeroed(Self::GENERATED_LEN);
        rng.try_fill_bytes(key.expose_secret_mut())
            .map_err(|_| Error::Rng)?;
        Ok(Self(key))
    }

    /// The raw key bytes.
    ///
    /// # Security
    ///
    /// Exports the raw key. Do not log it or store it unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::hmac_sha512::Key;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = Key::try_from_slice(b"key")?;
    /// assert_eq!(key.expose_secret(), b"key");
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl fmt::Debug for HmacSha512Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("HmacSha512Key").field(&self.0).finish()
    }
}

impl PartialEq for HmacSha512Key {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.expose_secret().ct_eq(other.0.expose_secret()))
    }
}

impl Eq for HmacSha512Key {}

// The inner `SecretVec` zeroizes on drop.
impl zeroize::ZeroizeOnDrop for HmacSha512Key {}

impl sealed::Sealed for HmacSha512Key {}

impl MacKey for HmacSha512Key {
    const TAG_LEN: usize = 64;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// A legacy HMAC-SHA-1 key: any length of at least one byte;
/// [`LegacyHmacSha1Key::generate`] makes 20.
///
/// # Security
///
/// Key material: zeroized on drop, `Debug` is redacted, no `Clone`, `Copy` or
/// `Display`, constant-time equality.
///
/// # Examples
///
/// ```
/// use lunecrypto::mac::legacy_hmac_sha1::Key;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = Key::try_from_slice(b"any length of at least one byte")?;
/// assert_eq!(format!("{key:?}"), "LegacyHmacSha1Key([redacted])");
/// # Ok(())
/// # }
/// ```
pub struct LegacyHmacSha1Key(SecretVec);

impl LegacyHmacSha1Key {
    /// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
    ///
    /// Length in bytes of a generated key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::legacy_hmac_sha1::Key;
    ///
    /// assert_eq!(Key::GENERATED_LEN, 20);
    /// ```
    pub const GENERATED_LEN: usize = 20;

    /// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
    ///
    /// Wraps a 20-byte key.
    ///
    /// # Security
    ///
    /// The array is copied in; the caller's copy is not zeroized.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::legacy_hmac_sha1::Key;
    ///
    /// assert_eq!(Key::from_bytes([1u8; 20]).expose_secret().len(), 20);
    /// ```
    #[must_use]
    pub fn from_bytes(bytes: [u8; 20]) -> Self {
        Self(SecretVec::from_slice(&bytes))
    }

    /// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
    ///
    /// Copies key bytes of any non-zero length from a slice. A key longer than the 64-byte
    /// block is hashed by HMAC (RFC 2104), never refused.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the slice is empty.
    ///
    /// # Security
    ///
    /// The source slice is not zeroized; that stays the caller's job.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mac::legacy_hmac_sha1::Key;
    ///
    /// assert!(Key::try_from_slice(b"k").is_ok());
    /// assert_eq!(Key::try_from_slice(b"").map(|_| ()), Err(Error::Rejected));
    /// ```
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::Rejected);
        }
        Ok(Self(SecretVec::from_slice(bytes)))
    }

    /// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
    ///
    /// Generates a fresh 20-byte key from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed, whatever error it returned.
    ///
    /// # Security
    ///
    /// The key is only as good as `rng`; use the backend's `OsRng` outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::legacy_hmac_sha1::Key;
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = Key::generate(&mut OsRng)?;
    /// assert_eq!(key.expose_secret().len(), 20);
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut key = SecretVec::zeroed(Self::GENERATED_LEN);
        rng.try_fill_bytes(key.expose_secret_mut())
            .map_err(|_| Error::Rng)?;
        Ok(Self(key))
    }

    /// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
    ///
    /// The raw key bytes.
    ///
    /// # Security
    ///
    /// Exports the raw key. Do not log it or store it unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mac::legacy_hmac_sha1::Key;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = Key::try_from_slice(b"key")?;
    /// assert_eq!(key.expose_secret(), b"key");
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl fmt::Debug for LegacyHmacSha1Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LegacyHmacSha1Key").field(&self.0).finish()
    }
}

impl PartialEq for LegacyHmacSha1Key {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.expose_secret().ct_eq(other.0.expose_secret()))
    }
}

impl Eq for LegacyHmacSha1Key {}

// The inner `SecretVec` zeroizes on drop.
impl zeroize::ZeroizeOnDrop for LegacyHmacSha1Key {}

impl sealed::Sealed for LegacyHmacSha1Key {}

impl MacKey for LegacyHmacSha1Key {
    const TAG_LEN: usize = 20;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
