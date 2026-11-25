//! AEAD keys and the AEAD backend trait (SPI).
//!
//! The algorithm facts (suite id, key, nonce and tag length) are associated consts of
//! the core key type, behind the sealed [`AeadKey`] trait, so every backend agrees on
//! them (D30); the suite id lives on [`BoxAeadKey`], which only the AEAD box suites
//! implement. Backends implement [`Aead`] on a unit struct.
//!
//! # When to use
//!
//! To read the algorithm facts of a key type ([`AeadKey`]), or to write a backend adapter
//! that implements [`Aead`].
//!
//! # When not to use
//!
//! Applications do not call [`Aead`]: its `encrypt` takes a caller-chosen nonce, which is
//! hazmat. Use `lunecrypto::aead`, which draws a fresh nonce for every message. Core
//! examples run through the facade because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::aead::xchacha20poly1305::Key;
//! use lunecrypto_core::aead::AeadKey;
//!
//! assert_eq!(Key::NONCE_LEN, 24);
//! assert_eq!(Key::TAG_LEN, 16);
//! ```

use alloc::vec::Vec;

use crate::secret::fixed_key;
use crate::wire::SuiteId;
use crate::{Error, SecretVec, sealed};

/// The facts of one AEAD algorithm, carried by its key type. Sealed: only core
/// defines AEAD key types.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::aead::{AeadKey, Aes256GcmKey};
///
/// assert_eq!(Aes256GcmKey::KEY_LEN, 32);
/// assert_eq!(Aes256GcmKey::NONCE_LEN, 12);
/// ```
pub trait AeadKey: sealed::Sealed {
    /// Key length in bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::aead::{AeadKey, XChaCha20Poly1305Key};
    ///
    /// assert_eq!(XChaCha20Poly1305Key::KEY_LEN, 32);
    /// ```
    const KEY_LEN: usize;
    /// Nonce length in bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::aead::{AeadKey, XChaCha20Poly1305Key};
    ///
    /// assert_eq!(XChaCha20Poly1305Key::NONCE_LEN, 24);
    /// ```
    const NONCE_LEN: usize;
    /// Tag length in bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::aead::{AeadKey, Aes256GcmKey};
    ///
    /// assert_eq!(Aes256GcmKey::TAG_LEN, 16);
    /// ```
    const TAG_LEN: usize;

    /// The raw key bytes, `KEY_LEN` long.
    ///
    /// # Security
    ///
    /// Exports the raw key. Meant for backends; do not log it or store it unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::aead::{AeadKey, Aes256GcmKey};
    ///
    /// let key = Aes256GcmKey::from_bytes([1u8; 32]);
    /// assert_eq!(AeadKey::expose_secret(&key).len(), Aes256GcmKey::KEY_LEN);
    /// ```
    fn expose_secret(&self) -> &[u8];
}

/// An AEAD key type that has a lunecrypto suite id, so the AEAD box v1
/// ([`crate::aead_box`]) can carry it. Sealed: only core defines it, and only the box
/// suites (XChaCha20-Poly1305 `0x0001`, AES-256-GCM `0x0002`) implement it.
///
/// The MLS primitives ([`ChaCha20Poly1305Key`], [`Aes128GcmKey`]) are [`AeadKey`]s
/// without a suite id: they are not lunecrypto wire formats, so the box refuses them at
/// compile time:
///
/// ```compile_fail,E0277
/// use lunecrypto_core::aead::ChaCha20Poly1305Key;
/// use lunecrypto_core::aead_box::header;
///
/// let _ = header::<ChaCha20Poly1305Key>();
/// ```
///
/// ```compile_fail,E0277
/// use lunecrypto_core::aead::Aes128GcmKey;
/// use lunecrypto_core::aead_box::header;
///
/// let _ = header::<Aes128GcmKey>();
/// ```
///
/// # Examples
///
/// ```
/// use lunecrypto_core::aead::{BoxAeadKey, XChaCha20Poly1305Key};
/// use lunecrypto_core::aead_box::header;
/// use lunecrypto_core::wire::SuiteId;
///
/// assert_eq!(XChaCha20Poly1305Key::SUITE, SuiteId::AEAD_XCHACHA20POLY1305);
/// assert_eq!(header::<XChaCha20Poly1305Key>(), [0x01, 0x00, 0x01]);
/// ```
pub trait BoxAeadKey: AeadKey {
    /// The suite id written into the AEAD box header.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::aead::{Aes256GcmKey, BoxAeadKey};
    /// use lunecrypto_core::wire::SuiteId;
    ///
    /// assert_eq!(Aes256GcmKey::SUITE, SuiteId::AEAD_AES256GCM);
    /// ```
    const SUITE: SuiteId;
}

/// One AEAD algorithm implemented by a backend (SPI). Associated functions only: a
/// backend holds no state.
///
/// # Examples
///
/// ```
/// // The facade's `seal` and `open` call this trait on the backend's suite types.
/// use lunecrypto::aead;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = aead::generate_key()?;
/// let sealed = aead::seal(&key, b"hello", b"")?;
/// assert_eq!(aead::open(&key, &sealed, b"")?.expose_secret(), b"hello");
/// # Ok(())
/// # }
/// ```
pub trait Aead {
    /// The core key type, which fixes the algorithm.
    type Key: AeadKey;

    /// Hazmat: encrypts with a caller-chosen nonce and returns `ciphertext ‖ tag`.
    ///
    /// The nonce must never repeat for a key: a repeat breaks confidentiality and
    /// authenticity. Applications use the facade's `lunecrypto::aead::seal`, which draws
    /// a fresh random nonce and never exposes this function.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `nonce.len() != Self::Key::NONCE_LEN`.
    ///
    /// # Security
    ///
    /// Takes key material. Nonce uniqueness is the caller's whole responsibility.
    ///
    /// # Examples
    ///
    /// ```
    /// // Applications never pass a nonce: `seal` draws a fresh one and writes it into the
    /// // box (24 bytes after the 3-byte header for the default suite).
    /// use lunecrypto::aead;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = aead::generate_key()?;
    /// let sealed = aead::seal(&key, b"hello", b"")?;
    /// assert_eq!(sealed.len(), 3 + 24 + 5 + 16);
    /// # Ok(())
    /// # }
    /// ```
    fn encrypt(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error>;

    /// Verifies and decrypts `ciphertext ‖ tag`.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure: wrong nonce length, input shorter than the
    /// tag, or a failed tag check.
    ///
    /// # Security
    ///
    /// Takes key material. The plaintext is returned only after the tag verified.
    ///
    /// # Examples
    ///
    /// ```
    /// // `open` parses the box and calls this function with the nonce it carries.
    /// use lunecrypto::{Error, aead};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let key = aead::generate_key()?;
    /// let mut sealed = aead::seal(&key, b"hello", b"")?;
    /// sealed[10] ^= 1;
    /// assert_eq!(aead::open(&key, &sealed, b"").map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    fn decrypt(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, Error>;
}

fixed_key! {
    /// An XChaCha20-Poly1305 key (32 bytes); suite `0x0001`.
    XChaCha20Poly1305Key, 32, "lunecrypto::aead::xchacha20poly1305::Key"
}

fixed_key! {
    /// An AES-256-GCM key (32 bytes); suite `0x0002`.
    Aes256GcmKey, 32, "lunecrypto::aead::aes256gcm::Key"
}

fixed_key! {
    /// A ChaCha20-Poly1305 key (32 bytes, RFC 8439: 12-byte nonce). Hazmat for the MLS
    /// provider (MLS suite `0x0003`); not an AEAD box suite, so it has no suite id and
    /// `lunecrypto::aead` does not offer it.
    ChaCha20Poly1305Key, 32, "lunecrypto_core::aead::ChaCha20Poly1305Key"
}

fixed_key! {
    /// An AES-128-GCM key (16 bytes, 12-byte nonce). Hazmat for the MLS provider (MLS suite
    /// `0x0001`); not an AEAD box suite, so it has no suite id and `lunecrypto::aead`
    /// refuses 128-bit keys.
    Aes128GcmKey, 16, "lunecrypto_core::aead::Aes128GcmKey"
}

impl sealed::Sealed for XChaCha20Poly1305Key {}
impl sealed::Sealed for Aes256GcmKey {}
impl sealed::Sealed for ChaCha20Poly1305Key {}
impl sealed::Sealed for Aes128GcmKey {}

impl BoxAeadKey for XChaCha20Poly1305Key {
    const SUITE: SuiteId = SuiteId::AEAD_XCHACHA20POLY1305;
}

impl BoxAeadKey for Aes256GcmKey {
    const SUITE: SuiteId = SuiteId::AEAD_AES256GCM;
}

impl AeadKey for XChaCha20Poly1305Key {
    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 24;
    const TAG_LEN: usize = 16;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl AeadKey for Aes256GcmKey {
    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl AeadKey for ChaCha20Poly1305Key {
    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl AeadKey for Aes128GcmKey {
    const KEY_LEN: usize = 16;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
