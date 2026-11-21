//! AEAD keys and the AEAD backend trait (SPI).
//!
//! The algorithm facts (suite id, key, nonce and tag length) are associated consts of
//! the core key type, behind the sealed [`AeadKey`] trait, so every backend agrees on
//! them (D30). Backends implement [`Aead`] on a unit struct.

use alloc::vec::Vec;

use crate::secret::fixed_key;
use crate::wire::SuiteId;
use crate::{Error, SecretVec, sealed};

/// The facts of one AEAD algorithm, carried by its key type. Sealed: only core
/// defines AEAD key types.
pub trait AeadKey: sealed::Sealed {
    /// The suite id written into the AEAD box header.
    const SUITE: SuiteId;
    /// Key length in bytes.
    const KEY_LEN: usize;
    /// Nonce length in bytes.
    const NONCE_LEN: usize;
    /// Tag length in bytes.
    const TAG_LEN: usize;

    /// The raw key bytes, `KEY_LEN` long.
    ///
    /// # Security
    ///
    /// Exports the raw key. Meant for backends; do not log it or store it unprotected.
    fn expose_secret(&self) -> &[u8];
}

/// One AEAD algorithm implemented by a backend (SPI). Associated functions only: a
/// backend holds no state.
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
    fn decrypt(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, Error>;
}

fixed_key! {
    /// An XChaCha20-Poly1305 key (32 bytes); suite `0x0001`.
    XChaCha20Poly1305Key, 32
}

fixed_key! {
    /// An AES-256-GCM key (32 bytes); suite `0x0002`.
    Aes256GcmKey, 32
}

impl sealed::Sealed for XChaCha20Poly1305Key {}
impl sealed::Sealed for Aes256GcmKey {}

impl AeadKey for XChaCha20Poly1305Key {
    const SUITE: SuiteId = SuiteId::AEAD_XCHACHA20POLY1305;
    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 24;
    const TAG_LEN: usize = 16;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl AeadKey for Aes256GcmKey {
    const SUITE: SuiteId = SuiteId::AEAD_AES256GCM;
    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = 16;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
