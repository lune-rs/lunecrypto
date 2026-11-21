//! KEM keys and the key-encapsulation backend trait (SPI).
//!
//! A decapsulation key is its standard seed (D40): ML-KEM 64 bytes `d ‖ z` (FIPS 203 seed
//! form), X-Wing 32 bytes (draft). An encapsulation key is its standard encoding, checked
//! for length only; the backend validates it when it encapsulates. The algorithm facts are
//! associated consts of the decapsulation key type, behind the sealed [`KemKey`] trait
//! (D30). Backends implement [`Kem`] on a unit struct.
//!
//! # When to use
//!
//! To read the facts of a KEM key type ([`KemKey`]), or to write a backend adapter that
//! implements [`Kem`].
//!
//! # When not to use
//!
//! Applications do not call [`Kem`]: use `lunecrypto::kem`. Core examples read the key
//! facts only, because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::kem::{KemKey, XWingDecapsulationKey};
//!
//! assert_eq!(XWingDecapsulationKey::SEED_LEN, 32);
//! assert_eq!(XWingDecapsulationKey::CIPHERTEXT_LEN, 1120);
//! ```

use alloc::vec::Vec;

use crate::secret::{fixed_key, public_key};
use crate::{Error, PublicKeyBytes, Rng, Secret, sealed};

/// The facts of one KEM, carried by its decapsulation key type. Sealed: only core
/// defines KEM key types.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::kem::{KemKey, MlKem768DecapsulationKey};
///
/// assert_eq!(MlKem768DecapsulationKey::SEED_LEN, 64);
/// assert_eq!(MlKem768DecapsulationKey::ENCAPSULATION_KEY_LEN, 1184);
/// ```
pub trait KemKey: sealed::Sealed {
    /// Length in bytes of the decapsulation key (its seed).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kem::{KemKey, MlKem1024DecapsulationKey};
    ///
    /// assert_eq!(MlKem1024DecapsulationKey::SEED_LEN, 64);
    /// ```
    const SEED_LEN: usize;
    /// Length in bytes of the encapsulation key's encoding.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kem::{KemKey, MlKem1024DecapsulationKey};
    ///
    /// assert_eq!(MlKem1024DecapsulationKey::ENCAPSULATION_KEY_LEN, 1568);
    /// ```
    const ENCAPSULATION_KEY_LEN: usize;
    /// Length in bytes of a ciphertext.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kem::{KemKey, MlKem768DecapsulationKey};
    ///
    /// assert_eq!(MlKem768DecapsulationKey::CIPHERTEXT_LEN, 1088);
    /// ```
    const CIPHERTEXT_LEN: usize;

    /// The raw seed bytes, `SEED_LEN` long.
    ///
    /// # Security
    ///
    /// Exports the raw decapsulation key. Meant for backends; do not log it or store it
    /// unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kem::{KemKey, XWingDecapsulationKey};
    ///
    /// let key = XWingDecapsulationKey::from_bytes([1u8; 32]);
    /// assert_eq!(KemKey::expose_secret(&key).len(), XWingDecapsulationKey::SEED_LEN);
    /// ```
    fn expose_secret(&self) -> &[u8];
}

/// One KEM implemented by a backend (SPI). Associated functions only: a backend holds
/// no state.
///
/// Error mapping (D41): wrong-length or undecodable key or ciphertext bytes are
/// [`Error::Rejected`]; a failed `Rng` is [`Error::Rng`]. Decapsulation of a well-formed
/// but tampered ciphertext succeeds with an unrelated secret (implicit rejection, FIPS 203).
///
/// # Examples
///
/// ```
/// // Applications encapsulate through `lunecrypto::kem`; the SPI fixes the sizes.
/// use lunecrypto_core::kem::{KemKey, MlKem1024DecapsulationKey};
///
/// assert_eq!(MlKem1024DecapsulationKey::CIPHERTEXT_LEN, 1568);
/// ```
pub trait Kem {
    /// The core decapsulation key type, which fixes the algorithm.
    type DecapsulationKey: KemKey;
    /// The core encapsulation key type of the same algorithm.
    type EncapsulationKey: PublicKeyBytes;

    /// The encapsulation key of `key`.
    ///
    /// Infallible: every vendor derivation from a seed is infallible (D41).
    ///
    /// # Security
    ///
    /// Takes key material; returns public data.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kem::{KemKey, XWingDecapsulationKey, XWingEncapsulationKey};
    ///
    /// let encoding = XWingEncapsulationKey::from_bytes([0u8; 1216]);
    /// assert_eq!(encoding.as_bytes().len(), XWingDecapsulationKey::ENCAPSULATION_KEY_LEN);
    /// ```
    fn encapsulation_key(key: &Self::DecapsulationKey) -> Self::EncapsulationKey;

    /// Encapsulates a fresh shared secret to `key`: returns the ciphertext
    /// (`CIPHERTEXT_LEN` bytes) and the 32-byte shared secret.
    ///
    /// # Errors
    ///
    /// - [`Error::Rejected`] if `key` does not decode or fails the algorithm's checks
    ///   (the ML-KEM modulus check, FIPS 203 §7.2).
    /// - [`Error::Rng`] if `rng` failed, whatever error it returned.
    ///
    /// # Security
    ///
    /// Takes a key from outside; returns a secret. The randomness decides the secret, so
    /// `rng` must be the backend's `OsRng` outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kem::{KemKey, MlKem768DecapsulationKey};
    ///
    /// // The ciphertext always has exactly this length.
    /// assert_eq!(MlKem768DecapsulationKey::CIPHERTEXT_LEN, 1088);
    /// ```
    fn encapsulate(
        key: &Self::EncapsulationKey,
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Secret<32>), Error>;

    /// Decapsulates `ct` with `key` and returns the 32-byte shared secret.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if `ct` is not exactly `CIPHERTEXT_LEN` bytes. A ciphertext of
    /// the right length always decapsulates: a tampered one gives an unrelated secret
    /// (implicit rejection), so the peers' later use of the secret detects it.
    ///
    /// # Security
    ///
    /// Takes key material; the ciphertext comes from outside and may be hostile.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kem::{KemKey, XWingDecapsulationKey};
    ///
    /// // A ciphertext of any other length is refused.
    /// assert_eq!(XWingDecapsulationKey::CIPHERTEXT_LEN, 1120);
    /// ```
    fn decapsulate(key: &Self::DecapsulationKey, ct: &[u8]) -> Result<Secret<32>, Error>;
}

fixed_key! {
    /// An ML-KEM-768 decapsulation key: its 64-byte seed `d ‖ z` (FIPS 203).
    MlKem768DecapsulationKey, 64, "lunecrypto_core::kem::MlKem768DecapsulationKey"
}

fixed_key! {
    /// An ML-KEM-1024 decapsulation key: its 64-byte seed `d ‖ z` (FIPS 203).
    MlKem1024DecapsulationKey, 64, "lunecrypto_core::kem::MlKem1024DecapsulationKey"
}

fixed_key! {
    /// An X-Wing decapsulation key: its 32-byte seed (X-Wing draft).
    XWingDecapsulationKey, 32, "lunecrypto_core::kem::XWingDecapsulationKey"
}

public_key! {
    /// An ML-KEM-768 encapsulation key: its 1184-byte encoding (FIPS 203).
    MlKem768EncapsulationKey, 1184, "lunecrypto_core::kem::MlKem768EncapsulationKey"
}

public_key! {
    /// An ML-KEM-1024 encapsulation key: its 1568-byte encoding (FIPS 203).
    MlKem1024EncapsulationKey, 1568, "lunecrypto_core::kem::MlKem1024EncapsulationKey"
}

public_key! {
    /// An X-Wing encapsulation key: its 1216-byte encoding (ML-KEM-768 ‖ X25519, X-Wing
    /// draft).
    XWingEncapsulationKey, 1216, "lunecrypto_core::kem::XWingEncapsulationKey"
}

impl sealed::Sealed for MlKem768DecapsulationKey {}
impl sealed::Sealed for MlKem1024DecapsulationKey {}
impl sealed::Sealed for XWingDecapsulationKey {}

impl KemKey for MlKem768DecapsulationKey {
    const SEED_LEN: usize = 64;
    const ENCAPSULATION_KEY_LEN: usize = 1184;
    const CIPHERTEXT_LEN: usize = 1088;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl KemKey for MlKem1024DecapsulationKey {
    const SEED_LEN: usize = 64;
    const ENCAPSULATION_KEY_LEN: usize = 1568;
    const CIPHERTEXT_LEN: usize = 1568;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl KemKey for XWingDecapsulationKey {
    const SEED_LEN: usize = 32;
    const ENCAPSULATION_KEY_LEN: usize = 1216;
    const CIPHERTEXT_LEN: usize = 1120;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
