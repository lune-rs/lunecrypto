//! Key-agreement keys and the key-agreement backend trait (SPI).
//!
//! A secret key is its standard 32-byte encoding (RFC 7748 for X25519, D40); a public
//! key is its standard encoding, checked for length only. The algorithm facts are
//! associated consts of the secret key type, behind the sealed [`KexKey`] trait (D30).
//! Backends implement [`KeyAgreement`] on a unit struct.
//!
//! # When to use
//!
//! To read the facts of a key-agreement key type ([`KexKey`]), or to write a backend
//! adapter that implements [`KeyAgreement`].
//!
//! # When not to use
//!
//! Applications do not call [`KeyAgreement`]: use `lunecrypto::kex`. Core examples read
//! the key facts only, because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::kex::{KexKey, X25519SecretKey};
//!
//! assert_eq!(X25519SecretKey::PUBLIC_KEY_LEN, 32);
//! ```

use crate::secret::{fixed_key, public_key};
use crate::{Error, PublicKeyBytes, Secret, sealed};

/// The facts of one key-agreement algorithm, carried by its secret key type. Sealed:
/// only core defines key-agreement key types.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::kex::{KexKey, X25519SecretKey};
///
/// assert_eq!(X25519SecretKey::SEED_LEN, 32);
/// ```
pub trait KexKey: sealed::Sealed {
    /// Length in bytes of the secret key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kex::{KexKey, X25519SecretKey};
    ///
    /// assert_eq!(X25519SecretKey::SEED_LEN, 32);
    /// ```
    const SEED_LEN: usize;
    /// Length in bytes of the public key's encoding.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kex::{KexKey, X25519SecretKey};
    ///
    /// assert_eq!(X25519SecretKey::PUBLIC_KEY_LEN, 32);
    /// ```
    const PUBLIC_KEY_LEN: usize;

    /// The raw secret key bytes, `SEED_LEN` long.
    ///
    /// # Security
    ///
    /// Exports the raw secret key. Meant for backends; do not log it or store it
    /// unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kex::{KexKey, X25519SecretKey};
    ///
    /// let key = X25519SecretKey::from_bytes([1u8; 32]);
    /// assert_eq!(KexKey::expose_secret(&key).len(), X25519SecretKey::SEED_LEN);
    /// ```
    fn expose_secret(&self) -> &[u8];
}

/// One key-agreement algorithm implemented by a backend (SPI). Associated functions
/// only: a backend holds no state.
///
/// # Examples
///
/// ```
/// // Applications agree through `lunecrypto::kex`; the SPI fixes the sizes.
/// use lunecrypto_core::kex::{KexKey, X25519SecretKey};
///
/// assert_eq!(X25519SecretKey::PUBLIC_KEY_LEN, 32);
/// ```
pub trait KeyAgreement {
    /// The core secret key type, which fixes the algorithm.
    type SecretKey: KexKey;
    /// The core public key type of the same algorithm.
    type PublicKey: PublicKeyBytes;

    /// The public key of `key`.
    ///
    /// Infallible: the vendor derivation is infallible (D41).
    ///
    /// # Security
    ///
    /// Takes key material; returns public data.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kex::{KexKey, X25519PublicKey, X25519SecretKey};
    ///
    /// let encoding = X25519PublicKey::from_bytes([9u8; 32]);
    /// assert_eq!(encoding.as_bytes().len(), X25519SecretKey::PUBLIC_KEY_LEN);
    /// ```
    fn public_key(key: &Self::SecretKey) -> Self::PublicKey;

    /// Computes the 32-byte shared secret of `key` and the peer's public key `peer`.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if `peer` does not decode, or if the result is not
    /// contributory (an all-zero shared secret from a low-order peer key, D46).
    ///
    /// # Security
    ///
    /// Takes key material and a public key from outside; returns a secret. Feed the
    /// result through a KDF before using it as a key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto_core::kex::X25519PublicKey;
    ///
    /// // An all-zero peer key gives an all-zero secret, which is refused.
    /// let peer = X25519PublicKey::try_from_slice(&[0u8; 32])?;
    /// assert_eq!(peer.as_bytes(), &[0u8; 32]);
    /// # Ok::<(), Error>(())
    /// ```
    fn agree(key: &Self::SecretKey, peer: &Self::PublicKey) -> Result<Secret<32>, Error>;
}

fixed_key! {
    /// An X25519 secret key: its 32-byte encoding (RFC 7748).
    X25519SecretKey, 32, "lunecrypto_core::kex::X25519SecretKey"
}

public_key! {
    /// An X25519 public key: its 32-byte encoding (RFC 7748).
    X25519PublicKey, 32, "lunecrypto_core::kex::X25519PublicKey"
}

impl sealed::Sealed for X25519SecretKey {}

impl KexKey for X25519SecretKey {
    const SEED_LEN: usize = 32;
    const PUBLIC_KEY_LEN: usize = 32;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
