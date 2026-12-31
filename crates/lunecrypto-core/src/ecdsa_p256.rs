//! ECDSA over the NIST curve P-256 with SHA-256 (ES256), for compatibility only: the SPI a
//! backend implements and the checked key types. NIST deprecated P-256 on 2026-12-30 and
//! disallows new signatures with it after 2027.
//!
//! Use it only for a protocol that requires it (for example `WebAuthn`, COSE algorithm -7),
//! and ML-DSA for anything new: it is not post-quantum. Applications use
//! `lunecrypto::sign::ecdsa_p256`, which fills in the backend.
//!
//! # When to use
//!
//! When writing a backend: implement [`EcdsaP256Scheme`].
//!
//! # When not to use
//!
//! Applications import `lunecrypto`, not this crate.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::sign::ecdsa_p256;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = ecdsa_p256::generate_key()?;
//! let signature = ecdsa_p256::sign(&key, b"challenge")?;
//! let verifying_key = ecdsa_p256::verifying_key(&key)?;
//! assert_eq!(ecdsa_p256::verify(&verifying_key, b"challenge", &signature), Ok(()));
//! # Ok(())
//! # }
//! ```
//!
//! # Security
//!
//! The private key type is zeroized on drop, has a redacted `Debug`, no `Clone` and a
//! constant-time equality. A key exists only after the scheme has checked it.

use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use crate::{Error, Rng, SecretVec, secret::PUBLIC_KEY_DEBUG_PREFIX};

/// The longest DER encoding of an ES256 signature, in bytes.
///
/// # Examples
///
/// ```
/// assert_eq!(lunecrypto_core::ecdsa_p256::MAX_SIGNATURE_LEN, 72);
/// ```
pub const MAX_SIGNATURE_LEN: usize = 72;

/// Length of a private key: the scalar, big-endian.
const SIGNING_KEY_LEN: usize = 32;

/// Length of an uncompressed public key, `04 || x || y`.
const VERIFYING_KEY_LEN: usize = 65;

/// How often [`EcdsaP256SigningKey::generate`] draws again after a refused draw. A uniform
/// draw is refused with probability about 2^-32, so only a broken `Rng` gets this far.
const MAX_REDRAWS: usize = 8;

/// ECDSA P-256 with SHA-256, implemented by a backend (SPI). Associated functions only: a
/// backend holds no state.
///
/// The key types call [`check_signing_key`](Self::check_signing_key) and
/// [`check_verifying_key`](Self::check_verifying_key) before they exist, so the backend's own
/// parser is the only one and core does no curve arithmetic. There is no context argument: ES256
/// has none.
///
/// # Security
///
/// An implementation takes key material. It must refuse a zero or out-of-range scalar and a
/// point that is not an uncompressed point on the curve.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::Error;
/// use lunecrypto_core::ecdsa_p256::EcdsaP256Scheme;
///
/// fn refuses_a_zero_scalar<S: EcdsaP256Scheme>() -> bool {
///     S::check_signing_key(&[0; 32]) == Err(Error::Rejected)
/// }
/// ```
pub trait EcdsaP256Scheme: Sized {
    /// Checks that `key` is a private scalar: at least 1 and below the group order.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if it is not.
    ///
    /// # Security
    ///
    /// Takes key material.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::ecdsa_p256::EcdsaP256Scheme;
    ///
    /// fn check<S: EcdsaP256Scheme>(key: &[u8; 32]) -> Result<(), Error> {
    ///     S::check_signing_key(key)
    /// }
    /// ```
    fn check_signing_key(key: &[u8; 32]) -> Result<(), Error>;

    /// Checks that `key` is `04 || x || y` with `(x, y)` a point on the curve.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if it is not: any other first byte, a point off the curve or the
    /// identity.
    ///
    /// # Security
    ///
    /// The input is public data that may be hostile.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::ecdsa_p256::EcdsaP256Scheme;
    ///
    /// fn check<S: EcdsaP256Scheme>(key: &[u8; 65]) -> Result<(), Error> {
    ///     S::check_verifying_key(key)
    /// }
    /// ```
    fn check_verifying_key(key: &[u8; 65]) -> Result<(), Error>;

    /// The public key of `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the backend refuses a key it has checked before, which does not
    /// happen with a correct backend.
    ///
    /// # Security
    ///
    /// Takes key material; returns public data.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::ecdsa_p256::{
    ///     EcdsaP256Scheme, EcdsaP256SigningKey, EcdsaP256VerifyingKey,
    /// };
    ///
    /// fn public<S: EcdsaP256Scheme>(
    ///     key: &EcdsaP256SigningKey<S>,
    /// ) -> Result<EcdsaP256VerifyingKey<S>, Error> {
    ///     S::verifying_key(key)
    /// }
    /// ```
    fn verifying_key(key: &EcdsaP256SigningKey<Self>)
    -> Result<EcdsaP256VerifyingKey<Self>, Error>;

    /// Signs the SHA-256 hash of `msg` and returns a DER `Ecdsa-Sig-Value` of at most
    /// [`MAX_SIGNATURE_LEN`] bytes, with a low `s`.
    ///
    /// Signing is hedged: the nonce is derived as in RFC 6979 with 32 bytes from `rng` mixed
    /// in.
    ///
    /// # Errors
    ///
    /// - [`Error::Rng`] if `rng` failed, whatever error it returned; nothing is signed then.
    /// - [`Error::Rejected`] if the backend fails on a key it has checked (unreachable in
    ///   practice). Never a placeholder signature.
    ///
    /// # Security
    ///
    /// Takes key material.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::{Error, Rng};
    /// use lunecrypto_core::ecdsa_p256::{EcdsaP256Scheme, EcdsaP256SigningKey};
    ///
    /// fn sign<S: EcdsaP256Scheme>(
    ///     key: &EcdsaP256SigningKey<S>,
    ///     rng: &mut dyn Rng,
    /// ) -> Result<Vec<u8>, Error> {
    ///     S::sign(key, b"message", rng)
    /// }
    /// ```
    fn sign(
        key: &EcdsaP256SigningKey<Self>,
        msg: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error>;

    /// Verifies the DER signature `sig` over the SHA-256 hash of `msg`. A high and a low `s`
    /// are both accepted.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure: a signature that is not strict DER, a value out
    /// of range, or a signature that does not verify.
    ///
    /// # Security
    ///
    /// The signature and message come from outside and may be hostile. A signature is not a
    /// unique identifier of a message.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::ecdsa_p256::{EcdsaP256Scheme, EcdsaP256VerifyingKey};
    ///
    /// fn check<S: EcdsaP256Scheme>(
    ///     key: &EcdsaP256VerifyingKey<S>,
    ///     signature: &[u8],
    /// ) -> Result<(), Error> {
    ///     S::verify(key, b"message", signature)
    /// }
    /// ```
    fn verify(key: &EcdsaP256VerifyingKey<Self>, msg: &[u8], sig: &[u8]) -> Result<(), Error>;
}

/// An ES256 private key: the scalar, exactly 32 bytes big-endian, that the scheme `S` has
/// checked.
///
/// # Security
///
/// Key material: held on the heap and zeroized on drop, `Debug` is redacted, no `Clone`,
/// `Copy` or `Display`, constant-time equality. Do not log or store
/// [`expose_secret`](Self::expose_secret) unprotected.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ecdsa_p256::SigningKey;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = SigningKey::try_from_slice(&[7u8; 32])?;
/// assert_eq!(format!("{key:?}"), "EcdsaP256SigningKey([redacted])");
/// # Ok(())
/// # }
/// ```
pub struct EcdsaP256SigningKey<S> {
    // On the heap: a move of the key copies a pointer and leaves no secret behind, and the
    // drop wipes the one copy.
    scalar: SecretVec,
    scheme: PhantomData<fn() -> S>,
}

impl<S: EcdsaP256Scheme> EcdsaP256SigningKey<S> {
    /// Checks and copies a private key: exactly 32 bytes, big-endian.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the slice is not 32 bytes long, or the value is zero or not
    /// below the group order.
    ///
    /// # Security
    ///
    /// Takes key material. The source slice is not zeroized; that stays the caller's job.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::sign::ecdsa_p256::SigningKey;
    ///
    /// assert!(SigningKey::try_from_slice(&[7u8; 32]).is_ok());
    /// assert_eq!(SigningKey::try_from_slice(&[0u8; 32]).map(|_| ()), Err(Error::Rejected));
    /// assert_eq!(SigningKey::try_from_slice(&[7u8; 31]).map(|_| ()), Err(Error::Rejected));
    /// ```
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let scalar = <&[u8; SIGNING_KEY_LEN]>::try_from(bytes).map_err(|_| Error::Rejected)?;
        S::check_signing_key(scalar).map_err(|_| Error::Rejected)?;
        Ok(Self {
            scalar: SecretVec::from_slice(scalar),
            scheme: PhantomData,
        })
    }

    /// Generates a fresh key from `rng`: 32 bytes are drawn until the scheme accepts them, at
    /// most nine times.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed, whatever error it returned, or if every draw was
    /// refused (only a broken `rng` does that).
    ///
    /// # Security
    ///
    /// The key is only as good as `rng`; use the backend's `OsRng` outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::rng::OsRng;
    /// use lunecrypto::sign::ecdsa_p256::SigningKey;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = SigningKey::generate(&mut OsRng)?;
    /// assert_eq!(key.expose_secret().len(), 32);
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut scalar = SecretVec::zeroed(SIGNING_KEY_LEN);
        for _ in 0..=MAX_REDRAWS {
            rng.try_fill_bytes(scalar.expose_secret_mut())
                .map_err(|_| Error::Rng)?;
            let drawn = <&[u8; SIGNING_KEY_LEN]>::try_from(scalar.expose_secret());
            if drawn.is_ok_and(|bytes| S::check_signing_key(bytes).is_ok()) {
                return Ok(Self {
                    scalar,
                    scheme: PhantomData,
                });
            }
        }
        Err(Error::Rng)
    }

    /// The raw private key: 32 bytes, big-endian.
    ///
    /// # Security
    ///
    /// Exports the raw key. Do not log it or store it unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::sign::ecdsa_p256::SigningKey;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = SigningKey::try_from_slice(&[7u8; 32])?;
    /// assert_eq!(key.expose_secret(), &[7u8; 32]);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.scalar.expose_secret()
    }
}

impl<S> fmt::Debug for EcdsaP256SigningKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EcdsaP256SigningKey")
            .field(&self.scalar)
            .finish()
    }
}

impl<S> PartialEq for EcdsaP256SigningKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.scalar == other.scalar
    }
}

impl<S> Eq for EcdsaP256SigningKey<S> {}

// The inner `SecretVec` zeroizes on drop.
impl<S> zeroize::ZeroizeOnDrop for EcdsaP256SigningKey<S> {}

/// An ES256 public key: the uncompressed point `04 || x || y`, 65 bytes, that the scheme `S`
/// has checked.
///
/// # Security
///
/// Public data, safe to share, store and log. A signature proves who signed only if the key is
/// known to belong to that signer.
///
/// # Examples
///
/// ```
/// use lunecrypto::sign::ecdsa_p256;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = ecdsa_p256::generate_key()?;
/// let public = ecdsa_p256::verifying_key(&key)?;
/// let copy = ecdsa_p256::VerifyingKey::from_coordinates(&public.x(), &public.y())?;
/// assert_eq!(copy, public);
/// # Ok(())
/// # }
/// ```
pub struct EcdsaP256VerifyingKey<S> {
    encoded: [u8; VERIFYING_KEY_LEN],
    scheme: PhantomData<fn() -> S>,
}

impl<S: EcdsaP256Scheme> EcdsaP256VerifyingKey<S> {
    /// Checks and copies a public key: exactly 65 bytes, `04 || x || y`. Compressed and hybrid
    /// points are not accepted.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the slice is not 65 bytes long, does not start with `0x04`, or is
    /// not a point on the curve.
    ///
    /// # Security
    ///
    /// The input is public data that may be hostile.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::sign::ecdsa_p256::VerifyingKey;
    ///
    /// assert_eq!(VerifyingKey::try_from_slice(&[0u8; 65]).map(|_| ()), Err(Error::Rejected));
    /// ```
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let encoded = <&[u8; VERIFYING_KEY_LEN]>::try_from(bytes).map_err(|_| Error::Rejected)?;
        if encoded[0] != 0x04 {
            return Err(Error::Rejected);
        }
        S::check_verifying_key(encoded).map_err(|_| Error::Rejected)?;
        Ok(Self {
            encoded: *encoded,
            scheme: PhantomData,
        })
    }

    /// Checks and joins the two coordinates of a public key, each 32 bytes big-endian.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if `(x, y)` is not a point on the curve.
    ///
    /// # Security
    ///
    /// The input is public data that may be hostile.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::sign::ecdsa_p256::VerifyingKey;
    ///
    /// let key = VerifyingKey::from_coordinates(&[0; 32], &[0; 32]);
    /// assert_eq!(key.map(|_| ()), Err(Error::Rejected));
    /// ```
    pub fn from_coordinates(x: &[u8; 32], y: &[u8; 32]) -> Result<Self, Error> {
        let mut encoded = [0u8; VERIFYING_KEY_LEN];
        let source = core::iter::once(&0x04).chain(x).chain(y);
        for (out, byte) in encoded.iter_mut().zip(source) {
            *out = *byte;
        }
        Self::try_from_slice(&encoded)
    }
}

impl<S> EcdsaP256VerifyingKey<S> {
    /// The key as `04 || x || y`.
    ///
    /// # Security
    ///
    /// Public data; safe to share.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::sign::ecdsa_p256;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let public = ecdsa_p256::verifying_key(&ecdsa_p256::generate_key()?)?;
    /// assert_eq!(public.as_bytes()[0], 0x04);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 65] {
        &self.encoded
    }

    /// The x coordinate, big-endian (the COSE label -2 of an EC2 key).
    ///
    /// # Security
    ///
    /// Public data; safe to share.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::sign::ecdsa_p256;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let public = ecdsa_p256::verifying_key(&ecdsa_p256::generate_key()?)?;
    /// assert_eq!(public.x(), public.as_bytes()[1..33]);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn x(&self) -> [u8; 32] {
        self.coordinate(1)
    }

    /// The y coordinate, big-endian (the COSE label -3 of an EC2 key).
    ///
    /// # Security
    ///
    /// Public data; safe to share.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::sign::ecdsa_p256;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let public = ecdsa_p256::verifying_key(&ecdsa_p256::generate_key()?)?;
    /// assert_eq!(public.y(), public.as_bytes()[33..]);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn y(&self) -> [u8; 32] {
        self.coordinate(33)
    }

    fn coordinate(&self, start: usize) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (to, from) in out.iter_mut().zip(self.encoded.iter().skip(start)) {
            *to = *from;
        }
        out
    }
}

impl<S> Clone for EcdsaP256VerifyingKey<S> {
    fn clone(&self) -> Self {
        Self {
            encoded: self.encoded,
            scheme: PhantomData,
        }
    }
}

impl<S> fmt::Debug for EcdsaP256VerifyingKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EcdsaP256VerifyingKey(")?;
        for byte in self.encoded.iter().take(PUBLIC_KEY_DEBUG_PREFIX) {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("..)")
    }
}

impl<S> PartialEq for EcdsaP256VerifyingKey<S> {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl<S> Eq for EcdsaP256VerifyingKey<S> {}
