//! Secret containers: zeroize on drop, redacted `Debug`, constant-time equality.

use alloc::vec::Vec;
use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Rng};

/// A fixed-size secret of `N` bytes (D28).
///
/// # Security
///
/// The bytes are zeroized when the value is dropped. `Debug` prints `[redacted]`;
/// there is no `Display`, `Clone` or `Copy`, so the bytes are never copied or printed
/// by accident. Equality is constant-time. Read the bytes only through
/// [`Secret::expose_secret`], and do not keep copies of them.
///
/// # Examples
///
/// ```
/// use lunecrypto::Secret;
///
/// let secret = Secret::from_bytes([1u8, 2, 3, 4]);
/// assert_eq!(format!("{secret:?}"), "[redacted]");
/// assert_eq!(secret, Secret::from_bytes([1, 2, 3, 4]));
/// ```
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// Wraps `bytes` as a secret.
    ///
    /// # Security
    ///
    /// The array is moved in, but a copy the caller still holds is not zeroized.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Secret;
    ///
    /// let secret = Secret::from_bytes([9u8; 16]);
    /// assert_eq!(secret.expose_secret(), &[9u8; 16]);
    /// ```
    #[must_use]
    pub const fn from_bytes(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Copies `bytes` into a new secret.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if `bytes.len() != N`.
    ///
    /// # Security
    ///
    /// The source slice is not zeroized; that stays the caller's job.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::{Error, Secret};
    ///
    /// assert!(Secret::<4>::try_from_slice(&[1, 2, 3, 4]).is_ok());
    /// assert_eq!(Secret::<4>::try_from_slice(&[1, 2, 3]), Err(Error::Rejected));
    /// ```
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != N {
            return Err(Error::Rejected);
        }
        let mut secret = Self([0u8; N]);
        for (dst, src) in secret.0.iter_mut().zip(bytes) {
            *dst = *src;
        }
        Ok(secret)
    }

    /// Fills a new secret with `N` bytes drawn from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed, whatever error it returned; the partly filled
    /// buffer is zeroized.
    ///
    /// # Security
    ///
    /// The secret is only as good as `rng`; use the backend's `OsRng` outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Secret;
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let secret = Secret::<32>::generate(&mut OsRng)?;
    /// assert_eq!(secret.expose_secret().len(), 32);
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut secret = Self([0u8; N]);
        // Whatever error the source gave, a failed draw is `Error::Rng` (an injected `Rng`
        // may return any variant); the partly filled buffer is zeroized on drop.
        rng.try_fill_bytes(&mut secret.0).map_err(|_| Error::Rng)?;
        Ok(secret)
    }

    /// The secret bytes.
    ///
    /// # Security
    ///
    /// Returns the raw secret. Do not log it or copy it into a buffer that is not
    /// zeroized.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Secret;
    ///
    /// assert_eq!(Secret::from_bytes([5u8; 3]).expose_secret(), &[5u8; 3]);
    /// ```
    #[must_use]
    pub const fn expose_secret(&self) -> &[u8; N] {
        &self.0
    }

    /// The secret bytes, writable (used by backends to fill a secret in place).
    ///
    /// # Security
    ///
    /// Same rules as [`Secret::expose_secret`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Secret;
    ///
    /// let mut secret = Secret::from_bytes([0u8; 2]);
    /// secret.expose_secret_mut()[1] = 7;
    /// assert_eq!(secret.expose_secret(), &[0, 7]);
    /// ```
    pub const fn expose_secret_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> ZeroizeOnDrop for Secret<N> {}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl<const N: usize> PartialEq for Secret<N> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl<const N: usize> Eq for Secret<N> {}

/// A variable-length secret, for example decrypted plaintext or derived key material
/// (D28).
///
/// # Security
///
/// The whole allocation is zeroized when the value is dropped. `Debug` prints
/// `[redacted]`; there is no `Display`, `Clone` or `Copy`. Equality is constant-time
/// for equal lengths (the length itself is not secret).
///
/// # Examples
///
/// ```
/// use lunecrypto::SecretVec;
///
/// let plaintext = SecretVec::from_slice(b"hello");
/// assert_eq!(format!("{plaintext:?}"), "[redacted]");
/// assert_eq!(plaintext.expose_secret(), b"hello");
/// ```
pub struct SecretVec(Vec<u8>);

impl SecretVec {
    /// A secret of `len` zero bytes, to be filled in place through
    /// [`SecretVec::expose_secret_mut`].
    ///
    /// # Security
    ///
    /// Returns a secret container; fill it only with data that is meant to be secret.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::SecretVec;
    ///
    /// let mut secret = SecretVec::zeroed(4);
    /// secret.expose_secret_mut()[0] = 1;
    /// assert_eq!(secret.expose_secret(), &[1, 0, 0, 0]);
    /// ```
    #[must_use]
    pub fn zeroed(len: usize) -> Self {
        Self(alloc::vec![0u8; len])
    }

    /// Takes ownership of `bytes` as a secret.
    ///
    /// # Security
    ///
    /// Earlier allocations of `bytes` (before a reallocation) are not zeroized.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::SecretVec;
    ///
    /// let secret = SecretVec::from_vec(vec![1, 2, 3]);
    /// assert_eq!(secret.len(), 3);
    /// ```
    #[must_use]
    pub const fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Copies `bytes` into a new secret.
    ///
    /// # Security
    ///
    /// The source slice is not zeroized; that stays the caller's job.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::SecretVec;
    ///
    /// let secret = SecretVec::from_slice(b"abc");
    /// assert_eq!(secret.expose_secret(), b"abc");
    /// ```
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// The secret bytes.
    ///
    /// # Security
    ///
    /// Returns the raw secret. Do not log it or copy it into a buffer that is not
    /// zeroized.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::SecretVec;
    ///
    /// assert_eq!(SecretVec::from_slice(b"xy").expose_secret(), b"xy");
    /// ```
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    /// The secret bytes, writable (used by backends to fill a secret in place).
    ///
    /// # Security
    ///
    /// Same rules as [`SecretVec::expose_secret`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::SecretVec;
    ///
    /// let mut secret = SecretVec::zeroed(2);
    /// secret.expose_secret_mut().copy_from_slice(&[8, 9]);
    /// assert_eq!(secret.expose_secret(), &[8, 9]);
    /// ```
    pub fn expose_secret_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// The length in bytes. The length is not secret.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::SecretVec;
    ///
    /// assert_eq!(SecretVec::from_slice(b"abc").len(), 3);
    /// ```
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::SecretVec;
    ///
    /// assert!(SecretVec::zeroed(0).is_empty());
    /// assert!(!SecretVec::from_slice(b"a").is_empty());
    /// ```
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for SecretVec {
    fn from(bytes: Vec<u8>) -> Self {
        Self::from_vec(bytes)
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        // `Vec::zeroize` clears the elements and the spare capacity.
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretVec {}

impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl PartialEq for SecretVec {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl Eq for SecretVec {}

/// Defines a typed key of a fixed length over [`Secret`].
macro_rules! fixed_key {
    ($(#[$meta:meta])* $name:ident, $len:literal, $facade:literal) => {
        $(#[$meta])*
        ///
        /// # Security
        ///
        /// Key material: zeroized on drop, `Debug` is redacted, no `Clone`, `Copy` or
        /// `Display`, constant-time equality.
        ///
        /// # Examples
        ///
        /// ```
        #[doc = concat!("use ", $facade, " as Key;")]
        ///
        #[doc = concat!("let key = Key::from_bytes([7u8; ", stringify!($len), "]);")]
        #[doc = concat!("assert_eq!(key, Key::from_bytes([7u8; ", stringify!($len), "]));")]
        #[doc = concat!("assert_eq!(format!(\"{key:?}\"), \"", stringify!($name), "([redacted])\");")]
        /// ```
        pub struct $name($crate::Secret<$len>);

        impl $name {
            /// Wraps raw key bytes.
            ///
            /// # Security
            ///
            /// The array is moved in, but a copy the caller still holds is not zeroized.
            ///
            /// # Examples
            ///
            /// ```
            #[doc = concat!("use ", $facade, " as Key;")]
            ///
            #[doc = concat!("let key = Key::from_bytes([1u8; ", stringify!($len), "]);")]
            #[doc = concat!("assert_eq!(key.expose_secret(), &[1u8; ", stringify!($len), "]);")]
            /// ```
            #[must_use]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self($crate::Secret::from_bytes(bytes))
            }

            /// Copies raw key bytes from a slice.
            ///
            /// # Errors
            ///
            #[doc = concat!("[`Error::Rejected`](crate::Error::Rejected) if the slice is not ", stringify!($len), " bytes long.")]
            ///
            /// # Security
            ///
            /// The source slice is not zeroized; that stays the caller's job.
            ///
            /// # Examples
            ///
            /// ```
            /// use lunecrypto::Error;
            #[doc = concat!("use ", $facade, " as Key;")]
            ///
            #[doc = concat!("assert!(Key::try_from_slice(&[0u8; ", stringify!($len), "]).is_ok());")]
            /// assert_eq!(Key::try_from_slice(&[0u8; 5]).map(|_| ()), Err(Error::Rejected));
            /// ```
            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, $crate::Error> {
                $crate::Secret::try_from_slice(bytes).map(Self)
            }

            /// Generates a fresh key from `rng`.
            ///
            /// # Errors
            ///
            /// [`Error::Rng`](crate::Error::Rng) if `rng` failed, whatever error it returned.
            ///
            /// # Security
            ///
            /// The key is only as good as `rng`; use the backend's `OsRng` outside tests.
            ///
            /// # Examples
            ///
            /// ```
            /// use lunecrypto::rng::OsRng;
            #[doc = concat!("use ", $facade, " as Key;")]
            ///
            /// # fn main() -> Result<(), lunecrypto::Error> {
            /// let key = Key::generate(&mut OsRng)?;
            #[doc = concat!("assert_eq!(key.expose_secret().len(), ", stringify!($len), ");")]
            /// # Ok(())
            /// # }
            /// ```
            pub fn generate(rng: &mut dyn $crate::Rng) -> Result<Self, $crate::Error> {
                $crate::Secret::generate(rng).map(Self)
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
            #[doc = concat!("use ", $facade, " as Key;")]
            ///
            #[doc = concat!("let key = Key::from_bytes([3u8; ", stringify!($len), "]);")]
            #[doc = concat!("assert_eq!(key.expose_secret(), &[3u8; ", stringify!($len), "]);")]
            /// ```
            #[must_use]
            pub const fn expose_secret(&self) -> &[u8; $len] {
                self.0.expose_secret()
            }
        }

        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        impl Eq for $name {}

        // The inner `Secret` zeroizes on drop.
        impl ::zeroize::ZeroizeOnDrop for $name {}
    };
}

pub(crate) use fixed_key;

/// Defines a public key type of a fixed length: its standard byte encoding, checked for
/// length only (D40). Public data: `Clone`, plain equality, and a `Debug` that prints the
/// type name and a short hex prefix.
macro_rules! public_key {
    ($(#[$meta:meta])* $name:ident, $len:literal, $facade:literal) => {
        $(#[$meta])*
        ///
        /// # Security
        ///
        /// Public data, not a secret: safe to share, store and log. Only the length is
        /// checked when it is built; the backend validates the key fully when it is used
        /// and refuses an invalid one with `Error::Rejected`. `Debug` prints a short
        /// prefix of the bytes only.
        ///
        /// # Examples
        ///
        /// ```
        #[doc = concat!("use ", $facade, " as Key;")]
        ///
        #[doc = concat!("let key = Key::from_bytes([7u8; ", stringify!($len), "]);")]
        /// assert_eq!(key.clone(), key);
        #[doc = concat!("assert_eq!(format!(\"{key:?}\"), \"", stringify!($name), "(0707070707070707..)\");")]
        /// ```
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Wraps a public key's byte encoding.
            ///
            /// # Security
            ///
            /// Public data. The key is not validated until it is used.
            ///
            /// # Examples
            ///
            /// ```
            #[doc = concat!("use ", $facade, " as Key;")]
            ///
            #[doc = concat!("let key = Key::from_bytes([1u8; ", stringify!($len), "]);")]
            #[doc = concat!("assert_eq!(key.as_bytes(), &[1u8; ", stringify!($len), "]);")]
            /// ```
            #[must_use]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Copies a public key's byte encoding from a slice.
            ///
            /// # Errors
            ///
            #[doc = concat!("[`Error::Rejected`](crate::Error::Rejected) if the slice is not ", stringify!($len), " bytes long.")]
            ///
            /// # Security
            ///
            /// Checks the length only; the key is validated when it is used.
            ///
            /// # Examples
            ///
            /// ```
            /// use lunecrypto::Error;
            #[doc = concat!("use ", $facade, " as Key;")]
            ///
            #[doc = concat!("assert!(Key::try_from_slice(&[0u8; ", stringify!($len), "]).is_ok());")]
            /// assert_eq!(Key::try_from_slice(&[0u8; 5]).map(|_| ()), Err(Error::Rejected));
            /// ```
            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, $crate::Error> {
                <[u8; $len]>::try_from(bytes)
                    .map(Self)
                    .map_err(|_| $crate::Error::Rejected)
            }

            /// The key's byte encoding.
            ///
            /// # Security
            ///
            /// Public data; safe to share.
            ///
            /// # Examples
            ///
            /// ```
            #[doc = concat!("use ", $facade, " as Key;")]
            ///
            #[doc = concat!("let key = Key::from_bytes([3u8; ", stringify!($len), "]);")]
            #[doc = concat!("assert_eq!(key.as_bytes().len(), ", stringify!($len), ");")]
            /// ```
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.write_str(stringify!($name))?;
                f.write_str("(")?;
                for byte in self.0.iter().take($crate::secret::PUBLIC_KEY_DEBUG_PREFIX) {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str("..)")
            }
        }

        impl $crate::sealed::Sealed for $name {}

        impl $crate::PublicKeyBytes for $name {
            fn try_from_slice(bytes: &[u8]) -> Result<Self, $crate::Error> {
                Self::try_from_slice(bytes)
            }

            fn as_bytes(&self) -> &[u8] {
                &self.0
            }
        }
    };
}

pub(crate) use public_key;

/// How many leading bytes of a public key its `Debug` prints.
pub(crate) const PUBLIC_KEY_DEBUG_PREFIX: usize = 8;
