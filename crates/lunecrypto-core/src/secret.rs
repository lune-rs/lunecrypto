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
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// Wraps `bytes` as a secret.
    ///
    /// # Security
    ///
    /// The array is moved in, but a copy the caller still holds is not zeroized.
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
    /// [`Error::Rng`] if `rng` failed; the partly filled buffer is zeroized.
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut secret = Self([0u8; N]);
        rng.try_fill_bytes(&mut secret.0)?;
        Ok(secret)
    }

    /// The secret bytes.
    ///
    /// # Security
    ///
    /// Returns the raw secret. Do not log it or copy it into a buffer that is not
    /// zeroized.
    #[must_use]
    pub const fn expose_secret(&self) -> &[u8; N] {
        &self.0
    }

    /// The secret bytes, writable (used by backends to fill a secret in place).
    ///
    /// # Security
    ///
    /// Same rules as [`Secret::expose_secret`].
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
pub struct SecretVec(Vec<u8>);

impl SecretVec {
    /// A secret of `len` zero bytes, to be filled in place through
    /// [`SecretVec::expose_secret_mut`].
    #[must_use]
    pub fn zeroed(len: usize) -> Self {
        Self(alloc::vec![0u8; len])
    }

    /// Takes ownership of `bytes` as a secret.
    ///
    /// # Security
    ///
    /// Earlier allocations of `bytes` (before a reallocation) are not zeroized.
    #[must_use]
    pub const fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Copies `bytes` into a new secret.
    ///
    /// # Security
    ///
    /// The source slice is not zeroized; that stays the caller's job.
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
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    /// The secret bytes, writable (used by backends to fill a secret in place).
    ///
    /// # Security
    ///
    /// Same rules as [`SecretVec::expose_secret`].
    pub fn expose_secret_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// The length in bytes. The length is not secret.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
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
    ($(#[$meta:meta])* $name:ident, $len:literal) => {
        $(#[$meta])*
        ///
        /// # Security
        ///
        /// Key material: zeroized on drop, `Debug` is redacted, no `Clone`, `Copy` or
        /// `Display`, constant-time equality.
        pub struct $name($crate::Secret<$len>);

        impl $name {
            /// Wraps raw key bytes.
            ///
            /// # Security
            ///
            /// The array is moved in, but a copy the caller still holds is not zeroized.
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
            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, $crate::Error> {
                $crate::Secret::try_from_slice(bytes).map(Self)
            }

            /// Generates a fresh key from `rng`.
            ///
            /// # Errors
            ///
            /// [`Error::Rng`](crate::Error::Rng) if `rng` failed.
            ///
            /// # Security
            ///
            /// The key is only as good as `rng`; use the backend's `OsRng` outside tests.
            pub fn generate(rng: &mut dyn $crate::Rng) -> Result<Self, $crate::Error> {
                $crate::Secret::generate(rng).map(Self)
            }

            /// The raw key bytes.
            ///
            /// # Security
            ///
            /// Exports the raw key. Do not log it or store it unprotected.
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
