//! Cryptographic hashing: a fixed-size fingerprint of data.
//!
//! [`digest`] is SHA-256 (the default). [`sha256`], [`sha512`], [`sha3_256`] and
//! [`blake3`] are the explicit forms. These are one-shot functions over a byte slice: there is no streaming hash in
//! this version.
//!
//! # When to use
//!
//! To fingerprint data, check integrity against a digest you obtained over a trusted
//! channel, or build a content address.
//!
//! # When not to use
//!
//! Not to authenticate a message (an attacker can hash anything: use
//! [`mac`](crate::mac)), not to store passwords, and not to derive keys from secrets
//! (use [`kdf`](crate::kdf)).
//!
//! # Examples
//!
//! ```
//! use lunecrypto::hash;
//!
//! let digest = hash::digest(b"abc");
//! assert_eq!(digest.len(), 32);
//! assert_eq!(digest, hash::sha256::digest(b"abc"));
//! ```

/// SHA-256 of `data` (FIPS 180-4): the default hash, a 32-byte digest.
///
/// # Examples
///
/// ```
/// use lunecrypto::hash;
///
/// assert_eq!(hash::digest(b"abc"), hash::sha256::digest(b"abc"));
/// assert_ne!(hash::digest(b"abc"), hash::digest(b"abd"));
/// ```
#[must_use]
pub fn digest(data: &[u8]) -> [u8; 32] {
    sha256::digest(data)
}

pub mod sha256 {
    //! SHA-256 (FIPS 180-4), explicitly: a 32-byte digest.
    //!
    //! # When to use
    //!
    //! When a protocol or format names SHA-256.
    //!
    //! # When not to use
    //!
    //! Not for authentication (use [`mac`](crate::mac)) or for keys derived from
    //! secrets (use [`kdf`](crate::kdf)).
    //!
    //! # Examples
    //!
    //! ```
    //! use lunecrypto::hash::sha256;
    //!
    //! assert_eq!(sha256::digest(b"abc").len(), 32);
    //! ```

    use lunecrypto_backend_rustcrypto::Sha256 as Backend;
    use lunecrypto_core::hash::Hash as _;

    /// SHA-256 of `data`: a 32-byte digest.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::hash::sha256;
    ///
    /// assert_eq!(sha256::digest(b"abc"), sha256::digest(b"abc"));
    /// assert_ne!(sha256::digest(b"abc"), sha256::digest(b""));
    /// ```
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        Backend::digest(data)
    }
}

pub mod sha512 {
    //! SHA-512 (FIPS 180-4), explicitly: a 64-byte digest.
    //!
    //! # When to use
    //!
    //! When a protocol or format names SHA-512.
    //!
    //! # When not to use
    //!
    //! Not for authentication (use [`mac`](crate::mac)) or for keys derived from
    //! secrets (use [`kdf`](crate::kdf)); prefer [`digest`](crate::hash::digest)
    //! (SHA-256) when no format names SHA-512.
    //!
    //! # Examples
    //!
    //! ```
    //! use lunecrypto::hash::sha512;
    //!
    //! assert_eq!(sha512::digest(b"abc").len(), 64);
    //! ```

    use lunecrypto_backend_rustcrypto::Sha512 as Backend;
    use lunecrypto_core::hash::Hash as _;

    /// SHA-512 of `data`: a 64-byte digest.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::hash::sha512;
    ///
    /// assert_eq!(sha512::digest(b"abc"), sha512::digest(b"abc"));
    /// assert_ne!(sha512::digest(b"abc"), sha512::digest(b""));
    /// ```
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 64] {
        Backend::digest(data)
    }
}

pub mod sha3_256 {
    //! SHA3-256 (FIPS 202), explicitly: a 32-byte digest.
    //!
    //! # When to use
    //!
    //! When a protocol or format names SHA3-256.
    //!
    //! # When not to use
    //!
    //! Not for authentication (use [`mac`](crate::mac)) or for keys derived from
    //! secrets (use [`kdf`](crate::kdf)); prefer [`digest`](crate::hash::digest)
    //! (SHA-256) when no format names SHA3-256.
    //!
    //! # Examples
    //!
    //! ```
    //! use lunecrypto::hash::sha3_256;
    //!
    //! assert_eq!(sha3_256::digest(b"abc").len(), 32);
    //! ```

    use lunecrypto_backend_rustcrypto::Sha3_256 as Backend;
    use lunecrypto_core::hash::Hash as _;

    /// SHA3-256 of `data`: a 32-byte digest.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::hash::{self, sha3_256};
    ///
    /// assert_eq!(sha3_256::digest(b"abc"), sha3_256::digest(b"abc"));
    /// assert_ne!(sha3_256::digest(b"abc"), sha3_256::digest(b""));
    /// assert_ne!(sha3_256::digest(b"abc"), hash::digest(b"abc"));
    /// ```
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        Backend::digest(data)
    }
}

pub mod blake3 {
    //! BLAKE3, explicitly: a 32-byte digest (the unkeyed hash; the keyed and key-derivation
    //! modes are not offered).
    //!
    //! # When to use
    //!
    //! When a protocol or format names BLAKE3.
    //!
    //! # When not to use
    //!
    //! Not for authentication (use [`mac`](crate::mac)) or for keys derived from
    //! secrets (use [`kdf`](crate::kdf)); prefer [`digest`](crate::hash::digest)
    //! (SHA-256) when no format names BLAKE3.
    //!
    //! # Examples
    //!
    //! ```
    //! use lunecrypto::hash::blake3;
    //!
    //! assert_eq!(blake3::digest(b"abc").len(), 32);
    //! ```

    use lunecrypto_backend_rustcrypto::Blake3 as Backend;
    use lunecrypto_core::hash::Hash as _;

    /// BLAKE3 of `data`: a 32-byte digest.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::hash::{self, blake3};
    ///
    /// assert_eq!(blake3::digest(b"abc"), blake3::digest(b"abc"));
    /// assert_ne!(blake3::digest(b"abc"), blake3::digest(b""));
    /// assert_ne!(blake3::digest(b"abc"), hash::digest(b"abc"));
    /// ```
    #[must_use]
    pub fn digest(data: &[u8]) -> [u8; 32] {
        Backend::digest(data)
    }
}
