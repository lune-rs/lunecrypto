//! AES-256-GCM, and the AES-128-GCM of the MLS provider (D83), over the `aes-gcm` crate
//! (96-bit nonce, 128-bit tag).
//!
//! Same shape as the XChaCha20-Poly1305 pattern adapter.

use alloc::vec::Vec;

use aes_gcm::Aes128Gcm as Vendor128;
use aes_gcm::Aes256Gcm as Vendor;
use aes_gcm::aead::Nonce;
use aes_gcm::{AeadInOut as _, KeyInit as _};
use lunecrypto_core::aead::{Aead, AeadKey as _, Aes128GcmKey, Aes256GcmKey};
use lunecrypto_core::{Error, SecretVec};
use zeroize::Zeroize as _;

/// AES-256-GCM (suite `0x0002`): 32-byte key, 12-byte nonce, 16-byte tag.
///
/// Implements the core [`Aead`] SPI as associated functions. The caller-nonce
/// [`Aead::encrypt`] is hazmat; applications use the facade's `lunecrypto::aead`.
///
/// # Security
///
/// Takes key material. Vendor errors are mapped to core errors without detail. With
/// random 96-bit nonces (what the facade draws) one key must seal at most 2^32
/// messages; beyond that a nonce collision becomes likely and breaks the encryption.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto_backend_rustcrypto::Aes256Gcm;
/// use lunecrypto_core::aead::{Aead, Aes256GcmKey};
///
/// # fn main() -> Result<(), Error> {
/// // Hazmat: a fixed nonce, for illustration only. Applications use `lunecrypto::aead`.
/// let key = Aes256GcmKey::from_bytes([7u8; 32]);
/// let nonce = [1u8; 12];
/// let sealed = Aes256Gcm::encrypt(&key, &nonce, b"aad", b"hello")?;
/// assert_eq!(sealed.len(), 5 + 16);
/// let opened = Aes256Gcm::decrypt(&key, &nonce, b"aad", &sealed)?;
/// assert_eq!(opened.expose_secret(), b"hello");
/// assert_eq!(
///     Aes256Gcm::decrypt(&key, &nonce, b"other", &sealed).map(|_| ()),
///     Err(Error::Rejected)
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Aes256Gcm;

impl Aead for Aes256Gcm {
    type Key = Aes256GcmKey;

    fn encrypt(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let nonce = Nonce::<Vendor>::try_from(nonce).map_err(|_| Error::InvalidParameter)?;
        let cipher = Vendor::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        let mut buffer = Vec::with_capacity(plaintext.len().saturating_add(Self::Key::TAG_LEN));
        buffer.extend_from_slice(plaintext);
        if cipher.encrypt_in_place(&nonce, aad, &mut buffer).is_err() {
            // The buffer still holds the plaintext.
            buffer.zeroize();
            return Err(Error::InvalidParameter);
        }
        Ok(buffer)
    }

    fn decrypt(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, Error> {
        let nonce = Nonce::<Vendor>::try_from(nonce).map_err(|_| Error::Rejected)?;
        let cipher = Vendor::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        let mut buffer = Vec::from(ciphertext);
        if cipher.decrypt_in_place(&nonce, aad, &mut buffer).is_err() {
            buffer.zeroize();
            return Err(Error::Rejected);
        }
        Ok(SecretVec::from_vec(buffer))
    }
}

/// AES-128-GCM: 16-byte key, 12-byte nonce, 16-byte tag. The AEAD of MLS suite `0x0001`
/// (D83).
///
/// Implements the core [`Aead`] SPI as associated functions, for the MLS provider only:
/// it has no AEAD box suite id, and `lunecrypto::aead` refuses 128-bit keys.
///
/// # Security
///
/// Hazmat: [`Aead::encrypt`] takes a caller-chosen 96-bit nonce, which must never repeat
/// for a key (MLS derives nonces from its key schedule). Takes key material; vendor
/// errors are mapped to core errors without detail.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto_backend_rustcrypto::Aes128Gcm;
/// use lunecrypto_core::aead::{Aead, Aes128GcmKey};
///
/// # fn main() -> Result<(), Error> {
/// // Hazmat: a fixed nonce, for illustration only.
/// let key = Aes128GcmKey::from_bytes([7u8; 16]);
/// let nonce = [1u8; 12];
/// let sealed = Aes128Gcm::encrypt(&key, &nonce, b"aad", b"hello")?;
/// assert_eq!(sealed.len(), 5 + 16);
/// let opened = Aes128Gcm::decrypt(&key, &nonce, b"aad", &sealed)?;
/// assert_eq!(opened.expose_secret(), b"hello");
/// assert_eq!(
///     Aes128Gcm::decrypt(&key, &nonce, b"other", &sealed).map(|_| ()),
///     Err(Error::Rejected)
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Aes128Gcm;

impl Aead for Aes128Gcm {
    type Key = Aes128GcmKey;

    fn encrypt(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let nonce = Nonce::<Vendor128>::try_from(nonce).map_err(|_| Error::InvalidParameter)?;
        let cipher = Vendor128::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        let mut buffer = Vec::with_capacity(plaintext.len().saturating_add(Self::Key::TAG_LEN));
        buffer.extend_from_slice(plaintext);
        if cipher.encrypt_in_place(&nonce, aad, &mut buffer).is_err() {
            // The buffer still holds the plaintext.
            buffer.zeroize();
            return Err(Error::InvalidParameter);
        }
        Ok(buffer)
    }

    fn decrypt(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, Error> {
        let nonce = Nonce::<Vendor128>::try_from(nonce).map_err(|_| Error::Rejected)?;
        let cipher = Vendor128::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        let mut buffer = Vec::from(ciphertext);
        if cipher.decrypt_in_place(&nonce, aad, &mut buffer).is_err() {
            buffer.zeroize();
            return Err(Error::Rejected);
        }
        Ok(SecretVec::from_vec(buffer))
    }
}

#[cfg(test)]
mod tests {
    use super::Aes256Gcm;
    use lunecrypto_core::Error;
    use lunecrypto_core::aead::{Aead as _, Aes256GcmKey};

    const KEY: [u8; 32] = [0x42; 32];
    const NONCE: [u8; 12] = [0x24; 12];

    fn key() -> Aes256GcmKey {
        Aes256GcmKey::from_bytes(KEY)
    }

    #[test]
    fn round_trip_and_layout() {
        let sealed = Aes256Gcm::encrypt(&key(), &NONCE, b"aad", b"hello");
        let sealed = sealed.unwrap_or_default();
        assert_eq!(sealed.len(), 5 + 16);
        let opened = Aes256Gcm::decrypt(&key(), &NONCE, b"aad", &sealed);
        assert_eq!(
            opened.map(|p| p.expose_secret().to_vec()),
            Ok(b"hello".to_vec())
        );
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let sealed = Aes256Gcm::encrypt(&key(), &NONCE, b"", b"").unwrap_or_default();
        assert_eq!(sealed.len(), 16);
        let opened = Aes256Gcm::decrypt(&key(), &NONCE, b"", &sealed);
        assert_eq!(opened.map(|p| p.len()), Ok(0));
    }

    #[test]
    fn nonce_length_is_checked() {
        for len in [0usize, 11, 13, 16, 24] {
            let nonce = alloc::vec![0u8; len];
            assert_eq!(
                Aes256Gcm::encrypt(&key(), &nonce, b"", b"x"),
                Err(Error::InvalidParameter)
            );
            assert!(matches!(
                Aes256Gcm::decrypt(&key(), &nonce, b"", &[0u8; 17]),
                Err(Error::Rejected)
            ));
        }
    }

    #[test]
    fn every_decrypt_failure_is_rejected() {
        let sealed = Aes256Gcm::encrypt(&key(), &NONCE, b"aad", b"hello").unwrap_or_default();
        let wrong_key = Aes256GcmKey::from_bytes([0x43; 32]);
        assert!(matches!(
            Aes256Gcm::decrypt(&wrong_key, &NONCE, b"aad", &sealed),
            Err(Error::Rejected)
        ));
        assert!(matches!(
            Aes256Gcm::decrypt(&key(), &NONCE, b"AAD", &sealed),
            Err(Error::Rejected)
        ));
        for bad in 0..sealed.len() {
            let mut tampered = sealed.clone();
            if let Some(b) = tampered.get_mut(bad) {
                *b ^= 1;
            }
            assert!(matches!(
                Aes256Gcm::decrypt(&key(), &NONCE, b"aad", &tampered),
                Err(Error::Rejected)
            ));
        }
        for len in 0..16 {
            assert!(matches!(
                Aes256Gcm::decrypt(&key(), &NONCE, b"", sealed.get(..len).unwrap_or_default()),
                Err(Error::Rejected)
            ));
        }
    }
}
