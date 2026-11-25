//! XChaCha20-Poly1305, and the IETF ChaCha20-Poly1305 of the MLS provider (D83), over the
//! `chacha20poly1305` crate.
//!
//! Pattern adapter: M2 adapters copy this shape (vendor named only here, typed core key
//! in, core Error out, vendor errors mapped without detail, no panics).

use alloc::vec::Vec;

use chacha20poly1305::XChaCha20Poly1305 as Vendor;
use chacha20poly1305::{
    AeadInOut as _, ChaCha20Poly1305 as VendorIetf, KeyInit as _, Nonce as IetfNonce, XNonce,
};
use lunecrypto_core::aead::{Aead, AeadKey as _, ChaCha20Poly1305Key, XChaCha20Poly1305Key};
use lunecrypto_core::{Error, SecretVec};
use zeroize::Zeroize as _;

/// XChaCha20-Poly1305 (suite `0x0001`): 32-byte key, 24-byte nonce, 16-byte tag.
///
/// Implements the core [`Aead`] SPI as associated functions. The caller-nonce
/// [`Aead::encrypt`] is hazmat; applications use the facade's `lunecrypto::aead`.
///
/// # Security
///
/// Takes key material. Vendor errors are mapped to core errors without detail.
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto_backend_rustcrypto::XChaCha20Poly1305;
/// use lunecrypto_core::aead::{Aead, XChaCha20Poly1305Key};
///
/// # fn main() -> Result<(), Error> {
/// // Hazmat: a fixed nonce, for illustration only. Applications use `lunecrypto::aead`.
/// let key = XChaCha20Poly1305Key::from_bytes([7u8; 32]);
/// let nonce = [1u8; 24];
/// let sealed = XChaCha20Poly1305::encrypt(&key, &nonce, b"aad", b"hello")?;
/// assert_eq!(sealed.len(), 5 + 16);
/// let opened = XChaCha20Poly1305::decrypt(&key, &nonce, b"aad", &sealed)?;
/// assert_eq!(opened.expose_secret(), b"hello");
/// assert_eq!(
///     XChaCha20Poly1305::decrypt(&key, &nonce, b"other", &sealed).map(|_| ()),
///     Err(Error::Rejected)
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct XChaCha20Poly1305;

impl Aead for XChaCha20Poly1305 {
    type Key = XChaCha20Poly1305Key; // gitleaks:allow (a type name, not a key)

    fn encrypt(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let nonce = XNonce::try_from(nonce).map_err(|_| Error::InvalidParameter)?;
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
        let nonce = XNonce::try_from(nonce).map_err(|_| Error::Rejected)?;
        let cipher = Vendor::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
        let mut buffer = Vec::from(ciphertext);
        if cipher.decrypt_in_place(&nonce, aad, &mut buffer).is_err() {
            buffer.zeroize();
            return Err(Error::Rejected);
        }
        Ok(SecretVec::from_vec(buffer))
    }
}

/// ChaCha20-Poly1305 (RFC 8439): 32-byte key, 12-byte nonce, 16-byte tag. The AEAD of
/// MLS suite `0x0003` (D83).
///
/// Implements the core [`Aead`] SPI as associated functions, for the MLS provider only:
/// it has no AEAD box suite id, and `lunecrypto::aead` does not offer it.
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
/// use lunecrypto_backend_rustcrypto::ChaCha20Poly1305;
/// use lunecrypto_core::aead::{Aead, ChaCha20Poly1305Key};
///
/// # fn main() -> Result<(), Error> {
/// // Hazmat: a fixed nonce, for illustration only.
/// let key = ChaCha20Poly1305Key::from_bytes([7u8; 32]);
/// let nonce = [1u8; 12];
/// let sealed = ChaCha20Poly1305::encrypt(&key, &nonce, b"aad", b"hello")?;
/// assert_eq!(sealed.len(), 5 + 16);
/// let opened = ChaCha20Poly1305::decrypt(&key, &nonce, b"aad", &sealed)?;
/// assert_eq!(opened.expose_secret(), b"hello");
/// assert_eq!(
///     ChaCha20Poly1305::decrypt(&key, &nonce, b"other", &sealed).map(|_| ()),
///     Err(Error::Rejected)
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ChaCha20Poly1305;

impl Aead for ChaCha20Poly1305 {
    type Key = ChaCha20Poly1305Key; // gitleaks:allow (a type name, not a key)

    fn encrypt(
        key: &Self::Key,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let nonce = IetfNonce::try_from(nonce).map_err(|_| Error::InvalidParameter)?;
        let cipher =
            VendorIetf::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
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
        let nonce = IetfNonce::try_from(nonce).map_err(|_| Error::Rejected)?;
        let cipher =
            VendorIetf::new_from_slice(key.expose_secret()).map_err(|_| Error::Rejected)?;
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
    use super::XChaCha20Poly1305;
    use lunecrypto_core::Error;
    use lunecrypto_core::aead::{Aead as _, XChaCha20Poly1305Key};

    const KEY: [u8; 32] = [0x42; 32];
    const NONCE: [u8; 24] = [0x24; 24];

    fn key() -> XChaCha20Poly1305Key {
        XChaCha20Poly1305Key::from_bytes(KEY)
    }

    #[test]
    fn round_trip_and_layout() {
        let sealed = XChaCha20Poly1305::encrypt(&key(), &NONCE, b"aad", b"hello");
        let sealed = sealed.unwrap_or_default();
        assert_eq!(sealed.len(), 5 + 16);
        let opened = XChaCha20Poly1305::decrypt(&key(), &NONCE, b"aad", &sealed);
        assert_eq!(
            opened.map(|p| p.expose_secret().to_vec()),
            Ok(b"hello".to_vec())
        );
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let sealed = XChaCha20Poly1305::encrypt(&key(), &NONCE, b"", b"").unwrap_or_default();
        assert_eq!(sealed.len(), 16);
        let opened = XChaCha20Poly1305::decrypt(&key(), &NONCE, b"", &sealed);
        assert_eq!(opened.map(|p| p.len()), Ok(0));
    }

    #[test]
    fn nonce_length_is_checked() {
        for len in [0usize, 12, 23, 25] {
            let nonce = alloc::vec![0u8; len];
            assert_eq!(
                XChaCha20Poly1305::encrypt(&key(), &nonce, b"", b"x"),
                Err(Error::InvalidParameter)
            );
            assert!(matches!(
                XChaCha20Poly1305::decrypt(&key(), &nonce, b"", &[0u8; 17]),
                Err(Error::Rejected)
            ));
        }
    }

    #[test]
    fn every_decrypt_failure_is_rejected() {
        let sealed =
            XChaCha20Poly1305::encrypt(&key(), &NONCE, b"aad", b"hello").unwrap_or_default();
        let wrong_key = XChaCha20Poly1305Key::from_bytes([0x43; 32]);
        assert!(matches!(
            XChaCha20Poly1305::decrypt(&wrong_key, &NONCE, b"aad", &sealed),
            Err(Error::Rejected)
        ));
        assert!(matches!(
            XChaCha20Poly1305::decrypt(&key(), &NONCE, b"AAD", &sealed),
            Err(Error::Rejected)
        ));
        for bad in 0..sealed.len() {
            let mut tampered = sealed.clone();
            if let Some(b) = tampered.get_mut(bad) {
                *b ^= 1;
            }
            assert!(matches!(
                XChaCha20Poly1305::decrypt(&key(), &NONCE, b"aad", &tampered),
                Err(Error::Rejected)
            ));
        }
        for len in 0..16 {
            assert!(matches!(
                XChaCha20Poly1305::decrypt(
                    &key(),
                    &NONCE,
                    b"",
                    sealed.get(..len).unwrap_or_default()
                ),
                Err(Error::Rejected)
            ));
        }
    }
}
