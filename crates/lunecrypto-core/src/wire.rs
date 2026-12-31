//! Wire-format constants and the lunecrypto-wide suite-id registry.
//!
//! Suite ids form one registry for every lunecrypto format (D31). A later format takes
//! new ids; `0x0000` is never assigned and an id is never reused.
//!
//! # When to use
//!
//! To read the suite id and format version a lunecrypto format writes, for example to
//! recognise which suite sealed a box. Suite ids are unique across formats, so the id
//! alone tells an AEAD box from a sealed box.
//!
//! # When not to use
//!
//! Do not build boxes or headers by hand: `lunecrypto::aead` and `lunecrypto::sealed`
//! write and parse their formats. Do not invent suite ids; a new suite is added to the registry here.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::wire::{FORMAT_V1, SuiteId};
//!
//! assert_eq!(FORMAT_V1, 0x01);
//! assert_eq!(SuiteId::AEAD_AES256GCM.to_be_bytes(), [0x00, 0x02]);
//! ```

/// The version byte of every v1 lunecrypto format: the AEAD box v1 and the sealed box
/// v1. The suite id that follows it says which format and suite wrote the bytes.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = aead::generate_key()?;
/// let sealed = aead::seal(&key, b"hello", b"")?;
/// assert_eq!(sealed.first(), Some(&lunecrypto_core::wire::FORMAT_V1));
/// # Ok(())
/// # }
/// ```
pub const FORMAT_V1: u8 = 0x01;

/// A registered suite id, written big-endian as two bytes on the wire.
///
/// Only the registry constants on this type exist; there is no public constructor.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::wire::SuiteId;
///
/// assert_eq!(SuiteId::AEAD_XCHACHA20POLY1305.get(), 1);
/// assert_ne!(SuiteId::AEAD_XCHACHA20POLY1305, SuiteId::AEAD_AES256GCM);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SuiteId(u16);

impl SuiteId {
    /// `0x0001`: XChaCha20-Poly1305, 24-byte nonce, 16-byte tag.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::wire::SuiteId;
    ///
    /// assert_eq!(SuiteId::AEAD_XCHACHA20POLY1305.to_be_bytes(), [0x00, 0x01]);
    /// ```
    pub const AEAD_XCHACHA20POLY1305: Self = Self(0x0001);
    /// `0x0002`: AES-256-GCM, 12-byte nonce, 16-byte tag.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::wire::SuiteId;
    ///
    /// assert_eq!(SuiteId::AEAD_AES256GCM.to_be_bytes(), [0x00, 0x02]);
    /// ```
    pub const AEAD_AES256GCM: Self = Self(0x0002);
    /// `0x0003`: the sealed box v1 suite, RFC 9180 HPKE in base mode with the X-Wing KEM
    /// (`0x647a`, draft-ietf-hpke-pq), HKDF-SHA256 (`0x0001`) and ChaCha20-Poly1305
    /// (`0x0003`). The encapsulated key is 1120 bytes, the tag 16 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::wire::SuiteId;
    ///
    /// assert_eq!(SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305.to_be_bytes(), [0x00, 0x03]);
    /// ```
    pub const SEALED_XWING_HKDFSHA256_CHACHA20POLY1305: Self = Self(0x0003);
    /// `0x0004`: the session suite (PQXDH, D68): PQXDH with X25519, SHA-256 and ML-KEM-1024,
    /// two-key identities (Ed25519 signing key and X25519 key), an XChaCha20-Poly1305 box for
    /// the initial message, and the Olm v1 Double Ratchet of vodozemac 0.11.2 for the
    /// messages after it. Every session object (bundle, initial message, normal message,
    /// session and account envelope) names it in its header. NIST deprecated Ed25519 on
    /// 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement,
    /// which session identities do not offer.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::wire::SuiteId;
    ///
    /// assert_eq!(SuiteId::SESSION_PQXDH_V1.to_be_bytes(), [0x00, 0x04]);
    /// ```
    pub const SESSION_PQXDH_V1: Self = Self(0x0004);
    /// `0x0005`: the MLS state envelope v1 (D88): openmls 0.9 storage v1 entries, sealed in an
    /// XChaCha20-Poly1305 box under the caller's key. Names the client and the group
    /// envelope (a kind byte tells them apart). MLS messages themselves (key packages,
    /// Welcomes, commits, application messages) are RFC 9420 bytes with no lunecrypto header
    /// and carry no suite id.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::wire::SuiteId;
    ///
    /// assert_eq!(SuiteId::MLS_ENVELOPE_V1.to_be_bytes(), [0x00, 0x05]);
    /// ```
    pub const MLS_ENVELOPE_V1: Self = Self(0x0005);
    /// `0x0006`: the pairing message v1: HPKE (RFC 9180) PSK mode with ML-KEM-1024 (KEM
    /// `0x0042`), HKDF-SHA384 (KDF `0x0002`) and the AES-256-GCM id (AEAD `0x0002`), used
    /// for its exports only. It names the pairing format, not the bare HPKE suite.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::wire::SuiteId;
    ///
    /// assert_eq!(SuiteId::PAIRING_MLKEM1024_HKDFSHA384_V1.to_be_bytes(), [0x00, 0x06]);
    /// ```
    pub const PAIRING_MLKEM1024_HKDFSHA384_V1: Self = Self(0x0006);

    /// The numeric id.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::wire::SuiteId;
    ///
    /// assert_eq!(SuiteId::AEAD_AES256GCM.get(), 2);
    /// ```
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The id as written on the wire (big-endian).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::wire::SuiteId;
    ///
    /// assert_eq!(SuiteId::AEAD_XCHACHA20POLY1305.to_be_bytes(), [0x00, 0x01]);
    /// ```
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 2] {
        self.0.to_be_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::{FORMAT_V1, SuiteId};

    #[test]
    fn registry_values() {
        assert_eq!(FORMAT_V1, 0x01);
        assert_eq!(SuiteId::AEAD_XCHACHA20POLY1305.get(), 0x0001);
        assert_eq!(SuiteId::AEAD_AES256GCM.get(), 0x0002);
        assert_eq!(SuiteId::AEAD_AES256GCM.to_be_bytes(), [0x00, 0x02]);
        assert_eq!(
            SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305.get(),
            0x0003
        );
        assert_eq!(
            SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305.to_be_bytes(),
            [0x00, 0x03]
        );
        assert_eq!(SuiteId::SESSION_PQXDH_V1.get(), 0x0004);
        assert_eq!(SuiteId::SESSION_PQXDH_V1.to_be_bytes(), [0x00, 0x04]);
        assert_eq!(SuiteId::MLS_ENVELOPE_V1.get(), 0x0005);
        assert_eq!(SuiteId::MLS_ENVELOPE_V1.to_be_bytes(), [0x00, 0x05]);
        assert_eq!(SuiteId::PAIRING_MLKEM1024_HKDFSHA384_V1.get(), 0x0006);
        assert_eq!(
            SuiteId::PAIRING_MLKEM1024_HKDFSHA384_V1.to_be_bytes(),
            [0x00, 0x06]
        );
    }

    #[test]
    fn ids_are_distinct() {
        let ids = [
            SuiteId::AEAD_XCHACHA20POLY1305,
            SuiteId::AEAD_AES256GCM,
            SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305,
            SuiteId::SESSION_PQXDH_V1,
            SuiteId::MLS_ENVELOPE_V1,
            SuiteId::PAIRING_MLKEM1024_HKDFSHA384_V1,
        ];
        for (i, a) in ids.iter().enumerate() {
            assert_ne!(a.get(), 0, "0x0000 is never assigned");
            for b in ids.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
    }
}
