//! Wire-format constants and the lunecrypto-wide suite-id registry.
//!
//! Suite ids form one registry for every lunecrypto format (D31). A later format takes
//! new ids; `0x0000` is never assigned and an id is never reused.

/// The version byte of the AEAD box v1 format.
pub const FORMAT_V1: u8 = 0x01;

/// A registered suite id, written big-endian as two bytes on the wire.
///
/// Only the registry constants on this type exist; there is no public constructor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SuiteId(u16);

impl SuiteId {
    /// `0x0001`: XChaCha20-Poly1305, 24-byte nonce, 16-byte tag.
    pub const AEAD_XCHACHA20POLY1305: Self = Self(0x0001);
    /// `0x0002`: AES-256-GCM, 12-byte nonce, 16-byte tag.
    pub const AEAD_AES256GCM: Self = Self(0x0002);

    /// The numeric id.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The id as written on the wire (big-endian).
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
    }
}
