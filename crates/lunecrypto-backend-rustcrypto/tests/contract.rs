//! The generic contract suites, instantiated for this backend's types.

use lunecrypto_backend_rustcrypto::{
    Aes128Gcm, Aes256Gcm, Argon2id, Blake3, ChaCha20Poly1305, Ed25519, HkdfSha256, HmacSha256,
    MlDsa65, MlDsa87, MlKem768, MlKem1024, MlKem1024HkdfSha384Aes256GcmPsk, Sha3_256, Sha256,
    Sha512, X25519, XChaCha20Poly1305, XWing, XWingHkdfSha256ChaCha20Poly1305,
};
use lunecrypto_core::aead::{
    Aes128GcmKey, Aes256GcmKey, ChaCha20Poly1305Key, XChaCha20Poly1305Key,
};
use lunecrypto_core::kem::{
    MlKem768DecapsulationKey, MlKem1024DecapsulationKey, XWingDecapsulationKey,
};
use lunecrypto_core::kex::X25519SecretKey;
use lunecrypto_core::mac::HmacSha256Key;
use lunecrypto_core::sign::{Ed25519SigningKey, MlDsa65SigningKey, MlDsa87SigningKey};
use lunecrypto_testkit::contract::{self, SignRandomness};

#[test]
fn xchacha20poly1305() -> Result<(), String> {
    contract::aead::<XChaCha20Poly1305>(|b| XChaCha20Poly1305Key::from_bytes([b; 32]))
}

#[test]
fn aes256gcm() -> Result<(), String> {
    contract::aead::<Aes256Gcm>(|b| Aes256GcmKey::from_bytes([b; 32]))
}

/// The MLS AEADs (D83) have no box suite: the SPI half of the contract only.
#[test]
fn chacha20poly1305() -> Result<(), String> {
    contract::aead_spi::<ChaCha20Poly1305>(|b| ChaCha20Poly1305Key::from_bytes([b; 32]))
}

#[test]
fn aes128gcm() -> Result<(), String> {
    contract::aead_spi::<Aes128Gcm>(|b| Aes128GcmKey::from_bytes([b; 16]))
}

#[test]
fn sha256() -> Result<(), String> {
    contract::hash::<Sha256>(32)
}

#[test]
fn sha512() -> Result<(), String> {
    contract::hash::<Sha512>(64)
}

#[test]
fn sha3_256() -> Result<(), String> {
    contract::hash::<Sha3_256>(32)
}

#[test]
fn blake3() -> Result<(), String> {
    contract::hash::<Blake3>(32)
}

#[test]
fn hmac_sha256() -> Result<(), String> {
    contract::mac::<HmacSha256>(|b| HmacSha256Key::from_bytes([b; 32]))
}

#[test]
fn hkdf_sha256() -> Result<(), String> {
    contract::hkdf::<HkdfSha256>()
}

#[test]
fn ed25519() -> Result<(), String> {
    contract::sign::<Ed25519>(
        |b| Ed25519SigningKey::from_bytes([b; 32]),
        SignRandomness::None,
    )
}

#[test]
fn x25519() -> Result<(), String> {
    contract::kex::<X25519>(|b| X25519SecretKey::from_bytes([b; 32]))
}

#[test]
fn mlkem768() -> Result<(), String> {
    contract::kem::<MlKem768>(|b| MlKem768DecapsulationKey::from_bytes([b; 64]))
}

#[test]
fn mlkem1024() -> Result<(), String> {
    contract::kem::<MlKem1024>(|b| MlKem1024DecapsulationKey::from_bytes([b; 64]))
}

#[test]
fn xwing() -> Result<(), String> {
    contract::kem::<XWing>(|b| XWingDecapsulationKey::from_bytes([b; 32]))
}

#[test]
fn mldsa65() -> Result<(), String> {
    contract::sign::<MlDsa65>(
        |b| MlDsa65SigningKey::from_bytes([b; 32]),
        SignRandomness::Hedged,
    )
}

#[test]
fn mldsa87() -> Result<(), String> {
    contract::sign::<MlDsa87>(
        |b| MlDsa87SigningKey::from_bytes([b; 32]),
        SignRandomness::Hedged,
    )
}

#[test]
fn argon2id() -> Result<(), String> {
    contract::password::<Argon2id>()
}

#[test]
fn sealed_xwing_hkdf_sha256_chacha20poly1305() -> Result<(), String> {
    contract::sealed::<XWingHkdfSha256ChaCha20Poly1305>(|b| {
        XWingDecapsulationKey::from_bytes([b; 32])
    })
}

#[test]
fn psk_mlkem1024_hkdf_sha384_aes256gcm() -> Result<(), String> {
    contract::hpke_psk::<MlKem1024HkdfSha384Aes256GcmPsk>(|b| {
        MlKem1024DecapsulationKey::from_bytes([b; 64])
    })
}
