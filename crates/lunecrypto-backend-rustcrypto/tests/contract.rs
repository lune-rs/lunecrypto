//! The generic contract suites, instantiated for this backend's types.

use lunecrypto_backend_rustcrypto::{
    Aes256Gcm, Blake3, HkdfSha256, HmacSha256, Sha3_256, Sha256, Sha512, XChaCha20Poly1305,
};
use lunecrypto_core::aead::{Aes256GcmKey, XChaCha20Poly1305Key};
use lunecrypto_core::mac::HmacSha256Key;
use lunecrypto_testkit::contract;

#[test]
fn xchacha20poly1305() -> Result<(), String> {
    contract::aead::<XChaCha20Poly1305>(|b| XChaCha20Poly1305Key::from_bytes([b; 32]))
}

#[test]
fn aes256gcm() -> Result<(), String> {
    contract::aead::<Aes256Gcm>(|b| Aes256GcmKey::from_bytes([b; 32]))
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
