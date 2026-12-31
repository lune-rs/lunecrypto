//! lunecrypto-backend-rustcrypto — the backend adapter over the RustCrypto crates.
//!
//! The only crate that names vendor cryptography crates (C1). Each vendor crate is named
//! in one module only, and no vendor type appears in a `pub` signature: vendor types
//! stay `pub(crate)`. The adapters implement the core SPI traits as associated functions
//! on unit structs (D30); applications use them through the `lunecrypto` facade, not
//! directly.
//!
//! Each adapter module is the only place that names its vendor crate (module names never
//! equal a vendor crate name); the boundary checker enforces this.
//!
//! # When to use
//!
//! When wiring a new backend into the facade, or when testing an adapter against the core
//! SPI contract.
//!
//! # When not to use
//!
//! Applications import `lunecrypto`, never this crate: its `Aead::encrypt` takes a
//! caller-chosen nonce, which is hazmat.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::rng::{OsRng, Rng};
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let mut bytes = [0u8; 8];
//! OsRng.try_fill_bytes(&mut bytes)?;
//! # Ok(())
//! # }
//! ```
#![no_std]
extern crate alloc;

use lunecrypto_core::MlsPrimitives;

mod aead;
mod hash;
mod kdf;
mod kem;
mod kex;
mod mac;
mod password;
mod rng;
mod sealed;
mod sign;

pub use aead::aes256gcm::{Aes128Gcm, Aes256Gcm};
pub use aead::xchacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
pub use hash::blake3_256::Blake3;
pub use hash::sha2_family::{Sha256, Sha512};
pub use hash::sha3_256::Sha3_256;
pub use kdf::hkdf_sha256::HkdfSha256;
pub use kem::mlkem::{MlKem768, MlKem1024};
pub use kem::xwing::XWing;
pub use kex::x25519::X25519;
pub use mac::hmac_family::{HmacSha256, HmacSha512, LegacyHmacSha1};
pub use password::argon2id::Argon2id;
pub use rng::os::OsRng;
pub use sealed::hpke_xwing::{
    DhKemX25519HkdfSha256Aes128Gcm, DhKemX25519HkdfSha256ChaCha20Poly1305,
    MlKem1024HkdfSha384Aes256GcmPsk, MlKem1024HkdfSha384Aes256GcmPskExporter,
    XWingHkdfSha256ChaCha20Poly1305,
};
pub use sign::ecdsa_p256::EcdsaP256;
pub use sign::ed25519::Ed25519;
pub use sign::mldsa::{MlDsa44, MlDsa65, MlDsa87};

/// The MLS primitive bundle of this backend (D100): the core [`MlsPrimitives`] over this
/// crate's own types, for MLS cipher suites `0x0001` and `0x0003`.
///
/// Names no vendor crate, only the adapters above. The facade's `mls` module and the
/// upstream conformance harness instantiate the MLS provider with it.
///
/// # Security
///
/// Every primitive in the bundle is hazmat (caller nonces, raw HPKE). Applications use
/// `lunecrypto::mls`, which picks this bundle.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::RustCryptoMls;
/// use lunecrypto_core::MlsPrimitives;
/// use lunecrypto_core::hash::Hash;
///
/// fn digest<P: MlsPrimitives>(data: &[u8]) -> [u8; 32] {
///     P::Sha256::digest(data)
/// }
/// assert_eq!(digest::<RustCryptoMls>(b"abc"), lunecrypto::hash::digest(b"abc"));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct RustCryptoMls;

impl MlsPrimitives for RustCryptoMls {
    type Sha256 = Sha256;
    type HmacSha256 = HmacSha256;
    type HkdfSha256 = HkdfSha256;
    type ChaCha20Poly1305 = ChaCha20Poly1305;
    type Aes128Gcm = Aes128Gcm;
    type HpkeX25519ChaCha20Poly1305 = DhKemX25519HkdfSha256ChaCha20Poly1305;
    type HpkeX25519Aes128Gcm = DhKemX25519HkdfSha256Aes128Gcm;
    type Ed25519 = Ed25519;
}
