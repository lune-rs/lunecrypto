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

pub use aead::aes256gcm::Aes256Gcm;
pub use aead::xchacha20poly1305::XChaCha20Poly1305;
pub use hash::blake3_256::Blake3;
pub use hash::sha2_family::{Sha256, Sha512};
pub use hash::sha3_256::Sha3_256;
pub use kdf::hkdf_sha256::HkdfSha256;
pub use kem::mlkem::{MlKem768, MlKem1024};
pub use kem::xwing::XWing;
pub use kex::x25519::X25519;
pub use mac::hmac_sha256::HmacSha256;
pub use password::argon2id::Argon2id;
pub use rng::os::OsRng;
pub use sealed::hpke_xwing::XWingHkdfSha256ChaCha20Poly1305;
pub use sign::ed25519::Ed25519;
pub use sign::mldsa::{MlDsa65, MlDsa87};
