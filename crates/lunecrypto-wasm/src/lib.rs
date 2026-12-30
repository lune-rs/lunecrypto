//! The WASM/JS binding of lunecrypto (M4, D62): wasm-bindgen glue over the `lunecrypto`
//! facade. Functions are camelCase of the Rust path (`aeadSeal`, `kexX25519DiffieHellman`),
//! key types are classes named by the core type (`XChaCha20Poly1305Key`,
//! `XWingDecapsulationKey`), and every failure is a JS `Error` named `LunecryptoError` with a
//! numeric `code` (1 rejected, 2 randomness source failed, 3 invalid parameter).
//!
//! Bytes in are copied into zeroizing buffers (`Uint8Array` parameters only, never `&[u8]`,
//! which would leave an unwiped copy in wasm memory); secret bytes out are copied into a fresh
//! `Uint8Array`. Key classes keep their key in wasm memory and zeroize it on `free()`. The
//! JavaScript heap is not wiped by anything here: overwrite every secret `Uint8Array` you
//! receive (`fill(0)`) once you are done with it. Randomness is always the platform's
//! generator (`crypto.getRandomValues`). This crate stays under `unsafe_code = "forbid"`.
//!
//! Sessions (M5) are classes (`SessionAccount`, `Session`, `SessionIdentityKey`, `SessionBundle`)
//! that keep their state in wasm memory and zeroize it on `free()`. Groups (M6, MLS) are classes
//! too (`MlsClient`, `MlsGroup`, `MlsPendingJoin`); their views are plain objects. Pairing is
//! four state classes (`PairingResponder`, `PairingExchange`, `PairingUnconfirmed`,
//! `PairingConfirmed`) and three secret classes; `free()` wipes each of them.
//!
//! The crate features `session` and `mls`, both on by default, hold the session and group
//! classes and functions. A build without them has none of their exports.
//!
//! The `_with_rng` twins (the 32 of M4 and those of `session`) and `rng::*` of the Rust API are
//! not exported (D59).

// The wasm_bindgen expansion of the C-style `ErrorCode` enum compares an f64; the lint fires
// on that generated code (an item-level allow does not reach it) and this crate has no
// float comparison of its own.
#![allow(
    clippy::float_cmp,
    reason = "fires only inside the wasm_bindgen expansion of ErrorCode"
)]

#[macro_use]
mod keys;

mod aead;
mod bytes;
mod error;
mod hash;
mod kdf;
mod kem;
mod kex;
mod mac;
#[cfg(feature = "mls")]
mod mls;
mod pairing;
mod password;
mod sealed;
#[cfg(feature = "session")]
mod session;
mod sign;

pub use aead::*;
pub use error::*;
pub use hash::*;
pub use kdf::*;
pub use kem::*;
pub use kex::*;
pub use mac::*;
#[cfg(feature = "mls")]
pub use mls::*;
pub use pairing::*;
pub use password::*;
pub use sealed::*;
#[cfg(feature = "session")]
pub use session::*;
pub use sign::*;
