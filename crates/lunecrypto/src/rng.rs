//! Randomness sources.
//!
//! [`OsRng`] is the production source (the operating system's generator, the browser's
//! `crypto.getRandomValues` on `wasm32-unknown-unknown`). [`Rng`] is the trait behind
//! every `_with_rng` function of the facade: implement it to inject a deterministic or
//! failing source in a test.
//!
//! # When to use
//!
//! Name this module only to pass an injected source to a `_with_rng` function, almost
//! always in a test: a fixed stream for reproducible output, or a failing source to
//! check that your code handles [`Error::Rng`](crate::Error::Rng).
//!
//! # When not to use
//!
//! Do not use an injected source in production: a predictable [`Rng`] makes every key
//! and nonce drawn from it predictable. The plain functions (`aead::seal`,
//! `aead::generate_key`, …) already use [`OsRng`].
//!
//! # Examples
//!
//! ```
//! use lunecrypto::rng::{OsRng, Rng};
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let mut bytes = [0u8; 16];
//! OsRng.try_fill_bytes(&mut bytes)?;
//! # Ok(())
//! # }
//! ```

pub use lunecrypto_backend_rustcrypto::OsRng;
pub use lunecrypto_core::Rng;
