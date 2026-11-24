//! lunecrypto-session — PQXDH key agreement and Double Ratchet sessions (milestone M5).
//!
//! This is the crate skeleton: it has no public item yet. Later steps add the wire formats,
//! the handshake, the account and the persistence; the facade exposes the result as
//! `lunecrypto::session` (feature `session`).
//!
//! # When to use
//!
//! Applications never name this crate: they import `lunecrypto`. A crate that composes
//! protocols over lunecrypto's core traits, with a backend of its own, would depend on this
//! one once it has a public API.
//!
//! # When not to use
//!
//! Do not depend on this crate for anything today: it has no public item. When it has, do not
//! reach into it from application code either; use the facade's `session` module.
//!
//! # Examples
//!
//! The session objects carry suite id `0x0004` in their headers:
//!
//! ```
//! use lunecrypto_core::wire::SuiteId;
//!
//! assert_eq!(SuiteId::SESSION_PQXDH_V1.to_be_bytes(), [0x00, 0x04]);
//! ```

mod olm;
// The handshake (step 3) and the envelopes (step 4) use the parsers and encoders;
// tests/wire.rs includes this file as a module and tests it directly.
#[allow(dead_code)]
mod wire;
