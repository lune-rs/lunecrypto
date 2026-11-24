//! lunecrypto-mls: RFC 9420 (MLS) groups through the upstream group engine (milestone M6).
//!
//! The engine is openmls 0.9.2, named only in the private `openmls` module (boundary table,
//! vendor rows `openmls` and `openmls_traits`). Its cryptography comes from a provider built
//! on lunecrypto's own primitives over [`lunecrypto_core::MlsPrimitives`] (D14, D85), never
//! from the engine's stock providers.
//!
//! This crate is a skeleton so far and has no public item. The provider, the storage, the
//! envelopes and the `Client` and `Group` handles arrive in later steps, and the facade
//! exposes them as `lunecrypto::mls` (feature `mls`).
//!
//! # When to use
//!
//! Applications never name this crate: they import `lunecrypto`. A crate that composes
//! protocols over lunecrypto's core traits, with a backend of its own, may depend on it.
//!
//! # When not to use
//!
//! Do not reach into it from application code; go through the facade's `mls` module, which
//! picks the backend.
//!
//! # Examples
//!
//! The MLS state envelopes carry suite id `0x0005` in their headers:
//!
//! ```
//! use lunecrypto_core::wire::SuiteId;
//!
//! assert_eq!(SuiteId::MLS_ENVELOPE_V1.to_be_bytes(), [0x00, 0x05]);
//! ```

// Until the Client and Group API (M6 step 5) uses them, only the tests reach the envelopes.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the Client and Group API (M6 step 5) uses the envelopes"
    )
)]
mod envelope;
mod openmls;

/// The provider of `scripts/mls-upstream-check.sh` (D100), outside the gate. Not an API:
/// only the harness feature, which no workspace crate enables, makes it exist.
#[cfg(feature = "upstream-harness")]
#[doc(hidden)]
pub use crate::openmls::upstream_harness::HarnessProvider;
