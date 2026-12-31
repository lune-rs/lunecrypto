//! lunecrypto-mls: RFC 9420 (MLS) groups through the upstream group engine (milestone M6).
//!
//! The engine is openmls 0.10.0, named only in the private `openmls` module (boundary table,
//! vendor rows `openmls` and `openmls_traits`). Its cryptography comes from a provider built
//! on lunecrypto's own primitives over [`lunecrypto_core::MlsPrimitives`] (D14, D85), never
//! from the engine's stock providers.
//!
//! The handles are [`Client`] (an identity, its signing key and unused key packages),
//! [`PendingJoin`] (a Welcome not yet accepted) and [`Group`] (one group's state). Every
//! trust decision takes a member fingerprint learned out of band (D91). The facade exposes
//! them as `lunecrypto::mls` (feature `mls`) with the backend fixed.
//!
//! Both cipher suites sign with Ed25519. NIST deprecated Ed25519 on 2026-12-30 and disallows
//! new signatures with it after 2027; ML-DSA is the replacement, which MLS here does not offer
//! (`docs/guide/security.md`, "Moving sessions and groups off Ed25519").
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

mod client;
mod envelope;
mod group;
mod openmls;
mod trust;

pub use client::{Client, PendingJoin};
pub use group::{CommitView, Group, Outgoing, Processed};
pub use trust::{
    KeyPackageInfo, Member, Suite, TrustedKeyPackage, member_fingerprint, parse_key_package,
};

/// The provider of `scripts/mls-upstream-check.sh` (D100), outside the gate. Not an API:
/// only the harness feature, which no workspace crate enables, makes it exist.
#[cfg(feature = "upstream-harness")]
#[doc(hidden)]
pub use crate::openmls::upstream_harness::HarnessProvider;
