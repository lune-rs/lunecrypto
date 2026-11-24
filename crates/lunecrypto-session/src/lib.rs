//! lunecrypto-session — PQXDH key agreement and Double Ratchet sessions (milestone M5).
//!
//! An [`Account`] holds an Ed25519 + X25519 identity and its prekeys and emits signed
//! bundles. [`Session::initiate`] runs PQXDH (Signal, Revision 3) against a verified
//! [`Bundle`] and hands the result to the Olm Double Ratchet (vodozemac 0.11.2);
//! [`Account::accept`] is the responder side. Everything runs on the [`Primitives`] the
//! caller supplies; the facade exposes the result as `lunecrypto::session` (feature
//! `session`).
//!
//! The PQXDH composition is lunecrypto's own (the D12 exception) and is unaudited. It is
//! not post-quantum authenticated: identities are Ed25519 and X25519 (PQXDH §4.8).
//!
//! # When to use
//!
//! Applications never name this crate: they import `lunecrypto`. A crate that composes
//! protocols over lunecrypto's core traits, with a backend of its own, may depend on it.
//!
//! # When not to use
//!
//! Do not reach into it from application code; use the facade's `session` module, which
//! picks the backend.
//!
//! # Security checklist (PQXDH §4) and the tests that cover it
//!
//! - §4.1, §4.10 (identity binding): `initiate` needs a [`TrustedIdentity`]; the box aad
//!   carries both full identity keys. Tests: `handshake::initiate_rejects_an_untrusted_identity`,
//!   `account::tests::a_substituted_responder_identity_is_rejected`.
//! - §4.2, §4.3 (replay): one-time keys are consumed at commit; last-resort-only messages are
//!   checked against a bounded `EK_A` set. Tests: `handshake::replay_after_the_session_was_dropped_is_rejected`,
//!   `account::tests::a_full_replay_set_rejects_and_needs_rotation`.
//! - §4.5 (signatures): identity, signed-prekey and PQ-prekey signatures are mandatory and
//!   strict. Tests: `handshake::bundle_signatures_are_mandatory`,
//!   `account::tests::accept_failures_leave_the_account_unchanged` (bad sender self-signature).
//! - §4.6, §4.7 (key deletion): one-time keys are deleted only after a successful accept;
//!   forgotten generations are gone. Tests: `account::tests::accept_failures_leave_the_account_unchanged`,
//!   `account::tests::rotation_keeps_four_generations_and_forget_drops_the_rest`.
//! - §4.11 (randomness): `EK_A`, `a`, the ML-KEM randomness and every nonce come from the
//!   injected `Rng`; a failing `Rng` gives `Error::Rng` and changes nothing. Tests:
//!   `handshake::a_failing_rng_gives_rng_error_and_changes_nothing`,
//!   `account::tests::determinism_under_a_fixed_rng`.
//! - §4.12 (KEM binding): `EncodeKEM(PQPK_B)`, Bob's stored copy, is in the aad. Test:
//!   `account::tests::accept_failures_leave_the_account_unchanged` (flipped ciphertext).
//! - §4.13 (key ids): ids are signed; an unknown or forgotten id is `Rejected`. Test:
//!   `handshake::unknown_ids_are_rejected`.
//! - Low-order points (all-zero DH outputs): `account::tests::low_order_points_are_rejected`.
//! - §3.3 ordering and deletions: accept commits only after the first inner decrypt, and
//!   Bob's pre-advance ratchet never leaves `olm::bob_first`. Tests:
//!   `account::tests::accept_failures_leave_the_account_unchanged`,
//!   `handshake::out_of_order_first_messages_then_reply`.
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

mod account;
mod olm;
mod pqxdh;
mod session;
mod store;
// The envelopes (step 4) use the remaining encoders and kind bytes.
#[allow(dead_code)]
mod wire;

pub use account::{Accepted, Account};
pub use pqxdh::{Bundle, IdentityKey, Primitives, TrustedIdentity, identity_fingerprint};
pub use session::{Session, message_session_id};

#[cfg(test)]
mod test_backend;
