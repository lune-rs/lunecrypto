//! SHA-1 over the `sha1` crate, for legacy HMAC-SHA-1 only. The only module that names
//! `sha1`. There is deliberately no SHA-1 [`Hash`](lunecrypto_core::hash::Hash) adapter:
//! SHA-1 is broken as a hash and lunecrypto exposes no SHA-1 hash in any language.

/// The vendor SHA-1 type, for the HMAC adapter alone.
pub(crate) type Sha1Impl = sha1::Sha1;
