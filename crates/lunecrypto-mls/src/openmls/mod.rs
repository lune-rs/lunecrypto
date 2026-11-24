//! The only module that names openmls and openmls_traits (boundary table, vendor rows
//! `openmls` and `openmls_traits`; the one module that shares its vendor's identifier, by the
//! F3 ruling).
//!
//! No openmls type leaves this module tree, except through `upstream_harness`, which exists
//! only under the non-default `upstream-harness` feature (D100). The storage and the group
//! adapter (`group`) live here too.

pub(crate) mod group;
pub(crate) mod provider;
// The D86 store: the Client and Group handles, the envelopes and the upstream harness use it.
pub(crate) mod storage;

#[cfg(feature = "upstream-harness")]
pub(crate) mod upstream_harness;

#[cfg(test)]
mod provider_tests;

// The envelope tests build real openmls state, so they live where openmls may be named.
#[cfg(test)]
mod envelope_tests;
