//! The only module that names openmls and openmls_traits (boundary table, vendor rows
//! `openmls` and `openmls_traits`; the one module that shares its vendor's identifier, by the
//! F3 ruling).
//!
//! No openmls type leaves this module tree, except through `upstream_harness`, which exists
//! only under the non-default `upstream-harness` feature (D100). The storage and the group
//! adapter are added here by later steps.

// Until the Client and Group API (M6 step 5) instantiates it, only the tests and the upstream
// harness use the provider.
#[cfg_attr(
    not(any(test, feature = "upstream-harness")),
    allow(
        dead_code,
        reason = "the Client and Group API (M6 step 5) instantiates it"
    )
)]
pub(crate) mod provider;

// The D86 store; the Client and Group API (M6 step 5) and the envelopes use it.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the Client and Group API (M6 step 5) uses the store"
    )
)]
pub(crate) mod storage;

#[cfg(feature = "upstream-harness")]
pub(crate) mod upstream_harness;

#[cfg(test)]
mod provider_tests;

// The envelope tests build real openmls state, so they live where openmls may be named.
#[cfg(test)]
mod envelope_tests;
