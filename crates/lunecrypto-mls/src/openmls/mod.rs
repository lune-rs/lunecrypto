//! The only module that names openmls and openmls_traits (boundary table, vendor rows
//! `openmls` and `openmls_traits`; the one module that shares its vendor's identifier, by the
//! F3 ruling).
//!
//! No openmls type leaves this module tree. The provider, the storage and the group adapter
//! are added here by later steps.

// The `use` lines the crate needs to link the two vendors until the adapters exist.
use ::openmls as _;
use ::openmls_traits as _;
