//! Fixture: the one module tree that may allow unsafe code.
#![allow(unsafe_code)]

/// A function.
pub extern "C" fn lc_fixture() {}
