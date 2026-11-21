//! Fixture facade.

/// A greeting module.
pub mod greet {
    /// Says hello.
    pub fn hello() {}

    /// Says bye.
    pub fn bye() {}
}

/// A type.
pub struct Thing;

pub(crate) fn hidden() {}
