//! Fixture error enum.

/// Why something failed.
#[repr(i32)]
pub enum Error {
    /// Input from outside was refused.
    ///
    /// Carries no cause.
    Rejected = 1,
    /// The randomness source failed.
    Rng = 2,
}

impl Error {
    const fn message(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Rng => "randomness source failed",
        }
    }
}
