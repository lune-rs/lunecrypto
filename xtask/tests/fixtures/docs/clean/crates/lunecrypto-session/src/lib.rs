//! Fixture session crate: the ratchet adapter is a private module.

mod olm;

/// A session.
pub struct Session {
    pub(crate) ratchet: olm::Ratchet,
}

impl Session {
    /// The adapter is used inside bodies only.
    pub fn step(&mut self) -> u8 {
        self.ratchet.advance()
    }
}
