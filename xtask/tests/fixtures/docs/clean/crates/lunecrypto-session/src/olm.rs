//! The adapter: the only module that names the ratchet crate.

pub(crate) struct Ratchet(pub(crate) vodozemac::olm::Session);

impl Ratchet {
    pub(crate) fn advance(&mut self) -> u8 {
        0
    }
}
