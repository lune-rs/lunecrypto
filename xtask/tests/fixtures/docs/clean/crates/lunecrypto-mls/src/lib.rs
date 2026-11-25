//! Fixture MLS crate: the engine adapter is a private module, and the harness provider exists
//! only behind its feature.

mod openmls;

/// A client.
pub struct Client {
    pub(crate) core: openmls::provider::Core,
}

impl Client {
    /// The adapter is used inside bodies only.
    pub fn id(&self) -> u8 {
        self.core.id()
    }
}

/// The provider of the upstream harness: not an API.
#[cfg(feature = "upstream-harness")]
#[doc(hidden)]
pub use crate::openmls::upstream_harness::HarnessProvider;
