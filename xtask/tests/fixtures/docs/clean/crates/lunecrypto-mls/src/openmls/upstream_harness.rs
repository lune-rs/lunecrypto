//! The harness provider.

use super::provider::Crypto;

/// The provider of the upstream harness.
pub struct HarnessProvider(pub(crate) Crypto);

impl HarnessProvider {
    /// A provider.
    pub fn new() -> Self {
        Self(Crypto)
    }
}

impl openmls_traits::OpenMlsProvider for HarnessProvider {}
