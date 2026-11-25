//! The adapter: names openmls and its traits.

pub(crate) struct Core(pub(crate) openmls::group::MlsGroup);

impl Core {
    pub(crate) fn id(&self) -> u8 {
        0
    }
}

/// Public only because the harness provider's associated types name it.
#[cfg_attr(
    not(feature = "upstream-harness"),
    expect(unreachable_pub, reason = "public only for the harness provider")
)]
pub struct Crypto;
