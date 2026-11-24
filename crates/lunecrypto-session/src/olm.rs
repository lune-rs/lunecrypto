//! The only module that names the ratchet crate (boundary table, vendor row `vodozemac`).

// Step 1 only proves that the pinned crate and its `low-level-api` constructor link; the
// handshake and the adapter (step 3) use these names.
#[allow(unused_imports)]
pub(crate) use vodozemac::olm::{Message, OlmMessage, Session, SessionConfig, SessionKeys};
