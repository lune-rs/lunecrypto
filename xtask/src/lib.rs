//! xtask library: the checkers that have fixture tests (`tests/`).
//!
//! The `xtask` binary (`src/main.rs`) wires these to `cargo xtask <subcommand>`.

pub mod api;
pub mod boundaries;
pub mod doc_contract;
pub mod docs;
pub mod examples;
pub mod surfaces;
