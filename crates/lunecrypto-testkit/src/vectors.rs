//! Where the vendored upstream vector files live.
//!
//! The files under `vectors/` are vendored byte-for-byte; `vectors/manifest.toml` pins
//! each file's source commit and SHA-256, and `cargo xtask vectors verify` (offline, in the
//! gate) checks them. The runners here only read.

use std::path::{Path, PathBuf};

/// The `vectors/` directory of this crate.
#[must_use]
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

/// Reads a vendored vector file as text. `relative` is relative to [`root`].
///
/// # Errors
///
/// A message naming the file if it cannot be read or is not UTF-8.
pub fn read(relative: &str) -> Result<String, String> {
    let path = root().join(relative);
    std::fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}
