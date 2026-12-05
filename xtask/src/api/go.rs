//! The Go surface: `xtask/go-api` (standard library only: `go/parser`, `go/ast`,
//! `go/printer`) run over `bindings/go` (D108). A missing `go` is an error, never an empty
//! surface.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// The module path of the Go binding (`bindings/go/go.mod`).
pub const MODULE: &str = "lunecrypto/go";

/// Renders the Go packages under `bindings_go`.
///
/// # Errors
///
/// A message if `go` is missing or the tool fails.
pub fn render_go(tool_dir: &Path, bindings_go: &Path) -> Result<BTreeSet<String>, String> {
    let output = Command::new("go")
        .current_dir(tool_dir)
        .env("GOWORK", "off")
        .arg("run")
        .arg(".")
        .arg(bindings_go)
        .arg(MODULE)
        .output()
        .map_err(|e| format!("go: cannot run `go run` ({e}); the Go surface cannot be rendered"))?;
    if !output.status.success() {
        return Err(format!(
            "go: the surface tool failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = String::from_utf8(output.stdout).map_err(|e| format!("go: {e}"))?;
    let lines: BTreeSet<String> = text.lines().map(str::to_string).collect();
    if lines.is_empty() {
        return Err("go: the surface is empty".to_string());
    }
    Ok(lines)
}
