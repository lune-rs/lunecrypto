//! `cargo xtask examples`: runs the example of every task in `docs/api-index.toml`.
//!
//! For each task it runs `cargo run -q -p lunecrypto --example <id>`. An example returns
//! `Result` from `main`, so a failed check exits non-zero and fails this command.

use std::path::Path;
use std::process::Command;

use crate::docs::Index;

/// Runs every example. Returns the problems found (one per failing example).
///
/// # Errors
///
/// A message if the index cannot be read or `cargo` cannot be started.
pub fn run(root: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(root.join("docs/api-index.toml"))
        .map_err(|e| format!("docs/api-index.toml: {e}"))?;
    let index = Index::parse(&text)?;
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut problems = Vec::new();
    for id in index.task_ids() {
        let output = Command::new(&cargo)
            .args(["run", "-q", "-p", "lunecrypto", "--example", id])
            .current_dir(root)
            .output()
            .map_err(|e| format!("cannot run cargo: {e}"))?;
        if output.status.success() {
            println!("examples: {id}: ok");
        } else {
            problems.push(format!(
                "example `{id}` failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }
    Ok(problems)
}
