//! xtask — repository tooling, run as `cargo xtask <subcommand>`.
//!
//! No subcommand is implemented yet; each later step adds its own.

use std::process::ExitCode;

const USAGE: &str = "usage: cargo xtask <subcommand>\n\nno subcommands are implemented yet";

fn main() -> ExitCode {
    // Unknown or missing subcommand: usage and exit 2.
    if let Some(other) = std::env::args().nth(1) {
        eprintln!("xtask: unknown subcommand `{other}`");
    }
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
