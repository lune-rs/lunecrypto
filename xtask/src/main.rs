//! xtask — repository tooling, run as `cargo xtask <subcommand>`.
//!
//! Subcommands: `vectors fetch|verify`, `boundaries`. Later steps add `doc-contract`,
//! `docs` and `examples`.

mod vectors;

use std::path::Path;
use std::process::ExitCode;

use xtask::boundaries::{self, FsSources, Metadata, Table};

const USAGE: &str = "usage: cargo xtask <subcommand>\n\n  vectors fetch    download the vendored test vectors (network only, not in the gate)\n  vectors verify   check the vendored vectors against vectors/manifest.toml (offline)\n  boundaries       check vendor and dependency boundaries against xtask/boundaries.toml";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["vectors", "verify"] => report("verified", vectors::verify(&vectors::default_root())),
        ["vectors", "fetch"] => report("fetched", vectors::fetch(&vectors::default_root())),
        ["boundaries"] => run_boundaries(),
        other => {
            if !other.is_empty() {
                eprintln!("xtask: unknown subcommand `{}`", other.join(" "));
            }
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Prints the outcome of a check; any problem is a failing exit code.
fn report(verb: &str, outcome: Result<usize, Vec<String>>) -> ExitCode {
    match outcome {
        Ok(count) => {
            println!("vectors: {verb} {count} files");
            ExitCode::SUCCESS
        }
        Err(problems) => {
            for problem in &problems {
                eprintln!("vectors: {problem}");
            }
            eprintln!("vectors: FAILED ({} problem(s))", problems.len());
            ExitCode::FAILURE
        }
    }
}

/// `cargo xtask boundaries`: the boundary table against the real workspace.
fn run_boundaries() -> ExitCode {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let table_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("boundaries.toml");
    let outcome = std::fs::read_to_string(&table_path)
        .map_err(|e| format!("{}: {e}", table_path.display()))
        .and_then(|text| Table::parse(&text))
        .and_then(|table| {
            let metadata = Metadata::parse(&boundaries::run_cargo_metadata(&root)?)?;
            boundaries::check(&metadata, &table, &FsSources::real())
        });
    match outcome {
        Ok(violations) if violations.is_empty() => {
            println!("boundaries: ok");
            ExitCode::SUCCESS
        }
        Ok(violations) => {
            for violation in &violations {
                eprintln!("boundaries: {violation}");
            }
            eprintln!("boundaries: FAILED ({} violation(s))", violations.len());
            ExitCode::FAILURE
        }
        Err(message) => {
            eprintln!("boundaries: ERROR: {message}");
            eprintln!("boundaries: FAILED (the check could not run; this is not a pass)");
            ExitCode::FAILURE
        }
    }
}
