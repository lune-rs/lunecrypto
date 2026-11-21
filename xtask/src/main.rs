//! xtask — repository tooling, run as `cargo xtask <subcommand>`.
//!
//! Subcommands: `vectors fetch|verify`. Later steps add `boundaries`, `doc-contract`,
//! `docs` and `examples`.

mod vectors;

use std::process::ExitCode;

const USAGE: &str = "usage: cargo xtask <subcommand>\n\n  vectors fetch    download the vendored test vectors (network only, not in the gate)\n  vectors verify   check the vendored vectors against vectors/manifest.toml (offline)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["vectors", "verify"] => report("verified", vectors::verify(&vectors::default_root())),
        ["vectors", "fetch"] => report("fetched", vectors::fetch(&vectors::default_root())),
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
