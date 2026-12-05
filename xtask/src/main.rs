//! xtask — repository tooling, run as `cargo xtask <subcommand>`.
//!
//! Subcommands: `vectors fetch|verify`, `boundaries`. Later steps add `doc-contract`,
//! `docs` and `examples`.

mod vectors;

use std::path::Path;
use std::process::ExitCode;

use xtask::api;
use xtask::boundaries::{self, FsSources, Metadata, Table};
use xtask::docs::{self, Mode};
use xtask::{doc_contract, examples};

const USAGE: &str = "usage: cargo xtask <subcommand>\n\n  vectors fetch    download the vendored test vectors (network only, not in the gate)\n  vectors verify   check the vendored vectors against vectors/manifest.toml (offline)\n  boundaries       check vendor and dependency boundaries against xtask/boundaries.toml\n  doc-contract     check the rustdoc contract of core, backend, the facade, session and mls\n  docs [--check]   generate llms.txt, llms-full.txt, choose.md and errors.md; --check writes nothing\n  api [--check]    write the frozen API snapshots in api/, or check them against the baseline
  examples         run the example of every task in docs/api-index.toml";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["vectors", "verify"] => report("verified", vectors::verify(&vectors::default_root())),
        ["vectors", "fetch"] => report("fetched", vectors::fetch(&vectors::default_root())),
        ["boundaries"] => run_boundaries(),
        ["doc-contract"] => run_doc_contract(),
        ["docs"] => run_docs(Mode::Write),
        ["docs", "--check"] => run_docs(Mode::Check),
        ["api"] => run_api(false),
        ["api", "--check"] => run_api(true),
        ["examples"] => run_examples(),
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
            let mut violations = boundaries::check(&metadata, &table, &FsSources::real())?;
            violations.extend(boundaries::check_workspace_features(&table, &root)?);
            violations.sort();
            Ok(violations)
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

/// The workspace root.
fn workspace_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// `cargo xtask doc-contract`: the rustdoc contract over core, backend, the facade, session and mls.
fn run_doc_contract() -> ExitCode {
    let root = workspace_root();
    let mut findings = Vec::new();
    for krate in [
        "lunecrypto-core",
        "lunecrypto-backend-rustcrypto",
        "lunecrypto",
        "lunecrypto-session",
        "lunecrypto-mls",
    ] {
        let lib_rs = root.join("crates").join(krate).join("src/lib.rs");
        match doc_contract::check_crate(&lib_rs, &root) {
            Ok(report) => {
                println!("doc-contract: {krate}: {} items checked", report.checked);
                findings.extend(report.findings);
            }
            Err(message) => {
                eprintln!("doc-contract: ERROR: {message}");
                eprintln!("doc-contract: FAILED (the check could not run; this is not a pass)");
                return ExitCode::FAILURE;
            }
        }
    }
    if findings.is_empty() {
        println!("doc-contract: ok");
        return ExitCode::SUCCESS;
    }
    for finding in &findings {
        eprintln!("doc-contract: {finding}");
    }
    eprintln!("doc-contract: FAILED ({} finding(s))", findings.len());
    ExitCode::FAILURE
}

/// Prints the problems of a check and turns them into an exit code.
fn finish(name: &str, outcome: Result<Vec<String>, String>, ok: &str) -> ExitCode {
    match outcome {
        Ok(problems) if problems.is_empty() => {
            println!("{name}: {ok}");
            ExitCode::SUCCESS
        }
        Ok(problems) => {
            for problem in &problems {
                eprintln!("{name}: {problem}");
            }
            eprintln!("{name}: FAILED ({} problem(s))", problems.len());
            ExitCode::FAILURE
        }
        Err(message) => {
            eprintln!("{name}: ERROR: {message}");
            eprintln!("{name}: FAILED (the check could not run; this is not a pass)");
            ExitCode::FAILURE
        }
    }
}

/// `cargo xtask docs [--check]`.
fn run_docs(mode: Mode) -> ExitCode {
    let root = workspace_root();
    let outcome = boundaries::run_cargo_metadata(&root).and_then(|metadata| {
        let table =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("boundaries.toml"))
                .map_err(|e| format!("boundaries.toml: {e}"))?;
        docs::run(&root, &metadata, &table, mode)
    });
    let ok = if mode == Mode::Check {
        "ok"
    } else {
        "generated files written"
    };
    finish("docs", outcome, ok)
}

/// `cargo xtask examples`.
fn run_examples() -> ExitCode {
    finish("examples", examples::run(&workspace_root()), "ok")
}

/// `cargo xtask api [--check]`.
fn run_api(check: bool) -> ExitCode {
    let root = workspace_root();
    if check {
        return finish("api", api::check(&root), "ok");
    }
    match api::write(&root) {
        Ok(()) => {
            println!("api: snapshots written to api/");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("api: ERROR: {message}");
            ExitCode::FAILURE
        }
    }
}
