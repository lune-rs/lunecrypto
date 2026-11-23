//! `cargo xtask examples`: runs the example of every task in `docs/api-index.toml`.
//!
//! Rust: for each task it runs `cargo run -q -p lunecrypto --example <id>`.
//!
//! C, Go and TypeScript (D64, D65): when any task names such an example, it first runs
//! `scripts/check-bindings.sh build`, which always rebuilds the static library and the wasm
//! package (so no example runs against an artefact this run did not just build) and fails if
//! a tool is missing or a version is wrong. Then:
//!
//! - C: each example is compiled with `cc -std=c11 -Wall -Wextra -Werror -pedantic` against
//!   the committed header and `liblunecrypto_ffi.a`, linked with the host's native static
//!   libraries (`scripts/check-bindings.sh libs`), and run;
//! - Go: `go run ./<task>/go` in `examples/` (module `lunecrypto/examples`, which replaces
//!   `lunecrypto/go` by `../bindings/go`);
//! - TypeScript: `pnpm install --frozen-lockfile` in `examples/`, one `tsc --noEmit -p .`
//!   over every example (types come through the package's `exports["."].types`), then
//!   `node <task>/ts/main.ts` per example.
//!
//! An example returns a non-zero exit status to fail. A missing tool is an error of the whole
//! command, never a skipped example. Every failure names the task and the language.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::docs::Index;

const BINDINGS_SCRIPT: &str = "scripts/check-bindings.sh";
const EXAMPLES_DIR: &str = "examples";
const HEADER_DIR: &str = "bindings/c/include";

/// Runs every example. Returns the problems found (one per failing example).
///
/// # Errors
///
/// A message if the index cannot be read, a tool cannot be started, or the build of the
/// bindings fails (the examples could not run; this is not a pass).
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
            problems.push(failure(id, "Rust", &output));
        }
    }
    let c = index.binding_examples("c");
    let go = index.binding_examples("go");
    let ts = index.binding_examples("ts");
    if c.is_empty() && go.is_empty() && ts.is_empty() {
        return Ok(problems);
    }

    // P1: the artefacts these examples use are built by this run, or the run stops.
    let build = Command::new(root.join(BINDINGS_SCRIPT))
        .arg("build")
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run {BINDINGS_SCRIPT} build: {e}"))?;
    if !build.status.success() {
        return Err(format!(
            "{BINDINGS_SCRIPT} build failed ({}); the C, Go and TypeScript examples cannot run: {}",
            build.status,
            String::from_utf8_lossy(&build.stderr).trim()
        ));
    }
    if !c.is_empty() {
        run_c(root, &c, &mut problems)?;
    }
    if !go.is_empty() {
        run_go(root, &go, &mut problems)?;
    }
    if !ts.is_empty() {
        run_ts(root, &ts, &mut problems)?;
    }
    Ok(problems)
}

fn failure(id: &str, language: &str, output: &Output) -> String {
    format!(
        "{language} example `{id}` failed ({}): {}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim(),
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .last()
            .map(|l| format!(" (last output: {l})"))
            .unwrap_or_default()
    )
}

/// Starts a tool; a tool that cannot be started stops the whole command.
fn start(command: &mut Command, what: &str) -> Result<Output, String> {
    command
        .output()
        .map_err(|e| format!("cannot run {what}: {e} (the examples need it; nothing was skipped)"))
}

fn report(id: &str, language: &str, output: &Output, problems: &mut Vec<String>) {
    if output.status.success() {
        println!("examples: {id} ({language}): ok");
    } else {
        problems.push(failure(id, language, output));
    }
}

/// A scratch directory made by this run, removed when it is dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!("lunecrypto-examples-{}", std::process::id()));
        std::fs::create_dir_all(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn target_dir(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from)
}

fn run_c(root: &Path, examples: &[(&str, &str)], problems: &mut Vec<String>) -> Result<(), String> {
    let library = target_dir(root).join("release/liblunecrypto_ffi.a");
    if !library.is_file() {
        return Err(format!("{}: missing after the build", library.display()));
    }
    // The host's native static libraries, read from rustc at run time (they differ per host).
    let libs = start(
        Command::new(root.join(BINDINGS_SCRIPT))
            .arg("libs")
            .current_dir(root),
        &format!("{BINDINGS_SCRIPT} libs"),
    )?;
    if !libs.status.success() {
        return Err(format!(
            "{BINDINGS_SCRIPT} libs failed: {}",
            String::from_utf8_lossy(&libs.stderr).trim()
        ));
    }
    let libs = String::from_utf8_lossy(&libs.stdout).into_owned();
    let flags: Vec<&str> = libs.split_whitespace().collect();
    let cc = std::env::var_os("CC").unwrap_or_else(|| "cc".into());
    let scratch = Scratch::new()?;
    for (id, path) in examples {
        let binary = scratch.0.join(format!("{id}-c"));
        let compiled = start(
            Command::new(&cc)
                .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic"])
                .arg(format!("-I{HEADER_DIR}"))
                .arg(root.join(path))
                .arg(&library)
                .args(&flags)
                .arg("-o")
                .arg(&binary)
                .current_dir(root),
            "the C compiler",
        )?;
        if !compiled.status.success() {
            problems.push(format!(
                "C example `{id}` does not compile ({}): {}",
                compiled.status,
                String::from_utf8_lossy(&compiled.stderr).trim()
            ));
            continue;
        }
        let output = start(
            Command::new(&binary).current_dir(root),
            &format!("the C example `{id}`"),
        )?;
        report(id, "C", &output, problems);
    }
    Ok(())
}

/// The path of an example relative to `examples/`, or a problem when it is elsewhere.
fn under_examples<'a>(
    id: &str,
    language: &str,
    path: &'a str,
    problems: &mut Vec<String>,
) -> Option<&'a Path> {
    let relative = Path::new(path).strip_prefix(EXAMPLES_DIR).ok();
    if relative.is_none() {
        problems.push(format!(
            "{language} example `{id}`: `{path}` is not under {EXAMPLES_DIR}/"
        ));
    }
    relative
}

fn run_go(
    root: &Path,
    examples: &[(&str, &str)],
    problems: &mut Vec<String>,
) -> Result<(), String> {
    let dir = root.join(EXAMPLES_DIR);
    for (id, path) in examples {
        let Some(relative) = under_examples(id, "Go", path, problems) else {
            continue;
        };
        let package = relative
            .parent()
            .map(|p| format!("./{}", p.display()))
            .unwrap_or_default();
        let output = start(
            Command::new("go").args(["run", &package]).current_dir(&dir),
            "go",
        )?;
        report(id, "Go", &output, problems);
    }
    Ok(())
}

fn run_ts(
    root: &Path,
    examples: &[(&str, &str)],
    problems: &mut Vec<String>,
) -> Result<(), String> {
    let dir = root.join(EXAMPLES_DIR);
    let install = start(
        Command::new("pnpm")
            .args(["install", "--frozen-lockfile"])
            .current_dir(&dir),
        "pnpm",
    )?;
    if !install.status.success() {
        return Err(format!(
            "pnpm install --frozen-lockfile failed in {EXAMPLES_DIR}/ ({}): {}",
            install.status,
            String::from_utf8_lossy(&install.stderr).trim()
        ));
    }
    // One type check over every example: TS7016 (an untyped `lunecrypto`) shows here.
    let check = start(
        Command::new("pnpm")
            .args(["exec", "tsc", "--noEmit", "-p", "."])
            .current_dir(&dir),
        "tsc (pnpm exec tsc)",
    )?;
    if !check.status.success() {
        problems.push(format!(
            "TypeScript examples do not type-check ({}): {}",
            check.status,
            String::from_utf8_lossy(&check.stdout).trim()
        ));
    }
    for (id, path) in examples {
        let Some(relative) = under_examples(id, "TypeScript", path, problems) else {
            continue;
        };
        let output = start(Command::new("node").arg(relative).current_dir(&dir), "node")?;
        report(id, "TypeScript", &output, problems);
    }
    Ok(())
}
