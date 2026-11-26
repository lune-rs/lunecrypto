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
//! Rust consumer (D114): the `Cargo.toml` that `docs/guide/bindings.md` shows (found by the
//! `consumer-check: rust Cargo.toml` marker) is built outside the repository, with the checkout
//! symlinked beside the project and `examples/encrypt/rust/main.rs` as its `src/main.rs`; the
//! binary must exit 0. A known-answer negative checks that the same manifest with a
//! `[workspace]` table fails with the error the page quotes, so the page's warning stays true.
//!
//! Go consumer (D113): the `go.mod` that the same page shows (marker `consumer-check: go go.mod`)
//! is laid out under `target/consumer-check/go/` (never under the temp directory, which Go
//! rejects as a library root) with `lunecrypto` a link to the checkout and
//! `examples/encrypt/go/main.go` as `myapp/main.go`; `go build` and the binary, both in `myapp/`,
//! must succeed. A known-answer negative builds the checkout inside the module and expects Go's
//! refusal of the bitcode in the library; it reports its outcome and never fails the command (a
//! Go older than 1.26.11 or 1.27.4 does not check).
//!
//! An example returns a non-zero exit status to fail. A missing tool is an error of the whole
//! command, never a skipped example. Every failure names the task and the language.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::docs::Index;

const BINDINGS_SCRIPT: &str = "scripts/check-bindings.sh";
const EXAMPLES_DIR: &str = "examples";
const HEADER_DIR: &str = "bindings/c/include";
const BINDINGS_DOC: &str = "docs/guide/bindings.md";
const FACADE_MANIFEST: &str = "crates/lunecrypto/Cargo.toml";
const RUST_CONSUMER_MARKER: &str = "<!-- consumer-check: rust Cargo.toml -->";
const RUST_CONSUMER_MAIN: &str = "examples/encrypt/rust/main.rs";
/// The first line of the error Cargo gives for a `[workspace]` table in the consumer; the
/// page must quote it (so a search for the message finds the fix) and Cargo must still say it.
const GO_CONSUMER_MARKER: &str = "<!-- consumer-check: go go.mod -->";
const GO_CONSUMER_MAIN: &str = "examples/encrypt/go/main.go";
const GO_LIBRARY_MANIFEST: &str = "bindings/go/go.mod";
/// What Go prints for a `#cgo` library that holds LLVM bitcode under its working directory, on
/// macOS (Mach-O) and on Linux (ELF). The page must quote both.
const GO_LTO_ERROR_MACHO: &str = "disallowed LTO section __LLVM,__bitcode in #cgo LDFLAGS";
const GO_LTO_ERROR_ELF: &str = "disallowed LTO section \".llvmbc\" in #cgo LDFLAGS";
/// The part of the message the negative looks for (the same on both platforms).
const GO_LTO_REFUSAL: &str = "disallowed LTO section";
const WORKSPACE_ERROR: &str = "error inheriting `edition` from workspace root manifest";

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
    run_rust_consumer(root, &mut problems)?;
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
        run_go_consumer(root, &mut problems)?;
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

/// The first fenced block after `marker` (an HTML comment line), without its fence lines.
///
/// # Errors
///
/// A message if the marker is absent or appears twice, or no closed fenced block follows it
/// directly (only blank lines may lie between the marker and the opening fence).
pub fn marked_block(markdown: &str, marker: &str) -> Result<String, String> {
    let lines: Vec<&str> = markdown.lines().collect();
    let at: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.trim() == marker)
        .map(|(i, _)| i)
        .collect();
    let [start] = at.as_slice() else {
        return Err(format!(
            "the marker `{marker}` must appear exactly once, found {}",
            at.len()
        ));
    };
    let mut rest = lines
        .iter()
        .skip(start + 1)
        .skip_while(|l| l.trim().is_empty());
    rest.next()
        .filter(|l| l.starts_with("```"))
        .ok_or_else(|| format!("no fenced block directly after `{marker}`"))?;
    let mut block = Vec::new();
    for line in rest {
        if line.starts_with("```") {
            return Ok(block.join("\n") + "\n");
        }
        block.push(*line);
    }
    Err(format!("the fenced block after `{marker}` is not closed"))
}

/// The keys of `[features]` in the facade manifest.
///
/// # Errors
///
/// A message if the text is not TOML or has no `[features]` table.
pub fn facade_features(manifest: &str) -> Result<BTreeSet<String>, String> {
    let value: toml::Table =
        toml::from_str(manifest).map_err(|e| format!("{FACADE_MANIFEST}: {e}"))?;
    let features = value
        .get("features")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| format!("{FACADE_MANIFEST}: no [features] table"))?;
    Ok(features.keys().cloned().collect())
}

/// Checks the documented consumer manifest against the facade's manifest, and returns it.
/// It must parse, depend on `lunecrypto` by path, have no `[workspace]` table, and name
/// exactly the facade's features (so a new feature has to be documented here).
///
/// # Errors
///
/// A message naming the first thing wrong.
pub fn check_consumer_doc(markdown: &str, facade_manifest: &str) -> Result<String, String> {
    let manifest = marked_block(markdown, RUST_CONSUMER_MARKER)?;
    let value: toml::Table = toml::from_str(&manifest)
        .map_err(|e| format!("{BINDINGS_DOC}: the Rust Cargo.toml: {e}"))?;
    if value.contains_key("workspace") {
        return Err(format!(
            "{BINDINGS_DOC}: the Rust Cargo.toml must not have a [workspace] table"
        ));
    }
    let dependency = value
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .and_then(|d| d.get("lunecrypto"))
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            format!("{BINDINGS_DOC}: the Rust Cargo.toml has no `lunecrypto` dependency")
        })?;
    if dependency.get("path").and_then(toml::Value::as_str)
        != Some("../lunecrypto/crates/lunecrypto")
    {
        return Err(format!(
            "{BINDINGS_DOC}: the `lunecrypto` dependency must be the path ../lunecrypto/crates/lunecrypto"
        ));
    }
    let documented: BTreeSet<String> = dependency
        .get("features")
        .and_then(toml::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(toml::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let real = facade_features(facade_manifest)?;
    if documented != real {
        return Err(format!(
            "{BINDINGS_DOC}: the Rust Cargo.toml lists features {documented:?}, but {FACADE_MANIFEST} has {real:?}"
        ));
    }
    if !markdown.contains(WORKSPACE_ERROR) {
        return Err(format!(
            "{BINDINGS_DOC}: the page must quote the error `{WORKSPACE_ERROR}`"
        ));
    }
    Ok(manifest)
}

/// The toolchain channel `rust-toolchain.toml` pins (it does not apply outside the repository).
///
/// # Errors
///
/// A message if the text is not TOML or has no `toolchain.channel`.
pub fn pinned_toolchain(text: &str) -> Result<String, String> {
    let value: toml::Table =
        toml::from_str(text).map_err(|e| format!("rust-toolchain.toml: {e}"))?;
    value
        .get("toolchain")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("channel"))
        .and_then(toml::Value::as_str)
        .map(String::from)
        .ok_or_else(|| "rust-toolchain.toml: no toolchain.channel".to_string())
}

/// A consumer layout in the OS temp directory: `lunecrypto` (a link to the repository) beside
/// `<project>/`. Dropping it removes the link first, then the tree, so the repository is
/// never touched.
struct ConsumerDir(PathBuf);

impl ConsumerDir {
    fn new(root: &Path, name: &str) -> Result<Self, String> {
        let path =
            std::env::temp_dir().join(format!("lunecrypto-consumer-{name}-{}", std::process::id()));
        Self::at(root, path)
    }

    /// A layout at `path`, which is emptied first (the link, if one is left from an aborted
    /// run, is removed as a link, never followed).
    fn at(root: &Path, path: PathBuf) -> Result<Self, String> {
        let _ = std::fs::remove_file(path.join("lunecrypto"));
        let _ = std::fs::remove_dir(path.join("lunecrypto"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let dir = Self(path);
        link_dir(root, &dir.0.join("lunecrypto"))?;
        Ok(dir)
    }
}

impl Drop for ConsumerDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("lunecrypto"));
        let _ = std::fs::remove_dir(self.0.join("lunecrypto"));
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn link_dir(target: &Path, link: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(target, link).map_err(|e| format!("{}: {e}", link.display()))
}

#[cfg(windows)]
fn link_dir(target: &Path, link: &Path) -> Result<(), String> {
    std::os::windows::fs::symlink_dir(target, link).map_err(|e| format!("{}: {e}", link.display()))
}

/// Writes `myapp/Cargo.toml` and `myapp/src/main.rs` into a consumer layout. The repository's
/// `Cargo.lock` comes along, so the check builds with the locked dependencies (no network
/// when the cache holds them) instead of whatever is newest today.
fn write_project(root: &Path, dir: &ConsumerDir, manifest: &str) -> Result<PathBuf, String> {
    let project = dir.0.join("myapp");
    let src = project.join("src");
    std::fs::create_dir_all(&src).map_err(|e| format!("{}: {e}", src.display()))?;
    let write = |path: PathBuf, text: &[u8]| {
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    };
    write(project.join("Cargo.toml"), manifest.as_bytes())?;
    let main = std::fs::read(root.join(RUST_CONSUMER_MAIN))
        .map_err(|e| format!("{RUST_CONSUMER_MAIN}: {e}"))?;
    write(src.join("main.rs"), &main)?;
    if let Ok(lock) = std::fs::read(root.join("Cargo.lock")) {
        write(project.join("Cargo.lock"), &lock)?;
    }
    Ok(project)
}

fn run_rust_consumer(root: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    let read = |relative: &str| {
        std::fs::read_to_string(root.join(relative)).map_err(|e| format!("{relative}: {e}"))
    };
    let markdown = read(BINDINGS_DOC)?;
    let manifest = match check_consumer_doc(&markdown, &read(FACADE_MANIFEST)?) {
        Ok(manifest) => manifest,
        Err(problem) => {
            problems.push(format!("Rust consumer: {problem}"));
            return Ok(());
        }
    };
    let toolchain = pinned_toolchain(&read("rust-toolchain.toml")?)?;
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    // Outside the repository `rust-toolchain.toml` does not apply, so the toolchain is named.
    // The target directory lives under the repository's `target/`, so a re-run is incremental.
    let target = target_dir(root).join("consumer-check/rust");

    // Known answers for the page's warning. Cargo makes a path dependency that lies under a
    // workspace root a member of it, so the checkout is placed inside the project here (the
    // documented layout has it beside the project, where a `[workspace]` table is harmless):
    // without the table the manifest loads; with it, it fails as documented; with
    // `exclude = ["lunecrypto"]` it loads again.
    let inside = manifest.replace("../lunecrypto/", "lunecrypto/");
    if inside == manifest {
        problems.push(format!(
            "Rust consumer: the documented path is not `../lunecrypto/crates/lunecrypto` ({BINDINGS_DOC})"
        ));
        return Ok(());
    }
    let cases = [
        ("no [workspace]", String::new(), true),
        ("[workspace]", "\n[workspace]\n".to_string(), false),
        (
            "[workspace] exclude",
            "\n[workspace]\nexclude = [\"lunecrypto\"]\n".to_string(),
            true,
        ),
    ];
    for (name, extra, loads) in cases {
        let dir = ConsumerDir::new(root, "rust-inside")?;
        let project = write_project(root, &dir, &format!("{inside}{extra}"))?;
        link_dir(root, &project.join("lunecrypto"))?;
        let output = start(
            Command::new(&cargo)
                .args(["metadata", "--format-version", "1", "--offline"])
                .env("RUSTUP_TOOLCHAIN", &toolchain)
                .current_dir(&project),
            "cargo metadata",
        )?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        let expected = if loads {
            output.status.success()
        } else {
            !output.status.success() && stderr.contains(WORKSPACE_ERROR)
        };
        // Remove the inner link first: dropping the directory must never reach the repository.
        let _ = std::fs::remove_file(project.join("lunecrypto"));
        if expected {
            println!("examples: rust consumer, checkout inside the project, {name}: ok");
        } else {
            problems.push(format!(
                "Rust consumer: with the checkout inside the project and {name}, the manifest {} ({}): {}; the page says otherwise",
                if loads { "must load" } else { "must fail with the quoted error" },
                output.status,
                stderr.trim()
            ));
        }
    }

    let positive = ConsumerDir::new(root, "rust")?;
    let project = write_project(root, &positive, &manifest)?;
    let output = start(
        Command::new(&cargo)
            .args(["run", "-q"])
            .env("RUSTUP_TOOLCHAIN", &toolchain)
            .env("CARGO_TARGET_DIR", &target)
            .current_dir(&project),
        "cargo (the Rust consumer)",
    )?;
    if output.status.success() {
        println!("examples: rust consumer (documented Cargo.toml): ok");
    } else {
        problems.push(format!(
            "Rust consumer: the Cargo.toml in {BINDINGS_DOC} does not build and run outside the repository ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// The `go` directive of a `go.mod` (`1.26` for `go 1.26`).
fn go_directive(go_mod: &str) -> Option<&str> {
    go_mod.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("go")).then(|| words.next()).flatten()
    })
}

/// Checks the documented consumer `go.mod` against the library's own `go.mod`, and returns it.
/// It must be module `myapp`, require `lunecrypto/go`, replace it by the checkout beside the
/// module, and carry the library's `go` directive; and the page must quote Go's refusal text
/// for both platforms, so a search for the message finds the fix.
///
/// # Errors
///
/// A message naming the first thing wrong.
pub fn check_go_consumer_doc(markdown: &str, library_go_mod: &str) -> Result<String, String> {
    let go_mod = marked_block(markdown, GO_CONSUMER_MARKER)?;
    let lines: Vec<Vec<&str>> = go_mod
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    let has = |words: &[&str]| lines.iter().any(|l| l.as_slice() == words);
    if !has(&["module", "myapp"]) {
        return Err(format!(
            "{BINDINGS_DOC}: the Go go.mod must say `module myapp`"
        ));
    }
    if !has(&["require", "lunecrypto/go", "v0.0.0"]) {
        return Err(format!(
            "{BINDINGS_DOC}: the Go go.mod must `require lunecrypto/go v0.0.0`"
        ));
    }
    if !has(&[
        "replace",
        "lunecrypto/go",
        "=>",
        "../lunecrypto/bindings/go",
    ]) {
        return Err(format!(
            "{BINDINGS_DOC}: the Go go.mod must `replace lunecrypto/go => ../lunecrypto/bindings/go` (the checkout beside the module)"
        ));
    }
    let library = go_directive(library_go_mod)
        .ok_or_else(|| format!("{GO_LIBRARY_MANIFEST}: no go directive"))?;
    if go_directive(&go_mod) != Some(library) {
        return Err(format!(
            "{BINDINGS_DOC}: the Go go.mod must carry the library's directive `go {library}` ({GO_LIBRARY_MANIFEST})"
        ));
    }
    for quote in [GO_LTO_ERROR_MACHO, GO_LTO_ERROR_ELF] {
        if !markdown.contains(quote) {
            return Err(format!(
                "{BINDINGS_DOC}: the page must quote the error `{quote}`"
            ));
        }
    }
    Ok(go_mod)
}

/// Writes `myapp/go.mod` and `myapp/main.go` (a copy of the `encrypt` example) into `project`.
fn write_go_project(root: &Path, project: &Path, go_mod: &str) -> Result<(), String> {
    std::fs::create_dir_all(project).map_err(|e| format!("{}: {e}", project.display()))?;
    let main = std::fs::read(root.join(GO_CONSUMER_MAIN))
        .map_err(|e| format!("{GO_CONSUMER_MAIN}: {e}"))?;
    for (name, text) in [("go.mod", go_mod.as_bytes()), ("main.go", main.as_slice())] {
        let path = project.join(name);
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

fn run_go_consumer(root: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    let read = |relative: &str| {
        std::fs::read_to_string(root.join(relative)).map_err(|e| format!("{relative}: {e}"))
    };
    let markdown = read(BINDINGS_DOC)?;
    let go_mod = match check_go_consumer_doc(&markdown, &read(GO_LIBRARY_MANIFEST)?) {
        Ok(go_mod) => go_mod,
        Err(problem) => {
            problems.push(format!("Go consumer: {problem}"));
            return Ok(());
        }
    };
    // Under `target/`, not the OS temp directory: Go refuses a `#cgo` library that holds
    // bitcode under its working directory, its module cache and the temp directory, and the
    // library lives in the checkout's `target/release`.
    let base = root.join("target/consumer-check");

    // The documented layout: the checkout beside the module.
    let beside = ConsumerDir::at(root, base.join("go"))?;
    let project = beside.0.join("myapp");
    write_go_project(root, &project, &go_mod)?;
    let built = start(
        Command::new("go").arg("build").current_dir(&project),
        "go build (the Go consumer)",
    )?;
    if built.status.success() {
        let run = start(
            Command::new(project.join("myapp")).current_dir(&project),
            "the Go consumer",
        )?;
        if run.status.success() {
            println!("examples: go consumer (documented go.mod, checkout beside the module): ok");
        } else {
            problems.push(format!(
                "Go consumer: the program built from the go.mod in {BINDINGS_DOC} fails ({}): {}",
                run.status,
                String::from_utf8_lossy(&run.stderr).trim()
            ));
        }
    } else {
        problems.push(format!(
            "Go consumer: the go.mod in {BINDINGS_DOC} does not build with the checkout beside the module ({}): {}",
            built.status,
            String::from_utf8_lossy(&built.stderr).trim()
        ));
    }

    // Known answer for the page's rule: the same library with the checkout inside the module.
    // Only reported: a Go before 1.26.11 / 1.27.4 does not check and builds it.
    let inside = ConsumerDir::at(root, base.join("go-inside"))?;
    let project = inside.0.join("myapp");
    let inside_mod = go_mod.replace("../lunecrypto/", "./lunecrypto/");
    write_go_project(root, &project, &inside_mod)?;
    link_dir(root, &project.join("lunecrypto"))?;
    let built = start(
        Command::new("go").arg("build").current_dir(&project),
        "go build (the Go consumer, checkout inside the module)",
    );
    // Remove the inner link first: dropping the directory must never reach the repository.
    let _ = std::fs::remove_file(project.join("lunecrypto"));
    let built = built?;
    let stderr = String::from_utf8_lossy(&built.stderr);
    if built.status.success() {
        println!(
            "examples: go consumer, checkout inside the module: built; this Go lacks the check (it comes with Go 1.26.11 and 1.27.4), so the page's rule is not shown here"
        );
    } else if stderr.contains(GO_LTO_REFUSAL) {
        println!(
            "examples: go consumer, checkout inside the module: refused by Go as the page says ({GO_LTO_REFUSAL})"
        );
    } else {
        println!(
            "examples: go consumer, checkout inside the module: failed, but not with the refusal the page quotes: {}",
            stderr.lines().next().unwrap_or("(no output)")
        );
    }
    Ok(())
}
