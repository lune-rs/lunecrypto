//! Known-answer tests for `cargo xtask docs` and its checks. Each test copies the clean
//! fixture repository (`tests/fixtures/docs/clean`) into a scratch directory, breaks one
//! thing, and asserts the exact problem.
//!
//! The generated files are not part of the fixture: a test generates them with `Mode::Write`
//! first, so the fixture holds no hand-labelled expected output.

use std::fs;
use std::path::{Path, PathBuf};

use xtask::docs::{Mode, run};

type TestResult = Result<(), String>;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/docs/clean")
}

/// A scratch copy of the clean fixture; removed (only its own tree) on drop.
struct Repo {
    root: PathBuf,
    metadata: String,
    table: String,
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for entry in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let target = to.join(entry.file_name());
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target).map_err(|e| format!("{}: {e}", target.display()))?;
        }
    }
    Ok(())
}

impl Repo {
    fn new(name: &str) -> Result<Self, String> {
        let root = std::env::temp_dir().join(format!(
            "lunecrypto-docs-test-{}-{name}",
            std::process::id()
        ));
        copy_tree(&fixture(), &root)?;
        let metadata = fs::read_to_string(root.join("metadata.json")).map_err(|e| e.to_string())?;
        let table = fs::read_to_string(root.join("boundaries.toml")).map_err(|e| e.to_string())?;
        Ok(Self {
            root,
            metadata,
            table,
        })
    }

    fn read(&self, relative: &str) -> Result<String, String> {
        fs::read_to_string(self.root.join(relative)).map_err(|e| format!("{relative}: {e}"))
    }

    fn write(&self, relative: &str, text: &str) -> Result<(), String> {
        let path = self.root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(path, text).map_err(|e| e.to_string())
    }

    /// Replaces `from` by `to` in a file; fails if `from` is not there.
    fn edit(&self, relative: &str, from: &str, to: &str) -> TestResult {
        let text = self.read(relative)?;
        if !text.contains(from) {
            return Err(format!("`{from}` is not in {relative}"));
        }
        self.write(relative, &text.replacen(from, to, 1))
    }

    fn run(&self, mode: Mode) -> Result<Vec<String>, String> {
        run(&self.root, &self.metadata, &self.table, mode)
    }

    /// Generates the files, then checks: the problems of the check alone.
    fn generate_then_check(&self) -> Result<Vec<String>, String> {
        self.run(Mode::Write)?;
        self.run(Mode::Check)
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_clean_fixture_passes() -> TestResult {
    let repo = Repo::new("clean")?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    // The generated files exist and say what the sources say.
    assert!(
        repo.read("llms.txt")?
            .contains("[Say hello](docs/guide/choose.md#hello)")
    );
    assert!(
        repo.read("docs/guide/choose.md")?
            .contains("`lunecrypto::greet::hello`")
    );
    assert!(
        repo.read("docs/guide/errors.md")?
            .contains("| 2 | `Rng` | `randomness source failed` | The randomness source failed. |")
    );
    assert!(
        repo.read("docs/guide/errors.md")?
            .contains("| 1 | `Rejected` | `rejected` | Input from outside was refused. |")
    );
    let full = repo.read("llms-full.txt")?;
    assert!(
        full.contains("fn main() {}"),
        "the example source is inline"
    );
    assert!(full.contains("<!-- file: docs/guide/security.md -->"));
    Ok(())
}

#[test]
fn writing_twice_changes_nothing() -> TestResult {
    let repo = Repo::new("idempotent")?;
    repo.run(Mode::Write)?;
    let first: Vec<String> = [
        "llms.txt",
        "llms-full.txt",
        "docs/guide/choose.md",
        "docs/guide/errors.md",
    ]
    .iter()
    .map(|p| repo.read(p))
    .collect::<Result<_, _>>()?;
    repo.run(Mode::Write)?;
    let second: Vec<String> = [
        "llms.txt",
        "llms-full.txt",
        "docs/guide/choose.md",
        "docs/guide/errors.md",
    ]
    .iter()
    .map(|p| repo.read(p))
    .collect::<Result<_, _>>()?;
    assert_eq!(first, second);
    Ok(())
}

#[test]
fn check_writes_nothing_and_a_missing_generated_file_is_stale() -> TestResult {
    let repo = Repo::new("missing")?;
    let problems = repo.run(Mode::Check)?;
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("llms.txt: cannot read")),
        "{problems:?}"
    );
    assert!(
        !repo.root.join("llms.txt").exists(),
        "--check must not write"
    );
    Ok(())
}

#[test]
fn a_stale_generated_file() -> TestResult {
    let repo = Repo::new("stale")?;
    repo.run(Mode::Write)?;
    repo.edit("docs/guide/choose.md", "Say hello", "Say goodbye")?;
    assert_eq!(
        repo.run(Mode::Check)?,
        ["docs/guide/choose.md: stale; run `cargo xtask docs`"]
    );
    // Editing a source makes every file that embeds it stale, not just the obvious one.
    let repo = Repo::new("stale2")?;
    repo.run(Mode::Write)?;
    repo.edit("docs/guide/rules.md", "Fixture page.", "Changed.")?;
    assert_eq!(
        repo.run(Mode::Check)?,
        ["llms-full.txt: stale; run `cargo xtask docs`"]
    );
    Ok(())
}

#[test]
fn a_facade_function_in_no_task() -> TestResult {
    let repo = Repo::new("notask")?;
    repo.edit(
        "crates/lunecrypto/src/lib.rs",
        "pub fn bye() {}",
        "pub fn bye() {}\n\n    /// Extra.\n    pub fn extra() {}",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "crates/lunecrypto/src/lib.rs: public item `greet::extra` is in no task and not under [advanced]"
        ]
    );
    // `pub(crate)` items are not public.
    let repo = Repo::new("notask2")?;
    repo.edit(
        "crates/lunecrypto/src/lib.rs",
        "pub(crate) fn hidden() {}",
        "pub(crate) fn hidden() {}\nfn private() {}",
    )?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    Ok(())
}

#[test]
fn an_index_path_that_does_not_exist() -> TestResult {
    let repo = Repo::new("badpath")?;
    repo.edit(
        "docs/api-index.toml",
        "\"greet::hello\"",
        "\"greet::missing\"",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "docs/api-index.toml: task `hello`: `greet::missing` is not a public facade item",
            "crates/lunecrypto/src/lib.rs: public item `greet::hello` is in no task and not under [advanced]",
        ]
    );
    Ok(())
}

#[test]
fn an_example_that_is_missing_or_not_registered() -> TestResult {
    let repo = Repo::new("noexample")?;
    fs::remove_file(repo.root.join("examples/hello/rust/main.rs")).map_err(|e| e.to_string())?;
    // Generation itself needs the example source, so the run fails to start: not a pass.
    let error = repo
        .run(Mode::Write)
        .err()
        .ok_or("a missing example passed")?;
    assert!(error.contains("examples/hello/rust/main.rs"), "{error}");

    let repo = Repo::new("unregistered")?;
    repo.edit(
        "crates/lunecrypto/Cargo.toml",
        "name = \"hello\"",
        "name = \"other\"",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "crates/lunecrypto/Cargo.toml: no [[example]] named `hello` with path to examples/hello/rust/main.rs"
        ]
    );
    let repo = Repo::new("wrongpath")?;
    repo.edit(
        "crates/lunecrypto/Cargo.toml",
        "../../examples/hello/rust/main.rs",
        "../../examples/elsewhere/main.rs",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "crates/lunecrypto/Cargo.toml: no [[example]] named `hello` with path to examples/hello/rust/main.rs"
        ]
    );
    Ok(())
}

#[test]
fn a_security_row_with_the_wrong_version() -> TestResult {
    let repo = Repo::new("version")?;
    repo.edit(
        "docs/guide/security.md",
        "| `sha2` | 0.11.1 |",
        "| `sha2` | 0.11.0 |",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "docs/guide/security.md: `sha2` is marked `in use` at 0.11.0, but it is resolved as 0.11.1"
        ]
    );
    Ok(())
}

#[test]
fn the_security_table_must_cover_the_dependency_graph() -> TestResult {
    // A crate in the graph with no row.
    let repo = Repo::new("norow")?;
    repo.edit(
        "docs/guide/security.md",
        "| `zeroize` | 1.9.2 | Apache-2.0 OR MIT | zeroing | none stated | in use |\n",
        "",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        ["docs/guide/security.md: `zeroize` is in the dependency graph but has no row"]
    );

    // A crate in the graph whose row still says planned.
    let repo = Repo::new("planned")?;
    repo.edit(
        "docs/guide/security.md",
        "| zeroing | none stated | in use |",
        "| zeroing | none stated | planned (M2/M3) |",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "docs/guide/security.md: `zeroize` is in the dependency graph but its row says `planned (M2/M3)`"
        ]
    );

    // A row marked `in use` for a crate that is not in the graph.
    let repo = Repo::new("absent")?;
    repo.edit(
        "docs/guide/security.md",
        "| `sha3` | 0.12.0 | MIT OR Apache-2.0 | hashing | none stated | planned (M2/M3) |",
        "| `sha3` | 0.12.0 | MIT OR Apache-2.0 | hashing | none stated | in use |",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "docs/guide/security.md: `sha3` is marked `in use` at 0.12.0, but it is not in the dependency graph"
        ]
    );

    // A crate resolved at two versions, an unknown status and a duplicated row.
    let mut repo = Repo::new("many")?;
    repo.metadata = repo.metadata.replace(
        "{\"id\": \"zeroize\"",
        "{\"id\": \"zeroize2\", \"name\": \"zeroize\", \"version\": \"1.0.0\", \"manifest_path\": \"z/Cargo.toml\", \"dependencies\": []},\n    {\"id\": \"zeroize\"",
    );
    let problems = repo.generate_then_check()?;
    assert!(
        problems
            .iter()
            .any(|p| p.contains("`zeroize` resolves to several versions")),
        "{problems:?}"
    );
    let repo = Repo::new("status")?;
    repo.edit(
        "docs/guide/security.md",
        "| in use |\n| `zeroize`",
        "| maybe |\n| `zeroize`",
    )?;
    let problems = repo.generate_then_check()?;
    assert!(
        problems
            .iter()
            .any(|p| p.contains("`sha2`: status `maybe` is neither")),
        "{problems:?}"
    );
    Ok(())
}

#[test]
fn unusable_input_is_an_error_not_a_pass() -> TestResult {
    let repo = Repo::new("errors")?;
    // No markers in the security page.
    repo.write("docs/guide/security.md", "# Security\n\nNo table here.\n")?;
    let error = repo
        .run(Mode::Check)
        .err()
        .ok_or("a page with no table passed")?;
    assert!(error.contains("deps-table:start"), "{error}");
    // An empty index.
    let repo = Repo::new("emptyindex")?;
    repo.write("docs/api-index.toml", "[advanced]\nitems = []\n")?;
    assert!(
        repo.run(Mode::Check)
            .err()
            .is_some_and(|e| e.contains("no tasks"))
    );
    // A typo in the index (unknown field) is refused, not ignored.
    let repo = Repo::new("typo")?;
    repo.edit("docs/api-index.toml", "not_when", "not_whn")?;
    assert!(repo.run(Mode::Check).is_err());
    // A glob re-export hides names from the check.
    let repo = Repo::new("glob")?;
    repo.edit(
        "crates/lunecrypto/src/lib.rs",
        "pub struct Thing;",
        "pub struct Thing;\npub use greet::*;",
    )?;
    assert!(
        repo.run(Mode::Check)
            .err()
            .is_some_and(|e| e.contains("glob"))
    );
    // A missing hand-written page.
    let repo = Repo::new("nopage")?;
    fs::remove_file(repo.root.join("docs/guide/formats.md")).map_err(|e| e.to_string())?;
    assert!(repo.run(Mode::Check).is_err());
    // An error enum variant with no numeric code.
    let repo = Repo::new("nocode")?;
    repo.edit("crates/lunecrypto-core/src/error.rs", "Rng = 2,", "Rng,")?;
    assert!(
        repo.run(Mode::Check)
            .err()
            .is_some_and(|e| e.contains("no explicit numeric code"))
    );
    Ok(())
}
