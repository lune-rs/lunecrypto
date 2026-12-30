//! Known-answer tests for `cargo xtask docs` and its checks. Each test copies the clean
//! fixture repository (`tests/fixtures/docs/clean`) into a scratch directory, breaks one
//! thing, and asserts the exact problem.
//!
//! The generated files are not part of the fixture: a test generates them with `Mode::Write`
//! first, so the fixture holds no hand-labelled expected output.

use std::fs;
use std::path::{Path, PathBuf};

use xtask::docs::{
    LLMS_SECURITY_FACTS, LLMS_SETUP_FACTS, Mode, llms_security_problems, llms_setup_problems,
    run_with,
};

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

    /// Runs without the "every task has all three binding examples" rule: the fixtures are
    /// small, and the tests of that rule set it explicitly (`check_requiring_examples`).
    fn run(&self, mode: Mode) -> Result<Vec<String>, String> {
        run_with(&self.root, &self.metadata, &self.table, mode, false)
    }

    /// Like `generate_then_check` with the rule "every task has all three binding examples"
    /// set explicitly.
    fn check_requiring_examples(&self, require: bool) -> Result<Vec<String>, String> {
        self.run(Mode::Write)?;
        run_with(
            &self.root,
            &self.metadata,
            &self.table,
            Mode::Check,
            require,
        )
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

/// The five facts of the `llms.txt` security statement with the key phrase each is matched by,
/// written out here independently of the generator's table: reword a phrase there and these
/// tests fail until the key phrase is deliberately changed here too.
const SECURITY_FACTS: [(&str, &str); 5] = [
    (
        "unaudited session composition",
        "lunecrypto's own unaudited composition",
    ),
    (
        "unaudited pairing step",
        "that `pairing` adds on top of HPKE PSK mode are unaudited",
    ),
    (
        "MLS is not post-quantum",
        "MLS groups here are not post-quantum",
    ),
    (
        "unaudited dependencies",
        "several dependencies are unaudited",
    ),
    (
        "fingerprint compared out of band",
        "compared over a channel you already trust",
    ),
];

fn fact_message(label: &str, phrase: &str) -> String {
    format!("llms.txt: the security statement lacks the fact `{label}` (key phrase `{phrase}`)")
}

#[test]
fn the_llms_security_statement_sits_near_the_status_line_with_its_five_facts() -> TestResult {
    let repo = Repo::new("llms-facts")?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    let llms = repo.read("llms.txt")?;
    let status = llms.find("Status: ").ok_or("no status line")?;
    let guides = llms.find("## Guides").ok_or("no Guides section")?;
    for (label, phrase) in SECURITY_FACTS {
        let at = llms
            .find(phrase)
            .ok_or_else(|| format!("`{label}`: key phrase `{phrase}` is not in llms.txt"))?;
        assert!(
            status < at && at < guides,
            "`{label}` is not between the status line and the first section"
        );
    }
    // The generator's own table says the same five things.
    let table: Vec<(&str, &str)> = LLMS_SECURITY_FACTS
        .iter()
        .map(|f| (f.label, f.phrase))
        .collect();
    assert_eq!(table, SECURITY_FACTS);
    for fact in &LLMS_SECURITY_FACTS {
        assert!(
            fact.line.contains(fact.phrase),
            "the line of `{}` does not contain its own key phrase",
            fact.label
        );
    }
    // The wording of the pre-1.0 era is gone (spelled in pieces so a grep for it stays empty).
    assert!(!llms.contains(&["pre-", "release"].concat()) && !llms.contains(&["0", ".x"].concat()));
    Ok(())
}

#[test]
fn an_llms_text_without_any_one_security_fact_fails_the_check() -> TestResult {
    let repo = Repo::new("llms-facts-fn")?;
    repo.run(Mode::Write)?;
    let clean = repo.read("llms.txt")?;
    assert_eq!(llms_security_problems(&clean), Vec::<String>::new());
    for (label, phrase) in SECURITY_FACTS {
        assert!(
            clean.contains(phrase),
            "`{phrase}` not in the generated text"
        );
        let broken = clean.replacen(phrase, "", 1);
        assert_eq!(
            llms_security_problems(&broken),
            [fact_message(label, phrase)],
            "removing `{label}` must give exactly its problem"
        );
    }
    // A statement with nothing at all fails all five.
    assert_eq!(llms_security_problems("# lunecrypto\n").len(), 5);
    Ok(())
}

#[test]
fn removing_any_one_security_fact_from_the_file_on_disk_fails_docs_check() -> TestResult {
    for (n, (label, phrase)) in SECURITY_FACTS.into_iter().enumerate() {
        let repo = Repo::new(&format!("llms-facts-disk-{n}"))?;
        repo.run(Mode::Write)?;
        repo.edit("llms.txt", phrase, "")?;
        let problems = repo.run(Mode::Check)?;
        assert!(
            problems.contains(&fact_message(label, phrase)),
            "{label}: {problems:?}"
        );
        assert_eq!(
            problems
                .iter()
                .filter(|p| p.contains("security statement"))
                .count(),
            1,
            "{label}: only the removed fact is reported: {problems:?}"
        );
    }
    Ok(())
}

/// The two set-up facts of the `llms.txt` `## Set up your project` section (M7 step 5c), with
/// the key phrase each is matched by, written out here independently of the generator's table.
const SETUP_FACTS: [(&str, &str); 2] = [
    (
        "Rust manifest: no [workspace] table",
        "do not add a `[workspace]` table",
    ),
    (
        "Go layout: checkout outside the build directory",
        "checkout outside the directory you run `go build` in",
    ),
];

fn setup_message(label: &str, phrase: &str) -> String {
    format!("llms.txt: the set-up section lacks the fact `{label}` (key phrase `{phrase}`)")
}

#[test]
fn the_llms_setup_section_follows_the_security_lines_and_states_both_traps() -> TestResult {
    let repo = Repo::new("llms-setup")?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    let llms = repo.read("llms.txt")?;
    let last_security = LLMS_SECURITY_FACTS
        .last()
        .ok_or("the security table is empty")?;
    let security_end = llms
        .find(last_security.line)
        .ok_or("the last security line is not in llms.txt")?;
    let heading = llms
        .find("## Set up your project")
        .ok_or("no `## Set up your project` section")?;
    let guides = llms.find("## Guides").ok_or("no Guides section")?;
    assert!(
        security_end < heading && heading < guides,
        "the set-up section is not between the security lines and the Guides section"
    );
    for (label, phrase) in SETUP_FACTS {
        let at = llms
            .find(phrase)
            .ok_or_else(|| format!("`{label}`: key phrase `{phrase}` is not in llms.txt"))?;
        assert!(
            heading < at && at < guides,
            "`{label}` is not in the set-up section"
        );
    }
    // The generator's own table says the same two things, and each line states its phrase.
    let table: Vec<(&str, &str)> = LLMS_SETUP_FACTS
        .iter()
        .map(|f| (f.label, f.phrase))
        .collect();
    assert_eq!(table, SETUP_FACTS);
    for fact in &LLMS_SETUP_FACTS {
        assert!(
            fact.line.contains(fact.phrase),
            "the line of `{}` does not contain its own key phrase",
            fact.label
        );
    }
    Ok(())
}

#[test]
fn an_llms_text_without_any_one_setup_fact_fails_the_check() -> TestResult {
    let repo = Repo::new("llms-setup-fn")?;
    repo.run(Mode::Write)?;
    let clean = repo.read("llms.txt")?;
    assert_eq!(llms_setup_problems(&clean), Vec::<String>::new());
    for (label, phrase) in SETUP_FACTS {
        assert!(
            clean.contains(phrase),
            "`{phrase}` not in the generated text"
        );
        let broken = clean.replacen(phrase, "", 1);
        assert_eq!(
            llms_setup_problems(&broken),
            [setup_message(label, phrase)],
            "removing `{label}` must give exactly its problem"
        );
    }
    // A statement with no set-up section fails both facts.
    assert_eq!(llms_setup_problems("# lunecrypto\n").len(), 2);
    Ok(())
}

#[test]
fn removing_any_one_setup_fact_from_the_file_on_disk_fails_docs_check() -> TestResult {
    for (n, (label, phrase)) in SETUP_FACTS.into_iter().enumerate() {
        let repo = Repo::new(&format!("llms-setup-disk-{n}"))?;
        repo.run(Mode::Write)?;
        repo.edit("llms.txt", phrase, "")?;
        let problems = repo.run(Mode::Check)?;
        assert!(
            problems.contains(&setup_message(label, phrase)),
            "{label}: {problems:?}"
        );
        assert_eq!(
            problems
                .iter()
                .filter(|p| p.contains("set-up section"))
                .count(),
            1,
            "{label}: only the removed fact is reported: {problems:?}"
        );
    }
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
    // The same two versions with one `in use` row each pass (D23: hpke is in the graph twice);
    // a second row for the same version is still a duplicate.
    repo.edit(
        "docs/guide/security.md",
        "| `zeroize` | 1.9.2 | Apache-2.0 OR MIT | zeroing | none stated | in use |",
        "| `zeroize` | 1.9.2 | Apache-2.0 OR MIT | zeroing | none stated | in use |\n| `zeroize` | 1.0.0 | Apache-2.0 OR MIT | zeroing | none stated | in use |",
    )?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    repo.edit(
        "docs/guide/security.md",
        "| `zeroize` | 1.0.0 |",
        "| `zeroize` | 1.9.2 |",
    )?;
    let problems = repo.generate_then_check()?;
    assert!(
        problems
            .iter()
            .any(|p| p.contains("`zeroize` has two rows for 1.9.2"))
            && problems.iter().any(|p| p.contains("missing 1.0.0")),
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

// ---------------------------------------------------------------------------------------
// The binding surfaces (D64): C header, Go sources, TypeScript declarations
// ---------------------------------------------------------------------------------------

const HEADER: &str = "bindings/c/include/lunecrypto.h";
const GO_FILE: &str = "bindings/go/greet/greet.go";
const DTS: &str = "bindings/js/types/lunecrypto.d.ts";

#[test]
fn the_clean_fixture_renders_the_binding_names() -> TestResult {
    let repo = Repo::new("render")?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    let choose = repo.read("docs/guide/choose.md")?;
    assert!(choose.contains("- **C:** `LC_HELLO_LEN`, `lc_hello`, `lc_hello_t`\n"));
    assert!(choose.contains("- **Go:** `greet.Hello`, `greet.Thing`\n"));
    assert!(choose.contains("- **TypeScript:** `hello`, `Thing`\n"));
    assert!(choose.contains("- C: `lc_bye`\n- Go: `greet.Bye`\n- TypeScript: `bye`\n"));
    // The Rust lines are untouched and in front of the new ones.
    assert!(choose.contains("  - `lunecrypto::Thing`\n- **C:**"));
    let llms = repo.read("llms.txt")?;
    assert!(llms.contains("(docs/guide/bindings.md)"));
    let full = repo.read("llms-full.txt")?;
    assert!(full.contains("<!-- file: docs/guide/bindings.md -->"));
    Ok(())
}

#[test]
fn per_language_examples_are_rendered_and_must_exist() -> TestResult {
    let repo = Repo::new("examples-present")?;
    repo.edit(
        "docs/api-index.toml",
        "example_rust = \"examples/hello/rust/main.rs\"",
        "example_rust = \"examples/hello/rust/main.rs\"\nexample_c = \"examples/hello/c/main.c\"\nexample_go = \"examples/hello/go/main.go\"\nexample_ts = \"examples/hello/ts/main.ts\"",
    )?;
    // Named but missing: one problem per example, and generation needs the sources so the
    // run fails to start.
    let error = repo
        .run(Mode::Write)
        .err()
        .ok_or("a missing example passed")?;
    assert!(error.contains("examples/hello/c/main.c"), "{error}");
    repo.write("examples/hello/c/main.c", "int main(void) { return 0; }\n")?;
    repo.write(
        "examples/hello/go/main.go",
        "package main\n\nfunc main() {}\n",
    )?;
    repo.write("examples/hello/ts/main.ts", "console.log('hi');\n")?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    let llms = repo.read("llms.txt")?;
    assert!(llms.contains("- [hello (C)](examples/hello/c/main.c): runnable C example"));
    assert!(llms.contains("- [hello (Go)](examples/hello/go/main.go): runnable Go example"));
    assert!(llms.contains(
        "- [hello (TypeScript)](examples/hello/ts/main.ts): runnable TypeScript example"
    ));
    let choose = repo.read("docs/guide/choose.md")?;
    assert!(choose.contains(
        "- **Example (Go):** [`examples/hello/go/main.go`](../../examples/hello/go/main.go)"
    ));
    let full = repo.read("llms-full.txt")?;
    assert!(full.contains("```c\nint main(void) { return 0; }\n```"));
    assert!(full.contains("```ts\nconsole.log('hi');\n```"));
    Ok(())
}

#[test]
fn every_task_needs_three_examples_when_the_rule_is_on() -> TestResult {
    let repo = Repo::new("require")?;
    assert_eq!(repo.check_requiring_examples(false)?, Vec::<String>::new());
    assert_eq!(
        repo.check_requiring_examples(true)?,
        [
            "docs/api-index.toml: task `hello` has no C example",
            "docs/api-index.toml: task `hello` has no Go example",
            "docs/api-index.toml: task `hello` has no TypeScript example",
        ]
    );
    // A Rust-only task is exempt from the rule and needs no names.
    let repo = Repo::new("rustonly")?;
    let index = repo
        .read("docs/api-index.toml")?
        .replace("[[task]]", "rust_only = [\"hello\"]\n\n[[task]]")
        .replace("c = [\"LC_HELLO_LEN\", \"lc_hello\", \"lc_hello_t\"]\n", "")
        .replace("go = [\"greet.Hello\", \"greet.Thing\"]\n", "")
        .replace("ts = [\"hello\", \"Thing\"]\n", "");
    repo.write("docs/api-index.toml", &index)?;
    let problems = repo.check_requiring_examples(true)?;
    // The surfaces still export the names of the (now Rust-only) task, so those are reported
    // as in no task; the rule about examples and lists is not.
    assert!(
        problems
            .iter()
            .all(|p| p.contains("is exported but in no task") || p.contains("is in no task")),
        "{problems:?}"
    );
    assert!(
        !problems
            .iter()
            .any(|p| p.contains("example") || p.contains("lists no")),
        "{problems:?}"
    );
    Ok(())
}

#[test]
fn a_ts_name_that_is_not_in_the_d_ts() -> TestResult {
    let repo = Repo::new("ts-missing")?;
    repo.edit(
        "docs/api-index.toml",
        "ts = [\"hello\", \"Thing\"]",
        "ts = [\"hullo\", \"Thing\"]",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "docs/api-index.toml: task `hello`: the TypeScript name `hullo` is not in the committed surface",
            "bindings/js/types/lunecrypto.d.ts: `hello` is exported but in no task and not under [advanced]",
        ]
    );
    Ok(())
}

#[test]
fn a_go_export_that_is_missing_from_the_index() -> TestResult {
    let repo = Repo::new("go-missing")?;
    repo.edit(GO_FILE, "func hidden() {}", "func hidden() {}\n\n// Extra is new.\nfunc Extra() {}\n\n// Level is new.\nconst Level = 1\n")?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "bindings/go: `greet.Extra` is exported but in no task and not under [advanced]",
            "bindings/go: `greet.Level` is exported but in no task and not under [advanced]",
        ]
    );
    // A Go name in the index that the sources do not have.
    let repo = Repo::new("go-listed")?;
    repo.edit("docs/api-index.toml", "\"greet.Hello\"", "\"greet.Helo\"")?;
    let problems = repo.generate_then_check()?;
    assert_eq!(
        problems,
        [
            "docs/api-index.toml: task `hello`: the Go name `greet.Helo` is not in the committed surface",
            "bindings/go: `greet.Hello` is exported but in no task and not under [advanced]",
        ]
    );
    Ok(())
}

#[test]
fn go_methods_may_be_listed_and_tests_and_internal_packages_are_not_surface() -> TestResult {
    let repo = Repo::new("go-methods")?;
    repo.edit(
        "docs/api-index.toml",
        "go = [\"greet.Hello\", \"greet.Thing\"]",
        "go = [\"greet.Hello\", \"greet.Thing\", \"greet.Thing.Name\"]",
    )?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    let repo = Repo::new("go-bad-method")?;
    repo.edit(
        "docs/api-index.toml",
        "go = [\"greet.Hello\", \"greet.Thing\"]",
        "go = [\"greet.Hello\", \"greet.Thing\", \"greet.Thing.Nope\"]",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "docs/api-index.toml: task `hello`: the Go name `greet.Thing.Nope` is not in the committed surface"
        ]
    );
    // The fixture holds an exported function in a _test.go file and in internal/: neither is
    // in the surface, so the clean run needing no entry for them proves they are skipped.
    assert!(
        repo.root
            .join("bindings/go/internal/hidden/hidden.go")
            .is_file()
    );
    assert!(repo.root.join("bindings/go/greet/greet_test.go").is_file());
    Ok(())
}

#[test]
fn a_c_function_without_safety_or_errors() -> TestResult {
    let repo = Repo::new("c-safety")?;
    repo.edit(HEADER, "// # Safety\n//\n// `p` must be valid.\n//\n", "")?;
    assert_eq!(
        repo.generate_then_check()?,
        ["bindings/c/include/lunecrypto.h: `lc_bye` has no `# Safety` section in its comment"]
    );
    let repo = Repo::new("c-errors")?;
    repo.edit(
        HEADER,
        "// # Errors\n//\n// Never fails.\nint32_t lc_hello",
        "int32_t lc_hello",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        ["bindings/c/include/lunecrypto.h: `lc_hello` has no `# Errors` section in its comment"]
    );
    // A comment separated from the function by a blank line does not count.
    let repo = Repo::new("c-detached")?;
    repo.edit(
        HEADER,
        "// Never fails.\nvoid lc_bye",
        "// Never fails.\n\nvoid lc_bye",
    )?;
    let problems = repo.generate_then_check()?;
    assert_eq!(problems.len(), 2, "{problems:?}");
    Ok(())
}

#[test]
fn a_c_name_in_no_task_or_not_in_the_header() -> TestResult {
    let repo = Repo::new("c-extra")?;
    repo.edit(
        HEADER,
        "#define LC_HELLO_LEN 4",
        "#define LC_HELLO_LEN 4\n#define LC_EXTRA 1",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        ["bindings/c/include/lunecrypto.h: `LC_EXTRA` is in no task and not under [advanced]"]
    );
    let repo = Repo::new("c-listed")?;
    repo.edit("docs/api-index.toml", "\"lc_hello_t\"", "\"lc_hello_u\"")?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "docs/api-index.toml: task `hello`: the C name `lc_hello_u` is not in the committed surface",
            "bindings/c/include/lunecrypto.h: `lc_hello_t` is in no task and not under [advanced]",
        ]
    );
    Ok(())
}

#[test]
fn a_d_ts_export_without_jsdoc() -> TestResult {
    let repo = Repo::new("jsdoc")?;
    repo.edit(DTS, "/** Says bye. */\n", "")?;
    assert_eq!(
        repo.generate_then_check()?,
        ["bindings/js/types/lunecrypto.d.ts: the export `bye` has no JSDoc comment"]
    );
    // The loader types wasm-bindgen writes without a comment are the one exemption, but they
    // still have to be in the index.
    let repo = Repo::new("loader")?;
    repo.edit(
        DTS,
        "/** Says bye. */",
        "export type InitInput = string;\n\n/** Says bye. */",
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "bindings/js/types/lunecrypto.d.ts: `InitInput` is exported but in no task and not under [advanced]"
        ]
    );
    repo.edit(
        "docs/api-index.toml",
        "ts = [\"bye\"]",
        "ts = [\"bye\", \"InitInput\"]",
    )?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    Ok(())
}

#[test]
fn rust_only_tasks_and_languages_with_no_names() -> TestResult {
    // A task that is not Rust-only must list names for every language.
    let repo = Repo::new("empty-go")?;
    repo.edit(
        "docs/api-index.toml",
        "go = [\"greet.Hello\", \"greet.Thing\"]\n",
        "",
    )?;
    let problems = repo.generate_then_check()?;
    assert!(
        problems.contains(&"docs/api-index.toml: task `hello` lists no Go name (list it, or put the task under rust_only)".to_string()),
        "{problems:?}"
    );
    // A Rust-only task that lists binding names is refused; a rust_only id that is no task is too.
    let repo = Repo::new("rustonly-names")?;
    repo.write(
        "docs/api-index.toml",
        &repo
            .read("docs/api-index.toml")?
            .replace("[[task]]", "rust_only = [\"hello\", \"ghost\"]\n\n[[task]]"),
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            "docs/api-index.toml: task `hello` is Rust-only but lists C, Go or TypeScript names or examples",
            "docs/api-index.toml: rust_only names `ghost`, which is not a task",
        ]
    );
    Ok(())
}

#[test]
fn an_unreadable_or_empty_surface_is_an_error_not_a_pass() -> TestResult {
    for (name, file, text) in [
        ("no-header", HEADER, None),
        ("empty-header", HEADER, Some("/* nothing */\n")),
        ("no-dts", DTS, None),
        ("empty-dts", DTS, Some("/* nothing */\n")),
        ("odd-dts", DTS, Some("/** x */\nexport { a };\n")),
        ("no-go", "bindings/go/greet/greet.go", None),
    ] {
        let repo = Repo::new(name)?;
        match text {
            Some(text) => repo.write(file, text)?,
            None => fs::remove_file(repo.root.join(file)).map_err(|e| e.to_string())?,
        }
        if name == "no-go" {
            fs::remove_file(repo.root.join("bindings/go/greet/greet_test.go"))
                .map_err(|e| e.to_string())?;
        }
        assert!(repo.run(Mode::Check).is_err(), "{name} passed");
    }
    // A missing bindings page.
    let repo = Repo::new("nobindingspage")?;
    fs::remove_file(repo.root.join("docs/guide/bindings.md")).map_err(|e| e.to_string())?;
    assert!(repo.run(Mode::Check).is_err());
    Ok(())
}

const SESSION_LIB: &str = "crates/lunecrypto-session/src/lib.rs";
const FACADE_LIB: &str = "crates/lunecrypto/src/lib.rs";

#[test]
fn the_session_hazmat_guard_refuses_a_public_olm_module() -> TestResult {
    // Positive control: the clean fixture names vodozemac in its private `olm` module and in
    // `pub(crate)` fields and bodies, and passes.
    let repo = Repo::new("hazmat-clean")?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    let repo = Repo::new("hazmat-pub-olm")?;
    repo.edit(SESSION_LIB, "mod olm;", "pub mod olm;")?;
    assert_eq!(
        repo.generate_then_check()?,
        [format!(
            "{SESSION_LIB}: `pub mod olm`: the ratchet adapter must stay private (it names vodozemac)"
        )]
    );
    Ok(())
}

#[test]
fn the_session_hazmat_guard_refuses_a_plain_pub_item_in_olm() -> TestResult {
    const OLM: &str = "crates/lunecrypto-session/src/olm.rs";
    // The re-export chain: `olm` re-exports a vodozemac type, `lib.rs` re-exports it from the
    // private module. Neither line names vodozemac where the signature check looks.
    let repo = Repo::new("hazmat-olm-reexport")?;
    repo.write(
        OLM,
        &format!("{}\npub use vodozemac::olm::Message;\n", repo.read(OLM)?),
    )?;
    repo.write(
        SESSION_LIB,
        &format!("{}\npub use olm::Message;\n", repo.read(SESSION_LIB)?),
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [format!(
            "{OLM}: `pub` item `pub use` in the olm module: use `pub(crate)` (it could be re-exported)"
        )]
    );
    // A plain `pub` wrapper item, and a plain `pub` impl member, are refused too.
    for (name, code, item) in [
        (
            "struct",
            "pub struct Wrapped(pub(crate) vodozemac::olm::Session);",
            "Wrapped",
        ),
        (
            "member",
            "impl Ratchet { pub fn leak(&self) -> u8 { 0 } }",
            "Ratchet::leak",
        ),
    ] {
        let repo = Repo::new(&format!("hazmat-olm-pub-{name}"))?;
        repo.write(OLM, &format!("{}\n{code}\n", repo.read(OLM)?))?;
        assert_eq!(
            repo.generate_then_check()?,
            [format!(
                "{OLM}: `pub` item `{item}` in the olm module: use `pub(crate)` (it could be re-exported)"
            )],
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn the_session_hazmat_guard_refuses_a_vodozemac_path_in_a_public_signature() -> TestResult {
    let leaks = [
        ("fn", "pub fn leak(_: vodozemac::olm::Session) {}"),
        (
            "return",
            "pub fn leak() -> Option<vodozemac::Curve25519PublicKey> { None }",
        ),
        (
            "field",
            "pub struct Leak { pub inner: vodozemac::olm::Session }",
        ),
        ("use", "pub use vodozemac::olm::Session as Leak;"),
        (
            "trait impl",
            "impl From<vodozemac::olm::Session> for Session { fn from(_: vodozemac::olm::Session) -> Self { loop {} } }",
        ),
    ];
    for (name, code) in leaks {
        for (file, label) in [
            (SESSION_LIB, "lunecrypto-session"),
            (FACADE_LIB, "lunecrypto"),
        ] {
            let repo = Repo::new(&format!("hazmat-{name}-{label}"))?;
            repo.write(file, &format!("{}\n{code}\n", repo.read(file)?))?;
            let problems = repo.generate_then_check()?;
            assert!(
                problems
                    .iter()
                    .any(|p| p.starts_with(&format!("{file}: public item"))
                        && p.ends_with(&format!("of {label} names a `vodozemac` path"))),
                "{name} in {label}: {problems:?}"
            );
        }
    }
    // A `pub(crate)` signature and a body that name vodozemac are not public surface.
    let repo = Repo::new("hazmat-private")?;
    repo.write(
        SESSION_LIB,
        &format!(
            "{}\npub(crate) fn inner(_: vodozemac::olm::Session) {{}}\n/// Body only.\npub fn body() {{ let _ = vodozemac::olm::Session::default; }}\n",
            repo.read(SESSION_LIB)?
        ),
    )?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    Ok(())
}

const MLS_LIB: &str = "crates/lunecrypto-mls/src/lib.rs";
const MLS_OPENMLS: &str = "crates/lunecrypto-mls/src/openmls/mod.rs";
const MLS_PROVIDER: &str = "crates/lunecrypto-mls/src/openmls/provider.rs";
const MLS_HARNESS: &str = "crates/lunecrypto-mls/src/openmls/upstream_harness.rs";
const HARNESS_CFG: &str = "#[cfg(feature = \"upstream-harness\")]\n";

#[test]
fn the_mls_hazmat_guard_passes_on_the_real_tree_and_the_clean_fixture() -> TestResult {
    // The guard reads source, so one run covers the tree with and without
    // `--features upstream-harness` (the gate's clippy and tests build both).
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    assert_eq!(
        xtask::docs::mls_hazmat_problems(&root)?,
        Vec::<String>::new()
    );
    let repo = Repo::new("mls-hazmat-clean")?;
    assert_eq!(
        xtask::docs::mls_hazmat_problems(&repo.root)?,
        Vec::<String>::new()
    );
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    Ok(())
}

#[test]
fn the_mls_hazmat_guard_refuses_a_public_openmls_module() -> TestResult {
    let repo = Repo::new("mls-hazmat-pub-openmls")?;
    repo.edit(MLS_LIB, "mod openmls;", "pub mod openmls;")?;
    assert_eq!(
        repo.generate_then_check()?,
        [format!(
            "{MLS_OPENMLS}: `pub mod openmls`: the engine adapter must stay private (it names openmls)"
        )]
    );
    Ok(())
}

#[test]
fn the_mls_hazmat_guard_refuses_a_plain_pub_item_in_openmls() -> TestResult {
    // A plain `pub` item, an unmarked one next to the marked one, and a plain `pub` impl member.
    for (name, code, item) in [
        ("struct", "pub struct Wrapped(pub(crate) u8);", "Wrapped"),
        (
            "member",
            "impl Core { pub fn leak(&self) -> u8 { 0 } }",
            "Core::leak",
        ),
    ] {
        let repo = Repo::new(&format!("mls-hazmat-pub-{name}"))?;
        repo.write(
            MLS_PROVIDER,
            &format!("{}\n{code}\n", repo.read(MLS_PROVIDER)?),
        )?;
        assert_eq!(
            repo.generate_then_check()?,
            [format!(
                "{MLS_PROVIDER}: `pub` item `{item}` in the openmls module: use `pub(crate)` (it could be re-exported)"
            )],
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn the_mls_hazmat_guard_refuses_an_allow_marked_item() -> TestResult {
    // The harness-only marker is `expect(unreachable_pub)`, which rustc turns into an error when
    // the item becomes reachable; `allow(unreachable_pub)` has no such backstop and does not
    // exempt a plain `pub` item.
    let repo = Repo::new("mls-hazmat-allow-marker")?;
    repo.write(
        MLS_PROVIDER,
        &format!(
            "{}\n#[cfg_attr(not(feature = \"upstream-harness\"), allow(unreachable_pub))]\npub struct Allowed(pub(crate) u8);\n",
            repo.read(MLS_PROVIDER)?
        ),
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [format!(
            "{MLS_PROVIDER}: `pub` item `Allowed` in the openmls module: use `pub(crate)` (it could be re-exported)"
        )]
    );
    // The same item with `expect` is the marked form and is accepted.
    let repo = Repo::new("mls-hazmat-expect-marker")?;
    repo.write(
        MLS_PROVIDER,
        &format!(
            "{}\n#[cfg_attr(not(feature = \"upstream-harness\"), expect(unreachable_pub))]\npub struct Marked(pub(crate) u8);\n",
            repo.read(MLS_PROVIDER)?
        ),
    )?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    Ok(())
}

#[test]
fn the_mls_hazmat_guard_refuses_the_reexport_chain() -> TestResult {
    // The M5 F4 shape: the adapter re-exports an engine type with a plain `pub use`, and the
    // crate root re-exports it from the private module.
    let repo = Repo::new("mls-hazmat-reexport")?;
    repo.write(
        MLS_PROVIDER,
        &format!(
            "{}\npub use openmls::group::MlsGroup;\n",
            repo.read(MLS_PROVIDER)?
        ),
    )?;
    repo.write(
        MLS_LIB,
        &format!(
            "{}\npub use crate::openmls::provider::MlsGroup;\n",
            repo.read(MLS_LIB)?
        ),
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            format!(
                "{MLS_LIB}: `pub use` names the private `openmls` module: only the cfg-gated re-export of `HarnessProvider` at the crate root may"
            ),
            format!(
                "{MLS_PROVIDER}: `pub` item `pub use` in the openmls module: use `pub(crate)` (it could be re-exported)"
            ),
        ]
    );
    // A marked item (public only for the harness provider) must not be re-exported either.
    let repo = Repo::new("mls-hazmat-reexport-marked")?;
    repo.write(
        MLS_LIB,
        &format!(
            "{}\npub use crate::openmls::provider::Crypto;\n",
            repo.read(MLS_LIB)?
        ),
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [
            format!(
                "{MLS_LIB}: `pub use` names the private `openmls` module: only the cfg-gated re-export of `HarnessProvider` at the crate root may"
            ),
            format!(
                "{MLS_PROVIDER}: `pub` item `Crypto` in the openmls module is re-exported from the crate"
            ),
        ]
    );
    Ok(())
}

#[test]
fn the_mls_hazmat_guard_refuses_the_harness_without_its_cfg() -> TestResult {
    // D100 must-fail 1: the module without the cfg.
    let repo = Repo::new("mls-hazmat-module-no-cfg")?;
    repo.edit(MLS_OPENMLS, HARNESS_CFG, "")?;
    assert_eq!(
        repo.generate_then_check()?,
        [format!(
            "{MLS_HARNESS}: module `openmls::upstream_harness` must carry `#[cfg(feature = \"upstream-harness\")]`: its public items would exist in every build"
        )]
    );
    // D100 must-fail 2: a second public module naming `openmls`.
    let repo = Repo::new("mls-hazmat-second-module")?;
    repo.write(
        MLS_LIB,
        &format!(
            "{}\n{HARNESS_CFG}pub mod harness_two {{\n    pub use crate::openmls::upstream_harness::HarnessProvider;\n}}\n",
            repo.read(MLS_LIB)?
        ),
    )?;
    assert_eq!(
        repo.generate_then_check()?,
        [format!(
            "{MLS_LIB}: `pub use` names the private `openmls` module: only the cfg-gated re-export of `HarnessProvider` at the crate root may"
        )]
    );
    // D100 must-fail 3: the root re-export without the cfg.
    let repo = Repo::new("mls-hazmat-reexport-no-cfg")?;
    repo.edit(MLS_LIB, HARNESS_CFG, "")?;
    assert_eq!(
        repo.generate_then_check()?,
        [format!(
            "{MLS_LIB}: `pub use` of the upstream harness provider must carry `#[cfg(feature = \"upstream-harness\")]`"
        )]
    );
    // A cfg of another feature does not count.
    let repo = Repo::new("mls-hazmat-other-cfg")?;
    repo.edit(MLS_OPENMLS, HARNESS_CFG, "#[cfg(feature = \"std\")]\n")?;
    assert_eq!(repo.generate_then_check()?.len(), 1);
    Ok(())
}

#[test]
fn the_mls_hazmat_guard_refuses_an_openmls_path_in_a_public_signature() -> TestResult {
    let leaks = [
        ("fn", "pub fn leak(_: openmls::group::MlsGroup) {}"),
        (
            "return",
            "pub fn leak() -> Option<openmls_traits::types::Ciphersuite> { None }",
        ),
        (
            "field",
            "pub struct Leak { pub inner: openmls::group::MlsGroup }",
        ),
        (
            "trait impl",
            "impl From<openmls::group::MlsGroup> for Client { fn from(_: openmls::group::MlsGroup) -> Self { loop {} } }",
        ),
    ];
    for (name, code) in leaks {
        for (file, label) in [(MLS_LIB, "lunecrypto-mls"), (FACADE_LIB, "lunecrypto")] {
            let repo = Repo::new(&format!("mls-hazmat-{name}-{label}"))?;
            repo.write(file, &format!("{}\n{code}\n", repo.read(file)?))?;
            let problems = repo.generate_then_check()?;
            assert!(
                problems
                    .iter()
                    .any(|p| p.starts_with(&format!("{file}: public item"))
                        && p.ends_with(&format!("of {label} names an `openmls` path"))),
                "{name} in {label}: {problems:?}"
            );
        }
    }
    // A `pub(crate)` signature and a body that name openmls are not public surface.
    let repo = Repo::new("mls-hazmat-private")?;
    repo.write(
        MLS_LIB,
        &format!(
            "{}\npub(crate) fn inner(_: openmls::group::MlsGroup) {{}}\n/// Body only.\npub fn body() {{ let _ = openmls::group::MlsGroup::default; }}\n",
            repo.read(MLS_LIB)?
        ),
    )?;
    assert_eq!(repo.generate_then_check()?, Vec::<String>::new());
    Ok(())
}

#[test]
fn the_facade_does_not_accept_the_harness_provider() -> TestResult {
    // `docs --check` takes the facade's items only: the harness provider is no missing index
    // item (the clean fixture passes with it in the mls crate), and a facade that re-exports it
    // fails twice: the guard, and the index (it is in no task).
    let repo = Repo::new("mls-hazmat-facade-harness")?;
    repo.write(
        FACADE_LIB,
        &format!(
            "{}\npub use lunecrypto_mls::HarnessProvider;\n",
            repo.read(FACADE_LIB)?
        ),
    )?;
    let problems = repo.generate_then_check()?;
    assert!(
        problems.contains(&format!(
            "{FACADE_LIB}: the facade re-exports the upstream harness provider (`pub use` of `HarnessProvider`)"
        )),
        "{problems:?}"
    );
    assert!(
        problems.contains(&format!(
            "{FACADE_LIB}: public item `HarnessProvider` is in no task and not under [advanced]"
        )),
        "{problems:?}"
    );
    Ok(())
}
