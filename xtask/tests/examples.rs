//! Known-answer tests for the Rust consumer check of `cargo xtask examples` (D114): the
//! marker extraction, and what `check_consumer_doc` accepts and refuses. The build itself runs
//! in `cargo xtask examples`.

use std::path::Path;

use xtask::examples::{
    check_consumer_doc, check_go_consumer_doc, facade_features, marked_block, pinned_toolchain,
};

type TestResult = Result<(), String>;

fn repo_file(relative: &str) -> Result<String, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(relative);
    std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

const MARKER: &str = "<!-- consumer-check: rust Cargo.toml -->";

fn page(manifest: &str) -> String {
    format!(
        "# t\n\nThe error is error inheriting `edition` from workspace root manifest.\n\n{MARKER}\n```toml\n{manifest}```\n\nafter\n"
    )
}

const FACADE: &str = "[package]\nname = \"lunecrypto\"\n[features]\nsession = []\nmls = []\n";

fn manifest(features: &str, extra: &str) -> String {
    format!(
        "[package]\nname = \"myapp\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nlunecrypto = {{ path = \"../lunecrypto/crates/lunecrypto\"{features} }}\n{extra}"
    )
}

#[test]
fn marked_block_returns_the_fenced_text() -> TestResult {
    let text = format!("a\n\n{MARKER}\n\n```toml\nx = 1\ny = 2\n```\n```\nother\n```\n");
    assert_eq!(marked_block(&text, MARKER)?, "x = 1\ny = 2\n");
    Ok(())
}

#[test]
fn marked_block_refuses_a_missing_or_doubled_marker_and_a_loose_fence() {
    assert!(marked_block("```toml\nx\n```\n", MARKER).is_err());
    let twice = format!("{MARKER}\n```\na\n```\n{MARKER}\n```\nb\n```\n");
    assert!(marked_block(&twice, MARKER).is_err());
    let text_between = format!("{MARKER}\ntext\n```\na\n```\n");
    assert!(marked_block(&text_between, MARKER).is_err());
    let unclosed = format!("{MARKER}\n```\na\n");
    assert!(marked_block(&unclosed, MARKER).is_err());
}

#[test]
fn a_matching_page_is_accepted() -> TestResult {
    let m = manifest(", features = [\"mls\", \"session\"]", "");
    assert_eq!(check_consumer_doc(&page(&m), FACADE)?, m);
    Ok(())
}

#[test]
fn a_workspace_table_a_wrong_feature_list_or_a_wrong_path_is_refused() -> TestResult {
    let ok = ", features = [\"session\", \"mls\"]";
    let workspace = manifest(ok, "\n[workspace]\n");
    let err = check_consumer_doc(&page(&workspace), FACADE)
        .err()
        .ok_or("accepted")?;
    assert!(err.contains("[workspace]"), "{err}");

    let missing = manifest(", features = [\"session\"]", "");
    let err = check_consumer_doc(&page(&missing), FACADE)
        .err()
        .ok_or("accepted")?;
    assert!(err.contains("features"), "{err}");

    let unknown = manifest(", features = [\"session\", \"mls\", \"fast\"]", "");
    assert!(check_consumer_doc(&page(&unknown), FACADE).is_err());

    let path = manifest(ok, "").replace("../lunecrypto/crates", "lunecrypto/crates");
    let err = check_consumer_doc(&page(&path), FACADE)
        .err()
        .ok_or("accepted")?;
    assert!(err.contains("path"), "{err}");
    Ok(())
}

#[test]
fn a_page_that_does_not_quote_the_cargo_error_is_refused() -> TestResult {
    let m = manifest(", features = [\"session\", \"mls\"]", "");
    let without = page(&m).replace(
        "error inheriting `edition` from workspace root manifest",
        "an error",
    );
    let err = check_consumer_doc(&without, FACADE)
        .err()
        .ok_or("accepted")?;
    assert!(err.contains("quote"), "{err}");
    Ok(())
}

#[test]
fn the_real_page_matches_the_real_facade_manifest() -> TestResult {
    let facade = repo_file("crates/lunecrypto/Cargo.toml")?;
    // Known answer: the facade has exactly these two features today.
    let features: Vec<String> = facade_features(&facade)?.into_iter().collect();
    assert_eq!(features, ["mls", "session"]);
    check_consumer_doc(&repo_file("docs/guide/bindings.md")?, &facade)?;
    Ok(())
}

#[test]
fn the_pinned_toolchain_is_read_from_the_channel() -> TestResult {
    assert_eq!(
        pinned_toolchain("[toolchain]\nchannel = \"1.2.3\"\ncomponents = []\n")?,
        "1.2.3"
    );
    assert!(pinned_toolchain("[toolchain]\n").is_err());
    assert_eq!(
        pinned_toolchain(&repo_file("rust-toolchain.toml")?)?,
        "1.92.0"
    );
    Ok(())
}

const GO_MARKER: &str = "<!-- consumer-check: go go.mod -->";
const GO_MACHO: &str = "disallowed LTO section __LLVM,__bitcode in #cgo LDFLAGS";
const GO_ELF: &str = "disallowed LTO section \".llvmbc\" in #cgo LDFLAGS";
const GO_LIBRARY: &str = "module lunecrypto/go\n\ngo 1.26\n";
const GO_MOD: &str = "module myapp\n\ngo 1.26\n\nrequire lunecrypto/go v0.0.0\n\nreplace lunecrypto/go => ../lunecrypto/bindings/go\n";

fn go_page(go_mod: &str) -> String {
    format!("# t\n\nErrors: {GO_MACHO} and {GO_ELF}.\n\n{GO_MARKER}\n```\n{go_mod}```\n")
}

#[test]
fn a_matching_go_page_is_accepted() -> TestResult {
    assert_eq!(check_go_consumer_doc(&go_page(GO_MOD), GO_LIBRARY)?, GO_MOD);
    Ok(())
}

#[test]
fn a_wrong_go_mod_or_a_page_without_the_quoted_errors_is_refused() -> TestResult {
    let refused = |page: String, library: &str, needle: &str| -> TestResult {
        let err = check_go_consumer_doc(&page, library)
            .err()
            .ok_or("accepted")?;
        assert!(err.contains(needle), "{err}");
        Ok(())
    };
    // The checkout inside the module, a missing replace, a wrong module name, no require.
    refused(
        go_page(&GO_MOD.replace("../lunecrypto/", "./lunecrypto/")),
        GO_LIBRARY,
        "replace",
    )?;
    refused(
        go_page(&GO_MOD.replace("replace", "// replace")),
        GO_LIBRARY,
        "replace",
    )?;
    refused(
        go_page(&GO_MOD.replace("myapp", "app")),
        GO_LIBRARY,
        "module myapp",
    )?;
    refused(
        go_page(&GO_MOD.replace("require", "// require")),
        GO_LIBRARY,
        "require",
    )?;
    // The go directive must be the library's.
    refused(
        go_page(GO_MOD),
        "module lunecrypto/go\n\ngo 1.27\n",
        "go 1.27",
    )?;
    refused(go_page(GO_MOD), "module lunecrypto/go\n", "no go directive")?;
    // Each platform's error text must be quoted.
    refused(
        go_page(GO_MOD).replace(GO_MACHO, "an error"),
        GO_LIBRARY,
        "__LLVM",
    )?;
    refused(
        go_page(GO_MOD).replace(GO_ELF, "an error"),
        GO_LIBRARY,
        "llvmbc",
    )?;
    Ok(())
}

#[test]
fn the_real_page_matches_the_real_go_module() -> TestResult {
    let library = repo_file("bindings/go/go.mod")?;
    // Known answer: the library says `go 1.26` today.
    assert!(library.contains("\ngo 1.26\n"), "{library}");
    let go_mod = check_go_consumer_doc(&repo_file("docs/guide/bindings.md")?, &library)?;
    assert!(go_mod.starts_with("module myapp\n"), "{go_mod}");
    Ok(())
}
