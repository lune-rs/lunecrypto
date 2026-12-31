//! Known-answer tests for the boundary checker: each fixture breaks one rule, and the test
//! asserts the exact violation kind and crate, never just "something failed".
//!
//! The fixtures under `tests/fixtures/boundaries/` are trimmed output of the real
//! `cargo metadata --format-version 1 --locked` for this workspace plus the real sources of
//! the backend. `clean/` is the whole tree; every other directory holds its own
//! `metadata.json` and only the files that differ, overlaid on `clean/`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use xtask::boundaries::{
    FsSources, Kind, Metadata, SourceFile, Sources, Table, Violation, check, check_features,
    check_workspace_features,
};

type TestResult = Result<(), String>;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/boundaries")
}

/// The real boundary table, so the fixtures test the rows that ship.
fn table() -> Result<Table, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("boundaries.toml");
    Table::parse(&std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?)
}

fn run_fixture(case: &str) -> Result<Vec<Violation>, String> {
    let dir = fixtures().join(case);
    let text =
        std::fs::read_to_string(dir.join("metadata.json")).map_err(|e| format!("{case}: {e}"))?;
    let sources = FsSources::overlay(vec![dir, fixtures().join("clean")]);
    check(&Metadata::parse(&text)?, &table()?, &sources)
}

/// Asserts the violations are exactly `(kind, crate)` once each, and that the detail of the
/// first mentions `needle`.
fn expect_one(violations: &[Violation], kind: Kind, krate: &str, needle: &str) -> TestResult {
    match violations {
        [only] if only.kind == kind && only.krate == krate && only.detail.contains(needle) => {
            Ok(())
        }
        other => Err(format!(
            "expected exactly [{}: {krate}: ..{needle}..], got {:?}",
            kind.name(),
            other.iter().map(ToString::to_string).collect::<Vec<_>>()
        )),
    }
}

#[test]
fn a_clean_tree_has_no_violations() -> TestResult {
    let violations = run_fixture("clean")?;
    assert!(violations.is_empty(), "{violations:?}");
    Ok(())
}

#[test]
fn a_d7_crate_named_outside_its_module() -> TestResult {
    let violations = run_fixture("vendor-outside-module")?;
    expect_one(
        &violations,
        Kind::VendorOutsideModule,
        "lunecrypto-backend-rustcrypto",
        "sha2 in src/aead/xchacha20poly1305.rs",
    )
}

#[test]
fn a_protocol_crate_depending_on_the_backend() -> TestResult {
    let violations = run_fixture("session-depends-on-backend")?;
    expect_one(
        &violations,
        Kind::DisallowedEdge,
        "lunecrypto-session",
        "lunecrypto-backend-rustcrypto",
    )
}

#[test]
fn an_unlisted_dependency_in_core() -> TestResult {
    let violations = run_fixture("unlisted-dependency")?;
    expect_one(
        &violations,
        Kind::UnlistedDependency,
        "lunecrypto-core",
        "rand",
    )
}

#[test]
fn a_vendor_crate_depended_on_by_the_facade() -> TestResult {
    let violations = run_fixture("facade-depends-on-vendor")?;
    expect_one(&violations, Kind::VendorOwner, "lunecrypto", "sha2")
}

#[test]
fn a_member_without_inherited_lints() -> TestResult {
    let violations = run_fixture("lints-not-inherited")?;
    expect_one(
        &violations,
        Kind::LintsNotInherited,
        "lunecrypto-testkit",
        "Cargo.toml",
    )
}

#[test]
fn a_module_named_like_a_vendor() -> TestResult {
    let violations = run_fixture("mod-shadows-vendor")?;
    expect_one(
        &violations,
        Kind::ModuleShadowsVendor,
        "lunecrypto-backend-rustcrypto",
        "mod sha2 in src/lib.rs",
    )
}

#[test]
fn a_clean_tree_with_the_ffi_and_wasm_crates_passes() -> TestResult {
    // `clean/` holds both binding crates; the ffi crate's lint table is the workspace one
    // plus the D15 entries, and its only `allow(unsafe_code)` is the ABI module's.
    let dir = fixtures().join("clean");
    let text = std::fs::read_to_string(dir.join("metadata.json")).map_err(|e| e.to_string())?;
    let meta = Metadata::parse(&text)?;
    assert!(
        text.contains("lunecrypto-ffi") && text.contains("lunecrypto-wasm"),
        "the clean fixture lost a binding crate"
    );
    let violations = check(&meta, &table()?, &FsSources::overlay(vec![dir]))?;
    assert!(violations.is_empty(), "{violations:?}");
    Ok(())
}

#[test]
fn d15_fact_2_a_missing_added_lint_line() -> TestResult {
    let violations = run_fixture("ffi-lint-line-missing")?;
    expect_one(
        &violations,
        Kind::FfiLintTable,
        "lunecrypto-ffi",
        "clippy.undocumented_unsafe_blocks: missing",
    )
}

#[test]
fn d15_fact_2_unsafe_code_allow_in_the_lint_table() -> TestResult {
    let violations = run_fixture("ffi-unsafe-code-allowed")?;
    expect_one(
        &violations,
        Kind::FfiLintTable,
        "lunecrypto-ffi",
        "rust.unsafe_code: expected \"deny\", found \"allow\"",
    )
}

#[test]
fn d15_fact_3_a_second_allow_in_another_module() -> TestResult {
    let violations = run_fixture("ffi-second-allow")?;
    expect_one(
        &violations,
        Kind::FfiUnsafeCode,
        "lunecrypto-ffi",
        "src/other.rs: names unsafe_code 1 time(s)",
    )
}

#[test]
fn d15_fact_1_the_wasm_crate_without_inherited_lints() -> TestResult {
    let violations = run_fixture("wasm-lints-not-inherited")?;
    expect_one(
        &violations,
        Kind::LintsNotInherited,
        "lunecrypto-wasm",
        "crates/lunecrypto-wasm/Cargo.toml",
    )
}

// ---- Fail closed, and finer cases, over in-memory input ---------------------------------

/// In-memory sources: manifests by path, and the files of every crate directory.
#[derive(Default)]
struct Mem {
    manifests: BTreeMap<String, String>,
    files: BTreeMap<String, Vec<SourceFile>>,
}

impl Sources for Mem {
    fn manifest(&self, manifest_path: &str) -> Result<String, String> {
        self.manifests
            .get(manifest_path)
            .cloned()
            .ok_or_else(|| format!("{manifest_path}: no such manifest"))
    }

    fn rust_files(&self, crate_dir: &str) -> Result<Vec<SourceFile>, String> {
        Ok(self.files.get(crate_dir).cloned().unwrap_or_default())
    }
}

const LINTS: &str = "[package]\nname = \"x\"\n\n[lints]\nworkspace = true\n";

fn package(name: &str, deps: &str) -> String {
    format!(
        r#"{{"id":"{name}","name":"{name}","version":"0.0.0","manifest_path":"{name}/Cargo.toml","dependencies":[{deps}]}}"#
    )
}

fn dep(name: &str, kind: &str, source: &str, extra: &str) -> String {
    format!(
        r#"{{"name":"{name}","kind":{kind},"source":{source},"rename":null,"target":null{extra}}}"#
    )
}

const REGISTRY: &str = r#""registry+https://github.com/rust-lang/crates.io-index""#;

fn metadata(packages: &[String], members: &[&str]) -> Result<Metadata, String> {
    let ids: Vec<String> = members.iter().map(|m| format!("\"{m}\"")).collect();
    Metadata::parse(&format!(
        r#"{{"packages":[{}],"workspace_members":[{}]}}"#,
        packages.join(","),
        ids.join(",")
    ))
}

fn mem(names: &[&str]) -> Mem {
    let mut mem = Mem::default();
    for name in names {
        mem.manifests
            .insert(format!("{name}/Cargo.toml"), LINTS.to_string());
    }
    mem
}

fn file(path: &str, text: &str) -> SourceFile {
    SourceFile {
        path: path.to_string(),
        text: text.to_string(),
    }
}

fn expect_error(result: Result<Vec<Violation>, String>, needle: &str) -> TestResult {
    match result {
        Err(message) if message.contains(needle) => Ok(()),
        other => Err(format!(
            "expected an error mentioning `{needle}`, got {other:?}"
        )),
    }
}

#[test]
fn unusable_input_is_an_error_not_a_pass() -> TestResult {
    let table = table()?;
    // No members.
    expect_error(
        check(&metadata(&[], &[])?, &table, &mem(&[])),
        "no workspace members",
    )?;
    // A workspace without core: the checker read the wrong thing.
    let only_xtask = metadata(&[package("xtask", "")], &["xtask"])?;
    expect_error(
        check(&only_xtask, &table, &mem(&["xtask"])),
        "no `lunecrypto-core`",
    )?;
    // A member id with no package.
    let dangling = metadata(
        &[package("lunecrypto-core", "")],
        &["lunecrypto-core", "ghost"],
    )?;
    expect_error(
        check(&dangling, &table, &mem(&["lunecrypto-core"])),
        "ghost",
    )?;
    // A manifest that cannot be read.
    let unreadable = metadata(&[package("lunecrypto-core", "")], &["lunecrypto-core"])?;
    expect_error(
        check(&unreadable, &table, &Mem::default()),
        "no such manifest",
    )?;
    // Not a metadata document, not a table.
    assert!(Metadata::parse("{}").is_err());
    assert!(Metadata::parse("not json").is_err());
    assert!(Table::parse("").is_err());
    assert!(Table::parse("[[member]]\nname = \"x\"\ndeps = []\ndev_deps = []\n").is_err());
    Ok(())
}

#[test]
fn an_owner_crate_with_no_sources_is_an_error() -> TestResult {
    let table = table()?;
    let meta = metadata(
        &[
            package("lunecrypto-core", ""),
            package("lunecrypto-backend-rustcrypto", ""),
        ],
        &["lunecrypto-core", "lunecrypto-backend-rustcrypto"],
    )?;
    let sources = mem(&["lunecrypto-core", "lunecrypto-backend-rustcrypto"]);
    expect_error(check(&meta, &table, &sources), "the scan read nothing")
}

fn violations_of(
    packages: &[String],
    members: &[&str],
    sources: &Mem,
) -> Result<Vec<String>, String> {
    let violations = check(&metadata(packages, members)?, &table()?, sources)?;
    Ok(violations.iter().map(ToString::to_string).collect())
}

#[test]
fn a_member_with_no_row_is_a_violation() -> TestResult {
    let packages = [
        package("lunecrypto-core", ""),
        package("lunecrypto-mystery", ""),
    ];
    let sources = mem(&["lunecrypto-core", "lunecrypto-mystery"]);
    let found = violations_of(
        &packages,
        &["lunecrypto-core", "lunecrypto-mystery"],
        &sources,
    )?;
    assert_eq!(
        found,
        ["unknown_crate: lunecrypto-mystery: no [[member]] row"]
    );
    Ok(())
}

/// The violations sorted as text, for set comparison.
fn sorted(mut found: Vec<String>) -> Vec<String> {
    found.sort();
    found
}

fn expected(lines: &[&str]) -> Vec<String> {
    sorted(lines.iter().map(|l| (*l).to_string()).collect())
}

#[test]
fn dependency_kinds_and_owners() -> TestResult {
    let vendor_dev = dep("hmac", "\"dev\"", REGISTRY, "");
    let renamed =
        dep("sha2", "null", REGISTRY, "").replace(r#""rename":null"#, r#""rename":"digest_impl""#);
    let impostor = dep("lunecrypto-core", "null", REGISTRY, "");
    let packages = [
        // `hex` is a testkit-only tooling crate; `zeroize` is a support crate for core.
        package(
            "lunecrypto-core",
            &format!(
                "{},{}",
                dep("hex", "null", REGISTRY, ""),
                dep("zeroize", "\"build\"", REGISTRY, "")
            ),
        ),
        package(
            "lunecrypto-backend-rustcrypto",
            &format!("{vendor_dev},{renamed}"),
        ),
        package(
            "xtask",
            &format!("{},{}", dep("zeroize", "null", REGISTRY, ""), impostor),
        ),
    ];
    let names = ["lunecrypto-core", "lunecrypto-backend-rustcrypto", "xtask"];
    let mut sources = mem(&names);
    sources.files.insert(
        "lunecrypto-backend-rustcrypto".to_string(),
        vec![file("src/lib.rs", "//! empty\n")],
    );
    let found = sorted(violations_of(&packages, &names, &sources)?);
    assert_eq!(
        found,
        expected(&[
            "renamed_vendor: lunecrypto-backend-rustcrypto: sha2 renamed to digest_impl",
            "vendor_dependency_kind: lunecrypto-backend-rustcrypto: hmac (dev)",
            "support_owner: xtask: zeroize",
            // A registry crate that borrows a workspace member's name is not that member.
            "unlisted_dependency: xtask: lunecrypto-core",
            "tooling_owner: lunecrypto-core: hex",
        ])
    );
    Ok(())
}

#[test]
fn workspace_edges_follow_the_dependency_kind_and_target() -> TestResult {
    // A dev edge core -> facade is allowed; a normal one is not. A target-specific
    // dependency is a dependency like any other.
    let dev_edge = dep("lunecrypto", "\"dev\"", "null", "");
    let normal_edge = dep("lunecrypto", "null", "null", "");
    let target_dep =
        dep("rand", "null", REGISTRY, "").replace(r#""target":null"#, r#""target":"cfg(unix)""#);
    let names = ["lunecrypto-core", "lunecrypto", "xtask"];
    let packages = [
        package("lunecrypto-core", &dev_edge),
        package("lunecrypto", ""),
        package("xtask", &format!("{normal_edge},{target_dep}")),
    ];
    let sources = mem(&names);
    assert_eq!(
        sorted(violations_of(&packages, &names, &sources)?),
        expected(&["unlisted_dependency: xtask: rand"])
    );
    let packages = [
        package("lunecrypto-core", &normal_edge),
        package("lunecrypto", ""),
        package("xtask", ""),
    ];
    assert_eq!(
        sorted(violations_of(&packages, &names, &sources)?),
        expected(&["disallowed_edge: lunecrypto-core: lunecrypto"])
    );
    Ok(())
}

fn backend_violations(files: Vec<SourceFile>) -> Result<Vec<String>, String> {
    let packages = [
        package("lunecrypto-core", ""),
        package("lunecrypto-backend-rustcrypto", ""),
    ];
    let names = ["lunecrypto-core", "lunecrypto-backend-rustcrypto"];
    let mut sources = mem(&names);
    sources
        .files
        .insert("lunecrypto-backend-rustcrypto".to_string(), files);
    violations_of(&packages, &names, &sources)
}

#[test]
fn the_source_scan_finds_every_way_to_name_a_vendor() -> TestResult {
    let outside = |text: &str| -> Result<Vec<String>, String> {
        backend_violations(vec![
            file("src/lib.rs", text),
            file("src/hash/sha2_family.rs", "use sha2::Digest;\n"),
        ])
    };
    let hit = |ident: &str| {
        format!("vendor_outside_module: lunecrypto-backend-rustcrypto: {ident} in src/lib.rs")
    };
    for (text, ident) in [
        ("use sha2::Sha256;", "sha2"),
        ("use ::sha2::Sha256;", "sha2"),
        ("use sha2;", "sha2"),
        ("use sha2 as s;", "sha2"),
        ("use something::{self, sha2, other};", "sha2"),
        ("extern crate sha2;", "sha2"),
        ("fn f() { let _ = sha2::Sha256::new(); }", "sha2"),
        ("fn f() { let _ = ::sha2::Sha256::new(); }", "sha2"),
        ("// uses sha2::Sha256 here", "sha2"),
        ("//! see `aes_gcm::Aes256Gcm`", "aes_gcm"),
        ("use getrandom::fill;", "getrandom"),
        ("use chacha20poly1305::XNonce;", "chacha20poly1305"),
        ("use chacha20::rand_core::SeedableRng;", "chacha20"),
        ("use hkdf::Hkdf;", "hkdf"),
    ] {
        let found = outside(text)?;
        assert!(
            found.len() == 1 && found.iter().all(|v| v.starts_with(&hit(ident))),
            "{text}: {found:?}"
        );
    }
    // Not naming the crate: prose, other paths that merely contain the word, and
    // identifiers that extend it.
    for text in [
        "//! The sha2 crate is named in one module only.",
        "use crate::hash::sha2_family::Sha256Impl;",
        "use lunecrypto_core::hash::Hash;",
        "fn f() { crate::sha2::x(); other::sha2::x(); }",
        "pub struct sha2_wrapper;",
        "use lunecrypto_core::kdf::{Hkdf, HkdfPrk};",
        "let hkdf_sha256 = 1;",
    ] {
        assert_eq!(outside(text)?, Vec::<String>::new(), "{text}");
    }
    Ok(())
}

#[test]
fn the_scan_covers_tests_examples_benches_and_build_scripts() -> TestResult {
    for path in [
        "tests/it.rs",
        "examples/demo.rs",
        "benches/b.rs",
        "build.rs",
        "src/aead/other.rs",
    ] {
        let found = backend_violations(vec![
            file("src/lib.rs", ""),
            file(path, "use sha2::Sha256;"),
        ])?;
        assert_eq!(
            found,
            [format!(
                "vendor_outside_module: lunecrypto-backend-rustcrypto: sha2 in {path} (only allowed in hash::sha2_family)"
            )],
            "{path}"
        );
    }
    // The module's own tree is allowed: a file, a `mod.rs`, a submodule.
    for path in [
        "src/hash/sha2_family.rs",
        "src/hash/sha2_family/mod.rs",
        "src/hash/sha2_family/inner.rs",
    ] {
        assert_eq!(
            backend_violations(vec![
                file("src/lib.rs", ""),
                file(path, "use sha2::Sha256;")
            ])?,
            Vec::<String>::new(),
            "{path}"
        );
    }
    // ... but only for its own vendor.
    let found = backend_violations(vec![
        file("src/lib.rs", ""),
        file("src/hash/sha2_family.rs", "use hmac::Hmac;"),
    ])?;
    assert_eq!(found.len(), 1, "{found:?}");
    Ok(())
}

#[test]
fn shadowing_modules_and_path_attributes() -> TestResult {
    let shadow = |ident: &str| {
        format!("module_shadows_vendor: lunecrypto-backend-rustcrypto: mod {ident} in src/lib.rs")
    };
    for (text, ident) in [
        ("mod sha2;", "sha2"),
        ("pub mod hmac { }", "hmac"),
        ("pub(crate) mod   getrandom;", "getrandom"),
        ("mod aes_gcm;", "aes_gcm"),
        // A vendor's own module name is allowed only in that vendor's owner crate (mls):
        // in the backend `mod openmls` is a shadow like any other.
        ("mod openmls;", "openmls"),
        ("pub mod openmls_traits {}", "openmls_traits"),
    ] {
        assert_eq!(
            backend_violations(vec![file("src/lib.rs", text)])?,
            [shadow(ident)],
            "{text}"
        );
    }
    assert_eq!(
        backend_violations(vec![file("src/lib.rs", "mod sha2_family; mod hash;")])?,
        Vec::<String>::new()
    );
    let found = backend_violations(vec![file("src/lib.rs", "#[path = \"../x.rs\"]\nmod hash;")])?;
    assert_eq!(
        found,
        ["path_attribute: lunecrypto-backend-rustcrypto: src/lib.rs"]
    );
    let found = backend_violations(vec![file("src/lib.rs", "# [ path=\"x.rs\" ] mod hash;")])?;
    assert_eq!(
        found,
        ["path_attribute: lunecrypto-backend-rustcrypto: src/lib.rs"]
    );
    Ok(())
}

#[test]
fn rows_for_absent_crates_are_vacuous_and_present_ones_apply() -> TestResult {
    // Session and mls own vendors in the table but are absent: nothing to report.
    assert_eq!(
        violations_of(
            &[package("lunecrypto-core", "")],
            &["lunecrypto-core"],
            &mem(&["lunecrypto-core"])
        )?
        .len(),
        0
    );
    // When mls appears, its own module tree may name openmls (and a module may carry the
    // name), and naming it elsewhere is a violation.
    let packages = [
        package("lunecrypto-core", ""),
        package("lunecrypto-mls", ""),
    ];
    let names = ["lunecrypto-core", "lunecrypto-mls"];
    let mut sources = mem(&names);
    sources.files.insert(
        "lunecrypto-mls".to_string(),
        vec![
            file("src/lib.rs", "mod openmls;"),
            file(
                "src/openmls/mod.rs",
                "use openmls::prelude::*; use openmls_traits::OpenMlsProvider;",
            ),
            file("src/other.rs", "use openmls_traits::types::Ciphersuite;"),
        ],
    );
    assert_eq!(
        violations_of(&packages, &names, &sources)?,
        [
            "vendor_outside_module: lunecrypto-mls: openmls_traits in src/other.rs (only allowed in openmls)"
        ]
    );
    Ok(())
}

// ---- D15 over in-memory input: every way to get the lint table or the allow wrong ------

const WORKSPACE: &str = r#"
[workspace.lints.rust]
unsafe_code = "forbid"
missing_docs = "deny"

[workspace.lints.clippy]
all = { level = "deny", priority = -1 }
unwrap_used = "deny"
"#;

const FFI_LINTS: &str = r#"
[package]
name = "lunecrypto-ffi"

[lints.rust]
unsafe_code = "deny"
unsafe_op_in_unsafe_fn = "deny"
missing_docs = "deny"

[lints.clippy]
all = { level = "deny", priority = -1 }
unwrap_used = "deny"
undocumented_unsafe_blocks = "deny"
missing_safety_doc = "deny"
"#;

const ALLOW: &str = "//! ABI.\n#![allow(unsafe_code)]\n";

/// A workspace of core and the ffi crate, with the given ffi manifest and sources.
fn ffi_violations(ffi_manifest: &str, files: Vec<SourceFile>) -> Result<Vec<String>, String> {
    let meta = Metadata::parse(&format!(
        r#"{{"packages":[{},{}],"workspace_members":["lunecrypto-core","lunecrypto-ffi"],"workspace_root":"."}}"#,
        package("lunecrypto-core", ""),
        package("lunecrypto-ffi", ""),
    ))?;
    let mut sources = mem(&["lunecrypto-core"]);
    sources
        .manifests
        .insert("./Cargo.toml".to_string(), WORKSPACE.to_string());
    sources.manifests.insert(
        "lunecrypto-ffi/Cargo.toml".to_string(),
        ffi_manifest.to_string(),
    );
    sources.files.insert("lunecrypto-ffi".to_string(), files);
    let violations = check(&meta, &table()?, &sources)?;
    Ok(violations.iter().map(ToString::to_string).collect())
}

fn abi_root(text: &str) -> SourceFile {
    file("src/abi/mod.rs", text)
}

#[test]
fn d15_the_correct_ffi_crate_passes() -> TestResult {
    assert_eq!(
        ffi_violations(
            FFI_LINTS,
            vec![file("src/lib.rs", "pub mod abi;"), abi_root(ALLOW)]
        )?,
        Vec::<String>::new()
    );
    // The module may also be a single file `src/abi.rs`.
    assert_eq!(
        ffi_violations(
            FFI_LINTS,
            vec![
                file("src/lib.rs", "pub mod abi;"),
                file("src/abi.rs", ALLOW)
            ]
        )?,
        Vec::<String>::new()
    );
    Ok(())
}

#[test]
fn d15_fact_2_every_way_the_lint_table_can_differ() -> TestResult {
    let ok = vec![file("src/lib.rs", ""), abi_root(ALLOW)];
    let found = |manifest: &str| ffi_violations(manifest, ok.clone());
    let one = |manifest: &str, needle: &str| -> TestResult {
        let found = found(manifest)?;
        if let [only] = found.as_slice()
            && only.starts_with("ffi_lint_table: lunecrypto-ffi: ")
            && only.contains(needle)
        {
            Ok(())
        } else {
            Err(format!(
                "expected one ffi_lint_table naming `{needle}`, got {found:?}"
            ))
        }
    };
    // Each added line missing.
    for line in [
        "unsafe_op_in_unsafe_fn",
        "undocumented_unsafe_blocks",
        "missing_safety_doc",
    ] {
        let manifest: String = FFI_LINTS
            .lines()
            .filter(|l| !l.starts_with(line))
            .collect::<Vec<_>>()
            .join("\n");
        one(&manifest, &format!(".{line}: missing"))?;
    }
    // A lowered level, a raised level, a priority change.
    one(
        &FFI_LINTS.replace("missing_docs = \"deny\"", "missing_docs = \"warn\""),
        "rust.missing_docs",
    )?;
    one(
        &FFI_LINTS.replace("unsafe_code = \"deny\"", "unsafe_code = \"forbid\""),
        "rust.unsafe_code",
    )?;
    one(
        &FFI_LINTS.replace("priority = -1", "priority = 0"),
        "clippy.all",
    )?;
    // An extra lint the workspace does not have, and a workspace line missing.
    one(
        &FFI_LINTS.replace("[lints.clippy]", "[lints.clippy]\ndbg_macro = \"allow\""),
        "clippy.dbg_macro: not in the workspace table",
    )?;
    one(
        &FFI_LINTS.replace("unwrap_used = \"deny\"\n", ""),
        "clippy.unwrap_used: missing",
    )?;
    // Inheriting the workspace table does not satisfy fact 2 (it would forbid unsafe).
    let inherited = found("[lints]\nworkspace = true\n")?;
    assert!(
        inherited
            .iter()
            .any(|v| v.ends_with("workspace: not in the workspace table"))
            && inherited.iter().any(|v| v.ends_with("rust: missing")),
        "{inherited:?}"
    );
    // No [lints] table at all: every entry is missing, several violations, never zero.
    let none = found("[package]\nname = \"lunecrypto-ffi\"\n")?;
    assert!(
        !none.is_empty() && none.iter().all(|v| v.starts_with("ffi_lint_table")),
        "{none:?}"
    );
    Ok(())
}

#[test]
fn d15_fact_3_every_form_of_naming_unsafe_code() -> TestResult {
    let hit = |detail: &str| format!("ffi_unsafe_code: lunecrypto-ffi: {detail}");
    // Any other mention outside the root: allow, expect, warn, outer or inner, a comment,
    // a cfg_attr, a multi-line attribute.
    for (text, count) in [
        ("#![allow(unsafe_code)]", 1),
        ("#[allow(unsafe_code)]\nfn f() {}", 1),
        ("#![expect(unsafe_code)]", 1),
        ("#![warn(unsafe_code)]", 1),
        ("#![deny(unsafe_code)]", 1),
        ("#[cfg_attr(test, allow(unsafe_code))]", 1),
        ("#[allow(\n    unsafe_code,\n)]\nfn f() {}", 1),
        ("// unsafe_code is allowed in abi only", 1),
        ("#![allow(unsafe_code)]\n#![allow(unsafe_code)]", 2),
    ] {
        let found = ffi_violations(
            FFI_LINTS,
            vec![
                file("src/lib.rs", ""),
                abi_root(ALLOW),
                file("src/other.rs", text),
            ],
        )?;
        assert_eq!(
            found,
            [hit(&format!(
                "src/other.rs: names unsafe_code {count} time(s); only the ABI module root `src/abi/mod.rs` may"
            ))],
            "{text}"
        );
        // Tests and examples directories are scanned too.
        let found = ffi_violations(
            FFI_LINTS,
            vec![
                file("src/lib.rs", ""),
                abi_root(ALLOW),
                file("tests/t.rs", text),
            ],
        )?;
        assert_eq!(found.len(), 1, "{text}: {found:?}");
    }
    // The root itself: a second mention, an expect instead of an allow, a comment mention,
    // the allow commented out, and no root at all.
    for text in [
        "#![allow(unsafe_code)]\n#![allow(unsafe_code)]\n",
        "#![expect(unsafe_code)]\n",
        "#![allow(unsafe_code)]\n// unsafe_code\n",
        "// #![allow(unsafe_code)]\n",
        "//! No allow here.\n",
    ] {
        let found = ffi_violations(FFI_LINTS, vec![file("src/lib.rs", ""), abi_root(text)])?;
        assert!(
            matches!(found.as_slice(), [only] if only.starts_with(&hit("src/abi/mod.rs: expected exactly one"))),
            "{text}: {found:?}"
        );
    }
    let found = ffi_violations(FFI_LINTS, vec![file("src/lib.rs", "")])?;
    assert_eq!(
        found,
        [hit(
            "no ABI module root file (src/abi/mod.rs or src/abi.rs)"
        )]
    );
    // A name that merely contains the word is not a mention.
    assert_eq!(
        ffi_violations(
            FFI_LINTS,
            vec![
                file("src/lib.rs", "fn unsafe_code_total() {}"),
                abi_root(ALLOW)
            ]
        )?,
        Vec::<String>::new()
    );
    Ok(())
}

#[test]
fn d15_unusable_input_is_an_error_not_a_pass() -> TestResult {
    // No .rs files in the excepted crate: the scan read nothing.
    expect_error(
        ffi_violations(FFI_LINTS, vec![]).map(|_| Vec::new()),
        "the scan read nothing",
    )?;
    // A workspace manifest without [workspace.lints].
    let meta = Metadata::parse(&format!(
        r#"{{"packages":[{},{}],"workspace_members":["lunecrypto-core","lunecrypto-ffi"],"workspace_root":"."}}"#,
        package("lunecrypto-core", ""),
        package("lunecrypto-ffi", ""),
    ))?;
    let mut sources = mem(&["lunecrypto-core"]);
    sources
        .manifests
        .insert("./Cargo.toml".to_string(), "[workspace]\n".to_string());
    sources.manifests.insert(
        "lunecrypto-ffi/Cargo.toml".to_string(),
        FFI_LINTS.to_string(),
    );
    sources.files.insert(
        "lunecrypto-ffi".to_string(),
        vec![file("src/lib.rs", ""), abi_root(ALLOW)],
    );
    expect_error(check(&meta, &table()?, &sources), "no [workspace.lints]")?;
    // Metadata with no workspace_root while the excepted crate is a member.
    let meta = metadata(
        &[
            package("lunecrypto-core", ""),
            package("lunecrypto-ffi", ""),
        ],
        &["lunecrypto-core", "lunecrypto-ffi"],
    )?;
    expect_error(check(&meta, &table()?, &sources), "no workspace_root")?;
    // The table: an exception without an [ffi] section, and an [ffi] section without the
    // exception, are errors.
    let base =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("boundaries.toml"))
            .map_err(|e| e.to_string())?;
    let without_exception = base.replace(
        "lint_exceptions = [\"lunecrypto-ffi\"]",
        "lint_exceptions = []",
    );
    assert!(Table::parse(&without_exception).is_err());
    let other_exception = base.replace(
        "lint_exceptions = [\"lunecrypto-ffi\"]",
        "lint_exceptions = [\"lunecrypto-wasm\"]",
    );
    assert!(Table::parse(&other_exception).is_err());
    Ok(())
}

#[test]
fn the_real_table_keeps_its_shape() -> TestResult {
    // The shipped table parses, covers the M1 crates and the later milestones' rows.
    let text =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("boundaries.toml"))
            .map_err(|e| e.to_string())?;
    Table::parse(&text)?;
    for needle in [
        "chacha20poly1305",
        "aes-gcm",
        "sha2",
        "hmac",
        "hkdf",
        "chacha20",
        "getrandom",
        "vodozemac",
        "openmls_traits",
        "denied_crates",
        "openmls_rust_crypto",
        "lunecrypto-session",
        "lunecrypto-mls",
        "lunecrypto-ffi",
        "lunecrypto-wasm",
        "wasm-bindgen",
        "js-sys",
    ] {
        assert!(text.contains(needle), "the table has no row for {needle}");
    }
    Ok(())
}

// ---- Session crate (M5 step 1): the ratchet crate is named only in `olm` ---------------

#[test]
fn the_session_crate_naming_the_ratchet_only_in_olm_is_clean() -> TestResult {
    let violations = run_fixture("session-clean")?;
    assert!(violations.is_empty(), "{violations:?}");
    Ok(())
}

#[test]
fn the_ratchet_crate_named_outside_the_olm_module() -> TestResult {
    let violations = run_fixture("session-names-vodozemac-outside-olm")?;
    expect_one(
        &violations,
        Kind::VendorOutsideModule,
        "lunecrypto-session",
        "vodozemac in src/lib.rs",
    )
}

// ---- Feature rules over `cargo tree -e features` output ---------------------------------
//
// The trees are the real output of `cargo tree --workspace --locked -e features --target all
// -i vodozemac` for this workspace (`clean.txt`) and for the same workspace with one manifest
// line changed per case, with the checkout path replaced by `/fixture`.

fn tree(name: &str) -> Result<String, String> {
    let path = fixtures().join("features").join(format!("{name}.txt"));
    std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

fn feature_violations(name: &str) -> Result<Vec<Violation>, String> {
    check_features(&table()?, "vodozemac", &tree(name)?)
}

#[test]
fn the_clean_feature_tree_has_no_violations() -> TestResult {
    let violations = feature_violations("clean")?;
    assert!(violations.is_empty(), "{violations:?}");
    Ok(())
}

#[test]
fn libolm_compat_on() -> TestResult {
    expect_one(
        &feature_violations("libolm-compat-on")?,
        Kind::FeatureNotAllowed,
        "vodozemac",
        "`libolm-compat`",
    )
}

#[test]
fn precomputed_tables_on() -> TestResult {
    expect_one(
        &feature_violations("precomputed-tables-on")?,
        Kind::FeatureNotAllowed,
        "vodozemac",
        "`precomputed-tables`",
    )
}

#[test]
fn experimental_session_config_on() -> TestResult {
    expect_one(
        &feature_violations("experimental-session-config-on")?,
        Kind::FeatureNotAllowed,
        "vodozemac",
        "`experimental-session-config`",
    )
}

#[test]
fn insecure_pk_encryption_on_also_turns_libolm_compat_on() -> TestResult {
    let found: Vec<String> = feature_violations("insecure-pk-encryption-on")?
        .iter()
        .map(|v| format!("{}: {}", v.kind.name(), v.detail))
        .collect();
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.iter().any(|f| f.contains("`insecure-pk-encryption`")));
    assert!(found.iter().any(|f| f.contains("`libolm-compat`")));
    assert!(found.iter().all(|f| f.starts_with("feature_not_allowed")));
    Ok(())
}

#[test]
fn low_level_api_reaching_the_facade_directly() -> TestResult {
    expect_one(
        &feature_violations("low-level-api-from-facade")?,
        Kind::FeatureOwner,
        "lunecrypto",
        "`low-level-api`",
    )
}

#[test]
fn an_unusable_feature_tree_is_an_error_not_a_pass() -> TestResult {
    let table = table()?;
    let check = |tree: &str| check_features(&table, "vodozemac", tree);
    expect_error(check(""), "empty")?;
    expect_error(check("not a tree\n"), "unexpected root line")?;
    // The right crate but nothing enabled: the check read the wrong workspace.
    expect_error(check("vodozemac v0.11.2\n"), "no `low-level-api` feature")?;
    // A depth-1 line that is not one of the crate's features.
    expect_error(
        check("vodozemac v0.11.2\n├── something else\n"),
        "unexpected line",
    )?;
    // The first feature present, the second required one missing.
    let only_one = "vodozemac v0.11.2\n├── vodozemac feature \"low-level-api\"\n│   └── lunecrypto-session v0.0.0 (/fixture/crates/lunecrypto-session)\n";
    expect_error(check(only_one), "no `wasm_js` feature")?;
    expect_error(
        check_features(&table, "ghost", &tree("clean")?),
        "no [[feature_rule]] row for `ghost`",
    )
}

#[test]
fn a_table_without_feature_rules_makes_the_check_refuse() -> TestResult {
    let text =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("boundaries.toml"))
            .map_err(|e| e.to_string())?;
    let start = text
        .find("\n[[feature_rule]]\n")
        .ok_or("no feature rule in the table")?;
    let end = text[start..]
        .find("# ---- Support crates")
        .ok_or("no marker after the feature rule")?;
    let without = format!("{}{}", &text[..start], &text[start + end..]);
    // A table with no feature rule parses (other tools read it) but the check refuses to run.
    let table_without = Table::parse(&without)?;
    expect_error(
        check_workspace_features(&table_without, Path::new(".")),
        "no [[feature_rule]] rows",
    )?;
    // A rule that requires a feature it does not allow.
    let bad = text.replace(
        "allowed = [\"low-level-api\", \"wasm_js\"]",
        "allowed = [\"wasm_js\"]",
    );
    assert!(Table::parse(&bad).is_err());
    // A rule that both allows and forbids a feature.
    let both = text.replace(
        "forbidden = [\"upstream-harness\"]",
        "forbidden = [\"default\"]",
    );
    assert_ne!(both, text, "the table no longer forbids upstream-harness");
    match Table::parse(&both) {
        Err(message) if message.contains("both allows and forbids") => {}
        other => {
            return Err(format!(
                "expected a both-allowed-and-forbidden error, got {:?}",
                other.map(|_| ())
            ));
        }
    }
    Ok(())
}

// ---- Feature rules of the MLS crates (M6 step 2, D84, D100) -----------------------------
//
// The trees are the real output of `cargo tree --workspace -e features --target all -i
// <crate>` for this workspace with `lunecrypto-mls` in it (`*-clean.txt`) and for the same
// workspace with one manifest line changed per case, the checkout path replaced by
// `/fixture`. The `-on` cases enable the feature in `lunecrypto-mls` (or, for
// `upstream-harness`, in the facade's dependency on it).

fn tree_violations(krate: &str, name: &str) -> Result<Vec<Violation>, String> {
    check_features(&table()?, krate, &tree(name)?)
}

/// The `feature_not_allowed` details of `violations`, which must be all of them.
fn not_allowed(violations: &[Violation]) -> Result<Vec<String>, String> {
    if let Some(other) = violations
        .iter()
        .find(|v| v.kind != Kind::FeatureNotAllowed)
    {
        return Err(format!("expected only feature_not_allowed, got {other}"));
    }
    Ok(violations.iter().map(|v| v.detail.clone()).collect())
}

#[test]
fn the_clean_mls_feature_trees_have_no_violations() -> TestResult {
    // openmls: `js` on (wasm32 only), its implicit `getrandom` feature on because `js`
    // implies it; openmls_traits: `default`, enabled by openmls itself; lunecrypto-mls:
    // `default`, from the facade.
    for (krate, name) in [
        ("openmls", "openmls-clean"),
        ("openmls_traits", "openmls_traits-clean"),
        ("lunecrypto-mls", "lunecrypto-mls-clean"),
    ] {
        let violations = tree_violations(krate, name)?;
        assert!(violations.is_empty(), "{krate}: {violations:?}");
    }
    let clean = tree("openmls-clean")?;
    assert!(
        clean.contains("openmls feature \"getrandom\""),
        "the clean openmls tree no longer shows the implied feature the test is about"
    );
    assert!(
        !clean.contains("upstream-harness")
            && !tree("lunecrypto-mls-clean")?.contains("upstream-harness"),
        "the workspace enables upstream-harness"
    );
    Ok(())
}

#[test]
fn openmls_virtual_clients_draft_on() -> TestResult {
    // The draft feature, and `extensions-draft`, which it turns on.
    let found = not_allowed(&tree_violations(
        "openmls",
        "openmls-virtual-clients-draft-on",
    )?)?;
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.iter().any(|f| f.contains("`virtual-clients-draft`")));
    assert!(found.iter().any(|f| f.contains("`extensions-draft`")));
    // And in openmls_traits, where the same features arrive.
    let found = not_allowed(&tree_violations(
        "openmls_traits",
        "openmls_traits-virtual-clients-draft-on",
    )?)?;
    assert!(found.iter().any(|f| f.contains("`virtual-clients-draft`")));
    Ok(())
}

#[test]
fn openmls_pq_ciphersuites_draft_on() -> TestResult {
    let found = not_allowed(&tree_violations("openmls", "openmls-pq-ciphersuites-on")?)?;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found
            .iter()
            .all(|f| f.contains("`draft-ietf-mls-pq-ciphersuites`"))
    );
    let found = not_allowed(&tree_violations(
        "openmls_traits",
        "openmls_traits-pq-ciphersuites-on",
    )?)?;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found
            .iter()
            .all(|f| f.contains("`draft-ietf-mls-pq-ciphersuites`"))
    );
    Ok(())
}

#[test]
fn the_upstream_harness_feature_enabled_by_the_facade() -> TestResult {
    let violations = tree_violations("lunecrypto-mls", "lunecrypto-mls-upstream-harness-on")?;
    expect_one(
        &violations,
        Kind::FeatureNotAllowed,
        "lunecrypto-mls",
        "`upstream-harness`",
    )
}

#[test]
fn the_upstream_harness_feature_implied_by_the_crates_own_default() -> TestResult {
    // Security round 1, S1: `default = ["upstream-harness"]` in lunecrypto-mls's manifest.
    // The fixed point would make the feature fine (its only enabler is the allowed
    // `default`); `forbidden` refuses it anyway.
    let tree_text = tree("lunecrypto-mls-default-implies-harness")?;
    assert!(
        tree_text.contains("lunecrypto-mls feature \"upstream-harness\"\n    └── lunecrypto-mls feature \"default\""),
        "the fixture no longer shows the feature enabled only by the crate's own default"
    );
    let violations = tree_violations("lunecrypto-mls", "lunecrypto-mls-default-implies-harness")?;
    expect_one(
        &violations,
        Kind::FeatureNotAllowed,
        "lunecrypto-mls",
        "`upstream-harness`",
    )
}

#[test]
fn openmls_js_enabled_by_a_crate_other_than_the_owner() -> TestResult {
    expect_one(
        &tree_violations("openmls", "openmls-js-from-facade")?,
        Kind::FeatureOwner,
        "lunecrypto",
        "`js`",
    )
}

#[test]
fn an_implied_feature_needs_every_enabler_to_be_a_fine_feature() -> TestResult {
    let table = table()?;
    let check = |tree: &str| check_features(&table, "openmls", tree);
    // `getrandom` enabled only by the allowed `js`: nothing to report.
    let implied = "openmls v0.9.2\n├── openmls feature \"getrandom\"\n│   └── openmls feature \"js\"\n│       └── lunecrypto-mls v0.0.0 (/fixture/crates/lunecrypto-mls)\n└── openmls feature \"js\" (*)\n";
    assert_eq!(check(implied)?.len(), 0);
    // The same feature also enabled by a workspace crate of its own: not implied.
    let direct = "openmls v0.9.2\n├── openmls feature \"getrandom\"\n│   ├── lunecrypto v0.0.0 (/fixture/crates/lunecrypto)\n│   └── openmls feature \"js\"\n│       └── lunecrypto-mls v0.0.0 (/fixture/crates/lunecrypto-mls)\n└── openmls feature \"js\" (*)\n";
    let found = not_allowed(&check(direct)?)?;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found.iter().all(|f| f.contains("`getrandom`")));
    // Enabled only by a feature that is not allowed: both are reported.
    let chained = "openmls v0.9.2\n├── openmls feature \"extensions-draft\"\n│   └── openmls feature \"virtual-clients-draft\"\n│       └── lunecrypto-mls v0.0.0 (/fixture/crates/lunecrypto-mls)\n└── openmls feature \"js\"\n    └── lunecrypto-mls v0.0.0 (/fixture/crates/lunecrypto-mls)\n";
    assert_eq!(not_allowed(&check(chained)?)?.len(), 2);
    // A registry crate enabling an allowed feature has no owner to check; a workspace
    // crate that is not the owner does.
    let by_registry = "openmls v0.9.2\n├── openmls feature \"js\"\n│   ├── lunecrypto-mls v0.0.0 (/fixture/crates/lunecrypto-mls)\n│   └── some-dependency v1.0.0\n";
    assert_eq!(check(by_registry)?.len(), 0);
    let by_other = "openmls v0.9.2\n└── openmls feature \"js\"\n    └── lunecrypto-ffi v0.0.0 (/fixture/crates/lunecrypto-ffi)\n";
    expect_one(
        &check(by_other)?,
        Kind::FeatureOwner,
        "lunecrypto-ffi",
        "`js`",
    )
}

#[test]
fn an_unusable_mls_feature_tree_is_an_error_not_a_pass() -> TestResult {
    let table = table()?;
    // The right crate, but nothing enabled: the check read the wrong workspace.
    expect_error(
        check_features(&table, "openmls", "openmls v0.9.2\n"),
        "no `js` feature",
    )?;
    expect_error(
        check_features(&table, "lunecrypto-mls", "lunecrypto-mls v0.0.0\n"),
        "no `default` feature",
    )?;
    // A depth-1 line that is neither one of the crate's features nor a dependent node.
    expect_error(
        check_features(&table, "openmls", "openmls v0.9.2\n├── something else\n"),
        "unexpected line",
    )?;
    // A tree of another crate.
    expect_error(
        check_features(&table, "openmls", &tree("lunecrypto-mls-clean")?),
        "unexpected root line",
    )
}

// ---- Denied crates ----------------------------------------------------------------------

#[test]
fn the_mls_crate_naming_openmls_only_in_its_module_is_clean() -> TestResult {
    let violations = run_fixture("mls-clean")?;
    assert!(violations.is_empty(), "{violations:?}");
    Ok(())
}

#[test]
fn openmls_named_outside_its_module() -> TestResult {
    let violations = run_fixture("mls-names-openmls-outside-module")?;
    expect_one(
        &violations,
        Kind::VendorOutsideModule,
        "lunecrypto-mls",
        "openmls in src/lib.rs",
    )
}

#[test]
fn the_stock_openmls_provider_in_the_graph() -> TestResult {
    let violations = run_fixture("mls-stock-provider-in-graph")?;
    expect_one(
        &violations,
        Kind::DeniedCrate,
        "openmls_rust_crypto",
        "openmls_rust_crypto 0.6.0",
    )
}

#[test]
fn every_denied_crate_is_found_wherever_it_sits_in_the_graph() -> TestResult {
    let denied = [
        "openmls_rust_crypto",
        "openmls_basic_credential",
        "openmls_memory_storage",
        "openmls_libcrux_crypto",
        "hpke-rs",
        "fpe",
    ];
    for name in denied {
        // A package that is not a member and that no member lists as a dependency: only the
        // resolved graph shows it.
        let packages = [package("lunecrypto-core", ""), package(name, "")];
        let found = violations_of(&packages, &["lunecrypto-core"], &mem(&["lunecrypto-core"]))?;
        assert_eq!(found.len(), 1, "{name}: {found:?}");
        assert!(
            found
                .iter()
                .all(|f| f.starts_with(&format!("denied_crate: {name}: {name} 0.0.0"))),
            "{found:?}"
        );
    }
    // The crates the plan allows are not on the list.
    let packages = [
        package("lunecrypto-core", ""),
        package("openmls", ""),
        package("openmls_traits", ""),
        package("hpke", ""),
    ];
    let found = violations_of(&packages, &["lunecrypto-core"], &mem(&["lunecrypto-core"]))?;
    assert_eq!(found.len(), 0);
    Ok(())
}
