//! Known-answer tests for the boundary checker: each fixture breaks one rule, and the test
//! asserts the exact violation kind and crate, never just "something failed".
//!
//! The fixtures under `tests/fixtures/boundaries/` are trimmed output of the real
//! `cargo metadata --format-version 1 --locked` for this workspace plus the real sources of
//! the backend. `clean/` is the whole tree; every other directory holds its own
//! `metadata.json` and only the files that differ, overlaid on `clean/`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use xtask::boundaries::{FsSources, Kind, Metadata, SourceFile, Sources, Table, Violation, check};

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
    assert!(
        violations_of(
            &[package("lunecrypto-core", "")],
            &["lunecrypto-core"],
            &mem(&["lunecrypto-core"])
        )?
        .is_empty()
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
        "lunecrypto-session",
        "lunecrypto-mls",
        "lunecrypto-ffi",
        "lunecrypto-wasm",
    ] {
        assert!(text.contains(needle), "the table has no row for {needle}");
    }
    Ok(())
}
