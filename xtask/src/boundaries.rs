//! `cargo xtask boundaries`: the vendor and dependency-direction checker (plan D33,
//! roadmap C1 Revision 1).
//!
//! [`check`] is a pure function over `cargo metadata` output, a [`Table`] and a [`Sources`]
//! view of the files, so fixtures can drive it. Input comes from the toolchain: the
//! workspace members and their dependencies (all kinds, all targets) are read from
//! `cargo metadata --format-version 1 --locked`, and anything the table does not list is a
//! violation (lesson global/2026-11-04). The checker fails closed: an unusable metadata
//! document, an empty member list, a member list without `lunecrypto-core`, or an owner
//! crate with no source files is an error, never "no violations".
//!
//! Checks, per workspace member:
//! 1. it has a `[[member]]` row (else `unknown_crate`);
//! 2. every dependency matches a row: a workspace edge must be allowed (`disallowed_edge`),
//!    a vendor crate may only be a normal dependency of its owner (`vendor_owner`,
//!    `vendor_dependency_kind`, `renamed_vendor`), a support or tooling crate only of its
//!    listed owners (`support_owner`, `tooling_owner`), and anything else is
//!    `unlisted_dependency`;
//! 3. it inherits the workspace lints unless excepted (`lints_not_inherited`); the one
//!    excepted crate (D15, the `[ffi]` section of the table) instead must have a `[lints]`
//!    table equal to `[workspace.lints]` apart from the entries the table names
//!    (`ffi_lint_table`), and the token `unsafe_code` may appear in exactly one place in its
//!    sources, the inner `#![allow(unsafe_code)]` of the ABI module's root file
//!    (`ffi_unsafe_code`).
//!
//! For each vendor's owner crate that is present, every `.rs` file under `src/`, `tests/`,
//! `examples/`, `benches/` and `build.rs` is scanned: the vendor identifier may appear only
//! inside the vendor's module path (`vendor_outside_module`), no `mod <vendor identifier>` may
//! be declared (`module_shadows_vendor`), and no `#[path]` attribute may redirect a module
//! (`path_attribute`).
//!
//! The scan is lexical and includes comments on purpose: a vendor named in a comment outside
//! its module is a boundary leak for a reader too.
//!
//! Feature rules (M5, D25 B): [`check_features`] reads `cargo tree --workspace --locked -e
//! features --target all -i <crate>` for each `[[feature_rule]]` row and checks that only the
//! row's `allowed` features of the crate are on (`feature_not_allowed`), that each of them is
//! enabled only through the row's owner crate (`feature_owner`), and that every `required`
//! feature is present (an absent one is an error, never a pass). A feature that is on only
//! because an allowed feature of the same crate implies it (openmls `js` turns its optional
//! dependency feature `getrandom` on) needs no row of its own; a feature enabled by a crate
//! that is not a workspace member (a registry crate, such as openmls enabling the `default`
//! feature of openmls_traits) is the vendor's own business and has no owner to check.
//!
//! Denied crates (M6, D14, D84): the table's `denied_crates` names crates that must appear
//! nowhere in the `packages` of `cargo metadata` (the stock MLS provider and storage crates,
//! and the HPKE crates the plan rejected), reported as `denied_crate`.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The kind of a boundary violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A workspace member with no `[[member]]` row.
    UnknownCrate,
    /// A dependency that matches no row.
    UnlistedDependency,
    /// A lunecrypto-to-lunecrypto edge that the table does not allow.
    DisallowedEdge,
    /// A vendor crate depended on by a crate other than its owner.
    VendorOwner,
    /// A vendor crate depended on as a dev- or build-dependency.
    VendorDependencyKind,
    /// A vendor crate depended on under another name (`rename`), which hides it from the
    /// source scan.
    RenamedVendor,
    /// A support crate depended on by a crate that is not a listed owner.
    SupportOwner,
    /// A tooling crate depended on by a crate that is not a listed owner.
    ToolingOwner,
    /// A member whose manifest does not set `[lints] workspace = true`.
    LintsNotInherited,
    /// The excepted crate's `[lints]` table differs from the workspace table by more than
    /// the entries D15 names.
    FfiLintTable,
    /// The token `unsafe_code` outside the one allowed place in the excepted crate, or that
    /// place missing.
    FfiUnsafeCode,
    /// A vendor identifier named outside its module path.
    VendorOutsideModule,
    /// A `mod` declaration named like a vendor identifier.
    ModuleShadowsVendor,
    /// A `#[path = ".."]` attribute in a crate that owns a vendor.
    PathAttribute,
    /// A vendor feature that is on although its feature rule does not allow it.
    FeatureNotAllowed,
    /// An allowed vendor feature that a crate other than the rule's owner enables.
    FeatureOwner,
    /// A crate in the table's `denied_crates` list that is in the workspace's resolved
    /// dependency graph.
    DeniedCrate,
}

impl Kind {
    /// The name printed in reports and asserted by the tests.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnknownCrate => "unknown_crate",
            Self::UnlistedDependency => "unlisted_dependency",
            Self::DisallowedEdge => "disallowed_edge",
            Self::VendorOwner => "vendor_owner",
            Self::VendorDependencyKind => "vendor_dependency_kind",
            Self::RenamedVendor => "renamed_vendor",
            Self::SupportOwner => "support_owner",
            Self::ToolingOwner => "tooling_owner",
            Self::LintsNotInherited => "lints_not_inherited",
            Self::FfiLintTable => "ffi_lint_table",
            Self::FfiUnsafeCode => "ffi_unsafe_code",
            Self::VendorOutsideModule => "vendor_outside_module",
            Self::ModuleShadowsVendor => "module_shadows_vendor",
            Self::PathAttribute => "path_attribute",
            Self::FeatureNotAllowed => "feature_not_allowed",
            Self::FeatureOwner => "feature_owner",
            Self::DeniedCrate => "denied_crate",
        }
    }
}

/// One boundary violation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    /// What kind of violation.
    pub kind: Kind,
    /// The workspace member it is in.
    pub krate: String,
    /// What exactly (dependency name, file path).
    pub detail: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}: {}", self.kind.name(), self.krate, self.detail)
    }
}

/// The boundary table (`xtask/boundaries.toml`).
#[derive(Debug, Deserialize)]
pub struct Table {
    #[serde(default)]
    member: Vec<MemberRow>,
    #[serde(default)]
    vendor: Vec<VendorRow>,
    #[serde(default)]
    support: Vec<OwnedRow>,
    #[serde(default)]
    tooling: Vec<OwnedRow>,
    #[serde(default)]
    lint_exceptions: Vec<String>,
    #[serde(default)]
    ffi: Option<FfiRow>,
    #[serde(default)]
    feature_rule: Vec<FeatureRow>,
    /// Package names that must not be in the resolved dependency graph at all.
    #[serde(default)]
    denied_crates: Vec<String>,
}

/// A feature rule: which features of `crate` may be on, and through whom.
#[derive(Debug, Deserialize)]
struct FeatureRow {
    #[serde(rename = "crate")]
    krate: String,
    /// The only workspace crate that may enable an allowed feature.
    owner: String,
    /// Every feature of `crate` that may be on; any other feature that is on is a violation.
    allowed: Vec<String>,
    /// Features that must appear in the tree (the owner enables them), or the check cannot
    /// have read the right thing.
    required: Vec<String>,
    /// Features that must never be on, whoever enables them: not even a feature of the crate
    /// itself (its own `default`) makes one fine (D100, security round 1 S1).
    #[serde(default)]
    forbidden: Vec<String>,
}

/// The D15 exception: which crate may contain `unsafe`, where, and how its lint table
/// differs from the workspace one.
#[derive(Debug, Deserialize)]
struct FfiRow {
    #[serde(rename = "crate")]
    krate: String,
    abi_module: String,
    /// Lint groups (`rust`, `clippy`) to entries that replace or extend `[workspace.lints]`.
    lints: toml::Table,
}

#[derive(Debug, Deserialize)]
struct MemberRow {
    name: String,
    deps: Vec<String>,
    dev_deps: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct VendorRow {
    #[serde(rename = "crate")]
    krate: String,
    owner: String,
    module: String,
}

#[derive(Debug, Deserialize)]
struct OwnedRow {
    #[serde(rename = "crate")]
    krate: String,
    owners: Vec<String>,
}

impl Table {
    /// The package names of every vendor and support crate in the table, in table order:
    /// the crates whose version and audit status the security page must list.
    #[must_use]
    pub fn tracked_crates(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for name in self
            .vendor
            .iter()
            .map(|v| &v.krate)
            .chain(self.support.iter().map(|s| &s.krate))
        {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        names
    }

    /// The crates that have a `[[feature_rule]]` row, in table order: the ones whose
    /// `cargo tree -e features` output [`check_features`] reads.
    #[must_use]
    pub fn feature_rule_crates(&self) -> Vec<String> {
        self.feature_rule.iter().map(|r| r.krate.clone()).collect()
    }

    /// Parses the table text. An empty table is an error.
    ///
    /// # Errors
    ///
    /// A message if the text is not a valid table or has no member or vendor rows.
    pub fn parse(text: &str) -> Result<Self, String> {
        let table: Self = toml::from_str(text).map_err(|e| format!("boundary table: {e}"))?;
        if table.member.is_empty() || table.vendor.is_empty() {
            return Err("boundary table: it has no member rows or no vendor rows".to_string());
        }
        // Fail closed: an excepted crate is checked against the `[ffi]` section, so the two
        // must name the same crates.
        let ffi_crate = table.ffi.as_ref().map(|ffi| ffi.krate.as_str());
        for excepted in &table.lint_exceptions {
            if ffi_crate != Some(excepted.as_str()) {
                return Err(format!(
                    "boundary table: `{excepted}` is a lint exception but has no matching [ffi] section"
                ));
            }
        }
        for rule in &table.feature_rule {
            if let Some(missing) = rule.required.iter().find(|f| !rule.allowed.contains(f)) {
                return Err(format!(
                    "boundary table: the feature rule for `{}` requires `{missing}`, which it does not allow",
                    rule.krate
                ));
            }
            if let Some(both) = rule.forbidden.iter().find(|f| rule.allowed.contains(f)) {
                return Err(format!(
                    "boundary table: the feature rule for `{}` both allows and forbids `{both}`",
                    rule.krate
                ));
            }
        }
        if let Some(ffi) = &table.ffi
            && !table.lint_exceptions.contains(&ffi.krate)
        {
            return Err(format!(
                "boundary table: the [ffi] section names `{}`, which is not in lint_exceptions",
                ffi.krate
            ));
        }
        Ok(table)
    }
}

/// `pattern` matches `name` exactly, or as a prefix if it ends in `*`.
fn matches(pattern: &str, name: &str) -> bool {
    pattern
        .strip_suffix('*')
        .map_or(pattern == name, |prefix| name.starts_with(prefix))
}

fn matches_any(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|p| matches(p, name))
}

/// The part of `cargo metadata` output the checker reads.
#[derive(Debug, Deserialize)]
pub struct Metadata {
    packages: Vec<Package>,
    workspace_members: Vec<String>,
    /// The directory of the workspace manifest (read only when an excepted crate is a
    /// member, to compare its lint table with the workspace one).
    #[serde(default)]
    workspace_root: String,
}

#[derive(Debug, Deserialize)]
struct Package {
    id: String,
    name: String,
    #[serde(default)]
    version: String,
    manifest_path: String,
    dependencies: Vec<Dependency>,
}

#[derive(Debug, Deserialize)]
struct Dependency {
    name: String,
    #[serde(default)]
    rename: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

impl Metadata {
    /// Every `(name, version)` pair resolved in the metadata (workspace members and
    /// dependencies), for pages that must agree with the lock file.
    #[must_use]
    pub fn resolved_versions(&self) -> Vec<(String, String)> {
        self.packages
            .iter()
            .map(|p| (p.name.clone(), p.version.clone()))
            .collect()
    }

    /// Parses `cargo metadata --format-version 1` output.
    ///
    /// # Errors
    ///
    /// A message if the text is not a metadata document.
    pub fn parse(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|e| format!("cargo metadata output: {e}"))
    }
}

/// One `.rs` file of a crate: its path relative to the crate directory (`/`-separated) and
/// its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// Path relative to the crate directory, for example `src/hash/sha2_family.rs`.
    pub path: String,
    /// The file's text.
    pub text: String,
}

/// The files the checker reads.
pub trait Sources {
    /// The text of the manifest at `manifest_path` (as `cargo metadata` gives it).
    ///
    /// # Errors
    ///
    /// A message if it cannot be read.
    fn manifest(&self, manifest_path: &str) -> Result<String, String>;

    /// Every `.rs` file under `src/`, `tests/`, `examples/` and `benches/` of the crate in
    /// `crate_dir`, plus `build.rs`.
    ///
    /// # Errors
    ///
    /// A message if a directory cannot be read or holds a symbolic link.
    fn rust_files(&self, crate_dir: &str) -> Result<Vec<SourceFile>, String>;
}

/// [`Sources`] over the file system. With several roots, a file in an earlier root hides
/// the same relative path in a later one (the fixture tests overlay a case on a base tree).
#[derive(Debug)]
pub struct FsSources {
    roots: Vec<PathBuf>,
}

impl FsSources {
    /// Reads paths as given (absolute paths) with no overlay.
    #[must_use]
    pub fn real() -> Self {
        Self {
            roots: vec![PathBuf::new()],
        }
    }

    /// Reads relative paths from `roots`, earlier roots first.
    #[must_use]
    pub const fn overlay(roots: Vec<PathBuf>) -> Self {
        Self { roots }
    }
}

const SCANNED_DIRS: [&str; 4] = ["src", "tests", "examples", "benches"];

fn collect(dir: &Path, relative: &str, out: &mut Vec<(String, PathBuf)>) -> Result<(), String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // A missing directory (no `tests/`, say) is not an error; an unreadable one is.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let kind = entry
            .file_type()
            .map_err(|e| format!("{}: {e}", entry.path().display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let child = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        if kind.is_symlink() {
            return Err(format!(
                "{}: a symbolic link in a scanned directory",
                entry.path().display()
            ));
        } else if kind.is_dir() {
            collect(&entry.path(), &child, out)?;
        } else if kind.is_file()
            && Path::new(&name)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
        {
            out.push((child, entry.path()));
        }
    }
    Ok(())
}

impl Sources for FsSources {
    fn manifest(&self, manifest_path: &str) -> Result<String, String> {
        let mut last = format!("{manifest_path}: not found");
        for root in &self.roots {
            let path = root.join(manifest_path);
            match std::fs::read_to_string(&path) {
                Ok(text) => return Ok(text),
                Err(e) => last = format!("{}: {e}", path.display()),
            }
        }
        Err(last)
    }

    fn rust_files(&self, crate_dir: &str) -> Result<Vec<SourceFile>, String> {
        let mut seen = BTreeSet::new();
        let mut files = Vec::new();
        for root in &self.roots {
            let base = root.join(crate_dir);
            let mut found = Vec::new();
            for dir in SCANNED_DIRS {
                collect(&base.join(dir), dir, &mut found)?;
            }
            let build = base.join("build.rs");
            if build.is_file() {
                found.push(("build.rs".to_string(), build));
            }
            for (relative, path) in found {
                if seen.insert(relative.clone()) {
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    files.push(SourceFile {
                        path: relative,
                        text,
                    });
                }
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(files)
    }
}

fn crate_dir(manifest_path: &str) -> String {
    Path::new(manifest_path)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Whether the manifest text sets `[lints] workspace = true`.
fn inherits_lints(manifest: &str) -> Result<bool, String> {
    let value: toml::Table = toml::from_str(manifest).map_err(|e| format!("manifest: {e}"))?;
    Ok(value
        .get("lints")
        .and_then(toml::Value::as_table)
        .and_then(|lints| lints.get("workspace"))
        .and_then(toml::Value::as_bool)
        == Some(true))
}

/// Checks the workspace described by `meta` against `table`.
///
/// # Errors
///
/// A message if the input is unusable: no members, no `lunecrypto-core`, a member id with no
/// package, an unreadable manifest, or a vendor owner crate with no source files.
pub fn check(
    meta: &Metadata,
    table: &Table,
    sources: &dyn Sources,
) -> Result<Vec<Violation>, String> {
    let mut members: Vec<&Package> = Vec::new();
    for id in &meta.workspace_members {
        let package = meta
            .packages
            .iter()
            .find(|p| &p.id == id)
            .ok_or_else(|| format!("workspace member {id} has no package in the metadata"))?;
        members.push(package);
    }
    if members.is_empty() {
        return Err("the metadata has no workspace members".to_string());
    }
    if !members.iter().any(|m| m.name == "lunecrypto-core") {
        return Err(
            "the workspace has no `lunecrypto-core` member: the checker read the wrong workspace"
                .to_string(),
        );
    }
    let member_names: BTreeSet<&str> = members.iter().map(|m| m.name.as_str()).collect();

    let workspace_manifest = if meta.workspace_root.is_empty() {
        String::new()
    } else {
        format!("{}/Cargo.toml", meta.workspace_root)
    };
    let mut violations = Vec::new();
    for package in &members {
        check_member(
            package,
            table,
            &member_names,
            &workspace_manifest,
            sources,
            &mut violations,
        )?;
    }
    check_denied(meta, table, &mut violations);
    check_sources(&members, table, sources, &mut violations)?;
    violations.sort();
    Ok(violations)
}

/// Every package of the resolved graph whose name is in `denied_crates`. The metadata lists
/// the whole graph (members, dependencies of every kind and target), so a denied crate
/// pulled in by any feature or dev-dependency of any member is found.
fn check_denied(meta: &Metadata, table: &Table, violations: &mut Vec<Violation>) {
    for package in &meta.packages {
        if table.denied_crates.contains(&package.name) {
            violations.push(Violation {
                kind: Kind::DeniedCrate,
                krate: package.name.clone(),
                detail: format!(
                    "{} {} is in the workspace dependency graph (see `denied_crates` in the boundary table)",
                    package.name, package.version
                ),
            });
        }
    }
}

fn check_member(
    package: &Package,
    table: &Table,
    member_names: &BTreeSet<&str>,
    workspace_manifest: &str,
    sources: &dyn Sources,
    violations: &mut Vec<Violation>,
) -> Result<(), String> {
    let krate = package.name.as_str();
    let mut report = |kind: Kind, detail: String| {
        violations.push(Violation {
            kind,
            krate: krate.to_string(),
            detail,
        });
    };

    let row = table.member.iter().find(|row| matches(&row.name, krate));
    if row.is_none() {
        report(Kind::UnknownCrate, "no [[member]] row".to_string());
    }

    for dep in &package.dependencies {
        let name = dep.name.as_str();
        let dev = dep.kind.as_deref() == Some("dev");
        let describe = || {
            format!(
                "{name}{}",
                dep.kind
                    .as_deref()
                    .map_or(String::new(), |k| format!(" ({k})"))
            )
        };
        if member_names.contains(name) && dep.source.is_none() {
            let allowed = row
                .is_some_and(|row| matches_any(if dev { &row.dev_deps } else { &row.deps }, name));
            if row.is_some() && !allowed {
                report(Kind::DisallowedEdge, describe());
            }
        } else if let Some(vendor) = table.vendor.iter().find(|v| v.krate == name) {
            if !matches(&vendor.owner, krate) {
                report(
                    Kind::VendorOwner,
                    format!("{name} (owner is {})", vendor.owner),
                );
            } else if dep.kind.is_some() {
                report(Kind::VendorDependencyKind, describe());
            }
            if let Some(rename) = &dep.rename {
                report(Kind::RenamedVendor, format!("{name} renamed to {rename}"));
            }
        } else if let Some(support) = table.support.iter().find(|s| s.krate == name) {
            if !matches_any(&support.owners, krate) {
                report(Kind::SupportOwner, describe());
            }
        } else if let Some(tooling) = table.tooling.iter().find(|t| t.krate == name) {
            if !matches_any(&tooling.owners, krate) {
                report(Kind::ToolingOwner, describe());
            }
        } else {
            report(Kind::UnlistedDependency, describe());
        }
    }

    if table.lint_exceptions.iter().any(|e| e == krate) {
        check_excepted(package, table, workspace_manifest, sources, violations)?;
    } else {
        let manifest = sources.manifest(&package.manifest_path)?;
        if !inherits_lints(&manifest).map_err(|e| format!("{}: {e}", package.manifest_path))? {
            report(Kind::LintsNotInherited, package.manifest_path.clone());
        }
    }
    Ok(())
}

/// The lint table the excepted crate must have: `[workspace.lints]` with the entries of the
/// `[ffi]` section replaced or added.
fn expected_lints(workspace_manifest: &str, ffi: &FfiRow) -> Result<toml::Table, String> {
    let value: toml::Table =
        toml::from_str(workspace_manifest).map_err(|e| format!("workspace manifest: {e}"))?;
    let mut expected = value
        .get("workspace")
        .and_then(toml::Value::as_table)
        .and_then(|workspace| workspace.get("lints"))
        .and_then(toml::Value::as_table)
        .cloned()
        .ok_or_else(|| "the workspace manifest has no [workspace.lints] table".to_string())?;
    for (group, entries) in &ffi.lints {
        let entries = entries
            .as_table()
            .ok_or_else(|| format!("boundary table: [ffi.lints.{group}] is not a table"))?;
        let target = expected
            .entry(group.clone())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .ok_or_else(|| format!("the workspace [lints.{group}] is not a table"))?;
        for (name, level) in entries {
            target.insert(name.clone(), level.clone());
        }
    }
    Ok(expected)
}

/// How `actual` differs from `expected`, one line per differing entry (`group.name: ...`).
/// Only lint names and levels are printed.
fn lint_differences(expected: &toml::Table, actual: &toml::Table) -> Vec<String> {
    let mut found = Vec::new();
    let groups: BTreeSet<&String> = expected.keys().chain(actual.keys()).collect();
    for group in groups {
        match (expected.get(group), actual.get(group)) {
            (Some(toml::Value::Table(e)), Some(toml::Value::Table(a))) => {
                let names: BTreeSet<&String> = e.keys().chain(a.keys()).collect();
                for name in names {
                    match (e.get(name), a.get(name)) {
                        (Some(want), Some(have)) if want == have => {}
                        (Some(want), Some(have)) => {
                            found.push(format!("{group}.{name}: expected {want}, found {have}"));
                        }
                        (Some(want), None) => {
                            found.push(format!("{group}.{name}: missing (expected {want})"));
                        }
                        (None, Some(have)) => {
                            found.push(format!(
                                "{group}.{name}: not in the workspace table (found {have})"
                            ));
                        }
                        (None, None) => {}
                    }
                }
            }
            (Some(want), Some(have)) if want == have => {}
            (Some(_), Some(_)) => found.push(format!("{group}: differs in shape")),
            (Some(_), None) => found.push(format!("{group}: missing")),
            (None, Some(_)) => found.push(format!("{group}: not in the workspace table")),
            (None, None) => {}
        }
    }
    found
}

/// Whether `file` (relative to the crate directory) is the root file of the ABI module.
fn is_abi_root(file: &str, abi_module: &str) -> bool {
    let base = format!("src/{}", abi_module.replace("::", "/"));
    file == format!("{base}/mod.rs") || file == format!("{base}.rs")
}

/// D15 facts 2 and 3 for the excepted crate: its lint table, and where `unsafe_code` is named.
fn check_excepted(
    package: &Package,
    table: &Table,
    workspace_manifest: &str,
    sources: &dyn Sources,
    violations: &mut Vec<Violation>,
) -> Result<(), String> {
    let ffi = table
        .ffi
        .as_ref()
        .ok_or_else(|| format!("{}: a lint exception with no [ffi] section", package.name))?;
    let mut report = |kind: Kind, detail: String| {
        violations.push(Violation {
            kind,
            krate: package.name.clone(),
            detail,
        });
    };

    // Fact 2: the lint table.
    if workspace_manifest.is_empty() {
        return Err(format!(
            "{}: the metadata has no workspace_root, so the workspace lints cannot be read",
            package.name
        ));
    }
    let expected = expected_lints(&sources.manifest(workspace_manifest)?, ffi)?;
    let manifest: toml::Table = toml::from_str(&sources.manifest(&package.manifest_path)?)
        .map_err(|e| format!("{}: {e}", package.manifest_path))?;
    let actual = manifest
        .get("lints")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    for difference in lint_differences(&expected, &actual) {
        report(Kind::FfiLintTable, difference);
    }

    // Fact 3: `unsafe_code` is named in exactly one place.
    let files = sources.rust_files(&crate_dir(&package.manifest_path))?;
    if files.is_empty() {
        return Err(format!(
            "{}: the excepted crate has no .rs files: the scan read nothing",
            package.name
        ));
    }
    let mut root_seen = false;
    for file in &files {
        let mentions = word_positions(&file.text, "unsafe_code").len();
        if is_abi_root(&file.path, &ffi.abi_module) {
            root_seen = true;
            let allows = file
                .text
                .lines()
                .filter(|line| {
                    let squeezed: String = line.chars().filter(|c| !c.is_whitespace()).collect();
                    squeezed == "#![allow(unsafe_code)]"
                })
                .count();
            if mentions != 1 || allows != 1 {
                report(
                    Kind::FfiUnsafeCode,
                    format!(
                        "{}: expected exactly one `#![allow(unsafe_code)]` line and no other mention of unsafe_code, found {allows} such line(s) and {mentions} mention(s)",
                        file.path
                    ),
                );
            }
        } else if mentions > 0 {
            report(
                Kind::FfiUnsafeCode,
                format!(
                    "{}: names unsafe_code {mentions} time(s); only the ABI module root `src/{}/mod.rs` may",
                    file.path, ffi.abi_module
                ),
            );
        }
    }
    if !root_seen {
        report(
            Kind::FfiUnsafeCode,
            format!(
                "no ABI module root file (src/{0}/mod.rs or src/{0}.rs)",
                ffi.abi_module
            ),
        );
    }
    Ok(())
}

/// Whether `file` (relative to the crate directory) lies inside the module `module`
/// (`a::b`, relative to `src/`): `src/a/b.rs` or anything under `src/a/b/`.
fn in_module(file: &str, module: &str) -> bool {
    let base = format!("src/{}", module.replace("::", "/"));
    file == format!("{base}.rs") || file.starts_with(&format!("{base}/"))
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Byte offsets where `word` occurs in `text` as a whole identifier.
fn word_positions(text: &str, word: &str) -> Vec<usize> {
    let mut found = Vec::new();
    for (start, _) in text.match_indices(word) {
        let before = text.get(..start).and_then(|t| t.chars().next_back());
        let after = text
            .get(start + word.len()..)
            .and_then(|t| t.chars().next());
        if !before.is_some_and(is_ident_char) && !after.is_some_and(is_ident_char) {
            found.push(start);
        }
    }
    found
}

/// Whether `text` names the crate `ident`: `ident::..` as the first segment of a path
/// (also after a leading `::`), `extern crate ident`, or the identifier anywhere inside a
/// `use` statement as a first segment or group element.
fn names_crate(text: &str, ident: &str) -> bool {
    for start in word_positions(text, ident) {
        let before = text.get(..start).unwrap_or_default();
        let after = text.get(start + ident.len()..).unwrap_or_default();
        let preceding_colons = before.ends_with("::");
        // `x::ident::y` is a segment of another path; `::ident::y` and `ident::y` are not.
        let is_segment = preceding_colons
            && before
                .strip_suffix("::")
                .and_then(|t| t.chars().next_back())
                .is_some_and(|c| is_ident_char(c) || c == '>' || c == ')' || c == ']');
        if after.trim_start().starts_with("::") && !is_segment {
            return true;
        }
        let tail = before.trim_end();
        if tail.ends_with("extern crate") && before.len() > tail.len() {
            return true;
        }
    }
    // Inside `use ...;` statements: any whole-word occurrence that is not a later path segment.
    for start in word_positions(text, "use") {
        let statement = text.get(start + 3..).unwrap_or_default();
        let statement = statement.split(';').next().unwrap_or_default();
        for position in word_positions(statement, ident) {
            let before = statement.get(..position).unwrap_or_default();
            let preceded_by_segment = before.ends_with("::")
                && before
                    .strip_suffix("::")
                    .and_then(|t| t.chars().next_back())
                    .is_some_and(is_ident_char);
            if !preceded_by_segment {
                return true;
            }
        }
    }
    false
}

/// Whether `text` declares `mod <ident>` (inline or out of line, any visibility).
fn declares_module(text: &str, ident: &str) -> bool {
    word_positions(text, ident).into_iter().any(|start| {
        let before = text.get(..start).unwrap_or_default();
        let tail = before.trim_end();
        tail.ends_with("mod")
            && before.len() > tail.len()
            && !tail
                .get(..tail.len() - 3)
                .and_then(|t| t.chars().next_back())
                .is_some_and(is_ident_char)
    })
}

/// Whether `text` has a `#[path = ...]` attribute (whitespace-insensitive).
fn has_path_attribute(text: &str) -> bool {
    let squeezed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    squeezed.contains("#[path=") || squeezed.contains("#![path=")
}

fn check_sources(
    members: &[&Package],
    table: &Table,
    sources: &dyn Sources,
    violations: &mut Vec<Violation>,
) -> Result<(), String> {
    let vendor_idents: Vec<String> = table
        .vendor
        .iter()
        .map(|v| v.krate.replace('-', "_"))
        .collect();
    for package in members {
        let owned: Vec<&VendorRow> = table
            .vendor
            .iter()
            .filter(|v| matches(&v.owner, &package.name))
            .collect();
        if owned.is_empty() {
            continue;
        }
        let files = sources.rust_files(&crate_dir(&package.manifest_path))?;
        if files.is_empty() {
            return Err(format!(
                "{}: owns a vendor crate but has no .rs files: the scan read nothing",
                package.name
            ));
        }
        let mut report = |kind: Kind, detail: String| {
            violations.push(Violation {
                kind,
                krate: package.name.clone(),
                detail,
            });
        };
        for file in &files {
            for vendor in &owned {
                let ident = vendor.krate.replace('-', "_");
                if names_crate(&file.text, &ident) && !in_module(&file.path, &vendor.module) {
                    report(
                        Kind::VendorOutsideModule,
                        format!(
                            "{ident} in {} (only allowed in {})",
                            file.path, vendor.module
                        ),
                    );
                }
            }
            for (ident, row) in vendor_idents.iter().zip(&table.vendor) {
                // Orchestrator ruling: the roadmap's mls module is named `openmls`, the same
                // as its vendor identifier. That one declaration is allowed, and only in the
                // vendor's owner crate (the mls row): only its parent scope could be
                // ambiguous, and the scan keeps the parent from naming the vendor at all. In
                // any other crate `mod openmls` is a violation like any other `mod <vendor>`.
                let own_module = row.module == *ident && matches(&row.owner, &package.name);
                if declares_module(&file.text, ident) && !own_module {
                    report(
                        Kind::ModuleShadowsVendor,
                        format!("mod {ident} in {}", file.path),
                    );
                }
            }
            if has_path_attribute(&file.text) {
                report(Kind::PathAttribute, file.path.clone());
            }
        }
    }
    Ok(())
}

/// The lines of `cargo tree` output as `(depth, text)`: the depth is the number of 4-column
/// indentation steps (`├── `, `│   `), the text is what follows the tree glyphs.
fn tree_lines(tree: &str) -> Vec<(usize, &str)> {
    tree.lines()
        .filter_map(|line| {
            let text = line.trim_start_matches(['│', '├', '└', '─', ' ']);
            if text.is_empty() {
                return None;
            }
            let prefix = line.chars().count() - text.chars().count();
            Some((prefix / 4, text))
        })
        .collect()
}

/// Whether a `cargo tree` node line (`name vX.Y.Z (source)`) names a path source, that is a
/// workspace member here. A registry crate has no parenthesised source; `(*)` (a repeated
/// node), `(proc-macro)` and `(command-line)` are not sources.
fn is_path_source(text: &str) -> bool {
    text.split(" (").skip(1).any(|part| {
        let inner = part.split(')').next().unwrap_or_default();
        !matches!(inner, "*" | "proc-macro" | "command-line")
    })
}

/// Whether a depth-1 line is a plain dependency node (`name vX.Y.Z ...`): a crate that
/// depends on the inspected one without enabling any feature of it.
fn is_dependent_node(text: &str) -> bool {
    let mut words = text.split_whitespace();
    let name = words.next().unwrap_or_default();
    let version = words.next().unwrap_or_default();
    !name.is_empty()
        && !name.starts_with('[')
        && version
            .strip_prefix('v')
            .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()))
}

/// The feature name of a node line `<krate> feature "<name>"[ ...]`.
fn feature_of<'a>(text: &'a str, feature_node: &str) -> Option<&'a str> {
    text.strip_prefix(feature_node)
        .and_then(|rest| rest.split('"').next())
}

/// The feature nodes of a crate in its inverted `cargo tree` output: every
/// `<krate> feature "<f>"` node at any depth, with the node lines directly below it.
///
/// # Errors
///
/// A message if the output is empty, does not start at the crate, or has a depth-1 line that
/// is neither a feature of the crate nor a dependent node.
fn feature_nodes<'t>(krate: &str, tree: &'t str) -> Result<Vec<(String, Vec<&'t str>)>, String> {
    let lines = tree_lines(tree);
    if lines.first().is_none_or(|(depth, _)| *depth != 0) {
        return Err(format!(
            "the feature tree of `{krate}` is empty or does not start at the crate"
        ));
    }
    let root = format!("{krate} v");
    let feature_node = format!("{krate} feature \"");
    // Every feature node of the crate, at any depth, with the node lines directly below it.
    let mut nodes: Vec<(String, Vec<&str>)> = Vec::new();
    // The index in `nodes` of the latest feature node seen at each depth (None: another node).
    let mut open: Vec<Option<usize>> = Vec::new();
    for (depth, text) in lines {
        // `[dev-dependencies]` and `[build-dependencies]` headers sit at their parent's depth
        // and carry no node.
        if text.starts_with('[') {
            continue;
        }
        if depth == 0 {
            if !text.starts_with(&root) {
                return Err(format!(
                    "the feature tree of `{krate}` has an unexpected root line `{text}`"
                ));
            }
            open = vec![None];
            continue;
        }
        let feature = feature_of(text, &feature_node);
        if depth == 1 && feature.is_none() && !is_dependent_node(text) {
            return Err(format!(
                "the feature tree of `{krate}` has an unexpected line `{text}`"
            ));
        }
        open.resize(depth, None);
        if let Some(Some(parent)) = open.get(depth - 1).copied()
            && let Some((_, children)) = nodes.get_mut(parent)
        {
            children.push(text);
        }
        let this = feature.map(|name| {
            nodes.push((name.to_string(), Vec::new()));
            nodes.len() - 1
        });
        open.push(this);
    }
    Ok(nodes)
}

/// Checks the feature rule of `krate` against the output of `cargo tree --workspace --locked
/// -e features --target all -i <krate>` (see [`run_cargo_tree_features`]).
///
/// `-i` inverts the tree: the children of a node are the nodes that depend on it or enable
/// it. Depth 0 is the crate; depth 1 is each feature of it that is on (`<krate> feature
/// "<f>"`) and each crate that depends on it without enabling a feature. Every occurrence
/// of a feature node, at any depth, contributes its children (`cargo tree` prints a repeated
/// node once and marks the others `(*)`).
///
/// - A feature that the rule does not allow is a `feature_not_allowed`, unless every node
///   that enables it is a feature of the crate itself that is fine in this sense (an allowed
///   feature, or one implied only by fine ones: openmls `js` turns its optional dependency's
///   implicit `getrandom` feature on).
/// - A feature in the rule's `forbidden` list is a `feature_not_allowed` whenever it is on,
///   whatever enables it: the fixed point above never makes it fine.
/// - An allowed feature enabled by a workspace crate (a node with a path source) other than
///   the rule's owner is a `feature_owner`. A registry crate enabling a feature is the
///   vendor's own choice (openmls enabling openmls_traits's `default`) and has no owner to
///   check.
///
/// # Errors
///
/// A message if `krate` has no rule, the output is empty or not shaped like the tree of that
/// crate, or a `required` feature is absent (the tree then is not the workspace's).
pub fn check_features(table: &Table, krate: &str, tree: &str) -> Result<Vec<Violation>, String> {
    let rule = table
        .feature_rule
        .iter()
        .find(|r| r.krate == krate)
        .ok_or_else(|| format!("no [[feature_rule]] row for `{krate}`"))?;
    let nodes = feature_nodes(krate, tree)?;
    let feature_node = format!("{krate} feature \"");
    let present: BTreeSet<&str> = nodes.iter().map(|(name, _)| name.as_str()).collect();
    let children_of = |feature: &str| -> Vec<&str> {
        nodes
            .iter()
            .filter(|(name, _)| name == feature)
            .flat_map(|(_, children)| children.iter().copied())
            .collect()
    };
    let mut violations: BTreeSet<Violation> = BTreeSet::new();
    let mut fine: BTreeSet<&str> = present
        .iter()
        .copied()
        .filter(|f| rule.allowed.iter().any(|a| a == f))
        .collect();
    for feature in &fine {
        for text in children_of(feature) {
            let dependent = text.split_whitespace().next().unwrap_or_default();
            if dependent == rule.owner || dependent == krate || !is_path_source(text) {
                continue;
            }
            violations.insert(Violation {
                kind: Kind::FeatureOwner,
                krate: dependent.to_string(),
                detail: format!(
                    "{krate} feature `{feature}` is enabled through it; only {} may",
                    rule.owner
                ),
            });
        }
    }
    // Grow `fine` by the features enabled only by fine ones, to a fixed point.
    loop {
        let mut grew = false;
        for feature in &present {
            let enablers = children_of(feature);
            if !fine.contains(feature)
                && !rule.forbidden.iter().any(|f| f == feature)
                && !enablers.is_empty()
                && enablers.iter().all(|text| {
                    feature_of(text, &feature_node).is_some_and(|name| fine.contains(name))
                })
            {
                fine.insert(feature);
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    for feature in &present {
        if rule.forbidden.iter().any(|f| f == feature) {
            violations.insert(Violation {
                kind: Kind::FeatureNotAllowed,
                krate: krate.to_string(),
                detail: format!("feature `{feature}` is on; it is forbidden in every graph"),
            });
        } else if !fine.contains(feature) {
            violations.insert(Violation {
                kind: Kind::FeatureNotAllowed,
                krate: krate.to_string(),
                detail: format!(
                    "feature `{feature}` is on (allowed: {})",
                    rule.allowed.join(", ")
                ),
            });
        }
    }
    for required in &rule.required {
        if !present.contains(required.as_str()) {
            return Err(format!(
                "the feature tree of `{krate}` has no `{required}` feature: it is not the workspace's tree (the check read nothing)"
            ));
        }
    }
    Ok(violations.into_iter().collect())
}

/// Runs [`check_features`] for every `[[feature_rule]]` row against the real workspace in
/// `dir`.
///
/// # Errors
///
/// A message if the table has no feature rule (the check would otherwise pass by checking
/// nothing), or if `cargo tree` or [`check_features`] fails.
pub fn check_workspace_features(table: &Table, dir: &Path) -> Result<Vec<Violation>, String> {
    let crates = table.feature_rule_crates();
    if crates.is_empty() {
        return Err("boundary table: it has no [[feature_rule]] rows".to_string());
    }
    let mut violations = Vec::new();
    for krate in crates {
        let tree = run_cargo_tree_features(dir, &krate)?;
        violations.extend(check_features(table, &krate, &tree)?);
    }
    Ok(violations)
}

/// Runs `cargo tree --workspace --locked -e features --target all -i <krate>` in `dir`.
///
/// # Errors
///
/// A message if the command cannot run or exits non-zero.
pub fn run_cargo_tree_features(dir: &Path, krate: &str) -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = std::process::Command::new(cargo)
        .args([
            "tree",
            "--workspace",
            "--locked",
            "--charset",
            "utf8",
            "-e",
            "features",
            "--target",
            "all",
            "-i",
            krate,
        ])
        .current_dir(dir)
        .output()
        .map_err(|e| format!("cannot run cargo tree: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo tree failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("cargo tree output is not UTF-8: {e}"))
}

/// Runs `cargo metadata --format-version 1 --locked` in `dir` and returns its output.
///
/// # Errors
///
/// A message if the command cannot run or exits non-zero.
pub fn run_cargo_metadata(dir: &Path) -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = std::process::Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(dir)
        .output()
        .map_err(|e| format!("cannot run cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("cargo metadata output is not UTF-8: {e}"))
}
