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
//! 3. it inherits the workspace lints unless excepted (`lints_not_inherited`).
//!
//! For each vendor's owner crate that is present, every `.rs` file under `src/`, `tests/`,
//! `examples/`, `benches/` and `build.rs` is scanned: the vendor identifier may appear only
//! inside the vendor's module path (`vendor_outside_module`), no `mod <vendor identifier>` may
//! be declared (`module_shadows_vendor`), and no `#[path]` attribute may redirect a module
//! (`path_attribute`).
//!
//! The scan is lexical and includes comments on purpose: a vendor named in a comment outside
//! its module is a boundary leak for a reader too.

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
    /// A vendor identifier named outside its module path.
    VendorOutsideModule,
    /// A `mod` declaration named like a vendor identifier.
    ModuleShadowsVendor,
    /// A `#[path = ".."]` attribute in a crate that owns a vendor.
    PathAttribute,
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
            Self::VendorOutsideModule => "vendor_outside_module",
            Self::ModuleShadowsVendor => "module_shadows_vendor",
            Self::PathAttribute => "path_attribute",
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

    let mut violations = Vec::new();
    for package in &members {
        check_member(package, table, &member_names, sources, &mut violations)?;
    }
    check_sources(&members, table, sources, &mut violations)?;
    violations.sort();
    Ok(violations)
}

fn check_member(
    package: &Package,
    table: &Table,
    member_names: &BTreeSet<&str>,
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

    if !table.lint_exceptions.iter().any(|e| e == krate) {
        let manifest = sources.manifest(&package.manifest_path)?;
        if !inherits_lints(&manifest).map_err(|e| format!("{}: {e}", package.manifest_path))? {
            report(Kind::LintsNotInherited, package.manifest_path.clone());
        }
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
