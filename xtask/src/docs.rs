//! `cargo xtask docs [--check]`: the generated documentation and the checks that keep it
//! honest (plan D34, roadmap D18).
//!
//! `docs/api-index.toml` and the `Error` enum are the single sources. From them it
//! generates `llms.txt`, `llms-full.txt`, `docs/guide/choose.md` and `docs/guide/errors.md`.
//! `--check` writes nothing and fails on any of these:
//!
//! - (a) a generated file differs from what would be generated;
//! - (b) a public facade item (own items and `pub use` names) is in no task and not under
//!   `[advanced]`;
//! - (c) an index path does not resolve to a public facade item;
//! - (d) an example file is missing, or not registered as an `[[example]]` of the facade;
//! - (e) the dependency table of `docs/guide/security.md` disagrees with
//!   `cargo metadata --locked`: every vendor or support crate of the boundary table that is
//!   present needs a row marked `in use` with its exact resolved version, and every `in use`
//!   row must be present.
//!
//! The functions take the repository root, the `cargo metadata` text and the boundary table
//! text, so fixtures can drive them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use syn::{Expr, Item, Lit};

use crate::boundaries::{Metadata, Table};
use crate::doc_contract::{self, doc_text, is_pub};

/// Where each file lives, relative to the repository root.
const INDEX: &str = "docs/api-index.toml";
const FACADE_LIB: &str = "crates/lunecrypto/src/lib.rs";
const FACADE_MANIFEST: &str = "crates/lunecrypto/Cargo.toml";
const ERROR_RS: &str = "crates/lunecrypto-core/src/error.rs";
const SECURITY: &str = "docs/guide/security.md";
const HAND_WRITTEN: [(&str, &str); 3] = [
    ("docs/guide/rules.md", "Rules for code that uses lunecrypto"),
    (
        "docs/guide/formats.md",
        "Wire formats and the suite registry",
    ),
    (SECURITY, "Dependencies and security status"),
];

/// A generated file: its path and its text.
pub type Generated = BTreeMap<String, String>;

/// `docs/api-index.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    #[serde(default)]
    task: Vec<Task>,
    advanced: Advanced,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    id: String,
    title: String,
    when: String,
    not_when: String,
    rust: Vec<String>,
    example_rust: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Advanced {
    items: Vec<String>,
}

impl Index {
    /// The id of every task, in index order.
    pub fn task_ids(&self) -> impl Iterator<Item = &str> {
        self.task.iter().map(|t| t.id.as_str())
    }

    /// Parses the index text. An index with no tasks is an error.
    ///
    /// # Errors
    ///
    /// A message if the text is not a valid index.
    pub fn parse(text: &str) -> Result<Self, String> {
        let index: Self = toml::from_str(text).map_err(|e| format!("{INDEX}: {e}"))?;
        if index.task.is_empty() {
            return Err(format!("{INDEX}: the index has no tasks"));
        }
        Ok(index)
    }
}

fn read(root: &Path, relative: &str) -> Result<String, String> {
    let path = root.join(relative);
    std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Every public item of the facade as a path from its root: `aead::seal`, `Error`, and
/// the names of `pub use`.
///
/// # Errors
///
/// A message if the crate cannot be loaded, or a `pub use` glob hides names from the check.
pub fn facade_items(lib_rs: &Path) -> Result<BTreeSet<String>, String> {
    let mut items = BTreeSet::new();
    for module in doc_contract::load_crate(lib_rs)? {
        if !module.public {
            continue;
        }
        let prefix = module.path.join("::");
        let path = |name: &str| {
            if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{prefix}::{name}")
            }
        };
        for item in &module.items {
            let (vis, name) = match item {
                Item::Fn(i) => (&i.vis, i.sig.ident.to_string()),
                Item::Struct(i) => (&i.vis, i.ident.to_string()),
                Item::Enum(i) => (&i.vis, i.ident.to_string()),
                Item::Type(i) => (&i.vis, i.ident.to_string()),
                Item::Const(i) => (&i.vis, i.ident.to_string()),
                Item::Static(i) => (&i.vis, i.ident.to_string()),
                Item::Trait(i) => (&i.vis, i.ident.to_string()),
                Item::Use(i) if is_pub(&i.vis) => {
                    let mut names = BTreeSet::new();
                    reexported_names(&i.tree, &mut names)?;
                    items.extend(names.iter().map(|n| path(n)));
                    continue;
                }
                _ => continue,
            };
            if is_pub(vis) {
                items.insert(path(&name));
            }
        }
    }
    if items.is_empty() {
        return Err(format!("{}: no public item found", lib_rs.display()));
    }
    Ok(items)
}

fn reexported_names(tree: &syn::UseTree, out: &mut BTreeSet<String>) -> Result<(), String> {
    match tree {
        syn::UseTree::Path(p) => reexported_names(&p.tree, out)?,
        syn::UseTree::Name(n) => {
            out.insert(n.ident.to_string());
        }
        syn::UseTree::Rename(r) => {
            out.insert(r.rename.to_string());
        }
        syn::UseTree::Group(g) => {
            for t in &g.items {
                reexported_names(t, out)?;
            }
        }
        syn::UseTree::Glob(_) => {
            return Err("a `pub use ...::*` glob hides item names from the docs check".to_string());
        }
    }
    Ok(())
}

/// One row of the error table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorRow {
    /// The variant name.
    pub name: String,
    /// Its numeric code.
    pub code: i64,
    /// Its `Display` message.
    pub message: String,
    /// The first paragraph of its doc comment, on one line.
    pub summary: String,
}

/// Reads the `Error` enum: variants, discriminants and doc comments, and the `Display`
/// messages from the match in `fn message`.
///
/// # Errors
///
/// A message if the enum or its message table cannot be read, or a variant has no code or no
/// message.
pub fn error_table(error_rs: &str) -> Result<Vec<ErrorRow>, String> {
    let file = syn::parse_file(error_rs).map_err(|e| format!("{ERROR_RS}: {e}"))?;
    let variants = file
        .items
        .iter()
        .find_map(|item| match item {
            Item::Enum(e) if e.ident == "Error" => Some(e),
            _ => None,
        })
        .ok_or_else(|| format!("{ERROR_RS}: no `enum Error`"))?;
    let mut messages: BTreeMap<String, String> = BTreeMap::new();
    for item in &file.items {
        let Item::Impl(imp) = item else { continue };
        for member in &imp.items {
            let syn::ImplItem::Fn(function) = member else {
                continue;
            };
            if function.sig.ident != "message" {
                continue;
            }
            for statement in &function.block.stmts {
                let syn::Stmt::Expr(Expr::Match(matched), _) = statement else {
                    continue;
                };
                for arm in &matched.arms {
                    let (syn::Pat::Path(pat), Expr::Lit(body)) = (&arm.pat, &*arm.body) else {
                        continue;
                    };
                    let (Some(variant), Lit::Str(text)) = (pat.path.segments.last(), &body.lit)
                    else {
                        continue;
                    };
                    messages.insert(variant.ident.to_string(), text.value());
                }
            }
        }
    }
    let mut rows = Vec::new();
    for variant in &variants.variants {
        let name = variant.ident.to_string();
        let code = match &variant.discriminant {
            Some((_, Expr::Lit(lit))) => match &lit.lit {
                Lit::Int(n) => n
                    .base10_parse::<i64>()
                    .map_err(|e| format!("{name}: {e}"))?,
                _ => return Err(format!("{name}: the code is not an integer")),
            },
            _ => return Err(format!("{name}: no explicit numeric code")),
        };
        let message = messages
            .get(&name)
            .cloned()
            .ok_or_else(|| format!("{name}: no Display message found in `fn message`"))?;
        let doc = doc_text(&variant.attrs);
        let summary = doc
            .split("\n\n")
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if summary.is_empty() {
            return Err(format!("{name}: no doc comment"));
        }
        rows.push(ErrorRow {
            name,
            code,
            message,
            summary,
        });
    }
    if rows.is_empty() {
        return Err(format!("{ERROR_RS}: the enum has no variants"));
    }
    Ok(rows)
}

const GENERATED_NOTE: &str =
    "<!-- Generated by `cargo xtask docs` from docs/api-index.toml. Do not edit. -->";

fn first_sentence(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match flat.find(". ") {
        Some(end) => flat.get(..=end).unwrap_or(&flat).to_string(),
        None => flat,
    }
}

fn render_choose(index: &Index) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Which function do I use\n\n{GENERATED_NOTE}\n");
    let _ = writeln!(
        out,
        "Find your task, then use the functions listed. Everything is imported from `lunecrypto`;"
    );
    let _ = writeln!(
        out,
        "read the [rules](rules.md) before writing code, and the [errors](errors.md) for what a failure means.\n"
    );
    for task in &index.task {
        let _ = writeln!(out, "<a id=\"{}\"></a>\n\n## {}\n", task.id, task.title);
        let _ = writeln!(out, "- **Use when:** {}", task.when);
        let _ = writeln!(out, "- **Do not use when:** {}", task.not_when);
        let _ = writeln!(out, "- **Items:**");
        for path in &task.rust {
            let _ = writeln!(out, "  - `lunecrypto::{path}`");
        }
        let _ = writeln!(
            out,
            "- **Example:** [`{}`](../../{})\n",
            task.example_rust, task.example_rust
        );
    }
    let _ = writeln!(out, "## Advanced\n\nFor more control than a task offers:\n");
    for path in &index.advanced.items {
        let _ = writeln!(out, "- `lunecrypto::{path}`");
    }
    out
}

fn render_errors(rows: &[ErrorRow]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Errors\n\n{GENERATED_NOTE}\n");
    let _ = writeln!(
        out,
        "Every fallible function returns `lunecrypto::Error`, a fieldless enum with a fixed numeric"
    );
    let _ = writeln!(
        out,
        "code (used by the C interface). Code 0 means success and is never an error; a code is never"
    );
    let _ = writeln!(out, "reused. The error never says which check failed.\n");
    let _ = writeln!(
        out,
        "| Code | Name | Message | Meaning |\n|---|---|---|---|"
    );
    for row in rows {
        let _ = writeln!(
            out,
            "| {} | `{}` | `{}` | {} |",
            row.code, row.name, row.message, row.summary
        );
    }
    out
}

fn render_llms(index: &Index) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# lunecrypto\n");
    let _ = writeln!(
        out,
        "> The standard cryptography library for all our projects: encryption, hashing, message authentication and key derivation behind one small Rust API that is hard to misuse. Import only from the `lunecrypto` crate.\n"
    );
    let _ = writeln!(
        out,
        "Status: pre-release (0.x). It wraps third-party cryptography crates; several have no independent audit, and the security page says which, with sources. Read the rules first, then pick a task.\n"
    );
    let _ = writeln!(out, "## Guides\n");
    let _ = writeln!(
        out,
        "- [Rules](docs/guide/rules.md): the do and never list for code that uses the library"
    );
    let _ = writeln!(
        out,
        "- [Which function do I use](docs/guide/choose.md): one section per task, with the functions and an example"
    );
    let _ = writeln!(
        out,
        "- [Errors](docs/guide/errors.md): every error code and what it means"
    );
    let _ = writeln!(
        out,
        "- [Wire formats](docs/guide/formats.md): the AEAD box layout and the suite registry"
    );
    let _ = writeln!(
        out,
        "- [Dependencies and security status](docs/guide/security.md): audit status of every crate, with sources, and the scoped exception\n"
    );
    let _ = writeln!(out, "## Tasks\n");
    for task in &index.task {
        let _ = writeln!(
            out,
            "- [{}](docs/guide/choose.md#{}): {}",
            task.title,
            task.id,
            first_sentence(&task.when)
        );
    }
    let _ = writeln!(out, "\n## Examples\n");
    for task in &index.task {
        let _ = writeln!(
            out,
            "- [{}]({}): runnable Rust example",
            task.id, task.example_rust
        );
    }
    out
}

fn render_llms_full(
    root: &Path,
    index: &Index,
    choose: &str,
    errors: &str,
) -> Result<String, String> {
    let mut out = String::new();
    let _ = writeln!(out, "# lunecrypto (full documentation)\n");
    let _ = writeln!(
        out,
        "The guides below are concatenated in reading order: rules, which function to use, errors, formats, security. Then each task with its example source.\n"
    );
    let sections: [(&str, String); 5] = [
        ("docs/guide/rules.md", read(root, "docs/guide/rules.md")?),
        ("docs/guide/choose.md", choose.to_string()),
        ("docs/guide/errors.md", errors.to_string()),
        (
            "docs/guide/formats.md",
            read(root, "docs/guide/formats.md")?,
        ),
        (SECURITY, read(root, SECURITY)?),
    ];
    for (path, text) in sections {
        let _ = writeln!(out, "---\n\n<!-- file: {path} -->\n\n{}\n", text.trim_end());
    }
    let _ = writeln!(out, "---\n\n# Examples\n");
    for task in &index.task {
        let source = read(root, &task.example_rust)?;
        let _ = writeln!(
            out,
            "## {} (`{}`)\n\nSource: `{}`\n\n```rust\n{}\n```\n",
            task.title,
            task.id,
            task.example_rust,
            source.trim_end()
        );
    }
    Ok(out)
}

/// The generated files: `llms.txt`, `llms-full.txt`, `docs/guide/choose.md` and
/// `docs/guide/errors.md`.
///
/// # Errors
///
/// A message if a source file cannot be read or parsed.
pub fn generate(root: &Path) -> Result<Generated, String> {
    let index = Index::parse(&read(root, INDEX)?)?;
    let errors = render_errors(&error_table(&read(root, ERROR_RS)?)?);
    let choose = render_choose(&index);
    let mut files = Generated::new();
    files.insert(
        "llms-full.txt".to_string(),
        render_llms_full(root, &index, &choose, &errors)?,
    );
    files.insert("llms.txt".to_string(), render_llms(&index));
    files.insert("docs/guide/choose.md".to_string(), choose);
    files.insert("docs/guide/errors.md".to_string(), errors);
    for (path, _) in HAND_WRITTEN {
        if !root.join(path).is_file() {
            return Err(format!("{path}: the hand-written page is missing"));
        }
    }
    Ok(files)
}

/// (a): generated files that differ from what is on disk (or are missing).
fn check_generated(root: &Path, files: &Generated, problems: &mut Vec<String>) {
    for (path, expected) in files {
        match std::fs::read_to_string(root.join(path)) {
            Ok(actual) if actual == *expected => {}
            Ok(_) => problems.push(format!("{path}: stale; run `cargo xtask docs`")),
            Err(e) => problems.push(format!("{path}: cannot read ({e}); run `cargo xtask docs`")),
        }
    }
}

/// (b) and (c): the index against the public facade items.
fn check_index(index: &Index, items: &BTreeSet<String>, problems: &mut Vec<String>) {
    let mut listed: BTreeSet<&str> = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for task in &index.task {
        if !ids.insert(task.id.as_str()) {
            problems.push(format!("{INDEX}: task `{}` is listed twice", task.id));
        }
        if task.rust.is_empty() {
            problems.push(format!("{INDEX}: task `{}` lists no function", task.id));
        }
        for path in &task.rust {
            listed.insert(path);
            if !items.contains(path) {
                problems.push(format!(
                    "{INDEX}: task `{}`: `{path}` is not a public facade item",
                    task.id
                ));
            }
        }
    }
    for path in &index.advanced.items {
        listed.insert(path);
        if !items.contains(path) {
            problems.push(format!(
                "{INDEX}: advanced: `{path}` is not a public facade item"
            ));
        }
    }
    for item in items {
        if !listed.contains(item.as_str()) {
            problems.push(format!(
                "{FACADE_LIB}: public item `{item}` is in no task and not under [advanced]"
            ));
        }
    }
}

fn normalize(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            _ => {}
        }
    }
    parts.join("/")
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    example: Vec<ExampleEntry>,
}

#[derive(Deserialize)]
struct ExampleEntry {
    name: String,
    path: String,
}

/// (d): every task's example exists and is registered as an `[[example]]`.
fn check_examples(root: &Path, index: &Index, problems: &mut Vec<String>) -> Result<(), String> {
    let manifest: Manifest = toml::from_str(&read(root, FACADE_MANIFEST)?)
        .map_err(|e| format!("{FACADE_MANIFEST}: {e}"))?;
    let crate_dir = Path::new(FACADE_MANIFEST)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    for task in &index.task {
        if !root.join(&task.example_rust).is_file() {
            problems.push(format!(
                "{}: the example of task `{}` is missing",
                task.example_rust, task.id
            ));
        }
        let wanted = normalize(Path::new(&task.example_rust));
        let registered = manifest
            .example
            .iter()
            .any(|e| e.name == task.id && normalize(&crate_dir.join(&e.path)) == wanted);
        if !registered {
            problems.push(format!(
                "{FACADE_MANIFEST}: no [[example]] named `{}` with path to {}",
                task.id, task.example_rust
            ));
        }
    }
    Ok(())
}

/// One row of the security page's dependency table.
#[derive(Debug, PartialEq, Eq)]
struct DepRow {
    name: String,
    version: String,
    status: String,
}

fn parse_dependency_table(page: &str) -> Result<Vec<DepRow>, String> {
    let start = page
        .find("<!-- deps-table:start -->")
        .ok_or("no `<!-- deps-table:start -->` marker")?;
    let end = page
        .find("<!-- deps-table:end -->")
        .ok_or("no `<!-- deps-table:end -->` marker")?;
    let body = page
        .get(start..end)
        .ok_or("the table markers are out of order")?;
    let mut rows = Vec::new();
    for line in body.lines().filter(|l| l.trim_start().starts_with('|')) {
        let cells: Vec<&str> = line
            .trim()
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        if cells
            .first()
            .is_some_and(|c| *c == "Crate" || c.starts_with("---"))
        {
            continue;
        }
        let [name, version, _license, _purpose, _audit, status] = cells.as_slice() else {
            return Err(format!(
                "a table row has {} cells, expected 6: {line}",
                cells.len()
            ));
        };
        rows.push(DepRow {
            name: name.trim_matches('`').to_string(),
            version: (*version).to_string(),
            status: (*status).to_string(),
        });
    }
    if rows.is_empty() {
        return Err("the dependency table has no rows".to_string());
    }
    Ok(rows)
}

/// (e): the security page's table against the resolved dependency graph.
fn check_security(
    root: &Path,
    metadata: &Metadata,
    table: &Table,
    problems: &mut Vec<String>,
) -> Result<(), String> {
    let rows =
        parse_dependency_table(&read(root, SECURITY)?).map_err(|e| format!("{SECURITY}: {e}"))?;
    let mut resolved: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (name, version) in metadata.resolved_versions() {
        resolved.entry(name).or_default().insert(version);
    }
    let mut seen = BTreeSet::new();
    for row in &rows {
        if !seen.insert(row.name.as_str()) {
            problems.push(format!("{SECURITY}: `{}` has two rows", row.name));
        }
        if row.status != "in use" && !row.status.starts_with("planned (") {
            problems.push(format!(
                "{SECURITY}: `{}`: status `{}` is neither `in use` nor `planned (..)`",
                row.name, row.status
            ));
        }
        if row.status == "in use"
            && !resolved
                .get(&row.name)
                .is_some_and(|v| v.contains(&row.version))
        {
            let found = resolved.get(&row.name).map_or_else(
                || "not in the dependency graph".to_string(),
                |v| {
                    format!(
                        "resolved as {}",
                        v.iter().cloned().collect::<Vec<_>>().join(", ")
                    )
                },
            );
            problems.push(format!(
                "{SECURITY}: `{}` is marked `in use` at {}, but it is {found}",
                row.name, row.version
            ));
        }
    }
    for name in table.tracked_crates() {
        let Some(versions) = resolved.get(&name) else {
            continue;
        };
        if versions.len() > 1 {
            problems.push(format!(
                "{SECURITY}: `{name}` resolves to several versions ({}); the page lists one",
                versions.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
            continue;
        }
        match rows.iter().find(|r| r.name == name) {
            None => problems.push(format!(
                "{SECURITY}: `{name}` is in the dependency graph but has no row"
            )),
            Some(row) if row.status != "in use" => {
                problems.push(format!(
                    "{SECURITY}: `{name}` is in the dependency graph but its row says `{}`",
                    row.status
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// What `run` does with the generated files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Write the generated files.
    Write,
    /// Write nothing; fail if a generated file differs.
    Check,
}

/// Generates the files (writing them in [`Mode::Write`], comparing in [`Mode::Check`]) and runs
/// checks (b) to (e). Returns the problems found.
///
/// # Errors
///
/// A message if an input cannot be read or parsed (the check could not run).
pub fn run(
    root: &Path,
    metadata_json: &str,
    table_text: &str,
    mode: Mode,
) -> Result<Vec<String>, String> {
    let index = Index::parse(&read(root, INDEX)?)?;
    let generated = generate(root)?;
    let mut problems = Vec::new();
    match mode {
        Mode::Check => check_generated(root, &generated, &mut problems),
        Mode::Write => {
            for (path, text) in &generated {
                let target: PathBuf = root.join(path);
                std::fs::write(&target, text).map_err(|e| format!("{}: {e}", target.display()))?;
            }
        }
    }
    check_index(
        &index,
        &facade_items(&root.join(FACADE_LIB))?,
        &mut problems,
    );
    check_examples(root, &index, &mut problems)?;
    let metadata = Metadata::parse(metadata_json)?;
    check_security(root, &metadata, &Table::parse(table_text)?, &mut problems)?;
    Ok(problems)
}
