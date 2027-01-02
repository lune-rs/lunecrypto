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
//!   present needs a row marked `in use` with its exact resolved version (one row per version
//!   when it resolves to several, D23), and every `in use` row must be present;
//! - (g): the session hazmat guard (M5): the session crate does not declare `pub mod olm` nor
//!   any plain `pub` item inside `olm` (it could be re-exported from the private module), and
//!   no public signature of the session crate or the facade names a `vodozemac` path;
//! - (h): the MLS hazmat guard (M6, D100): `lunecrypto-mls` keeps openmls behind its private
//!   `openmls` module (no plain `pub` item in it, no `pub use` naming it, no public signature
//!   naming it), apart from the harness provider behind `#[cfg(feature = "upstream-harness")]`;
//!   the facade names neither an openmls path in a public signature nor the harness provider;
//! - (f): the binding surfaces (D64): every name a task lists for C, Go or TypeScript exists in
//!   the committed header, the Go sources or the committed `.d.ts`; every name those surfaces
//!   export is in some task or under `[advanced]`; every `lc_*` function of the header has
//!   `Safety` and `Errors` comment sections; every export of the `.d.ts` has a JSDoc comment;
//!   the example files a task names exist, and (once `REQUIRE_BINDING_EXAMPLES` is on) every
//!   task that is not Rust-only has all three;
//! - (i): `llms.txt` carries the five security facts of its statement (M7 step 3): each is
//!   matched by a fixed key phrase ([`LLMS_SECURITY_FACTS`]), and the two set-up facts of its
//!   `## Set up your project` section (M7 step 5c) by theirs ([`LLMS_SETUP_FACTS`]).
//!
//! The functions take the repository root, the `cargo metadata` text and the boundary table
//! text, so fixtures can drive them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use syn::visit::Visit;
use syn::{Expr, Item, Lit};

use crate::boundaries::{Metadata, Table};
use crate::doc_contract::{self, doc_text, is_pub};
use crate::surfaces;

/// Where each file lives, relative to the repository root.
const INDEX: &str = "docs/api-index.toml";
const FACADE_LIB: &str = "crates/lunecrypto/src/lib.rs";
const SESSION_LIB: &str = "crates/lunecrypto-session/src/lib.rs";
const MLS_LIB: &str = "crates/lunecrypto-mls/src/lib.rs";
const FACADE_MANIFEST: &str = "crates/lunecrypto/Cargo.toml";
const ERROR_RS: &str = "crates/lunecrypto-core/src/error.rs";
const SECURITY: &str = "docs/guide/security.md";
const BINDINGS: &str = "docs/guide/bindings.md";
/// The committed C header, the Go module and the committed TypeScript declarations: the
/// three binding surfaces the index is checked against.
const C_HEADER: &str = "bindings/c/include/lunecrypto.h";
const GO_ROOT: &str = "bindings/go";
const TS_TYPES: &str = "bindings/js/types/lunecrypto.d.ts";
/// Whether every task that is not Rust-only must have a C, a Go and a TypeScript example.
/// It was switched on in the last commit of the examples step (M4 step 8).
pub const REQUIRE_BINDING_EXAMPLES: bool = true;
/// The loader types wasm-bindgen writes into every `.d.ts` without a comment. The file is
/// generated and compared byte for byte with the committed copy, so they cannot be edited
/// there; every other export needs a JSDoc comment.
const GENERATED_LOADER_TYPES: [&str; 3] = ["InitInput", "InitOutput", "SyncInitInput"];
const HAND_WRITTEN: [(&str, &str); 4] = [
    ("docs/guide/rules.md", "Rules for code that uses lunecrypto"),
    (
        "docs/guide/formats.md",
        "Wire formats and the suite registry",
    ),
    (SECURITY, "Dependencies and security status"),
    (
        BINDINGS,
        "Using lunecrypto from your project: Rust, C, Go and JavaScript",
    ),
];

/// One fact `llms.txt` must state before an agent reads anything else: what it is called in a
/// problem message, the line the generator emits, and the fixed key phrase `--check` looks for
/// in the file (so rewording a line without keeping its phrase fails the check).
#[derive(Debug)]
pub struct SecurityFact {
    /// The fact's name in a problem message.
    pub label: &'static str,
    /// The line the generator writes into `llms.txt`.
    pub line: &'static str,
    /// The fixed phrase `--check` matches in `llms.txt`.
    pub phrase: &'static str,
}

/// The security statement of `llms.txt` (M7 step 3), emitted right after the status line.
pub const LLMS_SECURITY_FACTS: [SecurityFact; 5] = [
    SecurityFact {
        label: "unaudited session composition",
        line: "- Sessions: the 1:1 session handshake (PQXDH composed onto vodozemac's Double Ratchet) is lunecrypto's own unaudited composition.",
        phrase: "lunecrypto's own unaudited composition",
    },
    SecurityFact {
        label: "unaudited pairing step",
        line: "- Pairing: the key splitting and confirmation tags that `pairing` adds on top of HPKE PSK mode are unaudited, and ML-KEM in HPKE is an Internet-Draft.",
        phrase: "that `pairing` adds on top of HPKE PSK mode are unaudited",
    },
    SecurityFact {
        label: "MLS is not post-quantum",
        line: "- Groups: MLS groups here are not post-quantum.",
        phrase: "MLS groups here are not post-quantum",
    },
    SecurityFact {
        label: "unaudited dependencies",
        line: "- Dependencies: several dependencies are unaudited; the [security page](docs/guide/security.md) says which, with sources.",
        phrase: "several dependencies are unaudited",
    },
    SecurityFact {
        label: "fingerprint compared out of band",
        line: "- Trust: a peer's identity key or a new group member is trusted only after its fingerprint is compared over a channel you already trust, never one taken from the received bundle or key package.",
        phrase: "compared over a channel you already trust",
    },
];

/// (i): the problems of an `llms.txt` text: one per security fact whose key phrase is missing.
#[must_use]
pub fn llms_security_problems(llms: &str) -> Vec<String> {
    LLMS_SECURITY_FACTS
        .iter()
        .filter(|fact| !llms.contains(fact.phrase))
        .map(|fact| {
            format!(
                "llms.txt: the security statement lacks the fact `{}` (key phrase `{}`)",
                fact.label, fact.phrase
            )
        })
        .collect()
}

/// The set-up facts of the `llms.txt` `## Set up your project` section (M7 step 5c), in the
/// same shape as the security facts: each is the trap a cold reader must learn from
/// `llms.txt` alone, the line that states it (linking the setup section of `bindings.md`), and
/// the key phrase `--check` looks for.
pub const LLMS_SETUP_FACTS: [SecurityFact; 2] = [
    SecurityFact {
        label: "Rust manifest: no [workspace] table",
        line: "- Rust: add the crate from crates.io (`cargo add lunecrypto`). To use a checkout instead, keep it beside your project, not inside it, and do not add a `[workspace]` table to your `Cargo.toml` ([setup](docs/guide/bindings.md#rust)).",
        phrase: "do not add a `[workspace]` table",
    },
    SecurityFact {
        label: "Go layout: checkout outside the build directory",
        line: "- Go: keep the checkout outside the directory you run `go build` in (beside your module, never inside it, nor in the module cache or the temp directory) ([setup](docs/guide/bindings.md#go)).",
        phrase: "checkout outside the directory you run `go build` in",
    },
];

/// (i): the problems of an `llms.txt` text: one per set-up fact whose key phrase is missing.
#[must_use]
pub fn llms_setup_problems(llms: &str) -> Vec<String> {
    LLMS_SETUP_FACTS
        .iter()
        .filter(|fact| !llms.contains(fact.phrase))
        .map(|fact| {
            format!(
                "llms.txt: the set-up section lacks the fact `{}` (key phrase `{}`)",
                fact.label, fact.phrase
            )
        })
        .collect()
}

/// A generated file: its path and its text.
pub type Generated = BTreeMap<String, String>;

/// `docs/api-index.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    #[serde(default)]
    task: Vec<Task>,
    advanced: Advanced,
    /// Tasks that exist only in Rust (no C, Go or TypeScript names or examples).
    #[serde(default)]
    rust_only: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    id: String,
    title: String,
    when: String,
    not_when: String,
    rust: Vec<String>,
    /// C names: functions, types and constants of the header.
    #[serde(default)]
    c: Vec<String>,
    /// Go names: `<package path under bindings/go>.<Identifier>`, the root package being
    /// `lunecrypto`; a method is `<package path>.<Type>.<Method>`.
    #[serde(default)]
    go: Vec<String>,
    /// TypeScript names: top-level exports of the committed `.d.ts`.
    #[serde(default)]
    ts: Vec<String>,
    example_rust: String,
    example_c: Option<String>,
    example_go: Option<String>,
    example_ts: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Advanced {
    items: Vec<String>,
    #[serde(default)]
    c: Vec<String>,
    #[serde(default)]
    go: Vec<String>,
    #[serde(default)]
    ts: Vec<String>,
}

impl Index {
    /// The id of every task, in index order.
    pub fn task_ids(&self) -> impl Iterator<Item = &str> {
        self.task.iter().map(|t| t.id.as_str())
    }

    /// The `(task id, example path)` of every task that names an example in `language`
    /// (`"c"`, `"go"` or `"ts"`), in index order.
    #[must_use]
    pub fn binding_examples(&self, language: &str) -> Vec<(&str, &str)> {
        self.task
            .iter()
            .filter_map(|t| {
                let path = match language {
                    "c" => t.example_c.as_deref(),
                    "go" => t.example_go.as_deref(),
                    "ts" => t.example_ts.as_deref(),
                    _ => None,
                };
                path.map(|p| (t.id.as_str(), p))
            })
            .collect()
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
        for (label, names) in [("C", &task.c), ("Go", &task.go), ("TypeScript", &task.ts)] {
            if !names.is_empty() {
                let _ = writeln!(out, "- **{label}:** {}", code_list(names));
            }
        }
        let _ = writeln!(
            out,
            "- **Example:** [`{}`](../../{})",
            task.example_rust, task.example_rust
        );
        for (label, path) in [
            ("C", &task.example_c),
            ("Go", &task.example_go),
            ("TypeScript", &task.example_ts),
        ] {
            if let Some(path) = path {
                let _ = writeln!(out, "- **Example ({label}):** [`{path}`](../../{path})");
            }
        }
        out.push('\n');
    }
    let _ = writeln!(out, "## Advanced\n\nFor more control than a task offers:\n");
    for path in &index.advanced.items {
        let _ = writeln!(out, "- `lunecrypto::{path}`");
    }
    for (label, names) in [
        ("C", &index.advanced.c),
        ("Go", &index.advanced.go),
        ("TypeScript", &index.advanced.ts),
    ] {
        if !names.is_empty() {
            let _ = writeln!(out, "- {label}: {}", code_list(names));
        }
    }
    out
}

/// `` `a`, `b` ``: names as inline code, comma separated.
fn code_list(names: &[String]) -> String {
    names
        .iter()
        .map(|n| format!("`{n}`"))
        .collect::<Vec<_>>()
        .join(", ")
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
        "Status: 1.0. The Rust, C, Go and JavaScript interfaces and every wire format are stable: later 1.x versions only add, and a break needs a new major version. It wraps third-party cryptography crates. Read the rules first, then pick a task.\n"
    );
    let _ = writeln!(out, "Read before you use it:\n");
    for fact in &LLMS_SECURITY_FACTS {
        let _ = writeln!(out, "{}", fact.line);
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Set up your project\n");
    for fact in &LLMS_SETUP_FACTS {
        let _ = writeln!(out, "{}", fact.line);
    }
    let _ = writeln!(out);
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
        "- [Dependencies and security status](docs/guide/security.md): audit status of every crate, with sources, and the scoped exception"
    );
    let _ = writeln!(
        out,
        "- [Using lunecrypto from your project: Rust, C, Go and JavaScript](docs/guide/bindings.md): how to set up a Rust project and build and link each binding, the naming rules, the buffer protocol, errors, and what is wiped\n"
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
        for (label, path) in [
            ("C", &task.example_c),
            ("Go", &task.example_go),
            ("TypeScript", &task.example_ts),
        ] {
            if let Some(path) = path {
                let _ = writeln!(
                    out,
                    "- [{} ({label})]({path}): runnable {label} example",
                    task.id
                );
            }
        }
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
        "The guides below are concatenated in reading order: rules, which function to use, errors, formats, security, bindings. Then each task with its example source.\n"
    );
    let sections: [(&str, String); 6] = [
        ("docs/guide/rules.md", read(root, "docs/guide/rules.md")?),
        ("docs/guide/choose.md", choose.to_string()),
        ("docs/guide/errors.md", errors.to_string()),
        (
            "docs/guide/formats.md",
            read(root, "docs/guide/formats.md")?,
        ),
        (SECURITY, read(root, SECURITY)?),
        (BINDINGS, read(root, BINDINGS)?),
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
        for (label, fence, path) in [
            ("C", "c", &task.example_c),
            ("Go", "go", &task.example_go),
            ("TypeScript", "ts", &task.example_ts),
        ] {
            if let Some(path) = path {
                let _ = writeln!(
                    out,
                    "## {} (`{}`), {label}\n\nSource: `{path}`\n\n```{fence}\n{}\n```\n",
                    task.title,
                    task.id,
                    read(root, path)?.trim_end()
                );
            }
        }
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

/// Whether a syntax node names one of `names` (crate or module identifiers): a path segment or a
/// `use` tree.
struct NamesCrate<'a> {
    names: &'a [&'a str],
    found: bool,
}

impl<'a> NamesCrate<'a> {
    const fn new(names: &'a [&'a str]) -> Self {
        Self {
            names,
            found: false,
        }
    }

    fn hit(&mut self, ident: &syn::Ident) {
        if self.names.iter().any(|n| ident == n) {
            self.found = true;
        }
    }
}

impl<'ast> Visit<'ast> for NamesCrate<'_> {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        for segment in &path.segments {
            self.hit(&segment.ident);
        }
        syn::visit::visit_path(self, path);
    }
    fn visit_use_path(&mut self, path: &'ast syn::UsePath) {
        self.hit(&path.ident);
        syn::visit::visit_use_path(self, path);
    }
    fn visit_use_name(&mut self, name: &'ast syn::UseName) {
        self.hit(&name.ident);
    }
    fn visit_use_rename(&mut self, rename: &'ast syn::UseRename) {
        self.hit(&rename.ident);
    }
}

/// The last identifier of an `impl` block's self type, if it is a plain path.
fn self_type_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

/// The public items of `items` whose signature names one of `names`: only signatures, public
/// fields and trait or impl headers are read, never a function body. `module_public` and
/// `reexported` say whether an item is reachable (a public module, or a name some `pub use`
/// re-exports). `pub use` items are read too unless `skip_use` is set (the MLS guard judges
/// those itself).
fn names_in_public_surface(
    items: &[Item],
    module_public: bool,
    reexported: &BTreeSet<String>,
    names: &[&str],
    skip_use: bool,
) -> Vec<String> {
    let mut found = Vec::new();
    let reachable = |name: &str| module_public || reexported.contains(name);
    for item in items {
        let mut v = NamesCrate::new(names);
        let name = match item {
            Item::Fn(i) if is_pub(&i.vis) && reachable(&i.sig.ident.to_string()) => {
                v.visit_signature(&i.sig);
                i.sig.ident.to_string()
            }
            Item::Struct(i) if is_pub(&i.vis) && reachable(&i.ident.to_string()) => {
                v.visit_generics(&i.generics);
                for field in i.fields.iter().filter(|f| is_pub(&f.vis)) {
                    v.visit_type(&field.ty);
                }
                i.ident.to_string()
            }
            Item::Enum(i) if is_pub(&i.vis) && reachable(&i.ident.to_string()) => {
                v.visit_item_enum(i);
                i.ident.to_string()
            }
            Item::Type(i) if is_pub(&i.vis) && reachable(&i.ident.to_string()) => {
                v.visit_item_type(i);
                i.ident.to_string()
            }
            Item::Const(i) if is_pub(&i.vis) && reachable(&i.ident.to_string()) => {
                v.visit_type(&i.ty);
                i.ident.to_string()
            }
            Item::Static(i) if is_pub(&i.vis) && reachable(&i.ident.to_string()) => {
                v.visit_type(&i.ty);
                i.ident.to_string()
            }
            Item::Trait(i) if is_pub(&i.vis) && reachable(&i.ident.to_string()) => {
                v.visit_item_trait(i);
                i.ident.to_string()
            }
            Item::Use(i) if is_pub(&i.vis) && !skip_use => {
                v.visit_item_use(i);
                "pub use".to_string()
            }
            Item::Impl(i)
                if module_public
                    || self_type_name(&i.self_ty).is_some_and(|n| reexported.contains(&n)) =>
            {
                v.visit_generics(&i.generics);
                v.visit_type(&i.self_ty);
                if let Some((path, _)) = &i.trait_ {
                    v.visit_path(path);
                }
                for member in &i.items {
                    let public = i.trait_.is_some();
                    match member {
                        syn::ImplItem::Fn(f) if public || is_pub(&f.vis) => {
                            v.visit_signature(&f.sig);
                        }
                        syn::ImplItem::Const(c) if public || is_pub(&c.vis) => v.visit_type(&c.ty),
                        syn::ImplItem::Type(t) if public || is_pub(&t.vis) => v.visit_type(&t.ty),
                        _ => {}
                    }
                }
                format!("impl {}", self_type_name(&i.self_ty).unwrap_or_default())
            }
            _ => continue,
        };
        if v.found {
            found.push(name);
        }
    }
    found
}

/// The items of `items` declared with plain `pub` visibility, impl members included.
fn plain_pub_items(items: &[Item]) -> Vec<(String, bool)> {
    let mut found = Vec::new();
    for item in items {
        let named = |vis: &syn::Visibility, name: String| is_pub(vis).then_some(name);
        let name = match item {
            Item::Fn(i) => named(&i.vis, i.sig.ident.to_string()),
            Item::Struct(i) => named(&i.vis, i.ident.to_string()),
            Item::Enum(i) => named(&i.vis, i.ident.to_string()),
            Item::Union(i) => named(&i.vis, i.ident.to_string()),
            Item::Type(i) => named(&i.vis, i.ident.to_string()),
            Item::Const(i) => named(&i.vis, i.ident.to_string()),
            Item::Static(i) => named(&i.vis, i.ident.to_string()),
            Item::Trait(i) => named(&i.vis, i.ident.to_string()),
            Item::TraitAlias(i) => named(&i.vis, i.ident.to_string()),
            Item::Mod(i) => named(&i.vis, format!("mod {}", i.ident)),
            Item::Use(i) => named(&i.vis, "pub use".to_string()),
            Item::ExternCrate(i) => named(&i.vis, format!("extern crate {}", i.ident)),
            Item::Impl(i) => {
                let ty = self_type_name(&i.self_ty).unwrap_or_default();
                for member in &i.items {
                    let member_name = match member {
                        syn::ImplItem::Fn(f) => named(&f.vis, f.sig.ident.to_string()),
                        syn::ImplItem::Const(c) => named(&c.vis, c.ident.to_string()),
                        syn::ImplItem::Type(t) => named(&t.vis, t.ident.to_string()),
                        _ => None,
                    };
                    if let Some(m) = member_name {
                        found.push((format!("{ty}::{m}"), false));
                    }
                }
                None
            }
            _ => None,
        };
        let harness_only = item_attrs(item).is_some_and(harness_only_marker);
        found.extend(name.map(|n| (n, harness_only)));
    }
    found
}

/// The outer attributes of an item, for the kinds `plain_pub_items` reads.
fn item_attrs(item: &Item) -> Option<&[syn::Attribute]> {
    Some(match item {
        Item::Fn(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Const(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => return None,
    })
}

/// The tokens of an attribute's argument list with the whitespace removed.
fn attr_tokens(attr: &syn::Attribute) -> String {
    match &attr.meta {
        syn::Meta::List(list) => list
            .tokens
            .to_string()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect(),
        _ => String::new(),
    }
}

/// Whether `attrs` hold exactly `#[cfg(feature = "upstream-harness")]`.
fn has_harness_cfg(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") && attr_tokens(a) == "feature=\"upstream-harness\"")
}

/// Whether `attrs` mark an item as `pub` only for the harness: the `cfg_attr` (with `expect`, never
/// `allow`) the MLS crate puts on the items its harness provider's associated types name, which are `pub` because a
/// trait impl needs them so (E0446) and are `unreachable_pub` without the feature.
fn harness_only_marker(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        let tokens = attr_tokens(a);
        // Only `expect`: rustc then reports `unfulfilled_lint_expectations` (an error under the
        // Check's `-D warnings`) when the item becomes reachable, for instance through a private
        // type alias in a public signature, which the name-based re-export check cannot see.
        // `allow` has no such backstop and is not accepted.
        a.path().is_ident("cfg_attr")
            && tokens.starts_with("not(feature=\"upstream-harness\"),expect(unreachable_pub")
    })
}

/// Every name some `pub use` of the crate re-exports.
fn crate_reexports(modules: &[doc_contract::ModuleData]) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    for module in modules {
        for item in &module.items {
            if let Item::Use(u) = item
                && is_pub(&u.vis)
            {
                reexported_names(&u.tree, &mut names)?;
            }
        }
    }
    Ok(names)
}

/// (g): the session hazmat guard. `lunecrypto-session` keeps vodozemac behind its private
/// `olm` module, and neither it nor the facade lets a vodozemac path into a public signature.
/// The ratchet's own types, and with them a message key, a chain key or a root-key
/// constructor, are not reachable then.
fn check_session_hazmat(root: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    for (label, lib) in [
        ("lunecrypto-session", SESSION_LIB),
        ("lunecrypto", FACADE_LIB),
    ] {
        let modules = doc_contract::load_crate(&root.join(lib))?;
        let reexported = crate_reexports(&modules)?;
        for module in &modules {
            if label == "lunecrypto-session" && module.path.first().is_some_and(|m| m == "olm") {
                if module.path.len() == 1 && module.public {
                    problems.push(format!(
                        "{lib}: `pub mod olm`: the ratchet adapter must stay private (it names vodozemac)"
                    ));
                }
                // A plain `pub` item here could be re-exported from a private module
                // (`pub use olm::X;`) without naming vodozemac where the check below looks.
                for (name, _) in plain_pub_items(&module.items) {
                    problems.push(format!(
                        "{}: `pub` item `{name}` in the olm module: use `pub(crate)` (it could be re-exported)",
                        module
                            .file
                            .strip_prefix(root)
                            .unwrap_or(&module.file)
                            .display()
                    ));
                }
                continue;
            }
            for name in names_in_public_surface(
                &module.items,
                module.public,
                &reexported,
                &["vodozemac"],
                false,
            ) {
                problems.push(format!(
                    "{}: public item `{name}` of {label} names a `vodozemac` path",
                    module
                        .file
                        .strip_prefix(root)
                        .unwrap_or(&module.file)
                        .display()
                ));
            }
        }
    }
    Ok(())
}

/// The crates `openmls` and `openmls_traits`, and the module `lunecrypto-mls` keeps them in.
const OPENMLS_NAMES: &[&str] = &["openmls", "openmls_traits"];

/// Every full path a `use` tree names, as segment lists.
fn use_paths(tree: &syn::UseTree, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            use_paths(&p.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let mut path = prefix.clone();
            path.push(n.ident.to_string());
            out.push(path);
        }
        syn::UseTree::Rename(r) => {
            let mut path = prefix.clone();
            path.push(r.ident.to_string());
            out.push(path);
        }
        syn::UseTree::Glob(_) => {
            let mut path = prefix.clone();
            path.push("*".to_string());
            out.push(path);
        }
        syn::UseTree::Group(g) => {
            for t in &g.items {
                use_paths(t, prefix, out);
            }
        }
    }
}

/// The problems of the MLS hazmat guard (D100) on the tree at `root`, as the gate and the tests
/// run it.
///
/// `lunecrypto-mls` keeps openmls behind its private `openmls` module:
///
/// - `openmls` is not a public module;
/// - no item in it is plain `pub`, except (a) the items of `openmls::upstream_harness`, if that
///   module sits behind `#[cfg(feature = "upstream-harness")]`, and (b) the few items the
///   harness provider's associated types name, which a trait impl forces to be `pub` (E0446)
///   and which carry a `cfg_attr(not(feature = "upstream-harness"), expect(unreachable_pub))`
///   marker; a marked item that some `pub use` re-exports is refused;
/// - the only `pub use` that names `openmls` is the crate root's
///   `#[cfg(feature = "upstream-harness")] pub use crate::openmls::upstream_harness::HarnessProvider`;
/// - no public signature of the crate names an `openmls` path.
///
/// The facade lets neither an `openmls` path into a public signature nor the harness provider
/// into a `pub use`. The check reads source, so one run covers the tree with and without the
/// feature.
///
/// # Errors
///
/// A message if a crate cannot be read or parsed (the check could not run).
pub fn mls_hazmat_problems(root: &Path) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    check_mls_hazmat(root, &mut problems)?;
    Ok(problems)
}

fn relative(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .display()
        .to_string()
}

/// The MLS hazmat guard (D100): see [`mls_hazmat_problems`].
fn check_mls_hazmat(root: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    let modules = doc_contract::load_crate(&root.join(MLS_LIB))?;
    let reexported = crate_reexports(&modules)?;
    let harness_path = ["crate", "openmls", "upstream_harness", "HarnessProvider"];
    for module in &modules {
        let file = relative(root, &module.file);
        if module.path.first().is_some_and(|m| m == "openmls") {
            if module.path.len() == 1 && module.public {
                problems.push(format!(
                    "{file}: `pub mod openmls`: the engine adapter must stay private (it names openmls)"
                ));
            }
            if module.path == ["openmls", "upstream_harness"] {
                if !has_harness_cfg(&module.attrs) {
                    problems.push(format!(
                        "{file}: module `openmls::upstream_harness` must carry `#[cfg(feature = \"upstream-harness\")]`: its public items would exist in every build"
                    ));
                }
                continue;
            }
            // A plain `pub` item here could be re-exported from a private module without
            // naming openmls where the checks below look.
            for (name, harness_only) in plain_pub_items(&module.items) {
                if !harness_only {
                    problems.push(format!(
                        "{file}: `pub` item `{name}` in the openmls module: use `pub(crate)` (it could be re-exported)"
                    ));
                } else if reexported.contains(&name) {
                    problems.push(format!(
                        "{file}: `pub` item `{name}` in the openmls module is re-exported from the crate"
                    ));
                }
            }
            continue;
        }
        for item in &module.items {
            let Item::Use(u) = item else { continue };
            if !is_pub(&u.vis) {
                continue;
            }
            let mut names = NamesCrate::new(OPENMLS_NAMES);
            names.visit_item_use(u);
            if !names.found {
                continue;
            }
            let mut paths = Vec::new();
            use_paths(&u.tree, &mut Vec::new(), &mut paths);
            if module.path.is_empty() && paths.iter().all(|p| p == &harness_path) {
                if !has_harness_cfg(&u.attrs) {
                    problems.push(format!(
                        "{file}: `pub use` of the upstream harness provider must carry `#[cfg(feature = \"upstream-harness\")]`"
                    ));
                }
            } else {
                problems.push(format!(
                    "{file}: `pub use` names the private `openmls` module: only the cfg-gated re-export of `HarnessProvider` at the crate root may"
                ));
            }
        }
        for name in names_in_public_surface(
            &module.items,
            module.public,
            &reexported,
            OPENMLS_NAMES,
            true,
        ) {
            problems.push(format!(
                "{file}: public item `{name}` of lunecrypto-mls names an `openmls` path"
            ));
        }
    }

    // The facade never lets an openmls path into a public signature or the harness provider
    // into a `pub use`.
    let modules = doc_contract::load_crate(&root.join(FACADE_LIB))?;
    let reexported = crate_reexports(&modules)?;
    for module in &modules {
        let file = relative(root, &module.file);
        for name in names_in_public_surface(
            &module.items,
            module.public,
            &reexported,
            OPENMLS_NAMES,
            false,
        ) {
            problems.push(format!(
                "{file}: public item `{name}` of lunecrypto names an `openmls` path"
            ));
        }
        for item in &module.items {
            if let Item::Use(u) = item
                && is_pub(&u.vis)
            {
                let mut harness = NamesCrate::new(&["upstream_harness", "HarnessProvider"]);
                harness.visit_item_use(u);
                if harness.found {
                    problems.push(format!(
                        "{file}: the facade re-exports the upstream harness provider (`pub use` of `HarnessProvider`)"
                    ));
                }
            }
        }
    }
    Ok(())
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
    // One row per crate and version: a crate may be in the graph at two versions (D23's
    // hpke), each with its own row.
    let mut seen = BTreeSet::new();
    for row in &rows {
        if !seen.insert((row.name.as_str(), row.version.as_str())) {
            problems.push(format!(
                "{SECURITY}: `{}` has two rows for {}",
                row.name, row.version
            ));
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
            // Several versions are allowed only where every one has its own `in use` row.
            let unlisted: Vec<&String> = versions
                .iter()
                .filter(|v| {
                    !rows
                        .iter()
                        .any(|r| r.name == name && &r.version == *v && r.status == "in use")
                })
                .collect();
            if !unlisted.is_empty() {
                problems.push(format!(
                    "{SECURITY}: `{name}` resolves to several versions ({}); the page needs one `in use` row per version, missing {}",
                    versions.iter().cloned().collect::<Vec<_>>().join(", "),
                    unlisted
                        .iter()
                        .map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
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

/// A name list of the index against one surface: every listed name must exist in `valid`.
fn check_listed(
    place: &str,
    language: &str,
    names: &[String],
    valid: &BTreeSet<String>,
    problems: &mut Vec<String>,
) {
    for name in names {
        if !valid.contains(name) {
            problems.push(format!(
                "{INDEX}: {place}: the {language} name `{name}` is not in the committed surface"
            ));
        }
    }
}

/// The three scanned surfaces, with the names the index lists for each.
struct Surfaces {
    header: surfaces::HeaderScan,
    go: surfaces::GoScan,
    dts: surfaces::DtsScan,
}

/// The per-language rules of one task (D64): its names exist, a Rust-only task has none, any
/// other task has some, and the example files it names exist (and, when `require_examples`,
/// all three are named).
fn check_binding_task(
    root: &Path,
    task: &Task,
    rust_only: bool,
    require_examples: bool,
    surfaces: &Surfaces,
    problems: &mut Vec<String>,
) {
    let place = format!("task `{}`", task.id);
    check_listed(&place, "C", &task.c, &surfaces.header.names, problems);
    check_listed(&place, "Go", &task.go, &surfaces.go.valid, problems);
    check_listed(
        &place,
        "TypeScript",
        &task.ts,
        &surfaces.dts.names,
        problems,
    );
    let examples = [
        ("C", &task.example_c),
        ("Go", &task.example_go),
        ("TypeScript", &task.example_ts),
    ];
    if rust_only {
        let has_names = !(task.c.is_empty() && task.go.is_empty() && task.ts.is_empty());
        if has_names || examples.iter().any(|(_, e)| e.is_some()) {
            problems.push(format!(
                "{INDEX}: task `{}` is Rust-only but lists C, Go or TypeScript names or examples",
                task.id
            ));
        }
    } else {
        for (language, empty) in [
            ("C", task.c.is_empty()),
            ("Go", task.go.is_empty()),
            ("TypeScript", task.ts.is_empty()),
        ] {
            if empty {
                problems.push(format!(
                    "{INDEX}: task `{}` lists no {language} name (list it, or put the task under rust_only)",
                    task.id
                ));
            }
        }
        for (language, example) in examples {
            if require_examples && example.is_none() {
                problems.push(format!(
                    "{INDEX}: task `{}` has no {language} example",
                    task.id
                ));
            }
        }
    }
    for (language, example) in examples {
        if let Some(path) = example
            && !root.join(path).is_file()
        {
            problems.push(format!(
                "{path}: the {language} example of task `{}` is missing",
                task.id
            ));
        }
    }
}

/// The surfaces against the index and their own documentation: every exported name is listed,
/// every `lc_*` function has `Safety` and `Errors`, every `.d.ts` export has a JSDoc comment.
fn check_surface_coverage(
    surfaces: &Surfaces,
    listed: [&BTreeSet<&str>; 3],
    problems: &mut Vec<String>,
) {
    let [listed_c, listed_go, listed_ts] = listed;
    for name in &surfaces.header.names {
        if !listed_c.contains(name.as_str()) {
            problems.push(format!(
                "{C_HEADER}: `{name}` is in no task and not under [advanced]"
            ));
        }
    }
    for name in &surfaces.go.required {
        if !listed_go.contains(name.as_str()) {
            problems.push(format!(
                "{GO_ROOT}: `{name}` is exported but in no task and not under [advanced]"
            ));
        }
    }
    for name in &surfaces.dts.names {
        if !listed_ts.contains(name.as_str()) {
            problems.push(format!(
                "{TS_TYPES}: `{name}` is exported but in no task and not under [advanced]"
            ));
        }
    }
    for (name, (safety, errors)) in &surfaces.header.functions {
        for (section, present) in [("Safety", safety), ("Errors", errors)] {
            if !present {
                problems.push(format!(
                    "{C_HEADER}: `{name}` has no `# {section}` section in its comment"
                ));
            }
        }
    }
    for name in &surfaces.dts.undocumented {
        if !GENERATED_LOADER_TYPES.contains(&name.as_str()) {
            problems.push(format!(
                "{TS_TYPES}: the export `{name}` has no JSDoc comment"
            ));
        }
    }
}

/// (f): the C, Go and TypeScript lists of the index against the committed surfaces, the
/// surfaces against the index, and the documentation of each surface (D64).
fn check_bindings(
    root: &Path,
    index: &Index,
    require_examples: bool,
    problems: &mut Vec<String>,
) -> Result<(), String> {
    let found = Surfaces {
        header: surfaces::scan_header(&read(root, C_HEADER)?)
            .map_err(|e| format!("{C_HEADER}: {e}"))?,
        go: surfaces::scan_go(&root.join(GO_ROOT)).map_err(|e| format!("{GO_ROOT}: {e}"))?,
        dts: surfaces::scan_dts(&read(root, TS_TYPES)?).map_err(|e| format!("{TS_TYPES}: {e}"))?,
    };
    let mut listed: [BTreeSet<&str>; 3] = Default::default();
    for task in &index.task {
        let rust_only = index.rust_only.contains(&task.id);
        check_binding_task(root, task, rust_only, require_examples, &found, problems);
        for (set, names) in listed.iter_mut().zip([&task.c, &task.go, &task.ts]) {
            set.extend(names.iter().map(String::as_str));
        }
    }
    for id in &index.rust_only {
        if !index.task.iter().any(|t| &t.id == id) {
            problems.push(format!(
                "{INDEX}: rust_only names `{id}`, which is not a task"
            ));
        }
    }
    let adv = &index.advanced;
    check_listed("advanced", "C", &adv.c, &found.header.names, problems);
    check_listed("advanced", "Go", &adv.go, &found.go.valid, problems);
    check_listed(
        "advanced",
        "TypeScript",
        &adv.ts,
        &found.dts.names,
        problems,
    );
    for (set, names) in listed.iter_mut().zip([&adv.c, &adv.go, &adv.ts]) {
        set.extend(names.iter().map(String::as_str));
    }
    let [c, go, ts] = &listed;
    check_surface_coverage(&found, [c, go, ts], problems);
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
    run_with(
        root,
        metadata_json,
        table_text,
        mode,
        REQUIRE_BINDING_EXAMPLES,
    )
}

/// [`run`] with the "every task has all three binding examples" rule set explicitly (the
/// tests drive both settings).
///
/// # Errors
///
/// A message if an input cannot be read or parsed (the check could not run).
pub fn run_with(
    root: &Path,
    metadata_json: &str,
    table_text: &str,
    mode: Mode,
    require_examples: bool,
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
    check_session_hazmat(root, &mut problems)?;
    check_mls_hazmat(root, &mut problems)?;
    check_bindings(root, &index, require_examples, &mut problems)?;
    let metadata = Metadata::parse(metadata_json)?;
    check_security(root, &metadata, &Table::parse(table_text)?, &mut problems)?;
    // (i): what a reader gets is the file on disk in a check, the file about to be written
    // otherwise (an unreadable file is already reported by (a)).
    let llms = match mode {
        Mode::Check => std::fs::read_to_string(root.join("llms.txt")).ok(),
        Mode::Write => generated.get("llms.txt").cloned(),
    };
    if let Some(llms) = llms {
        problems.extend(llms_security_problems(&llms));
        problems.extend(llms_setup_problems(&llms));
    }
    Ok(problems)
}
