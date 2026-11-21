//! `cargo xtask doc-contract`: the per-item rustdoc contract (plan D34, roadmap D18).
//!
//! Uses `syn` over a crate's sources, following `mod` declarations from `lib.rs`. Every
//! public item that a user can reach gets:
//!
//! - a summary (a non-empty doc comment);
//! - a runnable `# Examples` section: a fenced block that is not `ignore`, `no_run`,
//!   `compile_fail` or another non-Rust kind (modules included);
//! - `# Errors` if it returns `Result`;
//! - `# Security` if its signature carries a key-material type: `Secret`, `SecretVec`, or
//!   any type identifier ending in `Key` or `Prk` (`Self` stands for the type of its `impl`);
//! - for every public module (and the crate root): `# When to use` and `# When not to use`.
//!
//! Reachable means: the item and all its enclosing modules are `pub`, or the item's name is
//! re-exported with `pub use` somewhere in the crate. Items of a pub trait (methods and
//! associated consts) and `pub` items of inherent `impl` blocks are checked too; trait
//! impls and associated types are not.
//!
//! Items produced by an item-position macro (`fixed_key!` in core generates the key types)
//! are not skipped. For a `macro_rules!` defined in the same crate, the transcriber is read
//! textually (see `macros`): every `pub struct`, `pub fn` and `pub const` in it needs the doc
//! sections above (a struct takes its summary from the invocation, where `$(#[$meta])*`
//! passes it in). The type a macro generates counts as key material when every invocation
//! names a key type. An invocation of a macro that is not a `macro_rules!` of this crate
//! cannot be read, and is a finding: the check fails closed rather than skipping it.
//!
//! Findings are reported as `file:line: item: missing <section>`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use syn::visit::Visit;
use syn::{
    Attribute, Expr, ImplItem, Item, Lit, Meta, ReturnType, TraitItem, Type, UseTree, Visibility,
};

/// One missing piece of the contract.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// The file, relative to the base given to [`check_crate`].
    pub file: String,
    /// The line of the item's name.
    pub line: usize,
    /// The item, for example `aead::seal` or `Secret::generate`.
    pub item: String,
    /// What is missing, for example `# Errors`.
    pub missing: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}: {}: missing {}",
            self.file, self.line, self.item, self.missing
        )
    }
}

/// A module of a crate, with the items it declares.
pub struct ModuleData {
    /// Module path from the crate root, empty for the root.
    pub path: Vec<String>,
    /// The file that holds it (inline modules share their parent's file).
    pub file: PathBuf,
    /// Whether the module and every ancestor is `pub`.
    pub public: bool,
    /// The module's own attributes (outer, or the file's inner attributes for the root and
    /// for out-of-line modules).
    pub attrs: Vec<Attribute>,
    /// The module's items.
    pub items: Vec<Item>,
    /// The line of the module's name (1 for a file root).
    pub line: usize,
}

impl fmt::Debug for ModuleData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleData")
            .field("path", &self.path)
            .field("file", &self.file)
            .field("public", &self.public)
            .field("items", &self.items.len())
            .finish_non_exhaustive()
    }
}

pub(crate) fn is_pub(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

fn parse(path: &Path) -> Result<syn::File, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    syn::parse_file(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The directory in which `mod child;` declared in `file` looks for `child.rs` or
/// `child/mod.rs`: the file's directory for `lib.rs`, `main.rs` and `mod.rs`, and
/// `<file stem>/` for any other file.
fn child_dir(file: &Path) -> PathBuf {
    let dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
    match file.file_name().and_then(|n| n.to_str()) {
        Some("lib.rs" | "main.rs" | "mod.rs") => dir,
        _ => dir.join(file.file_stem().unwrap_or_default()),
    }
}

/// A module waiting to be loaded: where it is and what it holds.
struct Pending {
    path: Vec<String>,
    file: PathBuf,
    dir: PathBuf,
    public: bool,
    attrs: Vec<Attribute>,
    items: Vec<Item>,
    line: usize,
}

fn load_module(out: &mut Vec<ModuleData>, pending: Pending) -> Result<(), String> {
    let Pending {
        path,
        file,
        dir,
        public,
        attrs,
        items,
        line,
    } = pending;
    for item in &items {
        let Item::Mod(module) = item else { continue };
        if module.attrs.iter().any(|a| a.path().is_ident("path")) {
            return Err(format!(
                "{}: `#[path]` modules are not supported",
                file.display()
            ));
        }
        let mut child_path = path.clone();
        child_path.push(module.ident.to_string());
        let child_public = public && is_pub(&module.vis);
        let child = if let Some((_, inner)) = &module.content {
            Pending {
                path: child_path,
                file: file.clone(),
                dir: dir.join(module.ident.to_string()),
                public: child_public,
                attrs: module.attrs.clone(),
                items: inner.clone(),
                line: module.ident.span().start().line,
            }
        } else {
            let name = module.ident.to_string();
            let plain = dir.join(format!("{name}.rs"));
            let nested = dir.join(&name).join("mod.rs");
            let child_file = if plain.is_file() {
                plain
            } else if nested.is_file() {
                nested
            } else {
                return Err(format!(
                    "{}: no file for `mod {name};` (looked for {} and {})",
                    file.display(),
                    plain.display(),
                    nested.display()
                ));
            };
            let parsed = parse(&child_file)?;
            let mut attrs = module.attrs.clone();
            attrs.extend(parsed.attrs);
            Pending {
                path: child_path,
                dir: child_dir(&child_file),
                file: child_file,
                public: child_public,
                attrs,
                items: parsed.items,
                line: 1,
            }
        };
        load_module(out, child)?;
    }
    out.push(ModuleData {
        path,
        file,
        public,
        attrs,
        items,
        line,
    });
    Ok(())
}

/// Loads every module of the crate whose root is `lib_rs`.
///
/// # Errors
///
/// A message if a file cannot be read or parsed, a `mod` has no file, or a `#[path]`
/// attribute is used.
pub fn load_crate(lib_rs: &Path) -> Result<Vec<ModuleData>, String> {
    let root = parse(lib_rs)?;
    let mut out = Vec::new();
    let pending = Pending {
        path: Vec::new(),
        file: lib_rs.to_path_buf(),
        dir: child_dir(lib_rs),
        public: true,
        attrs: root.attrs,
        items: root.items,
        line: 1,
    };
    load_module(&mut out, pending)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// The doc comment text of `attrs`: every `doc = "..."` string, one per line.
pub(crate) fn doc_text(attrs: &[Attribute]) -> String {
    let mut lines = Vec::new();
    for attr in attrs {
        if !attr.path().is_ident("doc") {
            continue;
        }
        if let Meta::NameValue(name_value) = &attr.meta
            && let Expr::Lit(expr) = &name_value.value
            && let Lit::Str(text) = &expr.lit
        {
            lines.push(text.value());
        }
    }
    lines.join("\n")
}

/// What the doc comment contains.
struct DocFacts {
    has_summary: bool,
    headings: BTreeSet<String>,
    has_runnable_example: bool,
}

/// Code-block info strings that rustdoc runs as Rust tests.
fn runnable(info: &str) -> bool {
    info.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
        .all(|t| {
            matches!(
                t,
                "rust"
                    | "should_panic"
                    | "edition2015"
                    | "edition2018"
                    | "edition2021"
                    | "edition2024"
            )
        })
}

fn facts(doc: &str) -> DocFacts {
    let mut headings = BTreeSet::new();
    let mut in_fence = false;
    let mut has_runnable_example = false;
    let mut has_summary = false;
    for line in doc.lines() {
        let trimmed = line.trim();
        if let Some(info) = trimmed.strip_prefix("```") {
            if !in_fence && runnable(info) {
                has_runnable_example = true;
            }
            in_fence = !in_fence;
        } else if !in_fence {
            if let Some(heading) = trimmed.strip_prefix('#') {
                headings.insert(heading.trim_start_matches('#').trim().to_string());
            } else if !trimmed.is_empty() && !has_summary {
                has_summary = true;
            }
        }
    }
    // A summary comes before the first heading; a doc that starts with a heading has none.
    let first = doc.lines().map(str::trim).find(|l| !l.is_empty());
    DocFacts {
        has_summary: has_summary && first.is_some_and(|l| !l.starts_with('#')),
        headings,
        has_runnable_example,
    }
}

/// Collects every identifier of the syntax node it visits.
struct Idents(Vec<String>);

impl<'ast> Visit<'ast> for Idents {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.0.push(ident.to_string());
    }
}

fn is_key_material(ident: &str) -> bool {
    matches!(ident, "Secret" | "SecretVec") || ident.ends_with("Key") || ident.ends_with("Prk")
}

fn returns_result(output: &ReturnType) -> bool {
    match output {
        ReturnType::Type(_, ty) => {
            matches!(&**ty, Type::Path(path) if path.path.segments.last().is_some_and(|s| s.ident == "Result"))
        }
        ReturnType::Default => false,
    }
}

fn type_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(path) => path.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(reference) => type_ident(&reference.elem),
        _ => None,
    }
}

mod macros;

/// A `macro_rules!` defined in the crate.
struct MacroDef {
    tokens: proc_macro2::TokenStream,
    file: PathBuf,
    line: usize,
}

/// A reachable invocation of a crate-local macro: the type it names, and whether its own doc
/// attributes carry a summary.
struct MacroUse {
    type_name: String,
    has_summary: bool,
    file: PathBuf,
    line: usize,
}

struct Checker<'a> {
    base: &'a Path,
    reexported: BTreeSet<String>,
    findings: Vec<Finding>,
    checked: usize,
    macro_defs: BTreeMap<String, MacroDef>,
    macro_uses: BTreeMap<String, Vec<MacroUse>>,
}

fn use_names(tree: &UseTree, out: &mut BTreeSet<String>) {
    match tree {
        UseTree::Path(path) => use_names(&path.tree, out),
        UseTree::Name(name) => {
            out.insert(name.ident.to_string());
        }
        UseTree::Rename(rename) => {
            out.insert(rename.ident.to_string());
            out.insert(rename.rename.to_string());
        }
        UseTree::Group(group) => group.items.iter().for_each(|t| use_names(t, out)),
        UseTree::Glob(_) => {}
    }
}

impl Checker<'_> {
    fn report(&mut self, file: &Path, line: usize, item: &str, missing: &str) {
        let shown = file
            .strip_prefix(self.base)
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/");
        self.findings.push(Finding {
            file: shown,
            line,
            item: item.to_string(),
            missing: missing.to_string(),
        });
    }

    /// Applies the contract. `signature` is the item's signature tokens for the
    /// `# Errors` and `# Security` rules (`None` for items without one).
    fn check_item(
        &mut self,
        file: &Path,
        line: usize,
        name: &str,
        attrs: &[Attribute],
        rule: &Rule,
    ) {
        self.checked += 1;
        let docs = facts(&doc_text(attrs));
        if !docs.has_summary {
            self.report(file, line, name, "summary");
        }
        if rule.module {
            for section in ["When to use", "When not to use"] {
                if !docs.headings.contains(section) {
                    self.report(file, line, name, &format!("# {section}"));
                }
            }
        }
        if !docs.headings.contains("Examples") || !docs.has_runnable_example {
            let what = if docs.headings.contains("Examples") {
                "a runnable # Examples block (ignore, no_run and compile_fail do not count)"
            } else {
                "# Examples"
            };
            self.report(file, line, name, what);
        }
        if rule.returns_result && !docs.headings.contains("Errors") {
            self.report(file, line, name, "# Errors");
        }
        if rule.key_material && !docs.headings.contains("Security") {
            self.report(file, line, name, "# Security");
        }
    }

    fn check_fn(
        &mut self,
        file: &Path,
        name: &str,
        sig: &syn::Signature,
        attrs: &[Attribute],
        self_ident: Option<&str>,
    ) {
        // The signature without the function's own name.
        let mut collector = Idents(Vec::new());
        collector.visit_generics(&sig.generics);
        for input in &sig.inputs {
            collector.visit_fn_arg(input);
        }
        collector.visit_return_type(&sig.output);
        let found = collector.0;
        let key_material = found.iter().any(|i| {
            if i == "Self" {
                self_ident.is_some_and(is_key_material)
            } else {
                is_key_material(i)
            }
        });
        let rule = Rule {
            module: false,
            returns_result: returns_result(&sig.output),
            key_material,
        };
        self.check_item(file, sig.ident.span().start().line, name, attrs, &rule);
    }
}

struct Rule {
    module: bool,
    returns_result: bool,
    key_material: bool,
}

const PLAIN: Rule = Rule {
    module: false,
    returns_result: false,
    key_material: false,
};

fn qualified(path: &[String], name: &str) -> String {
    if path.is_empty() {
        name.to_string()
    } else {
        format!("{}::{name}", path.join("::"))
    }
}

/// The outcome of checking one crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// How many items (modules included) were checked.
    pub checked: usize,
    /// What is missing.
    pub findings: Vec<Finding>,
}

/// Checks the crate whose root is `lib_rs`. File names in findings are relative to `base`.
///
/// # Errors
///
/// A message if the crate cannot be loaded (see [`load_crate`]), or if no item was checked
/// (a checker that reads nothing must not pass).
pub fn check_crate(lib_rs: &Path, base: &Path) -> Result<Report, String> {
    let modules = load_crate(lib_rs)?;
    let mut reexported = BTreeSet::new();
    for module in &modules {
        for item in &module.items {
            if let Item::Use(item_use) = item
                && is_pub(&item_use.vis)
            {
                use_names(&item_use.tree, &mut reexported);
            }
        }
    }
    let mut checker = Checker {
        base,
        reexported,
        findings: Vec::new(),
        checked: 0,
        macro_defs: macro_definitions(&modules),
        macro_uses: BTreeMap::new(),
    };
    for module in &modules {
        check_module(&mut checker, module);
    }
    check_macro_definitions(&mut checker);
    if checker.checked == 0 {
        return Err(format!("{}: no item was checked", lib_rs.display()));
    }
    checker.findings.sort();
    Ok(Report {
        checked: checker.checked,
        findings: checker.findings,
    })
}

fn check_module(checker: &mut Checker<'_>, module: &ModuleData) {
    // The module itself: a public module (the root always) carries the module sections.
    if module.public {
        let name = if module.path.is_empty() {
            "(crate root)".to_string()
        } else {
            module.path.join("::")
        };
        let rule = Rule {
            module: true,
            ..PLAIN
        };
        checker.check_item(&module.file, module.line, &name, &module.attrs, &rule);
    }
    for item in &module.items {
        match item {
            Item::Impl(item) if item.trait_.is_none() => check_inherent_impl(checker, module, item),
            Item::Trait(item) if reachable(checker, module, &item.ident, &item.vis) => {
                check_trait(checker, module, item);
            }
            Item::Macro(item)
                if item.ident.is_none() && macro_use_counts(checker, module, item) =>
            {
                record_macro_use(checker, module, item);
            }
            other => check_declaration(checker, module, other),
        }
    }
}

/// Whether a `pub` item is reachable: its module chain is public, or its name is re-exported.
fn reachable(
    checker: &Checker<'_>,
    module: &ModuleData,
    ident: &syn::Ident,
    vis: &Visibility,
) -> bool {
    is_pub(vis) && (module.public || checker.reexported.contains(&ident.to_string()))
}

/// Whether an item-position macro invocation is checked. In a public module chain, always. In a
/// non-public one, when its generated type is re-exported (as for ordinary items), and also
/// whenever the checker cannot tell what it generates (a macro that is not a crate-local
/// `macro_rules!`, or an invocation with no readable type name): those are findings, not skips.
fn macro_use_counts(checker: &Checker<'_>, module: &ModuleData, item: &syn::ItemMacro) -> bool {
    if module.public {
        return true;
    }
    let local = item
        .mac
        .path
        .segments
        .last()
        .is_some_and(|s| checker.macro_defs.contains_key(&s.ident.to_string()));
    let (type_name, _) = invocation_parts(&item.mac.tokens);
    !local || type_name.is_empty() || checker.reexported.contains(&type_name)
}

/// A macro invocation inside an `impl` or `trait` block: its output cannot be read, which is a
/// finding.
fn report_member_macro(checker: &mut Checker<'_>, file: &Path, owner: &str, mac: &syn::Macro) {
    let name = mac
        .path
        .segments
        .last()
        .map_or_else(String::new, |s| s.ident.to_string());
    let line = mac
        .path
        .segments
        .last()
        .map_or(0, |s| s.ident.span().start().line);
    checker.checked += 1;
    checker.report(
        file,
        line,
        &format!("{owner}::{name}!"),
        "a macro the checker can read (it generates items inside an impl or trait block)",
    );
}

/// A free function, struct, enum, type alias, const or static.
fn check_declaration(checker: &mut Checker<'_>, module: &ModuleData, item: &Item) {
    let at = |ident: &syn::Ident| {
        (
            qualified(&module.path, &ident.to_string()),
            ident.span().start().line,
        )
    };
    match item {
        Item::Fn(item) if reachable(checker, module, &item.sig.ident, &item.vis) => {
            let (name, _) = at(&item.sig.ident);
            checker.check_fn(&module.file, &name, &item.sig, &item.attrs, None);
        }
        Item::Struct(item) if reachable(checker, module, &item.ident, &item.vis) => {
            let (name, line) = at(&item.ident);
            let rule = Rule {
                key_material: is_key_material(&item.ident.to_string()),
                ..PLAIN
            };
            checker.check_item(&module.file, line, &name, &item.attrs, &rule);
        }
        Item::Enum(item) if reachable(checker, module, &item.ident, &item.vis) => {
            let (name, line) = at(&item.ident);
            let rule = Rule {
                key_material: is_key_material(&item.ident.to_string()),
                ..PLAIN
            };
            checker.check_item(&module.file, line, &name, &item.attrs, &rule);
        }
        Item::Type(item) if reachable(checker, module, &item.ident, &item.vis) => {
            let (name, line) = at(&item.ident);
            let mut collector = Idents(vec![item.ident.to_string()]);
            collector.visit_type(&item.ty);
            let rule = Rule {
                key_material: collector.0.iter().any(|i| is_key_material(i)),
                ..PLAIN
            };
            checker.check_item(&module.file, line, &name, &item.attrs, &rule);
        }
        Item::Const(item) if reachable(checker, module, &item.ident, &item.vis) => {
            let (name, line) = at(&item.ident);
            checker.check_item(&module.file, line, &name, &item.attrs, &PLAIN);
        }
        Item::Static(item) if reachable(checker, module, &item.ident, &item.vis) => {
            let (name, line) = at(&item.ident);
            checker.check_item(&module.file, line, &name, &item.attrs, &PLAIN);
        }
        _ => {}
    }
}

/// A public trait and its methods and associated consts (associated types are not checked).
fn check_trait(checker: &mut Checker<'_>, module: &ModuleData, item: &syn::ItemTrait) {
    let trait_name = item.ident.to_string();
    let qualified_trait = qualified(&module.path, &trait_name);
    checker.check_item(
        &module.file,
        item.ident.span().start().line,
        &qualified_trait,
        &item.attrs,
        &PLAIN,
    );
    for member in &item.items {
        match member {
            TraitItem::Fn(function) => {
                let name = format!("{qualified_trait}::{}", function.sig.ident);
                checker.check_fn(
                    &module.file,
                    &name,
                    &function.sig,
                    &function.attrs,
                    Some(&trait_name),
                );
            }
            TraitItem::Const(constant) => {
                let name = format!("{qualified_trait}::{}", constant.ident);
                checker.check_item(
                    &module.file,
                    constant.ident.span().start().line,
                    &name,
                    &constant.attrs,
                    &PLAIN,
                );
            }
            TraitItem::Macro(member) => {
                report_member_macro(checker, &module.file, &qualified_trait, &member.mac);
            }
            _ => {}
        }
    }
}

/// The `pub` functions and consts of an inherent `impl` block.
fn check_inherent_impl(checker: &mut Checker<'_>, module: &ModuleData, item: &syn::ItemImpl) {
    let Some(self_ident) = type_ident(&item.self_ty) else {
        return;
    };
    if !(module.public || checker.reexported.contains(&self_ident)) {
        return;
    }
    let owner = qualified(&module.path, &self_ident);
    for member in &item.items {
        match member {
            ImplItem::Fn(function) if is_pub(&function.vis) => {
                let name = format!("{owner}::{}", function.sig.ident);
                checker.check_fn(
                    &module.file,
                    &name,
                    &function.sig,
                    &function.attrs,
                    Some(&self_ident),
                );
            }
            ImplItem::Const(constant) if is_pub(&constant.vis) => {
                let name = format!("{owner}::{}", constant.ident);
                checker.check_item(
                    &module.file,
                    constant.ident.span().start().line,
                    &name,
                    &constant.attrs,
                    &PLAIN,
                );
            }
            ImplItem::Macro(member) => {
                report_member_macro(checker, &module.file, &owner, &member.mac);
            }
            _ => {}
        }
    }
}

/// Every `macro_rules!` defined in the crate, by name.
fn macro_definitions(modules: &[ModuleData]) -> BTreeMap<String, MacroDef> {
    let mut defs = BTreeMap::new();
    for module in modules {
        for item in &module.items {
            if let Item::Macro(item) = item
                && item.mac.path.is_ident("macro_rules")
                && let Some(name) = &item.ident
            {
                defs.insert(
                    name.to_string(),
                    MacroDef {
                        tokens: item.mac.tokens.clone(),
                        file: module.file.clone(),
                        line: name.span().start().line,
                    },
                );
            }
        }
    }
    defs
}

/// An item-position macro invocation in a reachable module. A crate-local `macro_rules!` is
/// recorded and read later; anything else cannot be expanded, which is a finding.
fn record_macro_use(checker: &mut Checker<'_>, module: &ModuleData, item: &syn::ItemMacro) {
    let Some(segment) = item.mac.path.segments.last() else {
        return;
    };
    let name = segment.ident.to_string();
    let line = segment.ident.span().start().line;
    if !checker.macro_defs.contains_key(&name) {
        checker.checked += 1;
        let missing = "a macro the checker can read (it generates items, and is not a `macro_rules!` of this crate)";
        checker.report(&module.file, line, &format!("{name}!"), missing);
        return;
    }
    let (type_name, has_summary) = invocation_parts(&item.mac.tokens);
    checker.macro_uses.entry(name).or_default().push(MacroUse {
        type_name,
        has_summary,
        file: module.file.clone(),
        line,
    });
}

/// The type an invocation names (the first identifier after its doc attributes; empty if there
/// is none) and whether those attributes carry a doc summary.
fn invocation_parts(tokens: &proc_macro2::TokenStream) -> (String, bool) {
    let mut tokens = tokens.clone().into_iter();
    let mut doc_lines = Vec::new();
    let mut type_name = String::new();
    while let Some(token) = tokens.next() {
        match token {
            proc_macro2::TokenTree::Punct(p) if p.as_char() == '#' => {
                if let Some(proc_macro2::TokenTree::Group(group)) = tokens.next() {
                    doc_lines.push(group.stream().to_string());
                }
            }
            proc_macro2::TokenTree::Ident(ident) => {
                type_name = ident.to_string();
                break;
            }
            _ => {}
        }
    }
    let has_summary = doc_lines.iter().any(|d| {
        d.starts_with("doc")
            && d.contains('"')
            && d.split('"').nth(1).is_some_and(|t| !t.trim().is_empty())
    });
    (type_name, has_summary)
}

/// Applies the contract to the items of every crate-local macro that has a reachable use.
fn check_macro_definitions(checker: &mut Checker<'_>) {
    let used: Vec<String> = checker.macro_uses.keys().cloned().collect();
    for name in used {
        let (Some(definition), Some(invocations)) =
            (checker.macro_defs.get(&name), checker.macro_uses.get(&name))
        else {
            continue;
        };
        let (tokens, file, line) = (
            definition.tokens.clone(),
            definition.file.clone(),
            definition.line,
        );
        let invocation_summary = invocations.iter().all(|u| u.has_summary);
        // The transcriber's docs are shared by every generated type, so one key-material
        // invocation puts all of them under the key rule.
        let key_macro = invocations.iter().any(|u| is_key_material(&u.type_name));
        let use_problems: Vec<(PathBuf, usize, String)> = invocations
            .iter()
            .filter(|u| u.type_name.is_empty())
            .map(|u| (u.file.clone(), u.line, u.type_name.clone()))
            .collect();
        let items = macros::scan_items(tokens);
        let struct_name = items
            .iter()
            .find(|i| i.kind == macros::Kind::Struct)
            .map(|i| i.name.clone());
        if items.is_empty() {
            // A macro that declares no public item in its transcriber, but is invoked as an
            // item: its output cannot be seen, which is not a pass.
            checker.checked += 1;
            checker.report(
                &file,
                line,
                &format!("{name}!"),
                "a transcriber with readable public items",
            );
        }
        for (use_file, use_line, _) in use_problems {
            checker.checked += 1;
            checker.report(
                &use_file,
                use_line,
                &format!("{name}! invocation"),
                "a type name",
            );
        }
        for item in items {
            let context = MacroContext {
                name: &name,
                invocation_summary,
                key_macro,
                struct_name: struct_name.as_deref(),
            };
            check_macro_item(checker, &file, line, &context, &item);
        }
        for generated in checker
            .macro_uses
            .get(&name)
            .map(|u| {
                u.iter()
                    .map(|u| (u.file.clone(), u.line, u.type_name.clone(), u.has_summary))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
        {
            checker.checked += 1;
            if !generated.3 {
                checker.report(
                    &generated.0,
                    generated.1,
                    &format!("{} ({name}!)", generated.2),
                    "summary",
                );
            }
        }
    }
}

/// What the checker knows about the macro an item came from.
struct MacroContext<'a> {
    name: &'a str,
    /// Whether every invocation carries a doc summary.
    invocation_summary: bool,
    /// Whether any invocation names a key-material type.
    key_macro: bool,
    /// The metavariable that names the generated struct (`$name`).
    struct_name: Option<&'a str>,
}

fn check_macro_item(
    checker: &mut Checker<'_>,
    file: &Path,
    line: usize,
    context: &MacroContext<'_>,
    item: &macros::MacroItem,
) {
    let MacroContext {
        name: macro_name,
        invocation_summary,
        key_macro,
        struct_name,
    } = *context;
    checker.checked += 1;
    let docs = facts(&item.doc);
    let label = format!("{macro_name}!::{}", item.name);
    // A struct takes its summary from the invocation (`$(#[$meta])*`) unless it has its own.
    let summary_ok = docs.has_summary || (item.kind == macros::Kind::Struct && invocation_summary);
    if !summary_ok {
        checker.report(file, line, &label, "summary");
    }
    if !docs.headings.contains("Examples") || !docs.has_runnable_example {
        let what = if docs.headings.contains("Examples") {
            "a runnable # Examples block (ignore, no_run and compile_fail do not count)"
        } else {
            "# Examples"
        };
        checker.report(file, line, &label, what);
    }
    if item.kind == macros::Kind::Fn && item.returns_result && !docs.headings.contains("Errors") {
        checker.report(file, line, &label, "# Errors");
    }
    let key_material = match item.kind {
        macros::Kind::Struct => key_macro,
        macros::Kind::Fn => item.signature.iter().any(|i| {
            if i == "Self" || Some(i.as_str()) == struct_name {
                key_macro
            } else {
                is_key_material(i)
            }
        }),
        macros::Kind::Other => false,
    };
    if key_material && !docs.headings.contains("Security") {
        checker.report(file, line, &label, "# Security");
    }
}
