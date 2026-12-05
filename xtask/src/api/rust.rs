//! The Rust surface of a crate, one line per fact (D108 and its revisions).
//!
//! The renderer reads the crate with the loader of `doc_contract` (every `mod` followed from
//! `lib.rs`), decides reachability the way `doc_contract` does (a `pub` item whose module
//! chain is public, or whose name is re-exported by a `pub use`), expands the crate's own
//! `macro_rules!` invocations (see `expand`), and writes:
//!
//! - per item: `<key> <kind and signature>`, with ` @cfg(..)` and ` @repr(..)` suffixes. The
//!   key is `<crate>::<module path>::<name>`; `doc`, `must_use` and bodies are not rendered,
//!   nor are const values;
//! - per `derive`: `<key> derive <Name>`; per `pub` field and per variant their own line;
//! - `<key> exhaustive {members}` for an enum, or a struct whose fields are all `pub`, that is
//!   not `#[non_exhaustive]`: adding a member to such a type is a break;
//! - `<key> required {names}` for every trait: adding a required member is a break;
//! - inherent methods and constants as `<crate>::<Type>::<name> <signature>` and trait impls as
//!   `<crate> impl<..> Trait for Type`, when the type (or trait) is a public item of the crate;
//! - `pub use` as `<module> use <path>`; exported macros one line per arm.
//!
//! Items marked `#[doc(hidden)]` are not API: they are not rendered, and are listed in the
//! `excluded` set instead, so that hiding or un-hiding one is a visible change. Modules (and
//! everything in them) marked `#[cfg(test)]` are skipped before anything in them is expanded.
//! An item-position macro that is not a `macro_rules!` of the crate, in a public module, is an
//! error (fail closed), as is a duplicate line.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{Attribute, Fields, ImplItem, Item, Meta, Token, TraitItem, Type, UseTree, Visibility};

use super::expand;
use super::tokens::{canonical, text};
use crate::doc_contract::{self, ModuleData};

/// What one crate renders to.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// The surface lines.
    pub lines: BTreeSet<String>,
    /// The `#[doc(hidden)]` items, by path and kind.
    pub excluded: BTreeSet<String>,
}

fn is_pub(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

/// The `#[cfg(..)]` predicates of `attrs`, canonical; `None` if one of them is exactly `test`.
fn cfgs_of(attrs: &[Attribute]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for attr in attrs {
        if !attr.path().is_ident("cfg") {
            continue;
        }
        if let Meta::List(list) = &attr.meta {
            let predicate = canonical(list.tokens.clone());
            if predicate == "test" {
                return None;
            }
            out.push(predicate);
        }
    }
    Some(out)
}

/// The feature of the upstream conformance harness (D96, D100): `lunecrypto-mls` offers its
/// harness provider only behind it, `cargo xtask boundaries` proves it is on in no workspace
/// graph, and the docs say it is not public API. Items behind it are listed in `excluded`
/// instead of the surface.
const HARNESS_CFG: &str = "feature = \"upstream-harness\"";

fn gated(cfgs: &[String]) -> bool {
    cfgs.iter().any(|c| c == HARNESS_CFG)
}

fn is_hidden(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("doc")
            && matches!(&attr.meta, Meta::List(list) if canonical(list.tokens.clone()) == "hidden")
    })
}

fn has_attr(attrs: &[Attribute], name: &str) -> bool {
    attrs.iter().any(|a| a.path().is_ident(name))
}

fn repr_of(attrs: &[Attribute]) -> Option<String> {
    let parts: Vec<String> = attrs
        .iter()
        .filter(|a| a.path().is_ident("repr"))
        .filter_map(|a| match &a.meta {
            Meta::List(list) => Some(canonical(list.tokens.clone())),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn derives_of(attrs: &[Attribute]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for attr in attrs.iter().filter(|a| a.path().is_ident("derive")) {
        let paths = attr
            .parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
            .map_err(|e| format!("a derive attribute does not parse: {e}"))?;
        out.extend(paths.iter().map(text));
    }
    Ok(out)
}

fn suffix(cfgs: &[String], repr: Option<&str>) -> String {
    let mut out = String::new();
    for cfg in cfgs {
        out.push_str(" @cfg(");
        out.push_str(cfg);
        out.push(')');
    }
    if let Some(repr) = repr {
        out.push_str(" @repr(");
        out.push_str(repr);
        out.push(')');
    }
    out
}

fn join(path: &[String], name: &str) -> String {
    if path.is_empty() {
        name.to_string()
    } else {
        format!("{}::{name}", path.join("::"))
    }
}

/// The identifiers of a syntax node.
struct Idents(BTreeSet<String>);

impl<'ast> Visit<'ast> for Idents {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.0.insert(ident.to_string());
    }
}

fn type_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(path) => path.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(reference) => type_ident(&reference.elem),
        _ => None,
    }
}

/// A type path by its last segment (`crate::x::Foo<T>` and `Foo<T>` are one key).
fn self_key(ty: &Type) -> String {
    match ty {
        Type::Path(path) if path.qself.is_none() => {
            path.path.segments.last().map_or_else(|| text(ty), text)
        }
        other => text(other),
    }
}

fn use_leaves(tree: &UseTree, prefix: &str, out: &mut Vec<String>) {
    match tree {
        UseTree::Path(path) => use_leaves(&path.tree, &format!("{prefix}{}::", path.ident), out),
        UseTree::Name(name) => out.push(format!("{prefix}{}", name.ident)),
        UseTree::Rename(rename) => {
            out.push(format!("{prefix}{} as {}", rename.ident, rename.rename));
        }
        UseTree::Glob(_) => out.push(format!("{prefix}*")),
        UseTree::Group(group) => {
            for item in &group.items {
                use_leaves(item, prefix, out);
            }
        }
    }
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

/// What the renderer knows about one module.
struct ModuleInfo {
    /// Skipped: the module or an ancestor is `#[cfg(test)]`.
    skip: bool,
    /// The module or an ancestor is `#[doc(hidden)]`.
    hidden: bool,
    /// The `cfg` predicates of the module and its ancestors.
    cfgs: Vec<String>,
}

fn module_infos(modules: &[ModuleData]) -> Vec<ModuleInfo> {
    let index: BTreeMap<&[String], usize> = modules
        .iter()
        .enumerate()
        .map(|(i, m)| (m.path.as_slice(), i))
        .collect();
    modules
        .iter()
        .map(|module| {
            let mut info = ModuleInfo {
                skip: false,
                hidden: false,
                cfgs: Vec::new(),
            };
            for depth in 1..=module.path.len() {
                let Some(&at) = module.path.get(..depth).and_then(|p| index.get(p)) else {
                    continue;
                };
                let Some(ancestor) = modules.get(at) else {
                    continue;
                };
                match cfgs_of(&ancestor.attrs) {
                    Some(cfgs) => info.cfgs.extend(cfgs),
                    None => info.skip = true,
                }
                info.hidden |= is_hidden(&ancestor.attrs);
                if let Some(own) = cfgs_of(&ancestor.attrs) {
                    info.hidden |= gated(&own);
                }
            }
            info
        })
        .collect()
}

/// An item with the module it sits in (a macro's expansion sits where the invocation did).
struct Effective {
    module: usize,
    item: Item,
}

struct Renderer<'a> {
    krate: &'a str,
    modules: &'a [ModuleData],
    infos: Vec<ModuleInfo>,
    items: Vec<Effective>,
    reexported: BTreeSet<String>,
    public_types: BTreeSet<String>,
    private_traits: BTreeSet<String>,
    out: Rendered,
}

const MAX_EXPANSION_DEPTH: usize = 8;

/// Renders the crate named `krate` whose root is `lib_rs`.
///
/// # Errors
///
/// A message if the crate cannot be loaded, an item-position macro cannot be read, an item has
/// a form the renderer does not know, or two facts render to the same line.
pub fn render_crate(krate: &str, lib_rs: &Path) -> Result<Rendered, String> {
    let modules = doc_contract::load_crate(lib_rs)?;
    let infos = module_infos(&modules);
    let mut renderer = Renderer {
        krate,
        modules: &modules,
        infos,
        items: Vec::new(),
        reexported: BTreeSet::new(),
        public_types: BTreeSet::new(),
        private_traits: BTreeSet::new(),
        out: Rendered::default(),
    };
    renderer.collect()?;
    renderer.classify();
    renderer.render()?;
    if renderer.out.lines.is_empty() {
        return Err(format!("{}: the surface is empty", lib_rs.display()));
    }
    Ok(renderer.out)
}

impl Renderer<'_> {
    fn line(&mut self, line: String) -> Result<(), String> {
        if self.out.lines.contains(&line) {
            return Err(format!(
                "{}: two facts render to the same line: {line}",
                self.krate
            ));
        }
        self.out.lines.insert(line);
        Ok(())
    }

    fn exclude(&mut self, entry: String) {
        self.out.excluded.insert(entry);
    }

    /// Step 1: the effective items, with every local macro invocation expanded.
    fn collect(&mut self) -> Result<(), String> {
        let mut defs: BTreeMap<String, proc_macro2::TokenStream> = BTreeMap::new();
        for (module, info) in self.modules.iter().zip(&self.infos) {
            if info.skip {
                continue;
            }
            for item in &module.items {
                if let Item::Macro(item) = item
                    && item.mac.path.is_ident("macro_rules")
                    && let Some(name) = &item.ident
                {
                    defs.insert(name.to_string(), item.mac.tokens.clone());
                }
            }
        }
        let mut items = Vec::new();
        for (at, (module, info)) in self.modules.iter().zip(&self.infos).enumerate() {
            if info.skip {
                continue;
            }
            for item in &module.items {
                expand_into(item, at, module.public, &defs, 0, &mut items)?;
            }
        }
        self.items = items;
        Ok(())
    }

    /// Step 2: which names are re-exported, which types and traits are public.
    fn classify(&mut self) {
        for effective in &self.items {
            if let Item::Use(item) = &effective.item
                && is_pub(&item.vis)
            {
                use_names(&item.tree, &mut self.reexported);
            }
        }
        let mut public = BTreeSet::new();
        let mut private_traits = BTreeSet::new();
        for effective in &self.items {
            let Some(module) = self.modules.get(effective.module) else {
                continue;
            };
            let reach = |vis: &Visibility, name: &syn::Ident| {
                is_pub(vis) && (module.public || self.reexported.contains(&name.to_string()))
            };
            match &effective.item {
                Item::Struct(i) if reach(&i.vis, &i.ident) => {
                    public.insert(i.ident.to_string());
                }
                Item::Enum(i) if reach(&i.vis, &i.ident) => {
                    public.insert(i.ident.to_string());
                }
                Item::Union(i) if reach(&i.vis, &i.ident) => {
                    public.insert(i.ident.to_string());
                }
                Item::Type(i) if reach(&i.vis, &i.ident) => {
                    public.insert(i.ident.to_string());
                }
                Item::Trait(i) if reach(&i.vis, &i.ident) => {
                    public.insert(i.ident.to_string());
                }
                Item::Trait(i) => {
                    private_traits.insert(i.ident.to_string());
                }
                _ => {}
            }
        }
        self.public_types = public;
        self.private_traits = private_traits;
    }

    /// Step 3: the lines.
    fn render(&mut self) -> Result<(), String> {
        // Public modules.
        for at in 0..self.modules.len() {
            let (Some(module), Some(info)) = (self.modules.get(at), self.infos.get(at)) else {
                continue;
            };
            if info.skip || module.path.is_empty() {
                continue;
            }
            let Some(parent) = module.path.get(..module.path.len() - 1) else {
                continue;
            };
            let parent_hidden = self
                .modules
                .iter()
                .zip(&self.infos)
                .find(|(m, _)| m.path == parent)
                .is_some_and(|(_, i)| i.hidden);
            if parent_hidden {
                continue;
            }
            // The declaration `pub mod x;` is an item of the parent; `public` already says
            // the whole chain is `pub`.
            if module.public {
                let key = format!("{}::{}", self.krate, module.path.join("::"));
                let Some(own) = cfgs_of(&module.attrs) else {
                    continue;
                };
                if is_hidden(&module.attrs) || gated(&own) {
                    self.exclude(format!("{key} mod"));
                } else {
                    self.line(format!("{key} mod{}", suffix(&own, None)))?;
                }
            }
        }
        let items = std::mem::take(&mut self.items);
        let infos = std::mem::take(&mut self.infos);
        let modules = self.modules;
        for effective in &items {
            let (Some(module), Some(info)) =
                (modules.get(effective.module), infos.get(effective.module))
            else {
                continue;
            };
            if info.hidden {
                continue;
            }
            let ctx = Ctx {
                path: &module.path,
                public: module.public,
                cfgs: &info.cfgs,
            };
            self.render_item(&ctx, &effective.item)?;
        }
        self.items = items;
        self.infos = infos;
        Ok(())
    }

    fn reach(&self, ctx: &Ctx<'_>, vis: &Visibility, name: &syn::Ident) -> bool {
        is_pub(vis) && (ctx.public || self.reexported.contains(&name.to_string()))
    }

    /// The `cfg` suffix of an item (module cfgs plus its own), or `None` for `cfg(test)`.
    fn item_cfgs(ctx: &Ctx<'_>, attrs: &[Attribute]) -> Option<Vec<String>> {
        let mut cfgs = ctx.cfgs.to_vec();
        cfgs.extend(cfgs_of(attrs)?);
        Some(cfgs)
    }

    fn render_item(&mut self, ctx: &Ctx<'_>, item: &Item) -> Result<(), String> {
        match item {
            Item::Fn(i) if self.reach(ctx, &i.vis, &i.sig.ident) => {
                let key = self.key(ctx, &i.sig.ident);
                if Self::excluded_here(ctx, &i.attrs) {
                    self.exclude(format!("{key} fn"));
                } else if let Some(cfgs) = Self::item_cfgs(ctx, &i.attrs) {
                    self.line(format!("{key} {}{}", text(&i.sig), suffix(&cfgs, None)))?;
                }
            }
            Item::Const(i) if self.reach(ctx, &i.vis, &i.ident) => {
                let key = self.key(ctx, &i.ident);
                if Self::excluded_here(ctx, &i.attrs) {
                    self.exclude(format!("{key} const"));
                } else if let Some(cfgs) = Self::item_cfgs(ctx, &i.attrs) {
                    self.line(format!(
                        "{key} const: {}{}",
                        text(&*i.ty),
                        suffix(&cfgs, None)
                    ))?;
                }
            }
            Item::Static(i) if self.reach(ctx, &i.vis, &i.ident) => {
                let key = self.key(ctx, &i.ident);
                if Self::excluded_here(ctx, &i.attrs) {
                    self.exclude(format!("{key} static"));
                } else if let Some(cfgs) = Self::item_cfgs(ctx, &i.attrs) {
                    let mutable = if matches!(i.mutability, syn::StaticMutability::Mut(_)) {
                        " mut"
                    } else {
                        ""
                    };
                    self.line(format!(
                        "{key} static{mutable}: {}{}",
                        text(&*i.ty),
                        suffix(&cfgs, None)
                    ))?;
                }
            }
            Item::Type(i) if self.reach(ctx, &i.vis, &i.ident) => {
                let key = self.key(ctx, &i.ident);
                if Self::excluded_here(ctx, &i.attrs) {
                    self.exclude(format!("{key} type"));
                } else if let Some(cfgs) = Self::item_cfgs(ctx, &i.attrs) {
                    self.line(format!(
                        "{key} type{} = {}{}",
                        generics_text(&i.generics),
                        text(&*i.ty),
                        suffix(&cfgs, None)
                    ))?;
                }
            }
            Item::Struct(_) | Item::Union(_) | Item::Enum(_) | Item::Trait(_) => {
                self.render_type_item(ctx, item)?;
            }
            Item::Use(i) if is_pub(&i.vis) && ctx.public => {
                if let Some(cfgs) = Self::item_cfgs(ctx, &i.attrs) {
                    let module = if ctx.path.is_empty() {
                        self.krate.to_string()
                    } else {
                        format!("{}::{}", self.krate, ctx.path.join("::"))
                    };
                    let mut leaves = Vec::new();
                    use_leaves(&i.tree, "", &mut leaves);
                    for leaf in leaves {
                        let leaf = super::tokens::strip_path_prefixes(&leaf);
                        if Self::excluded_here(ctx, &i.attrs) {
                            self.exclude(format!("{module} use {leaf}"));
                        } else {
                            self.line(format!("{module} use {leaf}{}", suffix(&cfgs, None)))?;
                        }
                    }
                }
            }
            Item::Impl(i) => self.impl_item(ctx, i)?,
            Item::Macro(i) if i.mac.path.is_ident("macro_rules") => {
                if let Some(name) = &i.ident
                    && has_attr(&i.attrs, "macro_export")
                {
                    let key = format!("{}::{name}", self.krate);
                    if Self::excluded_here(ctx, &i.attrs) {
                        self.exclude(format!("{key} macro_rules"));
                    } else {
                        for matcher in expand::arm_matchers(i.mac.tokens.clone())
                            .map_err(|e| format!("{key}: {e}"))?
                        {
                            self.line(format!("{key} macro_rules arm ({matcher})"))?;
                        }
                    }
                }
            }
            Item::Verbatim(_) | Item::TraitAlias(_) if ctx.public => {
                return Err(format!(
                    "{}: an item the renderer does not know in module `{}`",
                    self.krate,
                    ctx.path.join("::")
                ));
            }
            _ => {}
        }
        Ok(())
    }

    /// Structs, unions, enums and traits.
    fn render_type_item(&mut self, ctx: &Ctx<'_>, item: &Item) -> Result<(), String> {
        match item {
            Item::Struct(i) if self.reach(ctx, &i.vis, &i.ident) => {
                let key = self.key(ctx, &i.ident);
                if Self::excluded_here(ctx, &i.attrs) {
                    self.exclude(format!("{key} struct"));
                } else if let Some(cfgs) = Self::item_cfgs(ctx, &i.attrs) {
                    self.struct_like(&key, "struct", &i.generics, &i.fields, &i.attrs, &cfgs)?;
                }
            }
            Item::Union(i) if self.reach(ctx, &i.vis, &i.ident) => {
                let key = self.key(ctx, &i.ident);
                if Self::excluded_here(ctx, &i.attrs) {
                    self.exclude(format!("{key} union"));
                } else if let Some(cfgs) = Self::item_cfgs(ctx, &i.attrs) {
                    let fields = Fields::Named(i.fields.clone());
                    self.struct_like(&key, "union", &i.generics, &fields, &i.attrs, &cfgs)?;
                }
            }
            Item::Enum(i) if self.reach(ctx, &i.vis, &i.ident) => {
                let key = self.key(ctx, &i.ident);
                if Self::excluded_here(ctx, &i.attrs) {
                    self.exclude(format!("{key} enum"));
                } else if let Some(cfgs) = Self::item_cfgs(ctx, &i.attrs) {
                    self.enum_item(&key, i, &cfgs)?;
                }
            }
            Item::Trait(i) if self.reach(ctx, &i.vis, &i.ident) => {
                let key = self.key(ctx, &i.ident);
                if Self::excluded_here(ctx, &i.attrs) {
                    self.exclude(format!("{key} trait"));
                } else if let Some(cfgs) = Self::item_cfgs(ctx, &i.attrs) {
                    self.trait_item(&key, i, &cfgs)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether an item is not API: `#[doc(hidden)]`, or behind the harness feature.
    fn excluded_here(ctx: &Ctx<'_>, attrs: &[Attribute]) -> bool {
        is_hidden(attrs) || gated(ctx.cfgs) || cfgs_of(attrs).is_some_and(|c| gated(&c))
    }

    fn key(&self, ctx: &Ctx<'_>, name: &syn::Ident) -> String {
        format!("{}::{}", self.krate, join(ctx.path, &name.to_string()))
    }

    fn struct_like(
        &mut self,
        key: &str,
        kind: &str,
        generics: &syn::Generics,
        fields: &Fields,
        attrs: &[Attribute],
        cfgs: &[String],
    ) -> Result<(), String> {
        let repr = repr_of(attrs);
        self.line(format!(
            "{key} {kind}{}{}",
            generics_text(generics),
            suffix(cfgs, repr.as_deref())
        ))?;
        for derive in derives_of(attrs)? {
            self.line(format!("{key} derive {derive}"))?;
        }
        let mut members = Vec::new();
        let mut all_pub = true;
        let pairs: Vec<(String, &syn::Field)> = match fields {
            Fields::Named(named) => named
                .named
                .iter()
                .map(|f| {
                    (
                        f.ident
                            .as_ref()
                            .map(ToString::to_string)
                            .unwrap_or_default(),
                        f,
                    )
                })
                .collect(),
            Fields::Unnamed(unnamed) => unnamed
                .unnamed
                .iter()
                .enumerate()
                .map(|(i, f)| (i.to_string(), f))
                .collect(),
            Fields::Unit => Vec::new(),
        };
        for (name, field) in pairs {
            if is_pub(&field.vis) {
                if is_hidden(&field.attrs) {
                    self.exclude(format!("{key}.{name} field"));
                    continue;
                }
                let ty = text(&field.ty);
                self.line(format!("{key}.{name}: {ty}"))?;
                members.push(format!("{name}: {ty}"));
            } else {
                all_pub = false;
            }
        }
        if all_pub && !has_attr(attrs, "non_exhaustive") {
            if matches!(fields, Fields::Named(_)) {
                members.sort();
            }
            self.line(format!("{key} exhaustive {{{}}}", members.join(", ")))?;
        }
        Ok(())
    }

    fn enum_item(
        &mut self,
        key: &str,
        item: &syn::ItemEnum,
        cfgs: &[String],
    ) -> Result<(), String> {
        let repr = repr_of(&item.attrs);
        self.line(format!(
            "{key} enum{}{}",
            generics_text(&item.generics),
            suffix(cfgs, repr.as_deref())
        ))?;
        for derive in derives_of(&item.attrs)? {
            self.line(format!("{key} derive {derive}"))?;
        }
        let mut names = Vec::new();
        for variant in &item.variants {
            let name = variant.ident.to_string();
            if is_hidden(&variant.attrs) {
                self.exclude(format!("{key}::{name} variant"));
                continue;
            }
            let fields = match &variant.fields {
                Fields::Unit => String::new(),
                Fields::Unnamed(unnamed) => format!(
                    "({})",
                    unnamed
                        .unnamed
                        .iter()
                        .map(|f| text(&f.ty))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Fields::Named(braced) => format!(
                    "{{{}}}",
                    braced
                        .named
                        .iter()
                        .map(|f| format!(
                            "{}: {}",
                            f.ident
                                .as_ref()
                                .map(ToString::to_string)
                                .unwrap_or_default(),
                            text(&f.ty)
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            };
            let discriminant = variant
                .discriminant
                .as_ref()
                .map(|(_, expr)| format!(" = {}", text(expr)))
                .unwrap_or_default();
            self.line(format!("{key}::{name}{fields}{discriminant}"))?;
            names.push(name);
        }
        if !has_attr(&item.attrs, "non_exhaustive") {
            names.sort();
            self.line(format!("{key} exhaustive {{{}}}", names.join(", ")))?;
        }
        Ok(())
    }

    fn trait_item(
        &mut self,
        key: &str,
        item: &syn::ItemTrait,
        cfgs: &[String],
    ) -> Result<(), String> {
        let unsafety = if item.unsafety.is_some() {
            " unsafe"
        } else {
            ""
        };
        let supers = if item.supertraits.is_empty() {
            String::new()
        } else {
            format!(": {}", text(&item.supertraits))
        };
        self.line(format!(
            "{key} trait{unsafety}{}{supers}{}",
            generics_text(&item.generics),
            suffix(cfgs, None)
        ))?;
        let mut required = Vec::new();
        for member in &item.items {
            match member {
                TraitItem::Fn(f) => {
                    let name = f.sig.ident.to_string();
                    if is_hidden(&f.attrs) {
                        self.exclude(format!("{key}::{name} fn"));
                        continue;
                    }
                    self.line(format!("{key}::{name} {}", text(&f.sig)))?;
                    if f.default.is_none() {
                        required.push(name);
                    }
                }
                TraitItem::Type(t) => {
                    let name = t.ident.to_string();
                    if is_hidden(&t.attrs) {
                        self.exclude(format!("{key}::{name} type"));
                        continue;
                    }
                    let bounds = if t.bounds.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", text(&t.bounds))
                    };
                    let default = t
                        .default
                        .as_ref()
                        .map(|(_, ty)| format!(" = {}", text(ty)))
                        .unwrap_or_default();
                    self.line(format!(
                        "{key}::{name} type{}{bounds}{default}",
                        generics_text(&t.generics)
                    ))?;
                    if t.default.is_none() {
                        required.push(format!("type {name}"));
                    }
                }
                TraitItem::Const(c) => {
                    let name = c.ident.to_string();
                    if is_hidden(&c.attrs) {
                        self.exclude(format!("{key}::{name} const"));
                        continue;
                    }
                    self.line(format!("{key}::{name} const: {}", text(&c.ty)))?;
                    if c.default.is_none() {
                        required.push(format!("const {name}"));
                    }
                }
                TraitItem::Macro(_) | TraitItem::Verbatim(_) => {
                    return Err(format!(
                        "{key}: a macro or unknown item inside a trait cannot be read"
                    ));
                }
                _ => {}
            }
        }
        required.sort();
        self.line(format!("{key} required {{{}}}", required.join(", ")))
    }

    fn impl_item(&mut self, ctx: &Ctx<'_>, item: &syn::ItemImpl) -> Result<(), String> {
        let Some(cfgs) = Self::item_cfgs(ctx, &item.attrs) else {
            return Ok(());
        };
        if gated(&cfgs) {
            // Behind the harness feature: listed, not frozen. The impl's header is its entry.
            let header = format!(
                "{} impl {} for {}",
                self.krate,
                item.trait_
                    .as_ref()
                    .map_or_else(String::new, |(p, _)| text(p)),
                text(&*item.self_ty)
            );
            self.exclude(header);
            return Ok(());
        }
        if let Some((trait_path, _)) = item.trait_.as_ref() {
            return self.trait_impl(item, trait_path, &cfgs);
        }
        self.inherent_impl(item, &cfgs)
    }

    /// A trait impl is API when the trait or the type is one of this crate's public items, and
    /// the trait is not a private one.
    fn trait_impl(
        &mut self,
        item: &syn::ItemImpl,
        trait_path: &syn::Path,
        cfgs: &[String],
    ) -> Result<(), String> {
        // A trait impl is API when the trait or the type is one of this crate's public
        // items, and the trait is not a private one.
        let trait_name = trait_path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        let mut idents = Idents(BTreeSet::new());
        idents.visit_generics(&item.generics);
        idents.visit_path(trait_path);
        idents.visit_type(&item.self_ty);
        let involves_public = idents.0.iter().any(|i| self.public_types.contains(i));
        if !involves_public
            || (self.private_traits.contains(&trait_name)
                && !self.public_types.contains(&trait_name))
        {
            return Ok(());
        }
        let unsafety = if item.unsafety.is_some() {
            " unsafe"
        } else {
            ""
        };
        self.line(format!(
            "{} impl{unsafety}{} {} for {}{}{}",
            self.krate,
            generics_params(&item.generics),
            text(trait_path),
            text(&*item.self_ty),
            where_text(&item.generics),
            suffix(cfgs, None)
        ))?;
        Ok(())
    }

    /// The `pub` methods and constants of an inherent impl on one of this crate's public types.
    fn inherent_impl(&mut self, item: &syn::ItemImpl, cfgs: &[String]) -> Result<(), String> {
        let Some(self_ident) = type_ident(&item.self_ty) else {
            return Ok(());
        };
        if !self.public_types.contains(&self_ident) {
            return Ok(());
        }
        let owner = self_key(&item.self_ty);
        let impl_generics =
            if item.generics.params.is_empty() && item.generics.where_clause.is_none() {
                String::new()
            } else {
                format!(
                    " impl{}{}",
                    generics_params(&item.generics),
                    where_text(&item.generics)
                )
            };
        for member in &item.items {
            match member {
                ImplItem::Fn(f) if is_pub(&f.vis) => {
                    let name = f.sig.ident.to_string();
                    let key = format!("{}::{owner}::{name}", self.krate);
                    if is_hidden(&f.attrs) {
                        self.exclude(format!("{key} fn"));
                        continue;
                    }
                    let Some(member_cfgs) = cfgs_of(&f.attrs) else {
                        continue;
                    };
                    let mut all = cfgs.to_vec();
                    all.extend(member_cfgs);
                    self.line(format!(
                        "{key} {}{impl_generics}{}",
                        text(&f.sig),
                        suffix(&all, None)
                    ))?;
                }
                ImplItem::Const(c) if is_pub(&c.vis) => {
                    let name = c.ident.to_string();
                    let key = format!("{}::{owner}::{name}", self.krate);
                    if is_hidden(&c.attrs) {
                        self.exclude(format!("{key} const"));
                        continue;
                    }
                    let Some(member_cfgs) = cfgs_of(&c.attrs) else {
                        continue;
                    };
                    let mut all = cfgs.to_vec();
                    all.extend(member_cfgs);
                    self.line(format!(
                        "{key} const: {}{impl_generics}{}",
                        text(&c.ty),
                        suffix(&all, None)
                    ))?;
                }
                ImplItem::Macro(_) | ImplItem::Verbatim(_) => {
                    return Err(format!(
                        "{}::{owner}: a macro or unknown item inside an impl block cannot be read",
                        self.krate
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Where an item sits.
struct Ctx<'a> {
    path: &'a [String],
    public: bool,
    cfgs: &'a [String],
}

fn generics_params(generics: &syn::Generics) -> String {
    if generics.params.is_empty() {
        String::new()
    } else {
        format!("<{}>", text(&generics.params))
    }
}

fn where_text(generics: &syn::Generics) -> String {
    generics
        .where_clause
        .as_ref()
        .map(|w| format!(" {}", text(w)))
        .unwrap_or_default()
}

/// `<T: Bound>` and ` where ..` of a generics, as one string.
fn generics_text(generics: &syn::Generics) -> String {
    format!("{}{}", generics_params(generics), where_text(generics))
}

/// Pushes `item` (or its expansion, if it is a crate-local macro invocation) onto `out`.
fn expand_into(
    item: &Item,
    module: usize,
    public: bool,
    defs: &BTreeMap<String, proc_macro2::TokenStream>,
    depth: usize,
    out: &mut Vec<Effective>,
) -> Result<(), String> {
    let Item::Macro(invocation) = item else {
        out.push(Effective {
            module,
            item: item.clone(),
        });
        return Ok(());
    };
    if invocation.ident.is_some() || invocation.mac.path.is_ident("macro_rules") {
        // A definition: kept, so that exported macros are rendered.
        out.push(Effective {
            module,
            item: item.clone(),
        });
        return Ok(());
    }
    let name = invocation
        .mac
        .path
        .segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default();
    let Some(rules) = defs.get(&name) else {
        if public {
            return Err(format!(
                "an item-position macro `{name}!` that is not a `macro_rules!` of this crate, in a public module: it cannot be expanded, so its items cannot be frozen"
            ));
        }
        return Ok(());
    };
    if depth >= MAX_EXPANSION_DEPTH {
        return Err(format!("macro `{name}`: expansion nests too deep"));
    }
    let expanded = expand::expand_items(&name, rules.clone(), invocation.mac.tokens.clone())?;
    for inner in &expanded {
        expand_into(inner, module, public, defs, depth + 1, out)?;
    }
    Ok(())
}
