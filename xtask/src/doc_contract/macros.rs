//! Reading the items that a `macro_rules!` transcriber generates.
//!
//! `syn` sees an item-position macro invocation (`fixed_key! { .. }`) as one opaque item, so
//! the contract cannot be applied to the items it expands to. For a `macro_rules!` defined in
//! the same crate this module reads the transcriber's tokens instead: every `pub struct`,
//! `pub fn` and `pub const` in it, with the doc attributes in front of it and its signature.
//! `concat!(..)` inside `#[doc = ..]` contributes its string literals, so a heading written as
//! a literal line is seen and code lines assembled from metavariables are not needed.
//!
//! This is textual and deliberately conservative: it reads what a macro author writes, not
//! what the compiler expands. An invocation of a macro that the crate does not define as
//! `macro_rules!` cannot be read at all, and the caller reports it.

use proc_macro2::{Delimiter, TokenStream, TokenTree};

/// What kind of item a transcriber declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// `pub struct`.
    Struct,
    /// `pub fn` or `pub const fn`.
    Fn,
    /// `pub const`, `pub enum`, `pub type`, `pub trait`.
    Other,
}

/// One public item found in a transcriber.
#[derive(Debug, Clone)]
pub(super) struct MacroItem {
    pub kind: Kind,
    /// The item's name; a metavariable is written `$name`.
    pub name: String,
    /// The doc text in front of it.
    pub doc: String,
    /// Every identifier of a function's signature; a metavariable is written `$name`.
    pub signature: Vec<String>,
    /// Whether a function's return type mentions `Result`.
    pub returns_result: bool,
}

fn string_literal(token: &TokenTree) -> Option<String> {
    let TokenTree::Literal(literal) = token else {
        return None;
    };
    syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
        .ok()
        .map(|s| s.value())
}

/// The text of a `doc = ...` attribute body, or `None` if it is not a doc attribute.
fn doc_attribute(body: &TokenStream) -> Option<String> {
    let tokens: Vec<TokenTree> = body.clone().into_iter().collect();
    match tokens.first() {
        Some(TokenTree::Ident(ident)) if ident == "doc" => {}
        _ => return None,
    }
    match tokens.get(1) {
        Some(TokenTree::Punct(p)) if p.as_char() == '=' => {}
        _ => return None,
    }
    let value = tokens.get(2)?;
    if let Some(text) = string_literal(value) {
        return Some(text);
    }
    // `concat!("a", $x, "b")`: the string literals, joined; metavariables are dropped.
    if let (Some(TokenTree::Ident(name)), Some(TokenTree::Group(args))) =
        (tokens.get(2), tokens.get(4))
        && name == "concat"
    {
        return Some(
            args.stream()
                .into_iter()
                .filter_map(|t| string_literal(&t))
                .collect(),
        );
    }
    Some(String::new())
}

/// The name that starts at `tokens[at]`: `Name` or `$name`. Returns it and the index after it.
fn name_at(tokens: &[TokenTree], at: usize) -> Option<(String, usize)> {
    match (tokens.get(at)?, tokens.get(at + 1)) {
        (TokenTree::Punct(p), Some(TokenTree::Ident(ident))) if p.as_char() == '$' => {
            Some((format!("${ident}"), at + 2))
        }
        (TokenTree::Ident(ident), _) => Some((ident.to_string(), at + 1)),
        _ => None,
    }
}

/// Appends the identifiers of `stream` to `out`; a metavariable `$x` is written `$x`.
fn collect_idents(stream: TokenStream, out: &mut Vec<String>) {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut at = 0;
    while let Some(token) = tokens.get(at) {
        match token {
            TokenTree::Group(group) => collect_idents(group.stream(), out),
            TokenTree::Ident(ident) => out.push(ident.to_string()),
            TokenTree::Punct(p) if p.as_char() == '$' => {
                if let Some(TokenTree::Ident(ident)) = tokens.get(at + 1) {
                    out.push(format!("${ident}"));
                    at += 1;
                }
            }
            _ => {}
        }
        at += 1;
    }
}

fn is_arrow(tokens: &[TokenTree], at: usize) -> bool {
    matches!(
        (tokens.get(at), tokens.get(at + 1)),
        (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b))) if a.as_char() == '-' && b.as_char() == '>'
    )
}

/// Reads one `fn` signature that starts after the name: up to its body or `;`.
fn read_signature(tokens: &[TokenTree], from: usize) -> (Vec<String>, bool) {
    let mut signature = Vec::new();
    let mut returns_result = false;
    let mut after_arrow = false;
    let mut at = from;
    while let Some(token) = tokens.get(at) {
        if is_arrow(tokens, at) {
            after_arrow = true;
            at += 2;
            continue;
        }
        match token {
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => break,
            TokenTree::Punct(p) if p.as_char() == ';' => break,
            TokenTree::Group(group) => {
                let mut idents = Vec::new();
                collect_idents(group.stream(), &mut idents);
                returns_result |= after_arrow && idents.iter().any(|i| i == "Result");
                signature.extend(idents);
            }
            TokenTree::Ident(ident) => {
                returns_result |= after_arrow && ident == "Result";
                signature.push(ident.to_string());
            }
            _ => {}
        }
        at += 1;
    }
    (signature, returns_result)
}

/// Every public item declared in `stream` (descending into groups, such as `impl` blocks).
pub(super) fn scan_items(stream: TokenStream) -> Vec<MacroItem> {
    let mut out = Vec::new();
    scan(stream, &mut out);
    out
}

fn scan(stream: TokenStream, out: &mut Vec<MacroItem>) {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut docs: Vec<String> = Vec::new();
    let mut at = 0;
    while let Some(token) = tokens.get(at) {
        match token {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                if let Some(TokenTree::Group(group)) = tokens.get(at + 1)
                    && group.delimiter() == Delimiter::Bracket
                {
                    if let Some(text) = doc_attribute(&group.stream()) {
                        docs.push(text);
                    }
                    at += 2;
                    continue;
                }
            }
            TokenTree::Punct(p) if p.as_char() == ';' => docs.clear(),
            TokenTree::Group(group) => {
                scan(group.stream(), out);
                docs.clear();
            }
            TokenTree::Ident(ident) if ident == "pub" => {
                if matches!(tokens.get(at + 1), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
                {
                    // `pub(crate)` and friends are not public.
                    docs.clear();
                    at += 2;
                    continue;
                }
                at = read_item(&tokens, at + 1, &mut docs, out);
                continue;
            }
            TokenTree::Ident(_) => docs.clear(),
            _ => {}
        }
        at += 1;
    }
}

/// Reads the item after `pub` (starting at `at`); returns where scanning resumes.
fn read_item(
    tokens: &[TokenTree],
    mut at: usize,
    docs: &mut Vec<String>,
    out: &mut Vec<MacroItem>,
) -> usize {
    let word = |i: usize| match tokens.get(i) {
        Some(TokenTree::Ident(ident)) => Some(ident.to_string()),
        _ => None,
    };
    // `pub const fn`, `pub unsafe fn`, `pub async fn`: skip the qualifier.
    while matches!(word(at).as_deref(), Some("const" | "unsafe" | "async"))
        && word(at + 1).is_some()
    {
        at += 1;
    }
    let doc = docs.join("\n");
    docs.clear();
    let (kind, name_from) = match word(at).as_deref() {
        Some("fn") => (Kind::Fn, at + 1),
        Some("struct") => (Kind::Struct, at + 1),
        Some("const" | "enum" | "type" | "trait" | "static") => (Kind::Other, at + 1),
        _ => return at,
    };
    let Some((name, after_name)) = name_at(tokens, name_from) else {
        return at;
    };
    let (signature, returns_result) = if kind == Kind::Fn {
        read_signature(tokens, after_name)
    } else {
        (Vec::new(), false)
    };
    out.push(MacroItem {
        kind,
        name,
        doc,
        signature,
        returns_result,
    });
    after_name
}

#[cfg(test)]
mod tests {
    use super::{Kind, scan_items};
    use std::str::FromStr as _;

    fn items(source: &str) -> Vec<(Kind, String, String, bool)> {
        let stream = proc_macro2::TokenStream::from_str(source).unwrap_or_default();
        scan_items(stream)
            .into_iter()
            .map(|i| (i.kind, i.name, i.doc, i.returns_result))
            .collect()
    }

    #[test]
    fn reads_structs_fns_and_docs() {
        let found = items(
            "/// Summary.\n///\n/// # Examples\n#[must_use]\npub const fn new() -> Self { x }\n\
             pub(crate) fn hidden() {}\nfn private() {}\n\
             impl $name { /// Gen.\n pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> { y } }\n\
             #[doc = concat!(\"# Errors\\n\", $x, \"more\")]\n pub struct $name(Inner);",
        );
        let summary: Vec<(Kind, &str, bool)> =
            found.iter().map(|f| (f.0, f.1.as_str(), f.3)).collect();
        assert_eq!(
            summary,
            [
                (Kind::Fn, "new", false),
                (Kind::Fn, "generate", true),
                (Kind::Struct, "$name", false)
            ]
        );
        assert!(
            found
                .iter()
                .any(|f| f.1 == "new" && f.2.contains("# Examples"))
        );
        assert!(
            found
                .iter()
                .any(|f| f.1 == "$name" && f.2.contains("# Errors"))
        );
    }
}
