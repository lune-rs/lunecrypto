//! A canonical text for a token stream, independent of source formatting and of the printer of
//! `proc-macro2` (whose spacing could change with a patch release and would reformat every
//! frozen line).
//!
//! The rules: two word-like tokens (identifiers, literals, lifetimes) that touch get one space;
//! punctuation is compact; `,` and `:` are followed by a space; `->`, `=` and `=>` have a
//! space on both sides; a leading `::` of a path is dropped (`::core::fmt` and `core::fmt` are
//! one spelling); `crate::` and `self::` prefixes are dropped; the contents of a group have no
//! padding. A trailing comma is dropped wherever it can be (before `)`, `]`, `}` and a closing
//! `>`, and at the end of the text), so a signature that rustfmt breaks over lines and the same
//! signature on one line are one text; the one comma that means something stays: the only
//! element of a tuple, `(T,)`.

use proc_macro2::{Delimiter, TokenStream, TokenTree};

/// The canonical text of `stream`.
pub(super) fn canonical(stream: TokenStream) -> String {
    let mut out = String::new();
    write_stream(stream, &mut out);
    let text = out.trim();
    text.strip_suffix(',')
        .unwrap_or(text)
        .trim_end()
        .to_string()
}

/// Words after which a `(` opens a tuple or a parenthesised type, not a parameter list.
const NOT_A_NAME: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "dyn", "else", "enum", "extern", "for",
    "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return",
    "static", "struct", "trait", "type", "unsafe", "use", "where", "while", "yield",
];

/// Whether a `(` written after `out` opens a list that takes a name before it (a function, a
/// `Fn(..)` bound, a tuple struct or variant, a generic parameter list's end) rather than a
/// tuple. The text before it ends in a name, or in the `>` that closes generics; an operator, a
/// separator, an opening delimiter, a lifetime or a keyword before it means a tuple.
fn follows_a_name(out: &str) -> bool {
    if out.ends_with('>') {
        return true;
    }
    let word: String = out
        .chars()
        .rev()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '\'')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    !word.is_empty()
        && !word.starts_with('\'')
        && !word.starts_with(|c: char| c.is_ascii_digit())
        && !NOT_A_NAME.contains(&word.as_str())
}

/// `op` cut at its commas: `proc-macro2` joins a punctuation character to the next one (`>,` and
/// `,>` are one run), but a comma is always an operator of its own.
fn split_commas(op: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    for c in op.chars() {
        if c == ',' {
            if !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
            parts.push(",".to_string());
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

/// The number of commas of `stream` outside nested groups and outside `<..>` (so the commas of
/// `HashMap<K, V>` are not counted).
fn separators(stream: &TokenStream) -> usize {
    let tokens: Vec<TokenTree> = stream.clone().into_iter().collect();
    let (mut at, mut depth, mut commas) = (0, 0_usize, 0);
    while let Some(token) = tokens.get(at) {
        if let TokenTree::Punct(_) = token {
            let mut op = String::new();
            while let Some(TokenTree::Punct(p)) = tokens.get(at) {
                op.push(p.as_char());
                at += 1;
                if p.spacing() != proc_macro2::Spacing::Joint {
                    break;
                }
            }
            for part in split_commas(&op) {
                if part == "," && depth == 0 {
                    commas += 1;
                } else if part == "<" {
                    depth += 1;
                } else if part.chars().all(|c| c == '>') {
                    depth = depth.saturating_sub(part.len());
                }
            }
            continue;
        }
        at += 1;
    }
    commas
}

fn is_word_end(out: &str) -> bool {
    out.chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '\'')
}

fn push_word(out: &mut String, word: &str) {
    if is_word_end(out) || out.ends_with(['>', ')', ']', '}']) {
        out.push(' ');
    }
    out.push_str(word);
}

fn write_stream(stream: TokenStream, out: &mut String) {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut at = 0;
    while let Some(token) = tokens.get(at) {
        match token {
            TokenTree::Ident(ident) => push_word(out, &ident.to_string()),
            TokenTree::Literal(literal) => push_word(out, &literal.to_string()),
            TokenTree::Group(group) => {
                let (open, close) = match group.delimiter() {
                    Delimiter::Parenthesis => ("(", ")"),
                    Delimiter::Brace => ("{", "}"),
                    Delimiter::Bracket => ("[", "]"),
                    Delimiter::None => ("", ""),
                };
                let after_a_name = follows_a_name(out);
                out.push_str(open);
                let mark = out.len();
                write_stream(group.stream(), out);
                while out.len() > mark && out.ends_with(' ') {
                    out.pop();
                }
                // A trailing comma is formatting, except the one of a one-element tuple.
                let one_element_tuple = group.delimiter() == Delimiter::Parenthesis
                    && !after_a_name
                    && separators(&group.stream()) == 1;
                if out.len() > mark && out.ends_with(',') && !one_element_tuple {
                    out.pop();
                }
                out.push_str(close);
            }
            TokenTree::Punct(_) => {
                // The operator: this punct and every following one joined to it.
                let mut op = String::new();
                while let Some(TokenTree::Punct(p)) = tokens.get(at) {
                    op.push(p.as_char());
                    at += 1;
                    if p.spacing() != proc_macro2::Spacing::Joint {
                        break;
                    }
                }
                // A lifetime: `'` then an identifier.
                if op == "'"
                    && let Some(TokenTree::Ident(ident)) = tokens.get(at)
                {
                    push_word(out, &format!("'{ident}"));
                    at += 1;
                    continue;
                }
                for part in split_commas(&op) {
                    write_operator(&part, out);
                }
                continue;
            }
        }
        at += 1;
    }
}

fn write_operator(op: &str, out: &mut String) {
    match op {
        "," => out.push_str(", "),
        // A comma before the `>` that closes generics is formatting.
        _ if op.chars().all(|c| c == '>') && out.ends_with(", ") => {
            out.truncate(out.len() - 2);
            out.push_str(op);
        }
        ":" => out.push_str(": "),
        "->" | "=>" | "=" => {
            while out.ends_with(' ') {
                out.pop();
            }
            out.push(' ');
            out.push_str(op);
            out.push(' ');
        }
        "::" => {
            // A path that starts with `::` is spelled without it.
            if out.is_empty() || !(is_word_end(out) || out.ends_with('>')) {
                return;
            }
            out.push_str("::");
        }
        _ => out.push_str(op),
    }
}

/// The canonical text of a syntax node.
pub(super) fn text<T: quote::ToTokens>(node: &T) -> String {
    strip_path_prefixes(&canonical(node.to_token_stream()))
}

/// Drops `crate::` and `self::` path prefixes: where a path is written does not change what it
/// names.
pub(super) fn strip_path_prefixes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let before_ok = out
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if before_ok && let Some(tail) = rest.strip_prefix("crate::") {
            rest = tail;
            continue;
        }
        if before_ok && let Some(tail) = rest.strip_prefix("self::") {
            rest = tail;
            continue;
        }
        let mut chars = rest.chars();
        if let Some(c) = chars.next() {
            out.push(c);
        }
        rest = chars.as_str();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::canonical;
    use std::str::FromStr as _;

    fn c(source: &str) -> String {
        canonical(proc_macro2::TokenStream::from_str(source).unwrap_or_default())
    }

    #[test]
    fn spacing_is_canonical() {
        assert_eq!(
            c(
                "pub  fn  f < 'a , T : Foo >( x : & 'a mut T , y : u8 ) -> Result < () , Error > where T : Bar"
            ),
            "pub fn f<'a, T: Foo>(x: &'a mut T, y: u8) -> Result<(), Error> where T: Bar"
        );
        assert_eq!(
            c("fn f(a:u8,b:u8)->u8"),
            c("fn  f ( a : u8 , b : u8 )  ->  u8")
        );
        assert_eq!(c("::core::fmt::Debug"), "core::fmt::Debug");
        assert_eq!(c("a::b"), "a::b");
    }

    /// One signature, a line or several: the same text.
    #[test]
    fn rustfmt_line_breaks_and_trailing_commas_do_not_change_the_text() {
        let one = "pub fn f<T>(a: u8, b: &[u8]) -> u8 where T: Foo, U: Bar";
        let many =
            "pub fn f<T,>(\n    a: u8,\n    b: &[u8],\n) -> u8\nwhere\n    T: Foo,\n    U: Bar,\n";
        assert_eq!(
            c(one),
            "pub fn f<T>(a: u8, b: &[u8]) -> u8 where T: Foo, U: Bar"
        );
        assert_eq!(c(many), c(one));
        assert_eq!(c("fn f(\n    a: u8,\n)"), c("fn f(a: u8)"));
        assert_eq!(
            c("fn f(a: Option<(u8, u8,),>,) -> (A, B,)"),
            "fn f(a: Option<(u8, u8)>) -> (A, B)"
        );
        assert_eq!(
            c("struct S { a: u8, b: u8, }"),
            c("struct S { a: u8, b: u8 }")
        );
        assert_eq!(c("x: [u8; 4,]"), "x: [u8;4]");
        assert_eq!(c("Foo<Bar<A, B,>,>"), "Foo<Bar<A, B>>");
        assert_eq!(c("Fn(u8,) -> u8"), "Fn(u8) -> u8");
        assert_eq!(c("V(u8,)"), "V(u8)");
        assert_eq!(
            c("impl X { fn g(&self,) {} }"),
            c("impl X { fn g(&self) {} }")
        );
    }

    /// `(T,)` is a tuple and `(T)` is not: that comma means something.
    #[test]
    fn the_comma_of_a_one_element_tuple_stays() {
        assert_eq!(c("fn f() -> (u8,)"), "fn f() -> (u8,)");
        assert_eq!(
            c("fn f(a: (u8,)) -> Option<(Vec<u8>,)>"),
            "fn f(a: (u8,)) -> Option<(Vec<u8>,)>"
        );
        assert_eq!(
            c("fn f() -> (HashMap<K, V>,)"),
            "fn f() -> (HashMap<K, V,>,)".replace("V,>", "V>")
        );
        assert_eq!(c("impl T for (u8,)"), "impl T for(u8,)");
        assert_eq!(c("a: & 'a (u8,)"), "a: &'a(u8,)");
        assert_eq!(c("x: *const (u8,)"), "x: *const(u8,)");
        assert_eq!(c("[(u8,); 2]"), "[(u8,);2]");
        // two elements: the trailing comma is formatting
        assert_eq!(c("fn f() -> (u8, u8,)"), "fn f() -> (u8, u8)");
        // `(u8)` is not a tuple and stays as written
        assert_eq!(c("fn f() -> (u8)"), "fn f() -> (u8)");
    }
}
