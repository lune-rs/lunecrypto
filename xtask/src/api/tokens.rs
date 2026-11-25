//! A canonical text for a token stream, independent of source formatting and of the printer of
//! `proc-macro2` (whose spacing could change with a patch release and would reformat every
//! frozen line).
//!
//! The rules: two word-like tokens (identifiers, literals, lifetimes) that touch get one space;
//! punctuation is compact; `,` and `:` are followed by a space; `->`, `=` and `=>` have a
//! space on both sides; a leading `::` of a path is dropped (`::core::fmt` and `core::fmt` are
//! one spelling); `crate::` and `self::` prefixes are dropped; the contents of a group have no
//! padding.

use proc_macro2::{Delimiter, TokenStream, TokenTree};

/// The canonical text of `stream`.
pub(super) fn canonical(stream: TokenStream) -> String {
    let mut out = String::new();
    write_stream(stream, &mut out);
    out.trim().to_string()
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
                out.push_str(open);
                let mark = out.len();
                write_stream(group.stream(), out);
                while out.len() > mark && out.ends_with(' ') {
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
                write_operator(&op, out);
                continue;
            }
        }
        at += 1;
    }
}

fn write_operator(op: &str, out: &mut String) {
    match op {
        "," => out.push_str(", "),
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
}
