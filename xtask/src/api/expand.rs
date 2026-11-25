//! Textual expansion of a crate-local `macro_rules!` at item position (D108 rev 1).
//!
//! `syn` sees `fixed_key! { .. }` as one opaque item, so the items it defines (a public key
//! type and its impls) would be missing from the frozen surface. This module matches the
//! invocation against the macro's arms and substitutes the bound fragments into the
//! transcriber, the way the compiler would, for the subset of `macro_rules!` that this
//! repository's macros use: literal tokens, `$name:fragment` bindings, groups, and
//! `$( .. ) sep? op` repetitions (nested to any depth). Anything else is an error, never a
//! guess: the freeze check fails closed.
//!
//! Fragments `ident`, `literal`, `tt`, `lifetime` and `vis` take exactly what the compiler
//! gives them. Every other fragment (`ty`, `expr`, `path`, `meta`, `pat`, ..) takes the tokens
//! up to the next literal token of the matcher, or to the end of the current group; that is
//! right whenever such a fragment is followed by a delimiter or is last, which holds for every
//! macro here and is the only case supported.

use std::collections::BTreeMap;

use proc_macro2::{Delimiter, Group, Ident, Span, TokenStream, TokenTree};

/// One element of a matcher.
#[derive(Debug, Clone)]
enum Matcher {
    Token(TokenTree),
    Bind {
        name: String,
        fragment: String,
    },
    Repeat {
        body: Vec<Matcher>,
        separator: Option<TokenTree>,
        op: char,
    },
    Group {
        delimiter: Delimiter,
        body: Vec<Matcher>,
    },
}

/// One element of a transcriber.
#[derive(Debug, Clone)]
enum Piece {
    Token(TokenTree),
    Var(String),
    Crate,
    Repeat {
        body: Vec<Piece>,
        separator: Option<TokenTree>,
    },
    Group {
        delimiter: Delimiter,
        body: Vec<Piece>,
    },
}

/// What a name is bound to: the tokens it matched, or one binding per repetition.
#[derive(Debug, Clone)]
enum Bound {
    Leaf(Vec<TokenTree>),
    Seq(Vec<Bound>),
}

type Env = BTreeMap<String, Bound>;

/// One arm of a `macro_rules!`.
struct Arm {
    matcher: Vec<Matcher>,
    transcriber: Vec<Piece>,
}

fn same_token(a: &TokenTree, b: &TokenTree) -> bool {
    match (a, b) {
        (TokenTree::Ident(a), TokenTree::Ident(b)) => a == b,
        (TokenTree::Punct(a), TokenTree::Punct(b)) => a.as_char() == b.as_char(),
        (TokenTree::Literal(a), TokenTree::Literal(b)) => a.to_string() == b.to_string(),
        _ => false,
    }
}

fn is_punct(token: Option<&TokenTree>, c: char) -> bool {
    matches!(token, Some(TokenTree::Punct(p)) if p.as_char() == c)
}

fn is_repeat_op(token: Option<&TokenTree>) -> Option<char> {
    match token {
        Some(TokenTree::Punct(p)) if matches!(p.as_char(), '*' | '+' | '?') => Some(p.as_char()),
        _ => None,
    }
}

/// The separator and operator after a `$( .. )`: `*`, or `, *`, and so on.
fn repeat_tail(
    tokens: &[TokenTree],
    mut at: usize,
) -> Result<(Option<TokenTree>, char, usize), String> {
    if let Some(op) = is_repeat_op(tokens.get(at)) {
        return Ok((None, op, at + 1));
    }
    let separator = tokens
        .get(at)
        .cloned()
        .ok_or("a repetition has no operator")?;
    at += 1;
    let op = is_repeat_op(tokens.get(at)).ok_or("a repetition separator has no operator")?;
    Ok((Some(separator), op, at + 1))
}

fn parse_matcher(tokens: &[TokenTree]) -> Result<Vec<Matcher>, String> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(token) = tokens.get(at) {
        if is_punct(Some(token), '$') {
            match tokens.get(at + 1) {
                Some(TokenTree::Ident(name)) => {
                    if !is_punct(tokens.get(at + 2), ':') {
                        return Err(format!("`${name}` in a matcher has no fragment"));
                    }
                    let Some(TokenTree::Ident(fragment)) = tokens.get(at + 3) else {
                        return Err(format!("`${name}:` in a matcher has no fragment name"));
                    };
                    out.push(Matcher::Bind {
                        name: name.to_string(),
                        fragment: fragment.to_string(),
                    });
                    at += 4;
                    continue;
                }
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis => {
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    let (separator, op, next) = repeat_tail(tokens, at + 2)?;
                    out.push(Matcher::Repeat {
                        body: parse_matcher(&body)?,
                        separator,
                        op,
                    });
                    at = next;
                    continue;
                }
                _ => return Err("an unsupported `$` form in a matcher".to_string()),
            }
        }
        if let TokenTree::Group(group) = token {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            out.push(Matcher::Group {
                delimiter: group.delimiter(),
                body: parse_matcher(&body)?,
            });
        } else {
            out.push(Matcher::Token(token.clone()));
        }
        at += 1;
    }
    Ok(out)
}

fn parse_transcriber(tokens: &[TokenTree]) -> Result<Vec<Piece>, String> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(token) = tokens.get(at) {
        if is_punct(Some(token), '$') {
            match tokens.get(at + 1) {
                Some(TokenTree::Ident(name)) => {
                    out.push(if name == "crate" {
                        Piece::Crate
                    } else {
                        Piece::Var(name.to_string())
                    });
                    at += 2;
                    continue;
                }
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis => {
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    let (separator, _, next) = repeat_tail(tokens, at + 2)?;
                    out.push(Piece::Repeat {
                        body: parse_transcriber(&body)?,
                        separator,
                    });
                    at = next;
                    continue;
                }
                _ => return Err("an unsupported `$` form in a transcriber".to_string()),
            }
        }
        if let TokenTree::Group(group) = token {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            out.push(Piece::Group {
                delimiter: group.delimiter(),
                body: parse_transcriber(&body)?,
            });
        } else {
            out.push(Piece::Token(token.clone()));
        }
        at += 1;
    }
    Ok(out)
}

/// The arms of a `macro_rules!` body (the tokens inside its braces).
fn parse_arms(rules: TokenStream) -> Result<Vec<Arm>, String> {
    let tokens: Vec<TokenTree> = rules.into_iter().collect();
    let mut arms = Vec::new();
    let mut at = 0;
    while at < tokens.len() {
        let Some(TokenTree::Group(matcher)) = tokens.get(at) else {
            return Err("a macro arm does not start with a matcher group".to_string());
        };
        if !(is_punct(tokens.get(at + 1), '=') && is_punct(tokens.get(at + 2), '>')) {
            return Err("a macro arm has no `=>`".to_string());
        }
        let Some(TokenTree::Group(transcriber)) = tokens.get(at + 3) else {
            return Err("a macro arm has no transcriber group".to_string());
        };
        let matcher: Vec<TokenTree> = matcher.stream().into_iter().collect();
        let transcriber: Vec<TokenTree> = transcriber.stream().into_iter().collect();
        arms.push(Arm {
            matcher: parse_matcher(&matcher)?,
            transcriber: parse_transcriber(&transcriber)?,
        });
        at += 4;
        if is_punct(tokens.get(at), ';') {
            at += 1;
        }
    }
    if arms.is_empty() {
        return Err("a macro has no arms".to_string());
    }
    Ok(arms)
}

/// The matcher of each arm of a `macro_rules!` body, one canonical text per arm (for the
/// `macro_rules` line of an exported macro).
pub(super) fn arm_matchers(rules: TokenStream) -> Result<Vec<String>, String> {
    let tokens: Vec<TokenTree> = rules.into_iter().collect();
    let mut out = Vec::new();
    let mut at = 0;
    while at < tokens.len() {
        let Some(TokenTree::Group(matcher)) = tokens.get(at) else {
            return Err("a macro arm does not start with a matcher group".to_string());
        };
        out.push(super::tokens::canonical(matcher.stream()));
        // The arm: matcher `=>` transcriber, then an optional `;`.
        at += 4;
        if is_punct(tokens.get(at), ';') {
            at += 1;
        }
    }
    if out.is_empty() {
        return Err("a macro has no arms".to_string());
    }
    Ok(out)
}

/// Whether a fragment takes exactly one token tree (or a fixed shape) rather than a span.
fn is_greedy(fragment: &str) -> bool {
    matches!(
        fragment,
        "ty" | "expr" | "path" | "meta" | "pat" | "pat_param" | "stmt" | "item" | "block"
    )
}

fn match_bind(
    fragment: &str,
    input: &[TokenTree],
    at: &mut usize,
    next: Option<&TokenTree>,
) -> Result<Vec<TokenTree>, ()> {
    let start = *at;
    match fragment {
        "ident" => match input.get(start) {
            Some(token @ TokenTree::Ident(_)) => {
                *at += 1;
                Ok(vec![token.clone()])
            }
            _ => Err(()),
        },
        "tt" => {
            let token = input.get(start).ok_or(())?;
            *at += 1;
            Ok(vec![token.clone()])
        }
        "literal" => {
            let mut parts = Vec::new();
            if is_punct(input.get(*at), '-') {
                parts.push(input.get(*at).ok_or(())?.clone());
                *at += 1;
            }
            let is_value = |t: &TokenTree| match t {
                TokenTree::Literal(_) => true,
                TokenTree::Ident(ident) => ident == "true" || ident == "false",
                _ => false,
            };
            match input.get(*at) {
                Some(found) if is_value(found) => {
                    parts.push(found.clone());
                    *at += 1;
                    Ok(parts)
                }
                _ => Err(()),
            }
        }
        "lifetime" => {
            if is_punct(input.get(start), '\'')
                && let Some(TokenTree::Ident(_)) = input.get(start + 1)
            {
                *at += 2;
                Ok(input.get(start..start + 2).ok_or(())?.to_vec())
            } else {
                Err(())
            }
        }
        "vis" => {
            let mut taken = Vec::new();
            if let Some(token @ TokenTree::Ident(ident)) = input.get(start)
                && ident == "pub"
            {
                taken.push(token.clone());
                *at += 1;
                if let Some(token @ TokenTree::Group(group)) = input.get(*at)
                    && group.delimiter() == Delimiter::Parenthesis
                {
                    taken.push(token.clone());
                    *at += 1;
                }
            }
            Ok(taken)
        }
        other if is_greedy(other) => {
            let mut end = start;
            while let Some(token) = input.get(end) {
                if next.is_some_and(|n| same_token(n, token)) {
                    break;
                }
                end += 1;
            }
            if end == start {
                return Err(());
            }
            *at = end;
            Ok(input.get(start..end).ok_or(())?.to_vec())
        }
        _ => Err(()),
    }
}

/// The names bound anywhere inside a matcher.
fn names_in(matchers: &[Matcher], out: &mut Vec<String>) {
    for matcher in matchers {
        match matcher {
            Matcher::Bind { name, .. } => out.push(name.clone()),
            Matcher::Repeat { body, .. } | Matcher::Group { body, .. } => names_in(body, out),
            Matcher::Token(_) => {}
        }
    }
}

fn match_seq(
    matchers: &[Matcher],
    input: &[TokenTree],
    at: &mut usize,
    env: &mut Env,
) -> Result<(), ()> {
    for (i, matcher) in matchers.iter().enumerate() {
        let next_literal = match matchers.get(i + 1) {
            Some(Matcher::Token(token)) => Some(token),
            _ => None,
        };
        match matcher {
            Matcher::Token(token) => {
                let got = input.get(*at).ok_or(())?;
                if !same_token(token, got) {
                    return Err(());
                }
                *at += 1;
            }
            Matcher::Bind { name, fragment } => {
                let tokens = match_bind(fragment, input, at, next_literal)?;
                env.insert(name.clone(), Bound::Leaf(tokens));
            }
            Matcher::Group { delimiter, body } => {
                let Some(TokenTree::Group(group)) = input.get(*at) else {
                    return Err(());
                };
                if group.delimiter() != *delimiter {
                    return Err(());
                }
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                let mut inner_at = 0;
                match_seq(body, &inner, &mut inner_at, env)?;
                if inner_at != inner.len() {
                    return Err(());
                }
                *at += 1;
            }
            Matcher::Repeat {
                body,
                separator,
                op,
            } => {
                let mut names = Vec::new();
                names_in(body, &mut names);
                let mut rounds: Vec<Env> = Vec::new();
                loop {
                    if *op == '?' && rounds.len() == 1 {
                        break;
                    }
                    let mut probe = *at;
                    if !rounds.is_empty()
                        && let Some(separator) = separator
                    {
                        match input.get(probe) {
                            Some(token) if same_token(separator, token) => probe += 1,
                            _ => break,
                        }
                    }
                    let mut round = Env::new();
                    if match_seq(body, input, &mut probe, &mut round).is_err() || probe == *at {
                        break;
                    }
                    *at = probe;
                    rounds.push(round);
                }
                if *op == '+' && rounds.is_empty() {
                    return Err(());
                }
                for name in names {
                    let seq = rounds
                        .iter()
                        .filter_map(|round| round.get(&name).cloned())
                        .collect();
                    env.insert(name, Bound::Seq(seq));
                }
            }
        }
    }
    Ok(())
}

fn vars_in(pieces: &[Piece], out: &mut Vec<String>) {
    for piece in pieces {
        match piece {
            Piece::Var(name) => out.push(name.clone()),
            Piece::Repeat { body, .. } | Piece::Group { body, .. } => vars_in(body, out),
            Piece::Token(_) | Piece::Crate => {}
        }
    }
}

fn transcribe(pieces: &[Piece], env: &Env, out: &mut Vec<TokenTree>) -> Result<(), String> {
    for piece in pieces {
        match piece {
            Piece::Token(token) => out.push(token.clone()),
            Piece::Crate => out.push(TokenTree::Ident(Ident::new("crate", Span::call_site()))),
            Piece::Var(name) => match env.get(name) {
                Some(Bound::Leaf(tokens)) => out.extend(tokens.iter().cloned()),
                Some(Bound::Seq(_)) => {
                    return Err(format!(
                        "`${name}` is repeated but used outside a repetition"
                    ));
                }
                None => return Err(format!("`${name}` is not bound by the matcher")),
            },
            Piece::Group { delimiter, body } => {
                let mut inner = Vec::new();
                transcribe(body, env, &mut inner)?;
                out.push(TokenTree::Group(Group::new(
                    *delimiter,
                    inner.into_iter().collect(),
                )));
            }
            Piece::Repeat { body, separator } => {
                let mut names = Vec::new();
                vars_in(body, &mut names);
                let repeated: Vec<&String> = names
                    .iter()
                    .filter(|n| matches!(env.get(*n), Some(Bound::Seq(_))))
                    .collect();
                let mut count = None;
                for name in &repeated {
                    if let Some(Bound::Seq(items)) = env.get(*name) {
                        if count.is_some_and(|c| c != items.len()) {
                            return Err(format!("`${name}` repeats a different number of times"));
                        }
                        count = Some(items.len());
                    }
                }
                let count = count.ok_or("a repetition in a transcriber uses no repeated name")?;
                for i in 0..count {
                    let mut round = env.clone();
                    for name in &repeated {
                        if let Some(Bound::Seq(items)) = env.get(*name)
                            && let Some(item) = items.get(i)
                        {
                            round.insert((*name).clone(), item.clone());
                        }
                    }
                    if i > 0
                        && let Some(separator) = separator
                    {
                        out.push(separator.clone());
                    }
                    transcribe(body, &round, out)?;
                }
            }
        }
    }
    Ok(())
}

/// Expands one invocation of the macro whose body is `rules`, with arguments `input` (the
/// tokens inside the invocation's delimiters), into the items it defines.
///
/// # Errors
///
/// A message if no arm matches, the macro uses a form outside the supported subset, or the
/// expansion is not a list of items.
pub(super) fn expand_items(
    name: &str,
    rules: TokenStream,
    input: TokenStream,
) -> Result<Vec<syn::Item>, String> {
    let input: Vec<TokenTree> = input.into_iter().collect();
    let arms = parse_arms(rules).map_err(|e| format!("macro `{name}`: {e}"))?;
    for arm in &arms {
        let mut env = Env::new();
        let mut at = 0;
        if match_seq(&arm.matcher, &input, &mut at, &mut env).is_err() || at != input.len() {
            continue;
        }
        let mut out = Vec::new();
        transcribe(&arm.transcriber, &env, &mut out).map_err(|e| format!("macro `{name}`: {e}"))?;
        let stream: TokenStream = out.into_iter().collect();
        let file = syn::parse2::<syn::File>(stream)
            .map_err(|e| format!("macro `{name}`: the expansion is not items: {e}"))?;
        return Ok(file.items);
    }
    Err(format!("macro `{name}`: no arm matches the invocation"))
}

#[cfg(test)]
mod tests {
    use super::expand_items;
    use std::str::FromStr as _;

    fn stream(text: &str) -> proc_macro2::TokenStream {
        proc_macro2::TokenStream::from_str(text).unwrap_or_default()
    }

    #[test]
    fn expands_a_key_macro_with_repetition_and_crate() -> Result<(), String> {
        let rules = stream(
            "($(#[$meta:meta])* $name:ident, $len:literal) => { $(#[$meta])* pub struct $name([u8; $len]); impl $name { pub fn len(&self) -> usize { $len } pub fn e() -> $crate::Error { x } } };",
        );
        let items = expand_items("k", rules, stream("/// Doc.\n #[derive(Clone)] Key, 32"))?;
        assert_eq!(items.len(), 2);
        Ok(())
    }

    #[test]
    fn a_nonmatching_invocation_is_an_error() {
        let rules = stream("($name:ident) => { pub struct $name; };");
        assert!(expand_items("k", rules, stream("1, 2")).is_err());
    }
}
