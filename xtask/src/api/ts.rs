//! The TypeScript surface: one line per export and per member of the committed `.d.ts`
//! (D108).
//!
//! The file is wasm-bindgen's output, which the gate keeps byte-identical to a fresh build.
//! Comments are dropped; a top-level statement is one line; a class, interface or enum is a
//! header line plus one line per member (`free()` and `[Symbol.dispose]()` included: they are
//! API). The members of `InitOutput` are wasm-bindgen's internal exports and are not rendered,
//! only its header. A text that does not end cleanly is an error.

use std::collections::BTreeSet;

const OPAQUE_MEMBERS: [&str; 1] = ["InitOutput"];

fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let block = rest.find("/*");
        let line = rest.find("//");
        match (block, line) {
            (Some(b), l) if l.is_none_or(|l| b < l) => {
                out.push_str(rest.get(..b).unwrap_or_default());
                let after = rest.get(b + 2..).unwrap_or_default();
                rest = after
                    .find("*/")
                    .map_or("", |e| after.get(e + 2..).unwrap_or_default());
            }
            (_, Some(l)) => {
                // A `//` inside a string (a URL) is not a comment: only a line comment that
                // starts a line or follows whitespace is.
                let before = rest.get(..l).unwrap_or_default();
                let is_comment = before.is_empty() || before.ends_with(char::is_whitespace);
                out.push_str(
                    rest.get(..l + if is_comment { 0 } else { 2 })
                        .unwrap_or_default(),
                );
                let after = rest
                    .get(l + if is_comment { 0 } else { 2 }..)
                    .unwrap_or_default();
                rest = if is_comment {
                    after
                        .find('\n')
                        .map_or("", |n| after.get(n..).unwrap_or_default())
                } else {
                    after
                };
            }
            _ => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

fn collapse(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_container(header: &str) -> bool {
    let header = header.trim();
    [
        "export class ",
        "export abstract class ",
        "export interface ",
        "export enum ",
    ]
    .iter()
    .any(|p| header.starts_with(p))
}

/// Renders the declaration text.
///
/// # Errors
///
/// A message if the text has unbalanced brackets, a trailing statement without `;`, or no
/// export at all.
pub fn render_dts(text: &str) -> Result<BTreeSet<String>, String> {
    let stripped = strip_comments(text);
    let mut lines = BTreeSet::new();
    let mut insert = |line: String| -> Result<(), String> {
        if lines.insert(line.clone()) {
            Ok(())
        } else {
            Err(format!("ts: two facts render to the same line: {line}"))
        }
    };
    let mut current = String::new();
    let mut depth: Vec<char> = Vec::new();
    let mut chars = stripped.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if depth.is_empty() && is_container(&current) => {
                let header = collapse(&current);
                current.clear();
                let mut body = String::new();
                let mut inner: Vec<char> = Vec::new();
                let mut closed = false;
                for b in chars.by_ref() {
                    match b {
                        '{' | '(' | '[' => inner.push(b),
                        '}' if inner.is_empty() => {
                            closed = true;
                            break;
                        }
                        '}' | ')' | ']' => {
                            inner.pop();
                        }
                        _ => {}
                    }
                    body.push(b);
                }
                if !closed {
                    return Err(format!("ts: `{header}` is not closed"));
                }
                insert(header.clone())?;
                let opaque = OPAQUE_MEMBERS.iter().any(|o| header.ends_with(o));
                if !opaque {
                    for member in members(&body, header.starts_with("export enum"))? {
                        insert(format!("{header} :: {member}"))?;
                    }
                }
                continue;
            }
            '(' | '[' | '{' => depth.push(c),
            ')' | ']' | '}' => {
                depth.pop();
            }
            ';' if depth.is_empty() => {
                let statement = collapse(&current);
                current.clear();
                if !statement.is_empty() {
                    insert(statement)?;
                }
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    if !collapse(&current).is_empty() || !depth.is_empty() {
        return Err(format!(
            "ts: trailing text that is not a statement: {}",
            collapse(&current)
        ));
    }
    if lines.is_empty() {
        return Err("ts: the declarations have no export".to_string());
    }
    Ok(lines)
}

/// The members of a container body, split at top-level `;` (or `,` in an enum).
fn members(body: &str, is_enum: bool) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    for c in body.chars() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth == 0 && (c == ';' || (is_enum && c == ',')) {
            let member = collapse(&current);
            if !member.is_empty() {
                out.push(member);
            }
            current.clear();
        } else {
            current.push(c);
        }
    }
    let rest = collapse(&current);
    if !rest.is_empty() {
        // An enum's last member has no comma.
        if is_enum {
            out.push(rest);
        } else {
            return Err(format!("ts: a member without `;`: {rest}"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::render_dts;

    const TEXT: &str = "/* header */\n/** doc */\nexport class K {\n  private constructor();\n  free(): void;\n  /** d */\n  static fromBytes(b: Uint8Array): K;\n}\nexport function f(\n  a: number,\n): string;\nexport enum E {\n  A = 0,\n  B = 1,\n}\nexport type T =\n| { kind: \"x\"; v: number }\n| { kind: \"y\" };\n";

    #[test]
    fn renders_exports_and_members() -> Result<(), String> {
        let lines: Vec<String> = render_dts(TEXT)?.into_iter().collect();
        assert_eq!(
            lines,
            [
                "export class K",
                "export class K :: free(): void",
                "export class K :: private constructor()",
                "export class K :: static fromBytes(b: Uint8Array): K",
                "export enum E",
                "export enum E :: A = 0",
                "export enum E :: B = 1",
                "export function f( a: number, ): string",
                "export type T = | { kind: \"x\"; v: number } | { kind: \"y\" }",
            ]
        );
        Ok(())
    }
}
