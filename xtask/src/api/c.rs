//! The C surface: one line per `#define`, typedef, struct and function prototype of the
//! committed header (D108).
//!
//! The header is cbindgen's output, which the gate keeps canonical. Comments are dropped,
//! multi-line prototypes are joined and their whitespace collapsed, a struct typedef is one
//! line with all its fields in order (a layout is an ABI fact: a field added, removed or
//! reordered changes it), and every `#define` keeps its value, because the error codes and
//! lengths are frozen only here. A statement the scanner does not know is an error.

use std::collections::BTreeSet;

/// Removes `/* .. */` and `//` comments.
fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut in_block = false;
    while !rest.is_empty() {
        if in_block {
            match rest.find("*/") {
                Some(at) => {
                    rest = rest.get(at + 2..).unwrap_or_default();
                    in_block = false;
                }
                None => break,
            }
            continue;
        }
        let block = rest.find("/*");
        let line = rest.find("//");
        match (block, line) {
            (Some(b), l) if l.is_none_or(|l| b < l) => {
                out.push_str(rest.get(..b).unwrap_or_default());
                rest = rest.get(b + 2..).unwrap_or_default();
                in_block = true;
            }
            (_, Some(l)) => {
                out.push_str(rest.get(..l).unwrap_or_default());
                let after = rest.get(l..).unwrap_or_default();
                rest = after
                    .find('\n')
                    .map_or("", |n| after.get(n..).unwrap_or_default());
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
    let joined = text.split_whitespace().collect::<Vec<_>>().join(" ");
    joined
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" ,", ",")
}

/// Renders the header text.
///
/// # Errors
///
/// A message if a statement is not a `#define`, a typedef or a prototype, or if the header has
/// no function (the scan found nothing to freeze).
pub fn render_header(text: &str) -> Result<BTreeSet<String>, String> {
    let mut lines = BTreeSet::new();
    let mut insert = |line: String| -> Result<(), String> {
        if lines.insert(line.clone()) {
            Ok(())
        } else {
            Err(format!("c: two facts render to the same line: {line}"))
        }
    };
    let stripped = strip_comments(text);
    let mut statement = String::new();
    let mut depth = 0usize;
    let mut in_cpp = false;
    let mut functions = 0usize;
    for raw in stripped.lines() {
        let line = raw.trim();
        if in_cpp {
            if line.starts_with("#endif") {
                in_cpp = false;
            }
            continue;
        }
        if line.starts_with("#ifdef __cplusplus") {
            in_cpp = true;
            continue;
        }
        if statement.trim().is_empty() && depth == 0 && line.starts_with('#') {
            if let Some(rest) = line.strip_prefix("#define") {
                insert(format!("#define {}", collapse(rest)))?;
            }
            continue;
        }
        for c in line.chars() {
            match c {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                _ => {}
            }
            statement.push(c);
            if c == ';' && depth == 0 {
                let done = collapse(&std::mem::take(&mut statement));
                functions += usize::from(statement_line(&done, &mut insert)?);
            }
        }
        statement.push(' ');
    }
    if !statement.trim().is_empty() {
        return Err(format!(
            "c: trailing text that is not a statement: {statement}"
        ));
    }
    if functions == 0 {
        return Err("c: the header has no function".to_string());
    }
    Ok(lines)
}

/// Renders one statement; returns whether it was a function prototype.
fn statement_line(
    statement: &str,
    insert: &mut impl FnMut(String) -> Result<(), String>,
) -> Result<bool, String> {
    let statement = statement.trim();
    if let Some(body) = statement.strip_prefix("typedef ") {
        if let (Some(open), Some(close)) = (body.find('{'), body.rfind('}')) {
            let head = body.get(..open).unwrap_or_default().trim();
            let fields = body.get(open + 1..close).unwrap_or_default();
            let name = body
                .get(close + 1..)
                .unwrap_or_default()
                .trim()
                .trim_end_matches(';')
                .trim();
            if name.is_empty() {
                return Err(format!("c: a typedef without a name: {statement}"));
            }
            let fields: Vec<String> = fields
                .split(';')
                .map(collapse)
                .filter(|f| !f.is_empty())
                .collect();
            insert(format!("typedef {head} {name} {{{}}}", fields.join("; ")))?;
        } else {
            insert(format!("typedef {}", body.trim_end_matches(';').trim()))?;
        }
        return Ok(false);
    }
    if statement.contains('(') && statement.ends_with(");") {
        insert(statement.trim_end_matches(';').to_string())?;
        return Ok(true);
    }
    Err(format!(
        "c: a statement the scanner does not know: {}",
        statement.chars().take(200).collect::<String>()
    ))
}

#[cfg(test)]
mod tests {
    use super::render_header;

    const HEADER: &str = "/* c */\n#define LC_OK 0\n// comment\ntypedef struct lc_k lc_k;\ntypedef struct {\n  // field\n  uint8_t bytes[32];\n} lc_key_t;\n\nint32_t lc_f(const lc_key_t *key,\n             size_t n);\n";

    #[test]
    fn renders_defines_typedefs_and_prototypes() -> Result<(), String> {
        let lines: Vec<String> = render_header(HEADER)?.into_iter().collect();
        assert_eq!(
            lines,
            [
                "#define LC_OK 0",
                "int32_t lc_f(const lc_key_t *key, size_t n)",
                "typedef struct lc_k lc_k",
                "typedef struct lc_key_t {uint8_t bytes[32]}",
            ]
        );
        Ok(())
    }
}
