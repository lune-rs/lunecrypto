//! Readers for the three binding surfaces that `cargo xtask docs` checks the index against
//! (D64): the committed C header, the Go sources and the committed TypeScript declarations.
//!
//! Each reader works on the committed text, never on a hand list, and fails closed: a surface
//! it finds nothing in is an error, not an empty set. They are line scanners over text that
//! the gate keeps canonical (cbindgen's output, `gofmt`'d Go, wasm-bindgen's `.d.ts`), and say
//! so where that matters.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The C names of a header, and the documentation state of each function.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HeaderScan {
    /// Every function (`lc_*`), type (`lc_*_t`) and constant (`LC_*`) the header declares.
    pub names: BTreeSet<String>,
    /// For each `lc_*` function: whether its comment has a `# Safety` section, and an
    /// `# Errors` section.
    pub functions: BTreeMap<String, (bool, bool)>,
}

fn ident_at_start(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    text.get(..end).unwrap_or_default()
}

/// Reads a cbindgen header: `#define LC_*` constants, `typedef ... lc_*_t;` and
/// `} lc_*_t;` types, and `lc_*` functions (a return type at the start of a line, then the
/// name and `(`). A function's `Safety` and `Errors` sections are the `# Safety` and
/// `# Errors` lines of the `//` comment block directly above it.
///
/// # Errors
///
/// A message if the text has no function or no constant (the scan found nothing to check).
pub fn scan_header(text: &str) -> Result<HeaderScan, String> {
    let mut scan = HeaderScan::default();
    let mut comment: Vec<&str> = Vec::new();
    for line in text.lines() {
        if line.starts_with("//") {
            comment.push(line);
            continue;
        }
        let documented = std::mem::take(&mut comment);
        if let Some(rest) = line.strip_prefix("#define ") {
            let name = ident_at_start(rest);
            if name.starts_with("LC_") {
                scan.names.insert(name.to_string());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("typedef ") {
            // `typedef lc_a_t lc_b_t;` (an alias); `typedef struct {` opens a struct whose
            // name follows the closing brace.
            if let Some(body) = rest.strip_suffix(';')
                && let Some(name) = body.split_whitespace().last()
                && name.starts_with("lc_")
            {
                scan.names.insert(name.to_string());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("} ") {
            let name = ident_at_start(rest);
            if name.starts_with("lc_") && rest.get(name.len()..) == Some(";") {
                scan.names.insert(name.to_string());
            }
            continue;
        }
        // A function declaration starts at column 0 with its return type.
        let after_type = ["int32_t ", "void ", "const char *"]
            .iter()
            .find_map(|prefix| line.strip_prefix(prefix));
        if let Some(rest) = after_type {
            let name = ident_at_start(rest);
            if name.starts_with("lc_") && rest.get(name.len()..).is_some_and(|r| r.starts_with('('))
            {
                let has = |section: &str| {
                    documented
                        .iter()
                        .any(|l| l.trim() == format!("// {section}"))
                };
                scan.functions
                    .insert(name.to_string(), (has("# Safety"), has("# Errors")));
                scan.names.insert(name.to_string());
            }
        }
    }
    if scan.functions.is_empty() || !scan.names.iter().any(|n| n.starts_with("LC_")) {
        return Err("the header scan found no function or no constant".to_string());
    }
    Ok(scan)
}

/// The exported names of the Go module.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GoScan {
    /// Top-level exported identifiers as `<package path>.<Name>`; every one must be in the
    /// index.
    pub required: BTreeSet<String>,
    /// `required` plus exported methods as `<package path>.<Type>.<Method>`; any of these
    /// may be listed in the index.
    pub valid: BTreeSet<String>,
}

fn is_exported(name: &str) -> bool {
    name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

/// The name a Go declaration line introduces after `keyword` (`func`, `type`, `var`,
/// `const`), when it is a plain declaration.
fn declared_name(rest: &str) -> &str {
    ident_at_start(rest)
}

/// Scans the text of one gofmt'd Go file: top-level `func`, `type`, `var` and `const`
/// declarations, including the one-tab entries of grouped `var (`, `const (` and `type (`
/// blocks, and exported methods.
fn scan_go_file(text: &str, package: &str, scan: &mut GoScan) {
    let mut in_block = false;
    for line in text.lines() {
        if in_block {
            if line == ")" {
                in_block = false;
            } else if let Some(entry) = line.strip_prefix('\t') {
                // One tab: a block entry. Deeper lines continue an expression or a comment.
                let name = ident_at_start(entry);
                if !entry.starts_with(char::is_whitespace) && !name.is_empty() && is_exported(name)
                {
                    scan.required.insert(format!("{package}.{name}"));
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("func ") {
            if let Some(receiver) = rest.strip_prefix('(') {
                // `func (k *SecretKey) PublicKey()` or `func (SecretKey) String()`.
                let Some((inside, after)) = receiver.split_once(") ") else {
                    continue;
                };
                let type_name = inside.rsplit([' ', '*']).next().unwrap_or_default();
                let method = declared_name(after);
                if is_exported(type_name) && is_exported(method) {
                    scan.valid.insert(format!("{package}.{type_name}.{method}"));
                }
            } else {
                let name = declared_name(rest);
                if is_exported(name) {
                    scan.required.insert(format!("{package}.{name}"));
                }
            }
            continue;
        }
        for keyword in ["type ", "var ", "const "] {
            if let Some(rest) = line.strip_prefix(keyword) {
                if rest.starts_with('(') {
                    in_block = true;
                } else {
                    let name = declared_name(rest);
                    if is_exported(name) {
                        scan.required.insert(format!("{package}.{name}"));
                    }
                }
            }
        }
    }
}

fn collect_go_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            if name == "internal" || name == "node_modules" || name.starts_with('.') {
                continue;
            }
            collect_go_files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "go")
            && !path
                .file_stem()
                .is_some_and(|stem| stem.to_string_lossy().ends_with("_test"))
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Reads the exported identifiers of the Go module at `go_root`: every `.go` file outside
/// `internal/` and without the `_test.go` suffix. A package is named by its directory below
/// the module root (`aead/xchacha20poly1305`); the root package is `lunecrypto`.
///
/// # Errors
///
/// A message if the directory cannot be read or holds no exported identifier.
pub fn scan_go(go_root: &Path) -> Result<GoScan, String> {
    let mut files = Vec::new();
    collect_go_files(go_root, &mut files)?;
    files.sort();
    let mut scan = GoScan::default();
    for file in &files {
        let relative = file
            .parent()
            .and_then(|dir| dir.strip_prefix(go_root).ok())
            .map(|dir| {
                dir.components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .unwrap_or_default();
        let package = if relative.is_empty() {
            "lunecrypto".to_string()
        } else {
            relative
        };
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        scan_go_file(&text, &package, &mut scan);
    }
    if scan.required.is_empty() {
        return Err(format!(
            "{}: no exported Go identifier found",
            go_root.display()
        ));
    }
    scan.valid.extend(scan.required.iter().cloned());
    Ok(scan)
}

/// The top-level exports of a `.d.ts`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DtsScan {
    /// Every exported name (`default` for `export default`).
    pub names: BTreeSet<String>,
    /// The exports whose line is not directly preceded by the end of a `/** */` comment.
    pub undocumented: BTreeSet<String>,
}

/// Reads the `export` declarations of a `.d.ts`: `function`, `class`, `enum`, `interface`,
/// `type`, `const`, `let`, `var`, `abstract class` and `default`. A declaration is documented
/// when the line above it ends a `/** */` block.
///
/// # Errors
///
/// A message if the text has no export, or an export form the scanner does not read
/// (`export {`, `export *`, `export =`), so a surface cannot hide behind one.
pub fn scan_dts(text: &str) -> Result<DtsScan, String> {
    let mut scan = DtsScan::default();
    let mut previous = "";
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("export ") {
            let rest = rest.strip_prefix("declare ").unwrap_or(rest);
            let rest = rest.strip_prefix("abstract ").unwrap_or(rest);
            let name = if let Some(r) = rest.strip_prefix("default ") {
                let r = r
                    .strip_prefix("function ")
                    .or_else(|| r.strip_prefix("class "))
                    .unwrap_or(r);
                let _ = ident_at_start(r);
                "default".to_string()
            } else {
                let kinds = [
                    "function ",
                    "class ",
                    "enum ",
                    "interface ",
                    "type ",
                    "const ",
                    "let ",
                    "var ",
                ];
                match kinds.iter().find_map(|k| rest.strip_prefix(k)) {
                    Some(r) => {
                        let name = ident_at_start(r);
                        if name.is_empty() {
                            return Err(format!("cannot read the export name in `{line}`"));
                        }
                        name.to_string()
                    }
                    None => {
                        return Err(format!(
                            "an export form the scanner does not read: `{line}`"
                        ));
                    }
                }
            };
            if !previous.trim_end().ends_with("*/") {
                scan.undocumented.insert(name.clone());
            }
            scan.names.insert(name);
        }
        previous = line;
    }
    if scan.names.is_empty() {
        return Err("the declaration scan found no export".to_string());
    }
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "#define LUNECRYPTO_H\n#define LC_OK 0\n#define LC_LEN 32\n\ntypedef struct {\n  uint8_t bytes[LC_LEN];\n} lc_a_key_t;\n\ntypedef lc_a_key_t lc_key_t;\n\n// Does x.\n//\n// # Safety\n//\n// # Errors\nint32_t lc_a_seal(const lc_key_t *key,\n                  size_t n);\n\n// no sections\nvoid lc_wipe(void *p, size_t n);\n\n// # Errors\nconst char *lc_error_message(int32_t code);\n";

    #[test]
    fn the_header_scan_reads_names_and_sections() -> Result<(), String> {
        let scan = scan_header(HEADER)?;
        let names: Vec<&str> = scan.names.iter().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "LC_LEN",
                "LC_OK",
                "lc_a_key_t",
                "lc_a_seal",
                "lc_error_message",
                "lc_key_t",
                "lc_wipe"
            ]
        );
        assert_eq!(scan.functions.get("lc_a_seal"), Some(&(true, true)));
        assert_eq!(scan.functions.get("lc_wipe"), Some(&(false, false)));
        assert_eq!(scan.functions.get("lc_error_message"), Some(&(false, true)));
        assert!(scan_header("// nothing here\n").is_err());
        Ok(())
    }

    #[test]
    fn the_go_scan_reads_declarations_blocks_and_methods() {
        let source = "package x\n\nimport \"fmt\"\n\n// Key is.\ntype Key struct {\n\tb [32]byte\n\tExported int\n}\n\nvar (\n\t// ErrA is.\n\tErrA = &Error{Code: 1}\n\terrB = 2\n)\n\nconst Max = 1\n\nfunc New() *Key { return nil }\n\nfunc helper() {}\n\nfunc (k *Key) Bytes() []byte { return nil }\n\nfunc (Key) String() string { return \"\" }\n\nfunc (k *Key) wipe() {}\n\nfunc Generic[T any](x T) {}\n\ntype alias = Key\n\ntype Alias = Key\n";
        let mut scan = GoScan::default();
        scan_go_file(source, "p/q", &mut scan);
        let required: Vec<&str> = scan.required.iter().map(String::as_str).collect();
        assert_eq!(
            required,
            [
                "p/q.Alias",
                "p/q.ErrA",
                "p/q.Generic",
                "p/q.Key",
                "p/q.Max",
                "p/q.New"
            ]
        );
        let methods: Vec<&str> = scan.valid.iter().map(String::as_str).collect();
        assert_eq!(methods, ["p/q.Key.Bytes", "p/q.Key.String"]);
    }

    #[test]
    fn the_dts_scan_reads_exports_and_jsdoc() -> Result<(), String> {
        let text = "/**\n * Docs.\n */\nexport function f(): void;\n\n/** One line. */\nexport class C {\n    free(): void;\n}\n\nexport type T = string;\n\n/**\n * Init.\n */\nexport default function __wbg_init (): Promise<void>;\n\nexport interface I {\n}\n";
        let scan = scan_dts(text)?;
        let names: Vec<&str> = scan.names.iter().map(String::as_str).collect();
        assert_eq!(names, ["C", "I", "T", "default", "f"]);
        let bare: Vec<&str> = scan.undocumented.iter().map(String::as_str).collect();
        assert_eq!(bare, ["I", "T"]);
        assert!(scan_dts("declare const x: number;\n").is_err());
        assert!(scan_dts("export { a };\n").is_err());
        assert!(scan_dts("export * from './a';\n").is_err());
        Ok(())
    }
}
