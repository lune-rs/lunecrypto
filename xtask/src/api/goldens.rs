//! The goldens surface: `<sha256> <path>` for every file under the goldens directory (D108),
//! hashed with the facade's SHA-256 as the vector manifest is. A golden that changes is a
//! changed format; the check fails on any byte.

use std::collections::BTreeSet;
use std::path::Path;

/// The SHA-256 of `bytes`, lowercase hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = lunecrypto::hash::sha256::digest(bytes);
    digest.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, base, out)?;
        } else {
            let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let relative = path
                .strip_prefix(base)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            out.push(format!("{} {relative}", sha256_hex(&bytes)));
        }
    }
    Ok(())
}

/// Renders the goldens directory.
///
/// # Errors
///
/// A message if the directory cannot be read or holds no file.
pub fn render_goldens(dir: &Path) -> Result<BTreeSet<String>, String> {
    let mut lines = Vec::new();
    walk(dir, dir, &mut lines)?;
    if lines.is_empty() {
        return Err(format!("{}: no golden file", dir.display()));
    }
    Ok(lines.into_iter().collect())
}
