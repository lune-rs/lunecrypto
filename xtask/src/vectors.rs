//! `cargo xtask vectors fetch|verify`: the vendored upstream test vectors (plan D32).
//!
//! The vectors live under `crates/lunecrypto-testkit/vectors/`, committed byte-for-byte,
//! with `manifest.toml` pinning each file's source commit and SHA-256.
//!
//! - `verify` is offline and part of the gate. It fails closed: an empty or unreadable
//!   manifest, a malformed entry, a missing file, a hash mismatch, and any file under
//!   `vectors/` that has no manifest entry are all errors, and every problem is reported.
//! - `fetch` is network-only and not in the gate. It downloads each entry with `curl` and
//!   replaces the file only if the download matches the manifest's SHA-256.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

/// The only host vector files may be fetched from.
const URL_PREFIX: &str = "https://raw.githubusercontent.com/";
const MANIFEST: &str = "manifest.toml";

#[derive(Debug, Deserialize)]
struct Manifest {
    #[serde(default)]
    file: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    path: String,
    source: String,
    url: String,
    commit: String,
    sha256: String,
    license: String,
}

/// The vectors directory of the testkit crate.
pub(crate) fn default_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/lunecrypto-testkit/vectors")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = lunecrypto::hash::sha256::digest(bytes);
    digest.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Reads and checks the manifest. Returns its entries, or every problem found.
fn load(root: &Path) -> Result<Vec<Entry>, Vec<String>> {
    let path = root.join(MANIFEST);
    let text = fs::read_to_string(&path)
        .map_err(|e| vec![format!("{}: cannot read the manifest: {e}", path.display())])?;
    let manifest: Manifest =
        toml::from_str(&text).map_err(|e| vec![format!("{MANIFEST}: cannot parse: {e}")])?;
    if manifest.file.is_empty() {
        return Err(vec![format!("{MANIFEST}: the manifest is empty")]);
    }
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in &manifest.file {
        let name = &entry.path;
        if !seen.insert(name.clone()) {
            problems.push(format!("{name}: listed twice"));
        }
        let relative = Path::new(name);
        let plain = !name.is_empty()
            && relative
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
            && name != MANIFEST;
        if !plain {
            problems.push(format!("{name}: not a plain relative path under vectors/"));
        }
        if !is_lower_hex(&entry.sha256, 64) {
            problems.push(format!("{name}: sha256 is not 64 lowercase hex digits"));
        }
        if !is_lower_hex(&entry.commit, 40) {
            problems.push(format!("{name}: commit is not 40 lowercase hex digits"));
        }
        if !entry.url.starts_with(URL_PREFIX) || !entry.url.contains(&format!("/{}/", entry.commit))
        {
            problems.push(format!(
                "{name}: url must be on {URL_PREFIX} and pin the entry's commit"
            ));
        }
        if entry.source.is_empty() || entry.license.is_empty() {
            problems.push(format!("{name}: source and license must be set"));
        }
    }
    if problems.is_empty() {
        Ok(manifest.file)
    } else {
        Err(problems)
    }
}

/// Every regular file under `dir`, as `/`-joined paths relative to `root`. A symlink or an
/// unreadable directory is a problem, never skipped.
fn walk(root: &Path, dir: &Path, found: &mut BTreeSet<String>, problems: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            problems.push(format!("{}: cannot list: {e}", dir.display()));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                problems.push(format!("{}: cannot list: {e}", dir.display()));
                continue;
            }
        };
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            problems.push(format!("{}: cannot stat", path.display()));
            continue;
        };
        if kind.is_dir() {
            walk(root, &path, found, problems);
        } else if kind.is_file() {
            let relative = path.strip_prefix(root).unwrap_or(&path);
            let name: Vec<String> = relative
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            found.insert(name.join("/"));
        } else {
            problems.push(format!(
                "{}: not a regular file or directory",
                path.display()
            ));
        }
    }
}

/// Checks the vectors under `root` against the manifest. Returns the number of files
/// verified, or every problem found.
pub(crate) fn verify(root: &Path) -> Result<usize, Vec<String>> {
    let entries = load(root)?;
    let mut problems = Vec::new();
    for entry in &entries {
        match fs::read(root.join(&entry.path)) {
            Err(e) => problems.push(format!("{}: missing or unreadable: {e}", entry.path)),
            Ok(bytes) => {
                let actual = sha256_hex(&bytes);
                if actual != entry.sha256 {
                    problems.push(format!(
                        "{}: sha256 mismatch (manifest {}, file {actual})",
                        entry.path, entry.sha256
                    ));
                }
            }
        }
    }
    let mut found = BTreeSet::new();
    walk(root, root, &mut found, &mut problems);
    let listed: BTreeSet<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    for name in &found {
        if name != MANIFEST && !listed.contains(name.as_str()) {
            problems.push(format!(
                "{name}: a file under vectors/ with no manifest entry"
            ));
        }
    }
    if problems.is_empty() {
        Ok(entries.len())
    } else {
        Err(problems)
    }
}

/// Downloads every manifest entry into `root`. A file is replaced only by a download whose
/// SHA-256 matches the manifest.
pub(crate) fn fetch(root: &Path) -> Result<usize, Vec<String>> {
    let entries = load(root)?;
    let mut problems = Vec::new();
    let scratch =
        std::env::temp_dir().join(format!("lunecrypto-vectors-fetch-{}", std::process::id()));
    if let Err(e) = fs::create_dir(&scratch) {
        return Err(vec![format!(
            "{}: cannot create a scratch directory: {e}",
            scratch.display()
        )]);
    }
    let mut fetched = 0;
    for (index, entry) in entries.iter().enumerate() {
        let download = scratch.join(format!("{index}.download"));
        let status = Command::new("curl")
            .args(["-fsSL", "--proto", "=https", "--max-time", "300", "-o"])
            .arg(&download)
            .arg(&entry.url)
            .status();
        match status {
            Ok(status) if status.success() => {}
            Ok(status) => {
                problems.push(format!("{}: curl failed ({status})", entry.path));
                continue;
            }
            Err(e) => {
                problems.push(format!("{}: cannot run curl: {e}", entry.path));
                continue;
            }
        }
        let bytes = match fs::read(&download) {
            Ok(bytes) => bytes,
            Err(e) => {
                problems.push(format!("{}: cannot read the download: {e}", entry.path));
                continue;
            }
        };
        let actual = sha256_hex(&bytes);
        if actual != entry.sha256 {
            problems.push(format!(
                "{}: the download does not match the manifest (manifest {}, download {actual}); file left as it was",
                entry.path, entry.sha256
            ));
            continue;
        }
        let target = root.join(&entry.path);
        let written = target
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| fs::write(&target, &bytes));
        match written {
            Ok(()) => fetched += 1,
            Err(e) => problems.push(format!("{}: cannot write: {e}", entry.path)),
        }
    }
    // Remove only the scratch directory this run created, and only the files in it.
    for index in 0..entries.len() {
        let _ = fs::remove_file(scratch.join(format!("{index}.download")));
    }
    let _ = fs::remove_dir(&scratch);
    if problems.is_empty() {
        Ok(fetched)
    } else {
        Err(problems)
    }
}

#[cfg(test)]
mod tests {
    use super::{MANIFEST, verify};
    use std::fs;
    use std::path::{Path, PathBuf};

    /// `shasum -a 256` of the bytes `abc` (no newline), from the command line.
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    /// A scratch directory this test created; removed (only its own files) on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Result<Self, String> {
            let path = std::env::temp_dir().join(format!(
                "lunecrypto-xtask-test-{}-{name}",
                std::process::id()
            ));
            fs::create_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(Self(path))
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn write(&self, relative: &str, bytes: &[u8]) -> Result<(), String> {
            let path = self.0.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(path, bytes).map_err(|e| e.to_string())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn entry(path: &str, sha: &str) -> String {
        format!(
            "[[file]]\npath = \"{path}\"\nsource = \"test\"\nurl = \"https://raw.githubusercontent.com/o/r/{COMMIT}/{path}\"\ncommit = \"{COMMIT}\"\nsha256 = \"{sha}\"\nlicense = \"MIT\"\n"
        )
    }

    /// A clean tree: `dir/one.txt` holding `abc`, listed correctly.
    fn clean(name: &str) -> Result<Scratch, String> {
        let scratch = Scratch::new(name)?;
        scratch.write("dir/one.txt", b"abc")?;
        scratch.write(MANIFEST, entry("dir/one.txt", ABC_SHA256).as_bytes())?;
        Ok(scratch)
    }

    fn expect_problem(result: Result<usize, Vec<String>>, needle: &str) -> Result<(), String> {
        match result {
            Ok(n) => Err(format!(
                "expected a problem mentioning `{needle}`, verified {n} files"
            )),
            Err(problems) if problems.iter().any(|p| p.contains(needle)) => Ok(()),
            Err(problems) => Err(format!("no problem mentions `{needle}`: {problems:?}")),
        }
    }

    #[test]
    fn a_clean_tree_passes() -> Result<(), String> {
        let scratch = clean("clean")?;
        assert_eq!(verify(scratch.path()), Ok(1));
        Ok(())
    }

    #[test]
    fn one_flipped_byte_fails() -> Result<(), String> {
        let scratch = clean("flip")?;
        scratch.write("dir/one.txt", b"abd")?;
        expect_problem(verify(scratch.path()), "sha256 mismatch")
    }

    #[test]
    fn an_unlisted_file_fails() -> Result<(), String> {
        let scratch = clean("unlisted")?;
        scratch.write("dir/extra.json", b"{}")?;
        expect_problem(
            verify(scratch.path()),
            "dir/extra.json: a file under vectors/ with no manifest entry",
        )
    }

    #[test]
    fn a_missing_file_fails() -> Result<(), String> {
        let scratch = clean("missing")?;
        fs::remove_file(scratch.path().join("dir/one.txt")).map_err(|e| e.to_string())?;
        expect_problem(verify(scratch.path()), "dir/one.txt: missing")
    }

    #[test]
    fn an_empty_or_missing_manifest_fails() -> Result<(), String> {
        let empty = Scratch::new("empty")?;
        empty.write(MANIFEST, b"# no entries\n")?;
        expect_problem(verify(empty.path()), "the manifest is empty")?;
        let none = Scratch::new("none")?;
        expect_problem(verify(none.path()), "cannot read the manifest")
    }

    #[test]
    fn malformed_entries_fail() -> Result<(), String> {
        for (name, manifest, needle) in [
            (
                "dotdot",
                entry("../outside.txt", ABC_SHA256),
                "not a plain relative path",
            ),
            (
                "absolute",
                entry("/etc/hosts", ABC_SHA256),
                "not a plain relative path",
            ),
            (
                "shortsha",
                entry("dir/one.txt", "abcd"),
                "sha256 is not 64 lowercase hex digits",
            ),
            (
                "twice",
                format!(
                    "{}\n{}",
                    entry("dir/one.txt", ABC_SHA256),
                    entry("dir/one.txt", ABC_SHA256)
                ),
                "listed twice",
            ),
            (
                "badurl",
                entry("dir/one.txt", ABC_SHA256)
                    .replace("raw.githubusercontent.com", "example.com"),
                "url must be on",
            ),
            (
                "otherscommit",
                entry("dir/one.txt", ABC_SHA256).replace(&format!("/{COMMIT}/"), "/main/"),
                "url must be on",
            ),
        ] {
            let scratch = Scratch::new(name)?;
            scratch.write("dir/one.txt", b"abc")?;
            scratch.write(MANIFEST, manifest.as_bytes())?;
            expect_problem(verify(scratch.path()), needle)?;
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_fails() -> Result<(), String> {
        let scratch = clean("symlink")?;
        std::os::unix::fs::symlink(
            scratch.path().join("dir/one.txt"),
            scratch.path().join("link"),
        )
        .map_err(|e| e.to_string())?;
        expect_problem(verify(scratch.path()), "not a regular file or directory")
    }
}
