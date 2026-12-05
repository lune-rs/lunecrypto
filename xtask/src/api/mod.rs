//! `cargo xtask api [--check]`: the frozen API, ABI and format surface (D108).
//!
//! Five surfaces are rendered one fact per line, sorted, into `api/`: `rust.txt` (the public
//! items of `lunecrypto`, `lunecrypto-core`, `lunecrypto-session` and `lunecrypto-mls`),
//! `c.txt` (the committed header), `go.txt` (the Go packages), `ts.txt` (the committed
//! `.d.ts`) and `goldens.txt` (the SHA-256 of every golden file). `excluded.txt` lists the
//! `#[doc(hidden)]` Rust items, which are not API.
//!
//! `api/baseline-1.0.0/` holds the frozen copy of the five surfaces; the SHA-256 of each file
//! is a constant of this module. `--check` fails when
//!
//! - a baseline file does not hash to its pinned value;
//! - a regenerated surface differs from the committed `api/<surface>.txt` (any change, an
//!   addition included, is visible in review until the snapshot is regenerated), or
//!   `excluded.txt` differs from the regenerated list;
//! - a baseline line is absent from the current surface: something frozen in 1.0.0 was
//!   removed or changed, which needs a major version and the user.
//!
//! The baseline may be regenerated until the 1.0.0 merge (and its constants updated in the
//! same commit); after it, never.

pub mod c;
mod expand;
pub mod go;
pub mod goldens;
pub mod rust;
mod tokens;
pub mod ts;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The five frozen surfaces, in file-name order.
pub const SURFACES: [&str; 5] = ["c", "go", "goldens", "rust", "ts"];

/// The SHA-256 of each baseline file (`api/baseline-1.0.0/<surface>.txt`), written last, when
/// the baseline files are final.
pub const BASELINE_SHA256: [(&str, &str); 5] = [
    (
        "c",
        "782fa2448a346873a142648b99c59909a564e35c46bc43487309183f8016f291",
    ),
    (
        "go",
        "db8acfdee4945a8855e3b3f5db0079ec5818134186ce03b32bdddb081334b415",
    ),
    (
        "goldens",
        "a1a3e719484aaa4c024b013af19dfaa845dd3bd9d8baf709a23085bcb87b6491",
    ),
    (
        "rust",
        "d53b5605cb5c9ea3c53434f7b85f0d0507b85af56be1d44e868378ecf14859fa",
    ),
    (
        "ts",
        "7eafede32b82008054a061f59d118eecbc091007fe6502565a402c1f229f603f",
    ),
];

/// Where the Rust crates are: directory name and crate name (underscored).
const RUST_CRATES: [(&str, &str); 4] = [
    ("lunecrypto", "lunecrypto"),
    ("lunecrypto-core", "lunecrypto_core"),
    ("lunecrypto-session", "lunecrypto_session"),
    ("lunecrypto-mls", "lunecrypto_mls"),
];

const HEADER: &str = "bindings/c/include/lunecrypto.h";
const DTS: &str = "bindings/js/types/lunecrypto.d.ts";
const GO_ROOT: &str = "bindings/go";
const GO_TOOL: &str = "xtask/go-api";
const GOLDENS: &str = "crates/lunecrypto-testkit/goldens";
const API_DIR: &str = "api";
const BASELINE_DIR: &str = "api/baseline-1.0.0";

/// What the renderers produced: the text of each file of `api/`, by surface name
/// (`excluded` included).
pub type Surfaces = BTreeMap<String, String>;

/// The scanner's own marker for a line that is a false positive (`scripts/check-secrets.sh`
/// prints how). A snapshot line that names a key type or a `key` parameter (`type Key = ..`,
/// `.., const lc_key_t *key, ..`) trips its generic-api-key rule although it holds no secret.
/// Every line that contains the word `key` carries the marker, by this one rule, in the
/// generated text and so in the baseline: no scanner configuration is touched.
const ALLOW_MARKER: &str = " // gitleaks:allow (an API name or signature, not a secret)";

fn to_text(lines: &BTreeSet<String>) -> String {
    let mut out = String::new();
    for line in lines {
        out.push_str(line);
        if line.to_ascii_lowercase().contains("key") {
            out.push_str(ALLOW_MARKER);
        }
        out.push('\n');
    }
    out
}

fn read(root: &Path, relative: &str) -> Result<String, String> {
    std::fs::read_to_string(root.join(relative)).map_err(|e| format!("{relative}: {e}"))
}

/// Renders every surface of the repository at `root`.
///
/// # Errors
///
/// A message if a source cannot be read or a renderer refuses it.
pub fn render_all(root: &Path) -> Result<Surfaces, String> {
    let mut rust_lines = BTreeSet::new();
    let mut excluded = BTreeSet::new();
    for (dir, krate) in RUST_CRATES {
        let lib_rs = root.join("crates").join(dir).join("src/lib.rs");
        let rendered = rust::render_crate(krate, &lib_rs)?;
        rust_lines.extend(rendered.lines);
        excluded.extend(rendered.excluded);
    }
    let mut out = Surfaces::new();
    out.insert("rust".to_string(), to_text(&rust_lines));
    out.insert("excluded".to_string(), to_text(&excluded));
    out.insert(
        "c".to_string(),
        to_text(&c::render_header(&read(root, HEADER)?)?),
    );
    out.insert(
        "ts".to_string(),
        to_text(&ts::render_dts(&read(root, DTS)?)?),
    );
    out.insert(
        "go".to_string(),
        to_text(&go::render_go(&root.join(GO_TOOL), &root.join(GO_ROOT))?),
    );
    out.insert(
        "goldens".to_string(),
        to_text(&goldens::render_goldens(&root.join(GOLDENS))?),
    );
    Ok(out)
}

/// `cargo xtask api`: writes `api/<surface>.txt` and `api/excluded.txt`.
///
/// # Errors
///
/// A message if rendering or writing fails.
pub fn write(root: &Path) -> Result<(), String> {
    let surfaces = render_all(root)?;
    let dir = root.join(API_DIR);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (name, text) in &surfaces {
        let path: PathBuf = dir.join(format!("{name}.txt"));
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

fn lines_of(text: &str) -> BTreeSet<&str> {
    text.lines().collect()
}

/// A few of the lines in `a` and not in `b`, for a message.
fn sample(a: &BTreeSet<&str>, b: &BTreeSet<&str>) -> String {
    let mut shown: Vec<String> = a
        .difference(b)
        .take(8)
        .map(|l| format!("    {l}"))
        .collect();
    let more = a.difference(b).count().saturating_sub(shown.len());
    if more > 0 {
        shown.push(format!("    ... and {more} more"));
    }
    shown.join("\n")
}

/// The problems of a check: `current` is what the renderers give now, `root` holds `api/` and
/// `api/baseline-1.0.0/`, `pinned` the baseline hashes.
#[must_use]
pub fn check_with(root: &Path, current: &Surfaces, pinned: &[(&str, &str)]) -> Vec<String> {
    let mut problems = Vec::new();
    for surface in SURFACES {
        let baseline_path = format!("{BASELINE_DIR}/{surface}.txt");
        let committed_path = format!("{API_DIR}/{surface}.txt");
        let Some(now) = current.get(surface) else {
            problems.push(format!("{surface}: the surface was not rendered"));
            continue;
        };
        let baseline = match read(root, &baseline_path) {
            Ok(text) => Some(text),
            Err(e) => {
                problems.push(e);
                None
            }
        };
        if let Some(baseline) = &baseline {
            let want = pinned.iter().find(|(s, _)| *s == surface).map(|(_, h)| *h);
            let got = goldens::sha256_hex(baseline.as_bytes());
            if want != Some(got.as_str()) {
                problems.push(format!(
                    "{baseline_path}: the baseline file does not hash to its pinned value (pinned {}, file {got}); the frozen baseline was edited",
                    want.unwrap_or("none")
                ));
            }
        }
        match read(root, &committed_path) {
            Ok(committed) if committed == *now => {}
            Ok(committed) => {
                let (c, n) = (lines_of(&committed), lines_of(now));
                problems.push(format!(
                    "{committed_path}: differs from the regenerated surface; run `cargo xtask api` and review the change\n  removed since the snapshot:\n{}\n  added since the snapshot:\n{}",
                    sample(&c, &n),
                    sample(&n, &c)
                ));
            }
            Err(e) => problems.push(format!("{e} (run `cargo xtask api`)")),
        }
        if let Some(baseline) = &baseline {
            let (b, n) = (lines_of(baseline), lines_of(now));
            if b.difference(&n).next().is_some() {
                problems.push(format!(
                    "{surface}: {} line(s) frozen in 1.0.0 are gone or changed; a break needs a new major version and the user:\n{}",
                    b.difference(&n).count(),
                    sample(&b, &n)
                ));
            }
        }
    }
    match (
        current.get("excluded"),
        read(root, &format!("{API_DIR}/excluded.txt")),
    ) {
        (Some(now), Ok(committed)) if committed == *now => {}
        (Some(now), Ok(committed)) => {
            let (c, n) = (lines_of(&committed), lines_of(now));
            problems.push(format!(
                "{API_DIR}/excluded.txt: differs from the regenerated list of `#[doc(hidden)]` items; run `cargo xtask api`\n  removed:\n{}\n  added:\n{}",
                sample(&c, &n),
                sample(&n, &c)
            ));
        }
        (None, _) => problems.push("excluded: the list was not rendered".to_string()),
        (_, Err(e)) => problems.push(format!("{e} (run `cargo xtask api`)")),
    }
    problems
}

/// `cargo xtask api --check`.
///
/// # Errors
///
/// A message if a surface cannot be rendered (the check could not run).
pub fn check(root: &Path) -> Result<Vec<String>, String> {
    let current = render_all(root)?;
    Ok(check_with(root, &current, &BASELINE_SHA256))
}
