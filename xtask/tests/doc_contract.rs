//! Known-answer tests for `cargo xtask doc-contract`: each fixture crate breaks one rule and
//! the test asserts the exact finding (`file:line: item: missing <section>`).

use std::fs;
use std::path::{Path, PathBuf};

use xtask::doc_contract::{Report, check_crate};

type TestResult = Result<(), String>;

/// A scratch directory this test created; removed (only its own tree) on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!(
            "lunecrypto-doc-contract-{}-{name}",
            std::process::id()
        ));
        fs::create_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self(path))
    }

    fn write(&self, relative: &str, text: &str) -> Result<(), String> {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(path, text).map_err(|e| e.to_string())
    }

    fn check(&self) -> Result<Report, String> {
        check_crate(&self.0.join("src/lib.rs"), &self.0)
    }

    fn base(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A crate with one fully documented function, key type and module.
const CLEAN: &str = r"//! A fixture crate.
//!
//! # When to use
//!
//! Never; it is a fixture.
//!
//! # When not to use
//!
//! Always.
//!
//! # Examples
//!
//! ```
//! assert_eq!(1 + 1, 2);
//! ```

/// A key.
///
/// # Security
///
/// Key material.
///
/// # Examples
///
/// ```
/// let _ = 1;
/// ```
pub struct DemoKey;

/// Seals data.
///
/// # Errors
///
/// Never fails here.
///
/// # Security
///
/// Takes key material.
///
/// # Examples
///
/// ```
/// let _ = 1;
/// ```
pub fn seal(_key: &DemoKey) -> Result<(), ()> {
    Ok(())
}
";

fn findings(source: &str) -> Result<Vec<String>, String> {
    let scratch = Scratch::new(&format!("t{}", source.len()))?;
    scratch.write("src/lib.rs", source)?;
    Ok(scratch
        .check()?
        .findings
        .iter()
        .map(ToString::to_string)
        .collect())
}

/// `CLEAN` with `from` replaced by `to`; fails the test if `from` is not in it.
fn tweak(from: &str, to: &str) -> Result<String, String> {
    if CLEAN.contains(from) {
        Ok(CLEAN.replacen(from, to, 1))
    } else {
        Err(format!("`{from}` is not in the clean fixture"))
    }
}

/// The 1-based line of the first line of `source` that contains `needle`.
fn line(source: &str, needle: &str) -> Result<usize, String> {
    source
        .lines()
        .position(|l| l.contains(needle))
        .map(|i| i + 1)
        .ok_or_else(|| format!("`{needle}` is not in the source"))
}

#[test]
fn a_clean_crate_passes() -> TestResult {
    let scratch = Scratch::new("clean")?;
    scratch.write("src/lib.rs", CLEAN)?;
    let report = scratch.check()?;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.checked, 3, "the root, the struct and the function");
    Ok(())
}

#[test]
fn a_result_fn_without_errors() -> TestResult {
    let source = tweak("/// # Errors\n///\n/// Never fails here.\n///\n", "")?;
    let at = line(&source, "pub fn seal")?;
    assert_eq!(
        findings(&source)?,
        [format!("src/lib.rs:{at}: seal: missing # Errors")]
    );
    Ok(())
}

#[test]
fn a_key_fn_without_security() -> TestResult {
    let source = tweak("/// # Security\n///\n/// Takes key material.\n///\n", "")?;
    let at = line(&source, "pub fn seal")?;
    assert_eq!(
        findings(&source)?,
        [format!("src/lib.rs:{at}: seal: missing # Security")]
    );
    Ok(())
}

#[test]
fn an_item_whose_only_example_is_not_run() -> TestResult {
    for info in ["ignore", "no_run", "compile_fail", "text"] {
        let source = tweak(
            "/// ```\n/// let _ = 1;\n/// ```\npub fn seal",
            &format!("/// ```{info}\n/// let _ = 1;\n/// ```\npub fn seal"),
        )?;
        let found = findings(&source)?;
        assert_eq!(found.len(), 1, "{info}: {found:?}");
        assert!(
            found
                .iter()
                .all(|f| f.contains("seal: missing a runnable # Examples block")),
            "{info}: {found:?}"
        );
    }
    // `should_panic` and an explicit `rust` block do run.
    for info in ["rust", "should_panic", "rust,edition2021"] {
        let source = tweak(
            "/// ```\n/// let _ = 1;\n/// ```\npub fn seal",
            &format!("/// ```{info}\n/// let _ = 1;\n/// ```\npub fn seal"),
        )?;
        assert_eq!(findings(&source)?, Vec::<String>::new(), "{info}");
    }
    Ok(())
}

#[test]
fn an_item_without_examples_or_summary() -> TestResult {
    let source =
        format!("{CLEAN}\n/// Documented.\npub const LIMIT: usize = 3;\n\npub fn bare() {{}}\n");
    let (limit, bare) = (
        line(&source, "pub const LIMIT")?,
        line(&source, "pub fn bare")?,
    );
    assert_eq!(
        findings(&source)?,
        [
            format!("src/lib.rs:{limit}: LIMIT: missing # Examples"),
            format!("src/lib.rs:{bare}: bare: missing # Examples"),
            format!("src/lib.rs:{bare}: bare: missing summary"),
        ]
    );
    Ok(())
}

#[test]
fn a_module_without_when_not_to_use() -> TestResult {
    let source = tweak("//! # When not to use\n//!\n//! Always.\n//!\n", "")?;
    assert_eq!(
        findings(&source)?,
        ["src/lib.rs:1: (crate root): missing # When not to use"]
    );
    // The same for an inline module and a file module.
    let module = "\n/// A module.\n///\n/// # When to use\n///\n/// Sometimes.\n///\n/// # Examples\n///\n/// ```\n/// let _ = 1;\n/// ```\npub mod inner {}\n";
    let with_module = format!("{CLEAN}{module}");
    let at = line(&with_module, "pub mod inner")?;
    assert_eq!(
        findings(&with_module)?,
        [format!("src/lib.rs:{at}: inner: missing # When not to use")]
    );
    let scratch = Scratch::new("filemod")?;
    scratch.write("src/lib.rs", &format!("{CLEAN}\npub mod outer;\n"))?;
    scratch.write("src/outer.rs", "//! A file module.\n//!\n//! # When to use\n//!\n//! Sometimes.\n//!\n//! # Examples\n//!\n//! ```\n//! let _ = 1;\n//! ```\n")?;
    let found: Vec<String> = scratch
        .check()?
        .findings
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(found, ["src/outer.rs:1: outer: missing # When not to use"]);
    Ok(())
}

#[test]
fn headings_inside_code_blocks_do_not_count() -> TestResult {
    let source = tweak(
        "/// # Errors\n///\n/// Never fails here.\n///\n",
        "/// ```text\n/// # Errors\n/// ```\n///\n",
    )?;
    let at = line(&source, "pub fn seal")?;
    assert_eq!(
        findings(&source)?,
        [format!("src/lib.rs:{at}: seal: missing # Errors")]
    );
    Ok(())
}

#[test]
fn self_in_a_key_impl_and_trait_methods_are_checked() -> TestResult {
    let source = format!(
        "{CLEAN}\n\
         impl DemoKey {{\n\
         \x20   /// Builds a key.\n\
         \x20   ///\n\
         \x20   /// # Examples\n\
         \x20   ///\n\
         \x20   /// ```\n\
         \x20   /// let _ = 1;\n\
         \x20   /// ```\n\
         \x20   pub fn new() -> Self {{\n\
         \x20       Self\n\
         \x20   }}\n\
         }}\n\
         \n\
         /// A trait.\n\
         ///\n\
         /// # Examples\n\
         ///\n\
         /// ```\n\
         /// let _ = 1;\n\
         /// ```\n\
         pub trait Seal {{\n\
         \x20   /// A method.\n\
         \x20   fn go(&self, key: &DemoKey) -> Result<(), ()>;\n\
         }}\n"
    );
    let found = findings(&source)?;
    assert_eq!(
        found
            .iter()
            .map(|f| f
                .rsplit_once(": ")
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .unwrap_or_default())
            .collect::<Vec<_>>()
            .len(),
        found.len()
    );
    assert!(
        found
            .iter()
            .any(|f| f.contains("DemoKey::new: missing # Security")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.contains("Seal::go: missing # Errors")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.contains("Seal::go: missing # Security")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.contains("Seal::go: missing # Examples")),
        "{found:?}"
    );
    Ok(())
}

#[test]
fn reachability_follows_pub_use_and_visibility() -> TestResult {
    let scratch = Scratch::new("reach")?;
    scratch.write(
        "src/lib.rs",
        "//! Root.\n//!\n//! # When to use\n//!\n//! x\n//!\n//! # When not to use\n//!\n//! y\n//!\n//! # Examples\n//!\n//! ```\n//! let _ = 1;\n//! ```\n\
         mod hidden;\npub use hidden::Exported;\npub(crate) fn internal() {}\nfn private() {}\npub mod visible {\n    pub(crate) struct Nope;\n}\n",
    )?;
    scratch.write(
        "src/hidden.rs",
        "pub struct Exported;\npub struct NotExported;\n",
    )?;
    let found: Vec<String> = scratch
        .check()?
        .findings
        .iter()
        .map(ToString::to_string)
        .collect();
    // `Exported` is reachable through the re-export; `NotExported` and the non-pub items are not.
    assert_eq!(
        found,
        [
            "src/hidden.rs:1: hidden::Exported: missing # Examples",
            "src/hidden.rs:1: hidden::Exported: missing summary",
            "src/lib.rs:20: visible: missing # Examples",
            "src/lib.rs:20: visible: missing # When not to use",
            "src/lib.rs:20: visible: missing # When to use",
            "src/lib.rs:20: visible: missing summary",
        ]
    );
    Ok(())
}

#[test]
fn unusable_input_is_an_error() -> TestResult {
    let scratch = Scratch::new("errors")?;
    // No file for a declared module.
    scratch.write("src/lib.rs", "//! x\npub mod missing;\n")?;
    let error = scratch
        .check()
        .err()
        .ok_or("a missing module file passed")?;
    assert!(error.contains("no file for `mod missing;`"), "{error}");
    // A syntax error.
    scratch.write("src/lib.rs", "pub fn (\n")?;
    assert!(scratch.check().is_err());
    // A `#[path]` module.
    scratch.write("src/lib.rs", "#[path = \"x.rs\"]\npub mod x;\n")?;
    let error = scratch.check().err().ok_or("a #[path] module passed")?;
    assert!(error.contains("#[path]"), "{error}");
    // A crate root that does not exist.
    assert!(check_crate(&scratch.base().join("nowhere/lib.rs"), scratch.base()).is_err());
    Ok(())
}

// ---- Macro-generated items (F2) --------------------------------------------------------

/// A documented key-type macro and its invocation, in the shape of core's `fixed_key!`.
const MACRO_CLEAN: &str = r"//! A fixture crate.
//!
//! # When to use
//!
//! Never.
//!
//! # When not to use
//!
//! Always.
//!
//! # Examples
//!
//! ```
//! let _ = 1;
//! ```

macro_rules! make_key {
    ($(#[$meta:meta])* $name:ident, $len:literal) => {
        $(#[$meta])*
        ///
        /// # Security
        ///
        /// Key material.
        ///
        /// # Examples
        ///
        /// ```
        /// let _ = 1;
        /// ```
        pub struct $name([u8; $len]);

        impl $name {
            /// Copies key bytes.
            ///
            /// # Errors
            ///
            /// `Err` if the slice has the wrong length.
            ///
            /// # Security
            ///
            /// The source slice is not zeroized.
            ///
            /// # Examples
            ///
            /// ```
            /// let _ = 1;
            /// ```
            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, ()> {
                let _ = bytes;
                Err(())
            }
        }
    };
}

make_key! {
    /// A demo key.
    DemoKey, 32
}
";

fn macro_findings(source: &str) -> Result<Vec<String>, String> {
    let scratch = Scratch::new(&format!("m{}", source.len()))?;
    scratch.write("src/lib.rs", source)?;
    Ok(scratch
        .check()?
        .findings
        .iter()
        .map(ToString::to_string)
        .collect())
}

#[test]
fn a_documented_macro_passes() -> TestResult {
    assert_eq!(macro_findings(MACRO_CLEAN)?, Vec::<String>::new());
    Ok(())
}

#[test]
fn an_undocumented_macro_generated_item_fails() -> TestResult {
    // The macro writes a struct and a function with no docs at all.
    let source = r"//! A fixture crate.
//!
//! # When to use
//!
//! Never.
//!
//! # When not to use
//!
//! Always.
//!
//! # Examples
//!
//! ```
//! let _ = 1;
//! ```

macro_rules! make {
    ($name:ident) => {
        pub struct $name;
        impl $name {
            pub fn go(&self) {}
        }
    };
}

make!(Thing);
";
    let found = macro_findings(source)?;
    let at = line(source, "macro_rules! make")?;
    for expected in [
        format!("src/lib.rs:{at}: make!::$name: missing summary"),
        format!("src/lib.rs:{at}: make!::$name: missing # Examples"),
        format!("src/lib.rs:{at}: make!::go: missing summary"),
        format!("src/lib.rs:{at}: make!::go: missing # Examples"),
    ] {
        assert!(found.contains(&expected), "{expected} not in {found:?}");
    }
    Ok(())
}

#[test]
fn a_key_macro_without_security_or_errors_fails() -> TestResult {
    // Dropping `# Security` from the struct and `# Errors` and `# Security` from the fn.
    let no_struct_security = MACRO_CLEAN.replacen(
        "        ///\n        /// # Security\n        ///\n        /// Key material.\n",
        "",
        1,
    );
    assert_ne!(no_struct_security, MACRO_CLEAN);
    let found = macro_findings(&no_struct_security)?;
    assert!(
        found
            .iter()
            .any(|f| f.ends_with("make_key!::$name: missing # Security")),
        "{found:?}"
    );

    let no_errors = MACRO_CLEAN.replacen("            /// # Errors\n            ///\n            /// `Err` if the slice has the wrong length.\n            ///\n", "", 1);
    assert_ne!(no_errors, MACRO_CLEAN);
    let found = macro_findings(&no_errors)?;
    assert!(
        found
            .iter()
            .any(|f| f.ends_with("make_key!::try_from_slice: missing # Errors")),
        "{found:?}"
    );

    let no_fn_security = MACRO_CLEAN.replacen("            /// # Security\n            ///\n            /// The source slice is not zeroized.\n            ///\n", "", 1);
    assert_ne!(no_fn_security, MACRO_CLEAN);
    let found = macro_findings(&no_fn_security)?;
    assert!(
        found
            .iter()
            .any(|f| f.ends_with("make_key!::try_from_slice: missing # Security")),
        "{found:?}"
    );

    // A runnable example is required of macro-generated items too.
    let ignored = MACRO_CLEAN.replacen(
        "        /// ```\n        /// let _ = 1;\n        /// ```\n        pub struct",
        "        /// ```ignore\n        /// let _ = 1;\n        /// ```\n        pub struct",
        1,
    );
    assert_ne!(ignored, MACRO_CLEAN);
    let found = macro_findings(&ignored)?;
    assert!(
        found
            .iter()
            .any(|f| f.contains("make_key!::$name: missing a runnable # Examples block")),
        "{found:?}"
    );
    Ok(())
}

#[test]
fn an_invocation_without_a_summary_fails() -> TestResult {
    let source = MACRO_CLEAN.replacen("    /// A demo key.\n", "", 1);
    let found = macro_findings(&source)?;
    assert!(
        found
            .iter()
            .any(|f| f.contains("DemoKey (make_key!): missing summary")),
        "{found:?}"
    );
    Ok(())
}

#[test]
fn an_item_macro_the_checker_cannot_read_fails_closed() -> TestResult {
    let source = format!("{CLEAN}\nexternal::generate_items!(Thing);\n");
    let at = line(&source, "external::generate_items")?;
    let found = findings(&source)?;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found.iter().all(|f| f.starts_with(&format!(
            "src/lib.rs:{at}: generate_items!: missing a macro the checker can read"
        ))),
        "{found:?}"
    );
    Ok(())
}

// ---- Fail-open cases of the macro rule (F4, F5) ------------------------------------------

/// The struct's `# Security` paragraph in `MACRO_CLEAN`'s transcriber.
const STRUCT_SECURITY: &str =
    "        ///\n        /// # Security\n        ///\n        /// Key material.\n";

#[test]
fn one_key_invocation_keeps_the_key_rule_for_a_mixed_macro() -> TestResult {
    // A second invocation names a type that is not key material; the transcriber's docs still
    // serve `DemoKey`, so they must carry `# Security`.
    let mixed =
        format!("{MACRO_CLEAN}\nmake_key! {{\n    /// A shared value.\n    DemoShared, 32\n}}\n");
    assert_eq!(macro_findings(&mixed)?, Vec::<String>::new());
    let no_security = mixed.replacen(STRUCT_SECURITY, "", 1);
    assert_ne!(no_security, mixed);
    let found = macro_findings(&no_security)?;
    assert!(
        found
            .iter()
            .any(|f| f.ends_with("make_key!::$name: missing # Security")),
        "{found:?}"
    );
    let no_fn_security = mixed.replacen("            /// # Security\n            ///\n            /// The source slice is not zeroized.\n            ///\n", "", 1);
    assert_ne!(no_fn_security, mixed);
    let found = macro_findings(&no_fn_security)?;
    assert!(
        found
            .iter()
            .any(|f| f.ends_with("make_key!::try_from_slice: missing # Security")),
        "{found:?}"
    );
    Ok(())
}

#[test]
fn an_invocation_in_a_private_module_follows_pub_use() -> TestResult {
    let root_use = "make_key! {\n    /// A demo key.\n    DemoKey, 32\n}\n";
    let private = MACRO_CLEAN.replacen(
        root_use,
        "mod keys {\n    make_key! {\n        /// A hidden key.\n        HiddenKey, 32\n    }\n}\n\npub use keys::HiddenKey;\n",
        1,
    );
    assert_ne!(private, MACRO_CLEAN);
    assert_eq!(macro_findings(&private)?, Vec::<String>::new());
    let no_security = private.replacen(STRUCT_SECURITY, "", 1);
    assert_ne!(no_security, private);
    let found = macro_findings(&no_security)?;
    assert!(
        found
            .iter()
            .any(|f| f.ends_with("make_key!::$name: missing # Security")),
        "{found:?}"
    );
    // Without the re-export the type is unreachable, like any private item.
    let unexported = no_security.replacen("pub use keys::HiddenKey;\n", "", 1);
    assert_ne!(unexported, no_security);
    assert_eq!(macro_findings(&unexported)?, Vec::<String>::new());
    Ok(())
}

#[test]
fn an_unreadable_macro_in_a_private_module_fails_closed() -> TestResult {
    let source = format!("{CLEAN}\nmod hidden {{\n    external::generate_items!(Thing);\n}}\n");
    let at = line(&source, "external::generate_items")?;
    let found = findings(&source)?;
    assert_eq!(
        found,
        vec![format!(
            "src/lib.rs:{at}: generate_items!: missing a macro the checker can read (it generates items, and is not a `macro_rules!` of this crate)"
        )]
    );
    Ok(())
}

#[test]
fn macros_inside_impl_and_trait_blocks_fail_closed() -> TestResult {
    let source = format!(
        "{CLEAN}\n/// A thing.\n///\n/// # Examples\n///\n/// ```\n/// let _ = 1;\n/// ```\npub struct Thing;\n\nimpl Thing {{\n    external::methods!();\n}}\n\n/// A trait.\n///\n/// # Examples\n///\n/// ```\n/// let _ = 1;\n/// ```\npub trait Doer {{\n    external::trait_methods!();\n}}\n"
    );
    let impl_at = line(&source, "external::methods")?;
    let trait_at = line(&source, "external::trait_methods")?;
    let found = findings(&source)?;
    let reason =
        "missing a macro the checker can read (it generates items inside an impl or trait block)";
    assert_eq!(
        found,
        vec![
            format!("src/lib.rs:{impl_at}: Thing::methods!: {reason}"),
            format!("src/lib.rs:{trait_at}: Doer::trait_methods!: {reason}"),
        ]
    );
    Ok(())
}
