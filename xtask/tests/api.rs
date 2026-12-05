//! Known-answer tests for `cargo xtask api` (D108): each renderer on fixture text, with the
//! facts that must change a frozen line and the ones that must not, and the check itself on a
//! scratch repository.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use xtask::api::goldens::{render_goldens, sha256_hex};
use xtask::api::rust::{Rendered, render_crate};
use xtask::api::{SURFACES, Surfaces, c, check_with, go, ts};

type TestResult = Result<(), String>;

/// A scratch directory, removed (only itself) on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Result<Self, String> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lunecrypto-api-test-{}-{n}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(Self(dir))
    }

    fn write(&self, relative: &str, text: &str) -> Result<(), String> {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(path, text).map_err(|e| e.to_string())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Renders a fixture crate named `fx` made of `files` (relative to `src/`, `lib.rs` first).
fn rust(name: &str, files: &[(&str, &str)]) -> Result<Rendered, String> {
    let dir = Scratch::new(name)?;
    for (path, text) in files {
        dir.write(&format!("src/{path}"), text)?;
    }
    render_crate("fx", &dir.0.join("src/lib.rs"))
}

fn lib(text: &str) -> Result<Rendered, String> {
    rust("lib", &[("lib.rs", text)])
}

fn has(set: &BTreeSet<String>, needle: &str) -> bool {
    set.iter().any(|l| l.contains(needle))
}

/// The frozen lines of `base` that `now` no longer has.
fn dropped(base: &Rendered, now: &Rendered) -> Vec<String> {
    base.lines.difference(&now.lines).cloned().collect()
}

fn only_adds(base: &Rendered, now: &Rendered) -> bool {
    dropped(base, now).is_empty() && base.lines != now.lines
}

#[test]
fn a_changed_parameter_type_drops_a_baseline_line() -> TestResult {
    let v1 = lib("pub fn f(a: u8) -> u8 { a }")?;
    let v2 = lib("pub fn f(a: u16) -> u8 { 0 }")?;
    let gone = dropped(&v1, &v2);
    assert_eq!(gone, ["fx::f fn f(a: u8) -> u8"]);
    Ok(())
}

/// F4: rustfmt's trailing comma is formatting. A signature on one line and the same signature
/// broken over lines (as rustfmt does past its width) are one frozen line, so moving an item or
/// a toolchain bump cannot make a frozen line look removed.
#[test]
fn a_signature_on_one_line_and_over_several_lines_is_one_line() -> TestResult {
    let one = lib(
        "pub fn f<T: Clone>(key: &[u8], aad: &[u8]) -> Result<Vec<u8>, E> where T: Send { x }\n\
         pub struct S;\nimpl S { pub fn g(&self, a: u8, b: u8) -> u8 { a } }\n",
    )?;
    let many = lib(
        "pub fn f<T: Clone,>(\n    key: &[u8],\n    aad: &[u8],\n) -> Result<\n    Vec<u8>,\n    E,\n>\nwhere\n    T: Send,\n{ x }\n\
         pub struct S;\nimpl S {\n    pub fn g(\n        &self,\n        a: u8,\n        b: u8,\n    ) -> u8 { a }\n}\n",
    )?;
    assert_eq!(one.lines, many.lines);
    assert!(
        one.lines
            .iter()
            .all(|l| !l.contains(",)") && !l.contains(",>")),
        "{:?}",
        one.lines
    );
    // a real change still drops the line
    let changed = lib(
        "pub fn f<T: Clone>(key: &[u8], aad: &[u8]) -> Result<Vec<u8>, E> where T: Sync { x }\n\
         pub struct S;\nimpl S { pub fn g(&self, a: u8, b: u8) -> u8 { a } }\n",
    )?;
    let gone = dropped(&one, &changed);
    assert_eq!(gone.len(), 1, "{gone:?}");
    assert!(gone.iter().all(|l| l.contains("where T: Send")), "{gone:?}");
    Ok(())
}

/// The comma of a one-element tuple is part of the type: `(u8,)` is not `(u8)`.
#[test]
fn the_comma_of_a_one_element_tuple_is_kept() -> TestResult {
    let tuple = lib("pub fn f() -> (u8,) { (0,) }")?;
    let plain = lib("pub fn f() -> (u8) { 0 }")?;
    assert!(has(&tuple.lines, "fn f() -> (u8,)"), "{:?}", tuple.lines);
    assert!(has(&plain.lines, "fn f() -> (u8)"), "{:?}", plain.lines);
    assert_ne!(tuple.lines, plain.lines);
    Ok(())
}

#[test]
fn a_removed_pub_a_removed_variant_and_an_added_fn() -> TestResult {
    let v1 = lib("pub fn f() {} pub enum E { A, B }")?;
    let no_pub = lib("fn f() {} pub enum E { A, B }")?;
    assert_eq!(dropped(&v1, &no_pub), ["fx::f fn f()"]);
    let no_variant = lib("pub fn f() {} pub enum E { A }")?;
    let gone = dropped(&v1, &no_variant);
    assert!(gone.contains(&"fx::E::B".to_string()), "{gone:?}");
    assert!(
        gone.contains(&"fx::E exhaustive {A, B}".to_string()),
        "{gone:?}"
    );
    let added = lib("pub fn f() {} pub fn g() {} pub enum E { A, B }")?;
    assert!(only_adds(&v1, &added));
    Ok(())
}

#[test]
fn a_cfg_gated_item_carries_its_cfg() -> TestResult {
    let v = lib(
        "#[cfg(feature = \"x\")]\npub fn g() {}\n#[cfg(feature = \"x\")]\npub mod m { pub fn h() {} }",
    )?;
    assert!(
        v.lines.contains("fx::g fn g() @cfg(feature = \"x\")"),
        "{:?}",
        v.lines
    );
    assert!(v.lines.contains("fx::m mod @cfg(feature = \"x\")"));
    assert!(v.lines.contains("fx::m::h fn h() @cfg(feature = \"x\")"));
    // Removing the cfg changes the line (it is reported, then judged by a person).
    let plain = lib("pub fn g() {}")?;
    assert!(!dropped(&v, &plain).is_empty());
    Ok(())
}

#[test]
fn exhaustive_types_list_their_members_and_non_exhaustive_ones_do_not() -> TestResult {
    let v1 = lib(
        "pub enum E { A }\n#[non_exhaustive] pub enum N { A }\npub struct S { pub a: u8 }\n#[non_exhaustive] pub struct T { pub a: u8 }\npub struct P { pub a: u8, b: u8 }",
    )?;
    assert!(v1.lines.contains("fx::E exhaustive {A}"));
    assert!(v1.lines.contains("fx::S exhaustive {a: u8}"));
    assert!(!has(&v1.lines, "fx::N exhaustive"));
    assert!(!has(&v1.lines, "fx::T exhaustive"));
    assert!(
        !has(&v1.lines, "fx::P exhaustive"),
        "a private field: not exhaustive"
    );
    // A variant on an exhaustive enum, a field on an exhaustive struct: a frozen line goes.
    let v2 = lib(
        "pub enum E { A, B }\n#[non_exhaustive] pub enum N { A, B }\npub struct S { pub a: u8, pub b: u8 }\n#[non_exhaustive] pub struct T { pub a: u8, pub b: u8 }\npub struct P { pub a: u8, b: u8, c: u8 }",
    )?;
    let gone = dropped(&v1, &v2);
    assert!(
        gone.contains(&"fx::E exhaustive {A}".to_string()),
        "{gone:?}"
    );
    assert!(
        gone.contains(&"fx::S exhaustive {a: u8}".to_string()),
        "{gone:?}"
    );
    assert_eq!(gone.len(), 2, "the non-exhaustive types only add: {gone:?}");
    // Adding `non_exhaustive` drops the exhaustive line; removing it only adds.
    let marked = lib("#[non_exhaustive] pub enum E { A }")?;
    let plain = lib("pub enum E { A }")?;
    assert_eq!(dropped(&plain, &marked), ["fx::E exhaustive {A}"]);
    assert!(only_adds(&marked, &plain));
    Ok(())
}

#[test]
fn a_required_trait_member_is_a_break_and_a_provided_one_is_not() -> TestResult {
    let v1 = lib("pub trait T { fn a(&self); fn b(&self) {} }")?;
    assert!(v1.lines.contains("fx::T required {a}"));
    let required = lib("pub trait T { fn a(&self); fn b(&self) {} fn c(&self); }")?;
    assert_eq!(dropped(&v1, &required), ["fx::T required {a}"]);
    let provided = lib("pub trait T { fn a(&self); fn b(&self) {} fn c(&self) {} }")?;
    assert!(only_adds(&v1, &provided));
    let assoc = lib("pub trait T { fn a(&self); fn b(&self) {} type X; const N: usize; }")?;
    assert_eq!(dropped(&v1, &assoc), ["fx::T required {a}"]);
    assert!(assoc.lines.contains("fx::T required {a, const N, type X}"));
    Ok(())
}

#[test]
fn derives_have_a_line_each_and_docs_and_must_use_are_not_rendered() -> TestResult {
    let v1 = lib("/// Doc.\n#[derive(Debug, Clone)] pub struct S;")?;
    assert!(v1.lines.contains("fx::S derive Debug"));
    assert!(v1.lines.contains("fx::S derive Clone"));
    let fewer = lib("#[derive(Debug)] pub struct S;")?;
    assert_eq!(dropped(&v1, &fewer), ["fx::S derive Clone"]);
    let more = lib("#[derive(Debug, Clone, Copy)] pub struct S;")?;
    assert!(only_adds(&v1, &more));
    let docs = lib(
        "/// A different doc.\n///\n/// More.\n#[must_use]\n#[derive(Debug, Clone)]\npub struct S;",
    )?;
    assert_eq!(v1, docs, "a doc or must_use change changes nothing");
    let repr = lib("#[repr(u8)] pub enum R { A = 1 }")?;
    assert!(repr.lines.contains("fx::R enum @repr(u8)"));
    assert!(repr.lines.contains("fx::R::A = 1"));
    Ok(())
}

#[test]
fn inherent_methods_are_keyed_by_the_type_however_the_impl_spells_it() -> TestResult {
    let short = rust(
        "short",
        &[
            (
                "lib.rs",
                "pub mod x;\npub use x::Foo;\nimpl Foo { pub fn a(&self) {} }",
            ),
            ("x.rs", "pub struct Foo;"),
        ],
    )?;
    let long = rust(
        "long",
        &[
            (
                "lib.rs",
                "pub mod x;\npub use x::Foo;\nimpl crate::x::Foo { pub fn a(&self) {} }",
            ),
            ("x.rs", "pub struct Foo;"),
        ],
    )?;
    assert!(
        short.lines.contains("fx::Foo::a fn a(&self)"),
        "{:?}",
        short.lines
    );
    assert_eq!(short, long);
    Ok(())
}

#[test]
fn a_hidden_exported_macro_is_listed_as_excluded_and_unhiding_moves_it() -> TestResult {
    let hidden = lib(
        "pub fn keep() {}\n#[doc(hidden)]\n#[macro_export]\nmacro_rules! m { () => {}; ($x:expr) => {}; }",
    )?;
    assert_eq!(
        hidden.excluded.iter().collect::<Vec<_>>(),
        ["fx::m macro_rules"]
    );
    assert!(!has(&hidden.lines, "macro_rules"), "{:?}", hidden.lines);
    let shown =
        lib("pub fn keep() {}\n#[macro_export]\nmacro_rules! m { () => {}; ($x:expr) => {}; }")?;
    assert!(shown.excluded.is_empty());
    assert!(
        shown.lines.contains("fx::m macro_rules arm ()"),
        "{:?}",
        shown.lines
    );
    assert!(shown.lines.contains("fx::m macro_rules arm ($x: expr)"));
    Ok(())
}

#[test]
fn a_changed_arm_of_an_exported_macro_changes_its_line() -> TestResult {
    let v1 =
        lib("#[macro_export]\nmacro_rules! m { ($a:ident) => {}; ($a:ident, $b:ident) => {}; }")?;
    let v2 =
        lib("#[macro_export]\nmacro_rules! m { ($a:ident) => {}; ($a:ident, $b:expr) => {}; }")?;
    assert_eq!(
        dropped(&v1, &v2),
        ["fx::m macro_rules arm ($a: ident, $b: ident)"]
    );
    Ok(())
}

const KEY_MACRO: &str = "macro_rules! key {\n    ($(#[$meta:meta])* $name:ident, $len:literal) => {\n        $(#[$meta])*\n        pub struct $name([u8; $len]);\n        impl $name {\n            pub const fn from_bytes(bytes: [u8; $len]) -> Self { Self(bytes) }\n            pub fn generate(rng: &mut dyn $crate::Rng) -> Result<Self, $crate::Error> { x }\n        }\n        impl ::core::fmt::Debug for $name { fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result { x } }\n    };\n}\n";

#[test]
fn a_local_macro_is_expanded_and_its_items_are_frozen() -> TestResult {
    let src = format!(
        "{KEY_MACRO}key! {{\n    /// A key.\n    #[derive(Clone)]\n    AKey, 32\n}}\nkey! {{ BKey, 16 }}\npub trait Rng {{}}\npub enum Error {{ X }}"
    );
    let v = lib(&src)?;
    assert!(v.lines.contains("fx::AKey struct"), "{:?}", v.lines);
    assert!(v.lines.contains("fx::AKey derive Clone"));
    assert!(
        v.lines
            .contains("fx::AKey::from_bytes const fn from_bytes(bytes: [u8;32]) -> Self")
    );
    assert!(
        v.lines
            .contains("fx::BKey::from_bytes const fn from_bytes(bytes: [u8;16]) -> Self")
    );
    assert!(
        v.lines
            .contains("fx::AKey::generate fn generate(rng: &mut dyn Rng) -> Result<Self, Error>")
    );
    assert!(v.lines.contains("fx impl core::fmt::Debug for AKey"));
    // Changing the transcriber changes the frozen lines of every invocation.
    let changed = lib(&src.replace("pub const fn from_bytes", "pub fn from_bytes"))?;
    assert!(dropped(&v, &changed).len() >= 2);
    Ok(())
}

#[test]
fn a_nonlocal_macro_is_fine_in_a_test_module_and_an_error_in_a_public_module() -> TestResult {
    let test_mod = lib(
        "pub fn f() {}\n#[cfg(test)]\nmod tests {\n    other_macro!(Plain);\n    other_macro! { A, B }\n}",
    )?;
    assert!(test_mod.lines.contains("fx::f fn f()"));
    // The same, in a test module that is not cfg-gated but private: ignored too.
    let private = lib("pub fn f() {}\nmod helper { other_macro!(Plain); }")?;
    assert!(private.lines.contains("fx::f fn f()"));
    // In a public module the items it generates cannot be frozen: fail closed.
    let public = lib("pub fn f() {}\npub mod p { other_macro!(Plain); }");
    let message = public.err().ok_or("a public non-local macro must fail")?;
    assert!(message.contains("other_macro"), "{message}");
    // A local macro invoked in a test module is not expanded (its output is not API).
    let local_in_test = lib(
        "macro_rules! mk { ($n:ident) => { pub struct $n; }; }\n#[cfg(test)]\nmod tests { mk!(T); }\npub fn f() {}",
    )?;
    assert!(!has(&local_in_test.lines, "T struct"));
    Ok(())
}

#[test]
fn two_facts_that_render_alike_are_an_error() -> TestResult {
    let result = lib("pub struct S;\nimpl S { pub fn a(&self) {} }\nimpl S { pub fn a(&self) {} }");
    let message = result.err().ok_or("a duplicate line must not pass")?;
    assert!(message.contains("same line"), "{message}");
    Ok(())
}

#[test]
fn the_real_tree_renders_with_the_test_module_macros_present() -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for file in ["kex.rs", "sealed_box.rs"] {
        let source = fs::read_to_string(root.join("crates/lunecrypto-core/src").join(file))
            .map_err(|e| e.to_string())?;
        assert!(
            source.contains("hooks!("),
            "{file} no longer invokes hooks!"
        );
    }
    let core = render_crate(
        "lunecrypto_core",
        &root.join("crates/lunecrypto-core/src/lib.rs"),
    )?;
    assert!(
        core.lines
            .contains("lunecrypto_core::aead::XChaCha20Poly1305Key struct")
    );
    assert!(
        core.lines
            .iter()
            .any(|l| l.starts_with("lunecrypto_core::XChaCha20Poly1305Key::from_bytes "))
    );
    let session = render_crate(
        "lunecrypto_session",
        &root.join("crates/lunecrypto-session/src/lib.rs"),
    )?;
    assert!(
        session
            .excluded
            .contains("lunecrypto_session::doctest_suite macro_rules")
    );
    assert!(!has(&session.lines, "doctest_suite"));
    Ok(())
}

// ---- C, TypeScript, Go and goldens ------------------------------------------------------

const HEADER: &str = "#define LC_OK 0\ntypedef struct {\n  // c\n  uint8_t bytes[LC_N];\n} lc_key_t;\nint32_t lc_a(const lc_key_t *key,\n             size_t n);\nint32_t lc_b(size_t n);\n";

#[test]
fn c_a_changed_prototype_drops_a_line_and_reordering_and_comments_change_nothing() -> TestResult {
    let base = c::render_header(HEADER)?;
    let changed = c::render_header(&HEADER.replace(
        "size_t n);\nint32_t lc_b",
        "size_t n, size_t m);\nint32_t lc_b",
    ))?;
    let gone: Vec<_> = base.difference(&changed).collect();
    assert_eq!(gone, ["int32_t lc_a(const lc_key_t *key, size_t n)"]);
    let reordered = "int32_t lc_b(size_t n);\nint32_t lc_a(const lc_key_t *key,\n             size_t n);\n#define LC_OK 0\ntypedef struct {\n  uint8_t bytes[LC_N];\n} lc_key_t;\n";
    assert_eq!(c::render_header(reordered)?, base);
    let comments = format!("/* new comment */\n// another\n{HEADER}");
    assert_eq!(c::render_header(&comments)?, base);
    // A #define value and a struct field are frozen.
    let value = c::render_header(&HEADER.replace("LC_OK 0", "LC_OK 1"))?;
    assert_eq!(base.difference(&value).count(), 1);
    let field = c::render_header(&HEADER.replace("bytes[LC_N]", "bytes[LC_N]; uint8_t more"))?;
    assert_eq!(base.difference(&field).count(), 1);
    Ok(())
}

const DTS: &str = "/** doc */\nexport class K {\n  private constructor();\n  free(): void;\n  static fromBytes(b: Uint8Array): K;\n}\nexport function f(a: number): string;\nexport function g(): void;\n";

#[test]
fn ts_a_changed_signature_drops_a_line_and_reordering_and_comments_change_nothing() -> TestResult {
    let base = ts::render_dts(DTS)?;
    let changed = ts::render_dts(&DTS.replace("f(a: number)", "f(a: string)"))?;
    let gone: Vec<_> = base.difference(&changed).collect();
    assert_eq!(gone, ["export function f(a: number): string"]);
    let member =
        ts::render_dts(&DTS.replace("fromBytes(b: Uint8Array)", "fromBytes(b: number[])"))?;
    assert_eq!(base.difference(&member).count(), 1);
    let reordered = "export function g(): void;\nexport function f(a: number): string;\nexport class K {\n  static fromBytes(b: Uint8Array): K;\n  free(): void;\n  private constructor();\n}\n";
    assert_eq!(ts::render_dts(reordered)?, base);
    let comments = format!(
        "/* a */\n// b\n{}",
        DTS.replace("/** doc */", "/** other doc\n * more */")
    );
    assert_eq!(ts::render_dts(&comments)?, base);
    assert!(
        ts::render_dts("export class K {\n  free(): void;\n").is_err(),
        "unclosed"
    );
    Ok(())
}

fn go_surface(name: &str, files: &[(&str, &str)]) -> Result<BTreeSet<String>, String> {
    let dir = Scratch::new(name)?;
    for (path, text) in files {
        dir.write(path, text)?;
    }
    let tool = Path::new(env!("CARGO_MANIFEST_DIR")).join("go-api");
    go::render_go(&tool, &dir.0)
}

const GO_SRC: &str = "// Package p.\npackage p\n\n// F does a thing.\nfunc F(a int, b string) error { return nil }\n\nfunc hidden() {}\n\ntype K struct {\n\tX int\n\ty int\n}\n\nfunc (k *K) M(n int) int { return n }\n\ntype I interface {\n\tA() int\n\tB(s string)\n}\n\nconst (\n\tA = 1\n\tB = 2\n)\n\nvar V int\n";

#[test]
fn go_a_changed_signature_drops_a_line_and_reordering_and_comments_change_nothing() -> TestResult {
    let base = go_surface("go-base", &[("go.mod", "module m\n"), ("p/p.go", GO_SRC)])?;
    assert!(
        base.contains("lunecrypto/go/p func F(a int, b string) error"),
        "{base:?}"
    );
    assert!(base.contains("lunecrypto/go/p method (*K) M(n int) int"));
    assert!(base.contains("lunecrypto/go/p type K struct field X int"));
    assert!(
        base.contains("lunecrypto/go/p const A = 1 (iota 0)")
            || base.contains("lunecrypto/go/p const A = 1")
    );
    assert!(base.contains("lunecrypto/go/p type I interface exhaustive {A() int; B(s string)}"));
    assert!(
        !base
            .iter()
            .any(|l| l.contains("hidden") || l.contains("field y"))
    );
    let changed = go_surface(
        "go-changed",
        &[(
            "p/p.go",
            &GO_SRC.replace("a int, b string", "a int, b []byte"),
        )],
    )?;
    let gone: Vec<_> = base.difference(&changed).collect();
    assert_eq!(gone, ["lunecrypto/go/p func F(a int, b string) error"]);
    let iface = go_surface(
        "go-iface",
        &[(
            "p/p.go",
            &GO_SRC.replace("\tB(s string)\n", "\tB(s string)\n\tC()\n"),
        )],
    )?;
    assert!(base.difference(&iface).any(|l| l.contains("exhaustive")));
    let value = go_surface("go-value", &[("p/p.go", &GO_SRC.replace("A = 1", "A = 3"))])?;
    assert_eq!(base.difference(&value).count(), 1);
    // Reordering declarations, a comment-only change, an internal package and a test file
    // change nothing.
    let reordered = "package p\nvar V int\nconst (\n\tA = 1\n\tB = 2\n)\ntype I interface {\n\tB(s string)\n\tA() int\n}\nfunc (k *K) M(n int) int { return n }\ntype K struct {\n\tX int\n\ty int\n}\nfunc hidden() {}\nfunc F(a int, b string) error { return nil }\n";
    let same = go_surface(
        "go-same",
        &[
            ("p/p.go", reordered),
            ("p/internal/q.go", "package q\nfunc Hidden() {}\n"),
            ("p/p_test.go", "package p\nfunc TestOnly() {}\n"),
        ],
    )?;
    assert_eq!(same, base);
    Ok(())
}

#[test]
fn goldens_a_one_byte_change_changes_the_line() -> TestResult {
    let dir = Scratch::new("goldens")?;
    dir.write("a.json", "{\"x\": 1}\n")?;
    dir.write("b/c.txt", "abc")?;
    let base = render_goldens(&dir.0)?;
    assert_eq!(base.len(), 2);
    assert!(base.contains(&format!("{} b/c.txt", sha256_hex(b"abc"))));
    dir.write("b/c.txt", "abd")?;
    let changed = render_goldens(&dir.0)?;
    assert_eq!(base.difference(&changed).count(), 1);
    assert!(render_goldens(&Scratch::new("goldens-empty")?.0).is_err());
    Ok(())
}

// ---- The check --------------------------------------------------------------------------

fn surfaces(texts: &[(&str, &str)]) -> Surfaces {
    texts
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

const BASE: [(&str, &str); 6] = [
    ("c", "int a(void)\n"),
    ("go", "func A\n"),
    ("goldens", "00 g.json\n"),
    ("rust", "fx::a\nfx::b\n"),
    ("ts", "export function a(): void\n"),
    ("excluded", "fx::hidden fn\n"),
];

/// A scratch repository holding `api/` and the baseline of `BASE`; returns it with the pinned
/// hashes.
fn repo(name: &str) -> Result<(Scratch, Vec<(String, String)>), String> {
    let dir = Scratch::new(name)?;
    let mut pinned = Vec::new();
    for (surface, text) in BASE {
        dir.write(&format!("api/{surface}.txt"), text)?;
        if surface != "excluded" {
            dir.write(&format!("api/baseline-1.0.0/{surface}.txt"), text)?;
            pinned.push((surface.to_string(), sha256_hex(text.as_bytes())));
        }
    }
    Ok((dir, pinned))
}

fn check(dir: &Scratch, current: &Surfaces, pinned: &[(String, String)]) -> Vec<String> {
    let pairs: Vec<(&str, &str)> = pinned
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    check_with(&dir.0, current, &pairs)
}

#[test]
fn the_check_passes_when_nothing_changed() -> TestResult {
    let (dir, pinned) = repo("check-clean")?;
    assert_eq!(check(&dir, &surfaces(&BASE), &pinned), Vec::<String>::new());
    assert_eq!(SURFACES.len(), 5);
    Ok(())
}

#[test]
fn an_addition_fails_until_the_snapshot_is_regenerated_and_then_passes() -> TestResult {
    let (dir, pinned) = repo("check-add")?;
    let mut now = surfaces(&BASE);
    now.insert("rust".to_string(), "fx::a\nfx::b\nfx::c\n".to_string());
    let problems = check(&dir, &now, &pinned);
    assert_eq!(problems.len(), 1, "{problems:?}");
    let problem = problems.join("\n");
    assert!(problem.contains("api/rust.txt") && problem.contains("cargo xtask api"));
    assert!(problem.contains("fx::c"), "names the added line: {problem}");
    // After `cargo xtask api` the committed snapshot has it; the baseline is still a subset.
    dir.write("api/rust.txt", "fx::a\nfx::b\nfx::c\n")?;
    assert_eq!(check(&dir, &now, &pinned), Vec::<String>::new());
    Ok(())
}

#[test]
fn a_removed_or_changed_line_fails_even_after_regeneration() -> TestResult {
    let (dir, pinned) = repo("check-break")?;
    let mut now = surfaces(&BASE);
    now.insert("rust".to_string(), "fx::a\nfx::b2\n".to_string());
    dir.write("api/rust.txt", "fx::a\nfx::b2\n")?; // regenerated: equality holds
    let problems = check(&dir, &now, &pinned);
    assert_eq!(problems.len(), 1, "{problems:?}");
    let problem = problems.join("\n");
    assert!(problem.contains("frozen in 1.0.0") && problem.contains("fx::b"));
    assert!(problem.contains("major version"));
    Ok(())
}

#[test]
fn an_edited_baseline_fails_its_pinned_hash() -> TestResult {
    let (dir, pinned) = repo("check-hash")?;
    // Edit the baseline and regenerate to match: the pinned hash still catches it.
    dir.write("api/baseline-1.0.0/rust.txt", "fx::a\n")?;
    let problems = check(&dir, &surfaces(&BASE), &pinned);
    assert_eq!(problems.len(), 1, "{problems:?}");
    let problem = problems.join("\n");
    assert!(problem.contains("baseline-1.0.0/rust.txt") && problem.contains("pinned"));
    Ok(())
}

#[test]
fn excluded_must_equal_the_regenerated_list_and_a_missing_file_is_a_problem() -> TestResult {
    let (dir, pinned) = repo("check-excluded")?;
    let mut now = surfaces(&BASE);
    now.insert(
        "excluded".to_string(),
        "fx::hidden fn\nfx::more fn\n".to_string(),
    );
    let problems = check(&dir, &now, &pinned);
    assert_eq!(problems.len(), 1, "{problems:?}");
    let problem = problems.join("\n");
    assert!(problem.contains("excluded.txt") && problem.contains("fx::more"));
    fs::remove_file(dir.0.join("api/c.txt")).map_err(|e| e.to_string())?;
    let problems = check(&dir, &surfaces(&BASE), &pinned);
    assert!(
        problems.iter().any(|p| p.contains("api/c.txt")),
        "{problems:?}"
    );
    Ok(())
}
