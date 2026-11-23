#!/bin/bash
# The bindings gate (D65): builds the C ABI static library and the wasm package, then runs
# each language's tests, then checks the mobile targets. Run from anywhere; sections run in
# this order:
#   scripts/check-bindings.sh [build|ffi|go|js|browser|mobile]...   (no argument = all)
# `build` always rebuilds the artefacts (cargo is incremental, so an unchanged tree costs
# seconds); a section that consumes an artefact runs `build` first unless it already ran in
# this invocation, so no section reads a leftover artefact. Every tool check fails closed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

die() { echo "check-bindings: $*" >&2; exit 1; }

want_cbindgen="0.29.4"
want_go_min="1.26"
want_node_min="22.18"

# ---- version helpers ------------------------------------------------------------------
# `version_ge A B`: A >= B for dotted numeric versions.
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }

lock_version() { # version of a crate in Cargo.lock
    awk -v n="$1" '$0 == "name = \"" n "\"" { getline; gsub(/version = |"/, ""); print; exit }' Cargo.lock
}

target_dir() {
    if [ -n "${CARGO_TARGET_DIR:-}" ]; then echo "$CARGO_TARGET_DIR"; else echo "$ROOT/target"; fi
}

# ---- tool checks ----------------------------------------------------------------------
check_rust() {
    command -v rustc >/dev/null || die "rustc not found; install rustup"
    local want have
    want="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)"
    have="$(rustc --version | awk '{print $2}')"
    [ -n "$want" ] || die "no channel in rust-toolchain.toml"
    [ "$have" = "$want" ] || die "rustc is $have, rust-toolchain.toml pins $want (a distro cargo/rustc on PATH? put ~/.cargo/bin first)"
    [ "$(command -v cargo)" = "$(dirname "$(command -v rustc)")/cargo" ] || die "cargo ($(command -v cargo)) is not the one beside rustc ($(command -v rustc))"
}

check_cbindgen() {
    command -v cbindgen >/dev/null || die "cbindgen not found (want $want_cbindgen: cargo install --locked cbindgen@$want_cbindgen)"
    local have
    have="$(cbindgen --version | awk '{print $2}')"
    [ "$have" = "$want_cbindgen" ] || die "cbindgen is $have, want $want_cbindgen"
}

check_wasm_bindgen() {
    command -v wasm-bindgen >/dev/null || die "wasm-bindgen not found (cargo install --locked wasm-bindgen-cli@<version in Cargo.lock>)"
    local want have
    want="$(lock_version wasm-bindgen)"
    [ -n "$want" ] || die "wasm-bindgen not in Cargo.lock"
    have="$(wasm-bindgen --version | awk '{print $2}')"
    [ "$have" = "$want" ] || die "wasm-bindgen is $have, Cargo.lock has $want"
}

check_go() {
    command -v go >/dev/null || die "go not found (want >= $want_go_min)"
    local have
    have="$(go env GOVERSION | sed 's/^go//')"
    version_ge "${have%% *}" "$want_go_min" || die "go is $have, want >= $want_go_min"
    [ "$(go env CGO_ENABLED)" = "1" ] || die "cgo is disabled (CGO_ENABLED=$(go env CGO_ENABLED))"
}

check_node() {
    command -v node >/dev/null || die "node not found (want >= $want_node_min)"
    local have
    have="$(node --version | sed 's/^v//')"
    version_ge "$have" "$want_node_min" || die "node is $have, want >= $want_node_min"
    command -v pnpm >/dev/null || die "pnpm not found"
}

# ---- sections -------------------------------------------------------------------------
section_build() {
    check_rust
    check_wasm_bindgen
    echo "== build: C ABI static library (release)"
    cargo build -p lunecrypto-ffi --release
    echo "== build: wasm32 release build and wasm-bindgen outputs"
    cargo build -p lunecrypto-wasm --release --target wasm32-unknown-unknown
    local wasm
    wasm="$(target_dir)/wasm32-unknown-unknown/release/lunecrypto_wasm.wasm"
    [ -f "$wasm" ] || die "missing $wasm after the wasm32 build"
    rm -rf bindings/js/dist
    wasm-bindgen --target nodejs --out-dir bindings/js/dist/node --out-name lunecrypto_wasm "$wasm"
    # The nodejs output is CommonJS; its own package scope keeps it so under "type": "module".
    printf '{ "type": "commonjs" }\n' > bindings/js/dist/node/package.json
    wasm-bindgen --target web --out-dir bindings/js/dist/web --out-name lunecrypto_wasm "$wasm"
    BUILT=1
}

section_ffi() {
    check_cbindgen
    echo "== ffi: cargo test -p lunecrypto-ffi"
    cargo test -p lunecrypto-ffi
}

section_go() {
    check_go
    echo "== go: vet and test"
    (cd bindings/go && go vet ./... && go test -count=1 ./...)
}

pnpm_install() {
    (cd bindings/js && pnpm install --frozen-lockfile)
}

section_js() {
    check_node
    pnpm_install
    echo "== js: node --test"
    (cd bindings/js && node --test test/smoke.test.mjs)
}

section_mobile() {
    check_rust
    # D66: a staticlib needs no linker, so `cargo check` covers core, backend, facade and the
    # C ABI crate for the two mobile targets without an Apple SDK or an NDK.
    local target
    for target in aarch64-apple-ios aarch64-linux-android; do
        echo "== mobile: cargo check -p lunecrypto-ffi --target $target"
        cargo check -p lunecrypto-ffi --target "$target"
    done
}

section_browser() {
    check_node
    pnpm_install
    echo "== browser: headless Chromium round trips"
    (cd bindings/js && node test/browser.mjs)
}

# ---- driver ---------------------------------------------------------------------------
BUILT=0
sections=("$@")
[ ${#sections[@]} -gt 0 ] || sections=(build ffi go js browser mobile)

for s in "${sections[@]}"; do
    case "$s" in
        build|ffi|go|js|browser|mobile) ;;
        *) die "unknown section '$s' (build|ffi|go|js|browser|mobile)" ;;
    esac
done

# Put the sections in canonical order and make sure `build` runs first when anything
# consumes an artefact.
ordered=()
for s in build ffi go js browser mobile; do
    for w in "${sections[@]}"; do
        if [ "$w" = "$s" ]; then ordered+=("$s"); break; fi
    done
done
# `mobile` only runs `cargo check`; every other section consumes a built artefact.
needs_build=0
for s in "${ordered[@]}"; do
    [ "$s" = mobile ] || needs_build=1
done
if [ "$needs_build" = 1 ] && [ "${ordered[0]}" != "build" ]; then
    ordered=(build "${ordered[@]}")
fi

for s in "${ordered[@]}"; do
    if [ "$s" = build ] && [ "$BUILT" = 1 ]; then continue; fi
    "section_$s"
done
echo "check-bindings: ok (${ordered[*]})"
