#!/bin/bash
# The bindings gate (D65): builds the C ABI static library and the wasm package, then runs
# each language's tests, then checks the mobile targets. Run from anywhere; sections run in
# this order:
#   scripts/check-bindings.sh [build|ffi|go|js|js-reduced|browser|mobile]...   (no argument = all)
#   scripts/check-bindings.sh libs   (prints the link flags of the static library and exits;
#                                      `cargo xtask examples` links its C examples with them)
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

# The libraries the Rust standard library needs when a C program links the static library,
# read from rustc at run time (they differ per host), duplicates dropped in order. The C
# driver links libc (libSystem on macOS) itself, so those two are left out.
native_static_libs() {
    local line
    line="$(cargo rustc -p lunecrypto-ffi --release --lib --crate-type staticlib -- --print native-static-libs 2>&1 \
        | sed -n 's/^note: native-static-libs: //p' | tail -n 1)"
    [ -n "$line" ] || die "rustc printed no native-static-libs for lunecrypto-ffi"
    printf '%s\n' "$line" | sed 's/-framework /-framework_/g' | tr ' ' '\n' | awk 'NF && !seen[$0]++ && $0 != "-lc" && $0 != "-lSystem"' \
        | sed 's/^-framework_/-framework /' | tr '\n' ' '
}

section_ffi() {
    check_cbindgen
    command -v "${CC:-cc}" >/dev/null || die "no C compiler (cc)"
    command -v "${CXX:-c++}" >/dev/null || die "no C++ compiler (c++)"
    local header=bindings/c/include/lunecrypto.h
    echo "== ffi: cbindgen --verify (the committed header is what cbindgen generates)"
    cbindgen --config crates/lunecrypto-ffi/cbindgen.toml --crate lunecrypto-ffi --output "$header" --verify
    echo "== ffi: cargo test -p lunecrypto-ffi"
    cargo test -p lunecrypto-ffi
    echo "== ffi: consumed pairing handles and a dropped ES256 key keep no secret (release: a debug build does not show it)"
    local wipe
    if ! wipe="$(cargo test -p lunecrypto-ffi --release --lib pairing_wipe)"; then
        printf '%s\n' "$wipe" >&2
        die "the pairing_wipe test failed"
    fi
    printf '%s\n' "$wipe"
    # A filter that matches no test exits 0, so the count is checked too.
    grep -q '^test result: ok\. 2 passed;' <<<"$wipe" || die "the pairing_wipe filter did not run exactly two tests"
    echo "== ffi: C and C++ suites"
    local lib libs tmp
    lib="$(target_dir)/release/liblunecrypto_ffi.a"
    [ -f "$lib" ] || die "missing $lib (run the build section)"
    # shellcheck disable=SC2207
    libs=($(native_static_libs))
    tmp="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '$tmp'" RETURN
    local cflags=(-std=c11 -Wall -Wextra -Werror -pedantic -Ibindings/c/include)
    "${CC:-cc}" "${cflags[@]}" bindings/c/tests/abi.c "$lib" "${libs[@]}" -o "$tmp/abi"
    "${CC:-cc}" "${cflags[@]}" bindings/c/tests/vectors.c "$lib" "${libs[@]}" -o "$tmp/vectors"
    "${CXX:-c++}" -std=c++17 -Wall -Wextra -Werror -Ibindings/c/include bindings/c/tests/cpp_smoke.cpp "$lib" "${libs[@]}" -o "$tmp/cpp_smoke"
    "$tmp/abi"
    "$tmp/cpp_smoke"
    # The primitives file (D63), the session file (D78), the MLS file (D97), the pairing file
    # and the signature and MAC file, each with the op its instrument checks start from.
    local vectors op lines ran
    for vectors in crates/lunecrypto-testkit/goldens/cross_language_v1.txt:hash_sha256_digest \
        crates/lunecrypto-testkit/goldens/session_cross_language_v1.txt:session_message_session_id \
        crates/lunecrypto-testkit/goldens/mls_cross_language_v1.txt:mls_member_fingerprint \
        crates/lunecrypto-testkit/goldens/pairing_cross_language_v1.txt:pairing_respond \
        crates/lunecrypto-testkit/goldens/sign_mac_cross_language_v1.txt:sign_mldsa44_verify; do
        op="${vectors##*:}"
        vectors="${vectors%:*}"
        lines="$(grep -vc '^#' "$vectors")"
        ran="$("$tmp/vectors" "$vectors" | sed -n 's/^cases: //p')"
        [ "$ran" = "$lines" ] || die "the C runner ran $ran cases of $vectors, the file has $lines"
        echo "vectors (C): $ran cases ($(basename "$vectors"))"
        # Instrument checks: the runner must refuse an unknown op, a wrong expectation and a
        # malformed line, and accept an unchanged line (so a green run means something).
        grep -v '^#' "$vectors" | awk -v op="$op" '$1 == op && $NF != "ERR:1" && !done { print; done = 1 }' > "$tmp/good.txt"
        [ -s "$tmp/good.txt" ] || die "no positive $op line in $vectors"
        "$tmp/vectors" "$tmp/good.txt" >/dev/null || die "the C runner refused a good $op line"
        sed "s/^$op/${op}x/" "$tmp/good.txt" > "$tmp/unknown.txt"
        awk '{ $NF = "00"; print }' "$tmp/good.txt" > "$tmp/wrong.txt"
        printf '%s\n' "$op" > "$tmp/short.txt"
        local bad
        for bad in unknown wrong short; do
            if "$tmp/vectors" "$tmp/$bad.txt" >/dev/null 2>&1; then
                die "the C runner accepted a $bad $op line"
            fi
        done
    done
}

section_go() {
    check_go
    # The cgo pointer checks stay at their default (on); a GODEBUG that disables them would
    # hide exactly the mistakes this section exists to find.
    case ",${GODEBUG:-}," in
        *cgocheck=0*) die "GODEBUG=${GODEBUG} turns the cgo pointer checks off" ;;
    esac
    echo "== go: gofmt, vet and test -race"
    local unformatted
    unformatted="$(cd bindings/go && gofmt -l .)"
    [ -z "$unformatted" ] || die "gofmt would change: $unformatted"
    # `import "C"` and `unsafe` outside internal/ffi are refused by TestNoUnsafeOrCgoOutsideInternalFFI
    # (it parses the imports, so a mention in a comment or a string does not count).
    (cd bindings/go && go vet ./... && go test -race -count=1 ./...)
}

pnpm_install() {
    (cd bindings/js && pnpm install --frozen-lockfile)
}

section_js() {
    check_node
    echo "== js: the committed .d.ts is what wasm-bindgen generates"
    [ -f bindings/js/dist/web/lunecrypto_wasm.d.ts ] || die "missing the web .d.ts (run the build section)"
    cmp -s bindings/js/dist/web/lunecrypto_wasm.d.ts bindings/js/types/lunecrypto.d.ts \
        || die "bindings/js/types/lunecrypto.d.ts differs from the generated dist/web/lunecrypto_wasm.d.ts (copy it over if the change is intended)"
    pnpm_install
    echo "== js: node --test (smoke, API and the vector file)"
    (cd bindings/js && node --test test/*.test.mjs)
}

# The crate names in the dependency tree of the wasm package; extra arguments go to cargo.
wasm_tree() {
    cargo tree -p lunecrypto-wasm --target wasm32-unknown-unknown -e normal,build --prefix none "$@" \
        | awk '{print $1}'
}

# The wasm package without its `session` and `mls` features. It builds into a temp directory
# of its own, so bindings/js/dist and the shared target directory keep the default build. The
# body is a subshell, so the EXIT trap removes the directory also when a check fails.
section_js_reduced() (
    check_rust
    check_wasm_bindgen
    check_node
    echo "== js-reduced: the reduced dependency tree has no session or MLS crate"
    local full reduced crate tmp
    full="$(wasm_tree)"
    reduced="$(wasm_tree --no-default-features)"
    for crate in serde_json openmls openmls_traits vodozemac; do
        # The default tree first: a search that cannot find the crate there proves nothing.
        grep -qx "$crate" <<<"$full" || die "$crate is not in the default tree of lunecrypto-wasm"
        if grep -qx "$crate" <<<"$reduced"; then
            die "$crate is in the reduced tree of lunecrypto-wasm"
        fi
    done
    echo "== js-reduced: wasm32 release build without default features, and its Node test"
    tmp="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '$tmp'" EXIT
    cargo build -p lunecrypto-wasm --release --target wasm32-unknown-unknown --no-default-features \
        --target-dir "$tmp/target"
    wasm-bindgen --target nodejs --out-dir "$tmp/node" --out-name lunecrypto_wasm \
        "$tmp/target/wasm32-unknown-unknown/release/lunecrypto_wasm.wasm"
    printf '{ "type": "commonjs" }\n' > "$tmp/node/package.json"
    (cd bindings/js && node test/reduced.mjs "$tmp/node")
)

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
if [ "${1:-}" = libs ] && [ $# -eq 1 ]; then
    check_rust
    native_static_libs
    echo
    exit 0
fi

BUILT=0
sections=("$@")
[ ${#sections[@]} -gt 0 ] || sections=(build ffi go js js-reduced browser mobile)

for s in "${sections[@]}"; do
    case "$s" in
        build|ffi|go|js|js-reduced|browser|mobile) ;;
        *) die "unknown section '$s' (build|ffi|go|js|js-reduced|browser|mobile)" ;;
    esac
done

# Put the sections in canonical order and make sure `build` runs first when anything
# consumes an artefact.
ordered=()
for s in build ffi go js js-reduced browser mobile; do
    for w in "${sections[@]}"; do
        if [ "$w" = "$s" ]; then ordered+=("$s"); break; fi
    done
done
# `mobile` only runs `cargo check` and `js-reduced` builds its own artefact; every other
# section consumes a built artefact.
needs_build=0
for s in "${ordered[@]}"; do
    [ "$s" = mobile ] || [ "$s" = js-reduced ] || needs_build=1
done
if [ "$needs_build" = 1 ] && [ "${ordered[0]}" != "build" ]; then
    ordered=(build "${ordered[@]}")
fi

for s in "${ordered[@]}"; do
    if [ "$s" = build ] && [ "$BUILT" = 1 ]; then continue; fi
    "section_${s//-/_}"
done
echo "check-bindings: ok (${ordered[*]})"
