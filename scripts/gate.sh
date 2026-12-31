#!/bin/bash
# The gate: the same chain locally and in CI. Run from the repo root.
set -euo pipefail
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                                   # includes doctests
cargo xtask vectors verify                               # vendored vectors match the manifest (D32), offline
# The no_std/WASM claim, proven not assumed: core, backend, facade and the wasm binding (xtask,
# testkit and the C ABI crate are std/native only; the mobile targets are checked by
# scripts/check-bindings.sh).
cargo build --workspace --exclude xtask --exclude lunecrypto-testkit --exclude lunecrypto-ffi --target wasm32-unknown-unknown
# The facade alone, so cargo does not unify the `session` feature (and vodozemac's features) into it
# the way the workspace build above does: the default feature set must keep building for wasm32 (M5, P6).
cargo build -p lunecrypto --target wasm32-unknown-unknown
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo +1.94.0 check --workspace                          # MSRV (D143, D36), proven not assumed
cargo deny check                                         # advisories, bans, licenses, sources (D35)
scripts/check-boundaries.sh                              # vendor and dependency boundaries (D33); a missing script fails the gate
cargo xtask doc-contract                                 # rustdoc contract of core, backend and facade (D34)
cargo xtask docs --check                                 # generated llms.txt, choose, errors fresh; index and security page agree (D34)
cargo xtask api --check                                  # the 1.0 freeze: API, ABI, Go, TS and golden snapshots, baseline only grows (D108)
scripts/check-bindings.sh                                # C ABI, Go, JS and browser tests, header and .d.ts drift, mobile targets (D65)
cargo xtask examples                                     # every task's Rust, C, Go and TypeScript example compiles and runs (D34, D64)
# Secret scan on staged changes; CI has no staged diff and no gitleaks, so it is local only.
if [ -z "${CI:-}" ] && command -v gitleaks >/dev/null; then scripts/check-secrets.sh; fi
