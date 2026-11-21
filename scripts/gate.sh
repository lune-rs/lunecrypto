#!/bin/bash
# The gate: the same chain locally and in CI. Run from the repo root.
# Later steps append their own lines (vectors, doc-contract, docs --check, examples).
set -euo pipefail
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                                   # includes doctests
cargo xtask vectors verify                               # vendored vectors match the manifest (D32), offline
# The no_std/WASM claim, proven not assumed: core, backend and facade (xtask and testkit are std).
cargo build --workspace --exclude xtask --exclude lunecrypto-testkit --target wasm32-unknown-unknown
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo +1.91.0 check --workspace                          # MSRV (D8, D36), proven not assumed
cargo deny check                                         # advisories, bans, licenses, sources (D35)
scripts/check-boundaries.sh                              # vendor and dependency boundaries (D33); a missing script fails the gate
# Secret scan on staged changes; CI has no staged diff and no gitleaks, so it is local only.
if [ -z "${CI:-}" ] && command -v gitleaks >/dev/null; then scripts/check-secrets.sh; fi
