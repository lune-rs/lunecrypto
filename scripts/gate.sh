#!/bin/bash
# The gate: the same chain locally and in CI. Run from the repo root.
set -euo pipefail
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                                   # includes doctests
cargo build --workspace --target wasm32-unknown-unknown  # the no_std/WASM claim, proven not assumed
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
if [ -x scripts/check-boundaries.sh ]; then scripts/check-boundaries.sh; fi   # appears with the first plan
# Secret scan on staged changes; CI has no staged diff and no gitleaks, so it is local only.
if [ -z "${CI:-}" ] && command -v gitleaks >/dev/null; then scripts/check-secrets.sh; fi
