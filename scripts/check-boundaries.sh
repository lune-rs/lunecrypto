#!/bin/bash
# The boundary checker: vendor crates named only in their module, dependencies point
# inward (plan D33). A thin wrapper; the logic is `cargo xtask boundaries` in xtask/.
set -euo pipefail
exec cargo xtask boundaries "$@"
