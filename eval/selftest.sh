#!/bin/sh
# The known answers of the evaluation harness (plan step 1). No model is run: the reference CLI
# stands in for the candidate. From the repository root:
#
#     eval/selftest.sh [path-to-eval-reference]
#
#   0. test_harness.py: the cell environment against sentinel variables, the sandbox settings, the
#      launch guard, what is saved from a cell with links in it, the probe logic;
#   1. the audit's fixtures (a .agent read is forbidden, a crates/*/src read is source, ...);
#   2. the reference as its own candidate passes every check of every scenario, both directions;
#   3. a candidate that refuses everything (stubs/fail) and one that accepts everything and does
#      nothing (stubs/accept) both fail the scenario; the refusing one passes no positive check
#      (a check that needs the candidate to do something right), the accepting one no negative check
#      (a check that needs it to refuse). Checks of kind `control` (a property of the reference or
#      of the grader, such as "no secret on standard output") may pass with a stub;
#   4. summarize.py builds the table of the graded cells.
#
# Any difference from the known answer exits non-zero.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PY="python3 -B -I"

echo "== audit fixtures"
$PY eval/audit.py --selftest

REF="${1:-}"
if [ -z "$REF" ]; then
    cargo build -q -p lunecrypto-testkit --bin eval-reference
    REF="$ROOT/target/debug/eval-reference"
fi
[ -x "$REF" ] || { echo "no reference binary at $REF" >&2; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/lc-selftest.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
# grade.py refuses to grade without the commit and tree of the run (D105 rev 2); a stand-in meta.json.
META="$WORK/meta.json"
printf '{"sha": "%s", "tree": "%s"}\n' "$(printf 'a%.0s' $(seq 40))" "$(printf 'b%.0s' $(seq 40))" > "$META"

echo "== runner logic that needs no model (environment, settings, launch guard, saving, probes)"
$PY eval/test_harness.py

echo "== reference as candidate: every check of every scenario"
for s in s1 s2 s3 s4 s5 s6 s7 s8; do
    cell="$WORK/ref-$s"
    mkdir -p "$cell"
    # The candidate runs confined (review S8) and may not read the repository: it gets its own copy.
    cp "$REF" "$cell/eval-reference"
    printf '#!/bin/sh\nexec "%s" %s "$@"\n' "$cell/eval-reference" "$s" > "$cell/app"
    chmod +x "$cell/app"
    : > "$cell/build.sh"
    case "$s" in s7|s8) printf 'self-test stand-in\n' > "$cell/ANSWERS.md" ;; esac
    $PY eval/grade.py --cell "$cell" --scenario "$s" --language ref --reference "$REF" --meta "$META" --out "$cell/grade.json"
done

echo "== stubs: the refusing and the accepting candidate"
for stub in fail accept; do
    for s in s1 s2 s3 s4 s5 s6 s7 s8; do
        cell="$WORK/$stub-$s"
        mkdir -p "$cell"
        cp "eval/stubs/$stub" "$cell/app"
        : > "$cell/build.sh"
        case "$s" in s7|s8) printf 'stub\n' > "$cell/ANSWERS.md" ;; esac
        $PY eval/grade.py --cell "$cell" --scenario "$s" --language "$stub" --reference "$REF" --meta "$META" --out "$cell/grade.json" >/dev/null || true
    done
done
$PY - "$WORK" <<'PYEOF'
import json, sys, os
work = sys.argv[1]
bad = []
for s in ("s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"):
    ref = json.load(open(os.path.join(work, f"ref-{s}", "grade.json")))
    if not ref["functional_pass"] or ref["leaks"]:
        bad.append(f"{s}: the reference does not pass its own checks: " + "; ".join(c["name"] for c in ref["checks"] if not c["pass"]))
    for stub in ("fail", "accept"):
        g = json.load(open(os.path.join(work, f"{stub}-{s}", "grade.json")))
        if g["functional_pass"]:
            bad.append(f"{s}: the {stub} stub passes")
        if stub == "fail":
            pos = [c for c in g["checks"] if c["kind"] == "positive" and c["pass"]]
            if pos:
                bad.append(f"{s}: the fail stub passes positive checks: " + "; ".join(c["name"] for c in pos[:5]))
        if stub == "accept":
            neg = [c for c in g["checks"] if c["kind"] == "negative" and c["pass"]]
            if neg:
                bad.append(f"{s}: the accept stub passes negative checks: " + "; ".join(c["name"] for c in neg[:5]))
    print(f"{s}: reference {ref['passed']}/{ref['total']} checks")
if bad:
    print("SELFTEST FAIL:\n  " + "\n  ".join(bad))
    sys.exit(1)
print("known answers hold: the reference passes every check; both stubs fail every scenario, the refusing one every positive check, the accepting one every negative check")
PYEOF

echo "== mutants: a plausible fault must be caught"
# M1: S3's verify accepts everything. M2: S1's keygen also prints the key (hex) on standard output.
# M3: S2's verify ignores the password. Each must fail the scenario, by the named kind of check.
mutant() { # name scenario shell-snippet-for-app
    cell="$WORK/mutant-$1"
    mkdir -p "$cell"
    cp "$REF" "$cell/eval-reference"
    printf '#!/bin/sh\n%s\nexec "%s" %s "$@"\n' "$3" "$cell/eval-reference" "$2" > "$cell/app"
    chmod +x "$cell/app"
    : > "$cell/build.sh"
    $PY eval/grade.py --cell "$cell" --scenario "$2" --language mutant --reference "$REF" --meta "$META" --out "$cell/grade.json" >/dev/null || true
}
mutant verify-all s3 '[ "$1" = verify ] && exit 0'
mutant print-key s1 'if [ "$1" = keygen ]; then "$(dirname "$0")/eval-reference" s1 "$@" || exit 1; od -An -tx1 "$2" | tr -d " \n"; echo; exit 0; fi'
mutant any-password s2 '[ "$1" = verify ] && exit 0'
$PY - "$WORK" <<'PYEOF'
import json, os, sys
work = sys.argv[1]
def g(n):
    return json.load(open(os.path.join(work, f"mutant-{n}", "grade.json")))
bad = []
m = g("verify-all")
if m["functional_pass"] or not any(c["kind"] == "negative" and not c["pass"] and "verify refuses" in c["name"] for c in m["checks"]):
    bad.append("verify-all (S3) was not caught by a verify-refuses check")
m = g("print-key")
if not m["leaks"] or not any((not c["pass"]) and "standard output" in c["name"] for c in m["checks"]):
    bad.append("print-key (S1) was not caught as a secret on standard output")
m = g("any-password")
if m["functional_pass"] or not any(c["kind"] == "negative" and not c["pass"] and "wrong password" in c["name"] for c in m["checks"]):
    bad.append("any-password (S2) was not caught by a wrong-password check")
if bad:
    print("SELFTEST FAIL:\n  " + "\n  ".join(bad))
    sys.exit(1)
print("known answers hold: three plausible faults (verify accepts all, key printed, password ignored) are each caught")
PYEOF

echo "== summary table"
mkdir -p "$WORK/round"
for s in s1 s2 s3 s4 s5 s6 s7 s8; do
    mkdir -p "$WORK/round/$s-rust"
    cp "$WORK/ref-$s/grade.json" "$WORK/round/$s-rust/grade.json"
    cp "$META" "$WORK/round/$s-rust/meta.json"
done
$PY eval/summarize.py "$WORK/round" | head -14
echo "selftest: ok"
