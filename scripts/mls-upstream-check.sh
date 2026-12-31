#!/bin/bash
# Upstream conformance and interop harness for lunecrypto's MLS provider (D96 rev 2, D100).
# Not part of the gate: it needs the network (a GitHub clone and crates.io).
#
# usage: scripts/mls-upstream-check.sh [--workspace <dir>] [--cache <dir>]
#
#   --workspace  the lunecrypto checkout whose crates/lunecrypto-mls,
#                crates/lunecrypto-backend-rustcrypto and Cargo.lock are tested
#                (default: the repo that holds this script)
#   --cache      where everything is cloned, generated and built
#                (default: ${XDG_CACHE_HOME:-$HOME/.cache}/lunecrypto/mls-upstream)
#
# It runs openmls 0.10.0's own test suite (every KAT included) twice: once as released
# (the baseline) and once with a generated `openmls_rust_crypto` shim whose provider is
# `lunecrypto_mls::HarnessProvider<RustCryptoMls>`. Then a two-provider interop crate runs
# the stock provider against lunecrypto's, in both roles, for suites 0x0001 and 0x0003, and
# a Welcome whose HPKE `info` is over 65536 bytes, in both roles, for suite 0x0003 (D142).
#
# Pass rule: the shim's passing tests are exactly the baseline's minus the copies for the
# two suites of the stock provider that lunecrypto does not support, P256 (0x0002) and
# P384 (0x0007), each excluded by its full name and each with tests in the baseline, with
# 0 failures, both supported suites counted above 0, the one patched KAT's vector count
# equal to the JSON's, one `openmls_traits`, the lock aligned with the workspace's, and
# interop green.
#
# Exit: 0 pass; 1 a lunecrypto failure (or a broken harness); 2 the baseline itself has
# failing tests (upstream-red: report to the user, never skip).
#
# Writes only under the cache dir.
set -euo pipefail

started=$(date +%s)
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
templates="$here/mls-upstream"
workspace="$(cd "$here/.." && pwd)"
cache="${XDG_CACHE_HOME:-$HOME/.cache}/lunecrypto/mls-upstream"

while [ $# -gt 0 ]; do
  case "$1" in
    --workspace) workspace="$(cd "${2:?--workspace needs a directory}" && pwd)"; shift 2 ;;
    --cache) cache="${2:?--cache needs a directory}"; shift 2 ;;
    -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
    *) echo "mls-upstream: unknown argument $1" >&2; exit 1 ;;
  esac
done

TAG=openmls-v0.10.0
TAG_SHA=b6ba93c45caede1161d2397e1d346b819ba53d1c
# The stock provider's suites that lunecrypto does not offer: the only names left out.
P256=MLS_128_DHKEMP256_AES128GCM_SHA256_P256
P384=MLS_256_DHKEMP384_AES256GCM_SHA384_P384
SUITE1=DHKEMX25519_AES128GCM_SHA256_Ed25519
SUITE3=DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519

fail() { echo "mls-upstream: FAILED: $*" >&2; exit 1; }

[ -f "$workspace/crates/lunecrypto-mls/Cargo.toml" ] || fail "$workspace is not a lunecrypto checkout"
channel="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$workspace/rust-toolchain.toml")"
[ -n "$channel" ] || fail "no channel in $workspace/rust-toolchain.toml"
cargo=(cargo "+$channel")
# Builds go under the cache dir, whatever the caller's environment says.
unset CARGO_TARGET_DIR

mkdir -p "$cache"
cache="$(cd "$cache" && pwd -P)"
clone="$cache/openmls-src-$TAG" # per tag: a cache from an older pin is never reused
harness="$cache/harness"
interop="$cache/interop"
probe="$cache/registry-probe"
logs="$cache/logs"
mkdir -p "$logs"

echo "mls-upstream: workspace $workspace"
echo "mls-upstream: cache $cache"
echo "mls-upstream: toolchain $("${cargo[@]}" --version) / $(rustc "+$channel" --version)"

# 1. The clone at the tag, once per cache; its HEAD must be the tag's commit.
if [ ! -d "$clone/.git" ]; then
  git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$TAG" \
    https://github.com/openmls/openmls "$clone"
fi
# A previous baseline run may have rewritten the tracked Cargo.lock: restore it.
git -C "$clone" checkout -q -- Cargo.lock
head_sha="$(git -C "$clone" rev-parse HEAD)"
[ "$head_sha" = "$TAG_SHA" ] || fail "openmls clone HEAD $head_sha is not $TAG ($TAG_SHA)"
[ -z "$(git -C "$clone" status --porcelain --untracked-files=no)" ] || fail "the pristine clone has local edits"
echo "mls-upstream: openmls $TAG at $head_sha"

# 2. The clone's sources equal the crates.io packages (openmls 0.10.0, openmls_traits 0.7.0,
#    openmls_test 0.4.0), whose paths cargo metadata gives.
rm -rf "$probe"
mkdir -p "$probe/src"
cat > "$probe/Cargo.toml" <<'EOF'
[package]
name = "registry-probe"
version = "0.0.0"
edition = "2021"
publish = false
[workspace]
[dependencies]
openmls = { version = "=0.10.0", default-features = false }
openmls_traits = { version = "=0.7.0", default-features = false }
openmls_test = { version = "=0.4.0", default-features = false }
EOF
: > "$probe/src/lib.rs"
"${cargo[@]}" metadata --format-version 1 --manifest-path "$probe/Cargo.toml" > "$logs/probe-metadata.json"
python3 - "$logs/probe-metadata.json" > "$logs/registry-sources.txt" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1]))
want = {("openmls", "0.10.0"): "openmls", ("openmls_traits", "0.7.0"): "traits",
        ("openmls_test", "0.4.0"): "openmls_test"}
found = {}
for p in meta["packages"]:
    key = (p["name"], p["version"])
    if key in want and (p.get("source") or "").startswith("registry+"):
        found[key] = p["manifest_path"].rsplit("/", 1)[0]
if set(found) != set(want):
    sys.exit("registry packages missing: %s" % sorted(set(want) - set(found)))
for key, path in sorted(found.items()):
    print(want[key], path)
PY
while read -r dir registry; do
  diff -r "$clone/$dir/src" "$registry/src" > /dev/null || fail "$dir/src differs from the crates.io package"
done < "$logs/registry-sources.txt"
[ "$(wc -l < "$logs/registry-sources.txt")" -eq 3 ] || fail "expected 3 registry sources"
echo "mls-upstream: clone sources equal crates.io openmls 0.10.0, openmls_traits 0.7.0, openmls_test 0.4.0"

render() { # render <template> <output>: substitute the workspace path
  python3 - "$1" "$2" "$workspace" <<'PY'
import sys
src, dst, ws = sys.argv[1:4]
open(dst, "w").write(open(src).read().replace("@WORKSPACE@", ws))
PY
}

# 3. The harness: a copy of the clone (the clone stays the baseline) with the shim.
rm -rf "$harness"
mkdir -p "$harness"
rsync -a --exclude target --exclude .git "$clone/" "$harness/"
mkdir -p "$harness/shim/src"
render "$templates/shim.Cargo.toml.in" "$harness/shim/Cargo.toml"
cp "$templates/shim.lib.rs" "$harness/shim/src/lib.rs"

# 4. The two test-source edits, each checked by the patched file's sha256. kat_encryption
#    gets the supports() filter every other KAT loop has, and counts its vectors. One test
#    of mls_group compares the whole store through MemoryStorage's public `values` map,
#    which no other store has: it compares through MlsStore::harness_same_records instead.
patched() { # patched <patch name> <file in the harness>
  (cd "$harness" && patch -p1 -s < "$templates/$1.patch")
  [ "$(shasum -a 256 "$harness/$2" | cut -d' ' -f1)" = "$(tr -d '[:space:]' < "$templates/$1.patched.sha256")" ] \
    || fail "the patched $1.rs does not have the recorded sha256"
}
patched kat_encryption openmls/src/tree/tests_and_kats/kats/kat_encryption.rs
patched mls_group openmls/src/group/mls_group/tests_and_kats/tests/mls_group.rs

# 5. The root manifest: members, the shim as openmls_rust_crypto, openmls_traits patched to
#    the clone's (the only one in the graph). openmls itself cannot be patched (a cycle:
#    openmls -> shim -> lunecrypto-mls -> openmls, S0-D1).
python3 - "$harness/Cargo.toml" <<'PY'
import re, sys
path = sys.argv[1]
text = open(path).read()
members = ['openmls', 'traits', 'shim', 'memory_storage', 'basic_credential', 'openmls_test',
           'serialization_helpers']
new, n = re.subn(r'members = \[.*?\]', 'members = [\n' + ''.join('    "%s",\n' % m for m in members) + ']',
                 text, count=1, flags=re.S)
if n != 1:
    sys.exit("no members list")
old = 'openmls_rust_crypto = { version = "0.7.0", path = "openmls_rust_crypto" }'
if new.count(old) != 1:
    sys.exit("no openmls_rust_crypto workspace dependency")
new = new.replace(old, 'openmls_rust_crypto = { version = "0.7.0", path = "shim" }')
if "[patch.crates-io]" in new:
    sys.exit("the manifest already has a [patch.crates-io]")
new += '\n[patch.crates-io]\nopenmls_traits = { path = "traits" }\n'
open(path, "w").write(new)
PY

# 6. Lock alignment: every (name, version) of the workspace's lunecrypto-mls and backend
#    trees is in the harness's tree; the harness may add crates, never lack or move one.
tree() { # tree <dir> [cargo args]: sorted "name vX" lines of the two crates' normal trees
  local dir="$1"
  shift
  (cd "$dir" && "${cargo[@]}" tree "$@" -p lunecrypto-mls -p lunecrypto-backend-rustcrypto \
    -e normal --prefix none --format '{p}' | sed -E 's/ \(.*$//' | sort -u)
}
tree "$workspace" --locked > "$logs/tree-workspace.txt"
[ -s "$logs/tree-workspace.txt" ] || fail "the workspace tree is empty"
(cd "$harness" && "${cargo[@]}" metadata --format-version 1 > /dev/null)
for _ in 1 2 3; do
  tree "$harness" > "$logs/tree-harness.txt"
  comm -23 "$logs/tree-workspace.txt" "$logs/tree-harness.txt" | while read -r name version; do
    current="$(comm -13 "$logs/tree-workspace.txt" "$logs/tree-harness.txt" | awk -v n="$name" '$1 == n {print $2; exit}')"
    if [ -n "$current" ]; then
      (cd "$harness" && "${cargo[@]}" update -p "$name@${current#v}" --precise "${version#v}" > /dev/null 2>&1) || true
    fi
  done
done
tree "$harness" > "$logs/tree-harness.txt"
missing="$(comm -23 "$logs/tree-workspace.txt" "$logs/tree-harness.txt")"
[ -z "$missing" ] || fail "lock alignment: the harness lacks $(echo "$missing" | tr '\n' ' ')"
echo "mls-upstream: lock aligned ($(wc -l < "$logs/tree-workspace.txt" | tr -d ' ') crates of the workspace's trees, all present)"

# 7. Exactly one openmls_traits, the clone's.
traits_nodes() { # traits_nodes <dir> [cargo args]: the distinct openmls_traits nodes
  local dir="$1"
  shift
  (cd "$dir" && "${cargo[@]}" tree -e normal,dev "$@" -i openmls_traits --prefix none --format '{p}') \
    | { grep '^openmls_traits ' || true; } | sed -E 's/ \(\*\)$//' | sort -u
}
traits_nodes "$harness" --workspace > "$logs/traits-harness.txt"
[ "$(wc -l < "$logs/traits-harness.txt")" -eq 1 ] || fail "openmls_traits nodes: $(tr '\n' ' ' < "$logs/traits-harness.txt")"
grep -qF "($harness/traits)" "$logs/traits-harness.txt" || fail "openmls_traits is not the clone's: $(cat "$logs/traits-harness.txt")"
echo "mls-upstream: one openmls_traits: $(cat "$logs/traits-harness.txt")"

# Runs. Test results are parsed from stdout only (log lines go to stderr).
# Every test target (`--tests`: the library, binaries and integration tests) and the
# doctests; the examples are not built, because examples/large-groups.rs reads
# `openmls_memory_storage::MemoryStorage`'s public `values` map, which no other store has.
# They hold no test. The baseline runs the same targets.
suite() { # suite <dir> <name>: the openmls test suite, all ciphersuites
  local rc=0 rc_doc=0
  (cd "$1" && "${cargo[@]}" test --manifest-path openmls/Cargo.toml --features all-ciphersuites \
    --no-fail-fast --tests > "$logs/$2.out" 2> "$logs/$2.err") || rc=$?
  (cd "$1" && "${cargo[@]}" test --manifest-path openmls/Cargo.toml --features all-ciphersuites \
    --no-fail-fast --doc >> "$logs/$2.out" 2>> "$logs/$2.err") || rc_doc=$?
  echo "mls-upstream: $2 run exited $rc (tests), $rc_doc (doctests)"
}
suite "$clone" baseline
suite "$harness" shim

# The patched KAT ran exactly the vectors of the supported suites.
expected_kat="$(python3 -c '
import json, sys
print(sum(1 for v in json.load(open(sys.argv[1])) if v["cipher_suite"] in (1, 3)))
' "$clone/openmls/test_vectors/kat_encryption_openmls.json")"
kat_rc=0
(cd "$harness" && "${cargo[@]}" test --manifest-path openmls/Cargo.toml --features all-ciphersuites \
  --lib read_test_vectors_encryption -- --nocapture > "$logs/kat-count.log" 2>&1) || kat_rc=$?

# Interop crate, generated.
rm -rf "$interop"
mkdir -p "$interop/src" "$interop/tests"
render "$templates/interop/Cargo.toml.in" "$interop/Cargo.toml"
cp "$templates/interop/src/lib.rs" "$interop/src/lib.rs"
cp "$templates/interop/tests/interop.rs" "$interop/tests/interop.rs"
# Start from the workspace's lock, so shared crates keep its versions: a fresh resolution takes
# the newest ones, which may need a newer Rust (openmls_serialization_helpers 0.1.1 needs 1.94).
cp "$workspace/Cargo.lock" "$interop/Cargo.lock"
interop_rc=0
(cd "$interop" && "${cargo[@]}" test -- --nocapture --test-threads=1 > "$logs/interop.out" 2> "$logs/interop.err") || interop_rc=$?
traits_nodes "$interop" > "$logs/traits-interop.txt"

rc=0
python3 - "$logs" "$expected_kat" "$kat_rc" "$interop_rc" "$P256" "$P384" "$SUITE1" "$SUITE3" <<'PY' || rc=$?
import collections, re, sys

logs, expected_kat, kat_rc, interop_rc, p256, p384, suite1, suite3 = sys.argv[1:9]
expected_kat, kat_rc, interop_rc = int(expected_kat), int(kat_rc), int(interop_rc)
problems, upstream_red = [], []

LINE = re.compile(r'test (.+?) \.\.\. (ok|FAILED|ignored)\b')
RESULT = re.compile(r'test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;')
RUNNING = re.compile(r'^running (\d+) tests?$')

def parse(name):
    """Every result line, checked per test binary against libtest's own totals."""
    results = collections.Counter()
    names = {"ok": collections.Counter(), "FAILED": collections.Counter(), "ignored": collections.Counter()}
    section, sections = None, 0
    for line in open("%s/%s.out" % (logs, name), errors="replace"):
        line = line.rstrip("\n")
        if RUNNING.match(line):
            if section is not None:
                problems.append("%s: a test binary without its result line" % name)
            section = collections.Counter()
            continue
        m = RESULT.search(line)
        if m:
            sections += 1
            got = (section or collections.Counter())
            want = {"ok": int(m.group(1)), "FAILED": int(m.group(2)), "ignored": int(m.group(3))}
            if any(got[k] != v for k, v in want.items()):
                problems.append("%s: parsed %s, libtest says %s" % (name, dict(got), want))
            section = None
            continue
        for m in LINE.finditer(line):
            test, status = m.group(1), m.group(2)
            names[status][test] += 1
            if section is None:
                problems.append("%s: a result line outside a test binary: %s" % (name, test))
            else:
                section[status] += 1
    if section is not None:
        problems.append("%s: the last test binary has no result line" % name)
    if sections == 0:
        problems.append("%s: no test binary ran" % name)
    return names

base = parse("baseline")
shim = parse("shim")
B, S = base["ok"], shim["ok"]

def names_suite(name, suite):
    """Whether a test name carries this full suite name, not merely a longer one that begins with it."""
    return re.search(re.escape(suite) + r'(?![A-Za-z0-9_])', name) is not None

excluded = (p256, p384)

def is_excluded(name):
    return any(names_suite(name, suite) for suite in excluded)

# A suite that the baseline no longer tests must not stay on the list.
in_baseline = {}
for suite in excluded:
    in_baseline[suite] = sum(c for status in base.values() for n, c in status.items() if names_suite(n, suite))
    if in_baseline[suite] == 0:
        problems.append("stale exclusion: %s has 0 tests in the baseline" % suite)

P = collections.Counter({n: c for n, c in B.items() if is_excluded(n)})
expected_ok = B - P
missing, extra = expected_ok - S, S - expected_ok
if missing:
    problems.append("ok in the baseline, not in the shim (%d): %s" % (sum(missing.values()), sorted(missing)[:40]))
if extra:
    problems.append("ok in the shim, not in the baseline (%d): %s" % (sum(extra.values()), sorted(extra)[:40]))
if shim["FAILED"]:
    problems.append("shim failures (%d): %s" % (sum(shim["FAILED"].values()), sorted(shim["FAILED"])[:40]))
ign_expected = collections.Counter({n: c for n, c in base["ignored"].items() if not is_excluded(n)})
if shim["ignored"] != ign_expected:
    problems.append("ignored sets differ: shim %s, baseline minus P256 and P384 %s" % (sorted(shim["ignored"]), sorted(ign_expected)))
ran_excluded = sorted(n for n in list(S) + list(shim["FAILED"]) + list(shim["ignored"]) if is_excluded(n))
if ran_excluded:
    problems.append("an excluded suite's test ran in the shim (%d): %s" % (len(ran_excluded), ran_excluded[:40]))
upstream_red = sorted(base["FAILED"])

count = lambda c, marker: sum(v for n, v in c.items() if marker in n)
s1, s3 = count(S, suite1), count(S, suite3)
if s1 == 0 or s3 == 0:
    problems.append("a supported suite ran 0 tests (0x0001: %d, 0x0003: %d)" % (s1, s3))

kat = open("%s/kat-count.log" % logs, errors="replace").read()
ran = [int(x) for x in re.findall(r'kat_encryption: (\d+) vectors ran', kat)]
if kat_rc != 0 or not ran or any(n != expected_kat for n in ran):
    problems.append("kat_encryption: exit %d, ran %s, expected %d" % (kat_rc, ran, expected_kat))

interop = open("%s/interop.out" % logs, errors="replace").read()
# --nocapture interleaves the printed pair lines with libtest's, so names and the verdict
# are read separately: every expected test started, and libtest counts 6 passed, 0 failed.
pairs = re.findall(r'interop (MLS_\S+ alice=\S+ bob=\S+: .*)$', interop, flags=re.M)
longs = re.findall(r'interop-long (MLS_\S+ alice=\S+ bob=\S+: encrypted_group_info \d+ bytes, .*)$',
                   interop, flags=re.M)
interop_ok = re.findall(r'test (\S+) \.\.\. ', interop)
if not re.search(r'test result: ok\. 6 passed; 0 failed;', interop):
    interop_ok = []
want_interop = {"stock_alice_lunecrypto_bob", "lunecrypto_alice_stock_bob", "control_stock_stock",
                "control_lunecrypto_lunecrypto", "long_welcome_stock_adds_lunecrypto_joins",
                "long_welcome_lunecrypto_adds_stock_joins"}
if interop_rc != 0 or set(interop_ok) != want_interop or len(pairs) != 8 or len(longs) != 2:
    problems.append("interop: exit %d, ok %s, %d pair lines, %d long welcome lines"
                    % (interop_rc, sorted(interop_ok), len(pairs), len(longs)))
traits = [l for l in open("%s/traits-interop.txt" % logs).read().splitlines() if l]
if len(traits) != 1:
    problems.append("interop openmls_traits nodes: %s" % traits)

print("mls-upstream: baseline %d ok, %d failed, %d ignored" % (sum(B.values()), sum(base["FAILED"].values()), sum(base["ignored"].values())))
print("mls-upstream: shim     %d ok, %d failed, %d ignored" % (sum(S.values()), sum(shim["FAILED"].values()), sum(shim["ignored"].values())))
print("mls-upstream: |P| (baseline ok, excluded suites 0x0002 and 0x0007) = %d" % sum(P.values()))
print("mls-upstream: excluded tests in the baseline: %s" % ", ".join("%s %d" % (s, in_baseline[s]) for s in excluded))
print("mls-upstream: per suite in the shim: 0x0001 %d ok, 0x0003 %d ok, excluded %d" % (s1, s3, len(ran_excluded)))
print("mls-upstream: kat_encryption vectors ran %s, expected %d" % (ran, expected_kat))
for pair in pairs:
    print("mls-upstream: interop " + pair)
for pair in longs:
    print("mls-upstream: interop long welcome " + pair)
print("mls-upstream: interop openmls_traits: %s" % traits)
if problems:
    for p in problems:
        print("mls-upstream: PROBLEM: " + p)
    sys.exit(1)
if upstream_red:
    for t in upstream_red:
        print("mls-upstream: UPSTREAM-RED (fails in the baseline): " + t)
    sys.exit(2)
PY
elapsed=$(( $(date +%s) - started ))
echo "mls-upstream: duration ${elapsed}s"
case "$rc" in
  0) echo "mls-upstream: PASS" ;;
  2) echo "mls-upstream: UPSTREAM-RED: the baseline itself fails; report it, do not skip" ;;
  *) echo "mls-upstream: FAILED (logs in $logs)" ;;
esac
exit "$rc"
