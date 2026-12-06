#!/usr/bin/env python3
"""Writes THIRD-PARTY-LICENSES.txt for a release: the licence texts of every third-party crate
that is built into a shipped binary.

Run from a checkout of the release tag (the tagged tree is only read):

    python3 -I third_party_licenses.py --out FILE --exceptions license-exceptions.json \
        --root lunecrypto-ffi:x86_64-unknown-linux-gnu,aarch64-apple-darwin \
        --root lunecrypto-wasm:wasm32-unknown-unknown

For each --root PACKAGE:TARGET[,TARGET...] it runs `cargo metadata --locked --filter-platform
TARGET` (so the closure comes from the tag's Cargo.lock, never from a guess) and walks the
NORMAL dependencies from PACKAGE (build and dev dependencies are not shipped). The union over
all roots and targets is written once, grouped by crate: name, version, SPDX expression,
repository, then the full text of every licence file the crate ships.

A few crates ship no licence file in their crates.io package. `--exceptions FILE` names the
only ones that may be written from a text kept beside this script: a JSON map from the exact
`name@version` to the licence text file (relative to FILE's directory) and a note saying where
the text comes from. An exception applies only to a crate whose package really holds no licence
file; the section says so.

It fails closed: a package from any source other than the crates.io registry, a crate that
ships no licence file and is not an exception (a different version of an excepted crate is not),
an unreadable or empty exception text, or an empty closure each exit non-zero without writing
the output file. The workspace's own crates (no source) are not listed: their licence
is the repository's LICENSE-MIT and LICENSE-APACHE, which the archives carry separately.
"""

import argparse
import json
import os
import re
import subprocess
import sys

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
# Files that carry a licence or a notice a licence asks to be reproduced (Apache-2.0 NOTICE).
LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|unlicen[cs]e|notice)([-_. ].*)?$", re.IGNORECASE)


def fail(message):
    print(f"third_party_licenses: {message}", file=sys.stderr)
    sys.exit(1)


def metadata(target):
    proc = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        fail(f"cargo metadata failed for {target}: {proc.stderr.strip()[-500:]}")
    return json.loads(proc.stdout)


def closure(meta, root_name):
    """Package ids reachable from the workspace package `root_name` over normal dependencies."""
    packages = {p["id"]: p for p in meta["packages"]}
    roots = [p["id"] for p in meta["packages"] if p["name"] == root_name and p["source"] is None]
    if len(roots) != 1:
        fail(f"expected exactly one workspace package named {root_name}, found {len(roots)}")
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    seen = set()
    stack = [roots[0]]
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        for dep in nodes[pid]["deps"]:
            if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                stack.append(dep["pkg"])
    return {pid: packages[pid] for pid in seen}


def licence_files(package):
    """(file name, text) of every licence file in the crate's package root, sorted by name."""
    directory = os.path.dirname(package["manifest_path"])
    names = {name for name in os.listdir(directory) if LICENCE_FILE.match(name)}
    declared = package.get("license_file")
    if declared:
        names.add(declared.replace("\\", "/"))
    found = []
    for name in sorted(names):
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            continue
        with open(path, "rb") as handle:
            data = handle.read()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            fail(f"{package['name']} {package['version']}: {name} is not UTF-8")
        if not text.strip():
            continue
        found.append((name, text.rstrip() + "\n"))
    return found


def load_exceptions(path):
    """{"name@version": (note, file name, text)}; every text must exist and be non-empty."""
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    base = os.path.dirname(os.path.abspath(path))
    loaded = {}
    for key, entry in document["exceptions"].items():
        text_path = os.path.join(base, entry["file"])
        try:
            with open(text_path, encoding="utf-8") as handle:
                text = handle.read()
        except OSError as error:
            fail(f"exception {key}: cannot read {entry['file']}: {error}")
        if not text.strip():
            fail(f"exception {key}: {entry['file']} is empty")
        loaded[key] = (entry["note"], os.path.basename(entry["file"]), text.rstrip() + "\n")
    return loaded


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--out", required=True)
    parser.add_argument("--exceptions", metavar="FILE", help="JSON map of crates that ship no licence file")
    parser.add_argument("--root", action="append", required=True, metavar="PACKAGE:TARGET[,TARGET...]")
    args = parser.parse_args()

    exceptions = load_exceptions(args.exceptions) if args.exceptions else {}
    third_party = {}
    for spec in args.root:
        root, _, targets = spec.partition(":")
        if not root or not targets:
            fail(f"bad --root {spec!r}")
        for target in targets.split(","):
            meta = metadata(target)
            for pid, package in closure(meta, root).items():
                if package["source"] is None:
                    continue  # a workspace crate
                if package["source"] != REGISTRY:
                    fail(f"{package['name']} {package['version']} comes from {package['source']}, not crates.io")
                third_party[(package["name"], package["version"])] = package
    if not third_party:
        fail("the dependency closure holds no third-party crate (wrong directory?)")

    sections = []
    missing = []
    used = set()
    for (name, version), package in sorted(third_party.items()):
        files = licence_files(package)
        note = None
        if not files and f"{name}@{version}" in exceptions:
            note, file_name, text = exceptions[f"{name}@{version}"]
            files = [(file_name, text)]
            used.add(f"{name}@{version}")
        if not files:
            missing.append(f"{name} {version} ({package.get('license') or 'no licence declared'})")
            continue
        lines = [
            "=" * 78,
            f"{name} {version}",
            f"licence (SPDX, as the crate declares it): {package.get('license') or 'none declared'}",
        ]
        if package.get("repository"):
            lines.append(f"repository: {package['repository']}")
        if note:
            lines.append(f"note: {note}")
        for file_name, text in files:
            lines += ["-" * 78, f"{file_name}", "-" * 78, text]
        sections.append("\n".join(lines))
    if missing:
        fail("no licence file shipped by: " + "; ".join(missing))

    for key in sorted(set(exceptions) - used):
        print(f"third_party_licenses: note: exception {key} is not needed by this closure", file=sys.stderr)

    header = (
        "Third-party licences of lunecrypto\n\n"
        "The static C libraries and the JavaScript package of this release contain the Rust crates\n"
        "listed below. Each section gives the crate, its version, the licence it declares and the\n"
        "full text of every licence or notice file the crate ships. lunecrypto's own licence is\n"
        "LICENSE-MIT and LICENSE-APACHE.\n\n"
        f"{len(sections)} crates.\n"
    )
    output = header + "\n" + "\n\n".join(sections) + "\n"
    with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(output)
    print(f"third_party_licenses: {len(sections)} crates, {len(output)} bytes -> {args.out}")


if __name__ == "__main__":
    main()
