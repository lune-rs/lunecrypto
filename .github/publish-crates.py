"""The steps of publish-crates.yml. The same file is used, unchanged, in every lune-rs repository.

check TAG   fails unless TAG may be published (needs `gh` and GITHUB_REPOSITORY)
pending     prints the public crates whose version is not on crates.io yet
upload      publishes those, without building them
"""

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request


def output(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout


def public_crates():
    """Name and version of each workspace crate without `publish = false`."""
    metadata = json.loads(output("cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"))
    return [(package["name"], package["version"]) for package in metadata["packages"]
            if package["publish"] is None or "crates-io" in package["publish"]]


def versions_on_crates_io(name):
    """The published versions, or None if there is no such crate."""
    low = name.lower()
    folder = {1: "1", 2: "2", 3: f"3/{low[0]}"}.get(len(low), f"{low[:2]}/{low[2:4]}")
    request = urllib.request.Request(f"https://index.crates.io/{folder}/{low}",
                                     headers={"User-Agent": "publish-crates", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return {json.loads(line)["vers"] for line in answer.read().decode().splitlines() if line}
    except urllib.error.HTTPError as error:
        if error.code in (404, 410, 451):
            return None
        raise


def pending():
    return [name for name, version in public_crates() if version not in (versions_on_crates_io(name) or ())]


def check(tag):
    problems = []
    crates = public_crates()
    if not crates:
        problems.append("the workspace has no public crate")
    for name, version in crates:
        if tag != f"v{version}":
            problems.append(f"the tag is {tag}, but {name} has version {version}")
        if versions_on_crates_io(name) is None:
            problems.append(f"{name} is not on crates.io: publish its first version by hand")

    commit = output("git", "rev-parse", "HEAD").strip()
    if subprocess.run(["git", "merge-base", "--is-ancestor", commit, "origin/main"]).returncode != 0:
        problems.append(f"{commit} is not on main")

    runs = json.loads(output("gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/workflows/ci.yml/"
                             f"runs?head_sha={commit}&branch=main&event=push"))["workflow_runs"]
    result = (runs[0]["conclusion"] or runs[0]["status"]) if runs else "missing"
    if result != "success":
        problems.append(f"CI of {commit} on main is not green: {result}")

    for problem in problems:
        print(f"::error::{problem}")
    if problems:
        sys.exit(1)
    print(f"{tag} at {commit} may be published:", *(name for name, _ in crates))


def upload():
    names = pending()
    if not names:
        print("crates.io already has every crate of this version")
        return
    print("uploading:", *names, flush=True)
    # cargo puts them in the order of their dependencies.
    subprocess.run(["cargo", "publish", "--locked", "--no-verify", *(part for name in names for part in ("-p", name))],
                   check=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["check", tag]:
            check(tag)
        case ["pending"]:
            print(*pending())
        case ["upload"]:
            upload()
        case _:
            sys.exit(__doc__)
