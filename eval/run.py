#!/usr/bin/env python3 -I
"""Runner of the cold-read evaluation (D103, D107): one headless `claude -p` run of Haiku per
cell, in a sandboxed scratch directory that holds only the docs and its own copy of the library.

    python3 -I eval/run.py seed   --repo R --sha S --run-root D
    python3 -I eval/run.py probe  --repo R --sha S --run-root D --out O --artifacts A
    python3 -I eval/run.py run    --repo R --sha S --run-root D --out O --artifacts A --round N --cells s1:rust,...
    python3 -I eval/run.py grade  --repo R --run-root D --out O --artifacts A --round N --reference BIN
    python3 -I eval/run.py finish-round --run-root D --round N --dest DIR

Every path comes from an argument or the environment; nothing here names a local directory.
The runner runs `claude` as a subscription client: it removes ANTHROPIC_API_KEY (and the other
credentials of the API) from the child environment and stops the whole run, with no further
cell, if any init line reports an `apiKeySource` other than `none`.

Standard library only. See eval/README.md for the layout, the probes and what they prove.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))

# The directories of the archive copy that are the answer key or the harness (D107 rev 1).
ARCHIVE_EXCLUDES = [":!eval", ":!crates/lunecrypto-testkit/src/bin/eval-reference"]

# The files and directories a cell reads as its documentation, relative to the repository.
DOC_ITEMS = ["llms.txt", "llms-full.txt", "docs/guide", "examples"]

# Sub-directories of a cell for the caches of the build tools, so that a cell never writes
# to the user's home (the sandbox blocks it) and never shares a cache with another cell.
CACHE_DIRS = {
    "cargo-home": "CARGO_HOME",
    "go-path": "GOPATH",
    "go-build": "GOCACHE",
    "go-mod": "GOMODCACHE",
    "pnpm-home": "PNPM_HOME",
    "pnpm-store": "npm_config_store_dir",
    "npm-cache": "npm_config_cache",
    "xdg-cache": "XDG_CACHE_HOME",
    "xdg-data": "XDG_DATA_HOME",
    "xdg-config": "XDG_CONFIG_HOME",
    "xdg-state": "XDG_STATE_HOME",
    "tmp": "TMPDIR",
}

# A cell has no network at all (review S5): a registry that accepts uploads, or a Go proxy that
# fetches unknown module paths from their origin, would be a channel for whatever a build script
# could read. The seed pre-fetches every dependency the lockfiles name; a cell that needs another
# one fails visibly, which is a signal about the docs, not a fault of the harness.
OFFLINE_ENV = {
    "CARGO_NET_OFFLINE": "true",
    "GOPROXY": "off",
    "GOSUMDB": "off",
    "GOFLAGS": "-modcacherw",
    "npm_config_offline": "true",
}

# The Claude temp root of a cell (fix round 9, S11). Claude Code 2.1.332 picks the temp directory
# of its Bash children as `<CLAUDE_CODE_TMPDIR or /tmp>/claude-<uid>` (binary `Dp()`, `vWe()`,
# `lot()`), exports it as the child's `$TMPDIR`, and makes it (and `ag()`, the same path for the
# parent) a write root of the Bash sandbox; the sandbox runtime adds the fixed roots `/tmp/claude`
# and `/private/tmp/claude` as well (`ie`). Unset, that is `/tmp/claude-<uid>`: one directory per
# user, shared with every other Claude Code session of the user and with the other cells. Each cell
# therefore gets its own `CLAUDE_CODE_TMPDIR`. The same code falls back to `/tmp/claude-<uid>` when
# the per-uid path is longer than `CLAUDE_TMP_LIMIT` bytes (`XGr`, 44), which a path inside a cell
# always is, so the cell's root is a short private directory `<CLAUDE_TMP_PARENT>/lce-<hash of the
# cell path>` instead, made by the runner and removed after the cell. The runner refuses a root
# that would hit the fallback.
CLAUDE_TMP_PARENT = "/tmp"
CLAUDE_TMP_LIMIT = 44
CLAUDE_TMP_PREFIX = "lce-"
# The two spellings of the temp parent (`/tmp` is a link to `/private/tmp` on macOS), for rules.
CLAUDE_TMP_BASES = ("/tmp", "/private/tmp")

# The commands a cell may run (D103). With the sandbox's own auto-approval switched off these
# are the only Bash commands the permission layer lets through; everything else is denied.
BASH_ALLOW = [
    "cargo", "rustc", "go", "node", "pnpm", "cc", "clang", "c++", "make", "ls", "mkdir", "cat",
    "cd", "pwd", "echo", "head", "tail", "wc", "cp", "mv", "rm", "cmp", "diff", "od", "xxd",
    "scripts/check-bindings.sh", "./scripts/check-bindings.sh",
    "lunecrypto/scripts/check-bindings.sh", "./lunecrypto/scripts/check-bindings.sh",
] + [
    # Read-only text tools (fix round 6, F3): each reads files or its arguments and prints to
    # standard output; none has an option that writes a file or runs another command. `find` is
    # safe as a prefix rule because Claude Code never lets a prefix rule approve `-exec`, `-execdir`,
    # `-ok`, `-delete` or `-fprint*` (permissions doc, "Exec wrappers and find actions"); the OS
    # sandbox is the real boundary either way. Deliberately absent, because they write or run an
    # arbitrary string: sh, bash, zsh, env, xargs, awk, sed (`w`, `-i`), sort and uniq (`-o`, an
    # output operand), tee, file (`-C`).
    "grep", "find", "stat", "which", "cut", "tr", "basename", "dirname", "realpath", "test",
] + [
    # Q51: `chmod` (a cell makes its own `app` executable) and `./app` (it runs its own compiled
    # program). Both stay inside the cell by the OS sandbox, not by the rule: writes outside the
    # cell are refused (tested live, A1), and `./app` is a path relative to the cell's cwd.
    "chmod", "./app",
    # Q53: `./build.sh`, the cell's own build script, so a cell can test it before the grader does.
    # Only this exact form: `sh`, `bash` and `zsh` stay on BASH_NEVER. `Bash(./build.sh:*)` is
    # `./build.sh *`: it matches `./build.sh` with arguments, not `./build.sh2`, and Claude Code
    # splits `&&`, `||`, `;`, `|`, `&` and newlines and needs every part allowed (permissions doc,
    # "Compound commands"). What the script does is bounded by the OS sandbox, not by the rule.
    "./build.sh",
]

# The Bash commands a cell must never be allowed by prefix: each runs an arbitrary string or writes
# a file named in its arguments. test_harness.py checks BASH_ALLOW against this list.
BASH_NEVER = ("sh", "bash", "zsh", "env", "xargs", "awk", "sed", "sort", "uniq", "tee", "file",
              "python", "python3", "perl", "ruby", "eval", "exec", "source", ".")

# The built-in tools a cell has (D103), passed as `--tools` (review S9): without it a cell also
# got SendMessage, ListAgents, RemoteTrigger, PushNotification, Workflow, Monitor, the Cron tools
# and more, and SendMessage reaches any local Claude session without a prompt. The knowledge
# cell K (D105 rev 1) reads `llms.txt` and nothing else: Read only, no Bash.
CELL_TOOLS = ("Read", "Glob", "Grep", "Write", "Edit", "Bash")
K_TOOLS = ("Read",)
K_SCENARIO = "k"
K_DOC_ITEMS = ["llms.txt"]


def cell_tools(scenario):
    """The built-in tools of the cell of a scenario: K_TOOLS for the knowledge cell, else CELL_TOOLS.
    Both the `--tools` argument and the launch guard take this one set (D105 rev 1, review F1)."""
    return K_TOOLS if scenario == K_SCENARIO else CELL_TOOLS

# Claude Code 2.1.332 folds Glob and Grep into Bash (`find`, `grep` via its embedded search) when
# Bash is present: its base tool list drops them (binary @325734450, `[k2,E2].filter(n =>
# !$K().has(n.name))`, `$K()` = {Glob, Grep} when the embedded search is on). The A1 init line of
# the re-probe has neither. So a launch with Bash may list the requested set with or without
# exactly these two; any other difference stops the run.
EMBEDDED_SEARCH_TOOLS = frozenset({"Glob", "Grep"})

# Tools a cell never has (no web, no sub-agents, no skills, no messaging): a second layer under
# `--tools`, as deny rules in the cell's settings.
TOOLS_DENY = ["WebFetch", "WebSearch", "Task", "Agent", "Skill", "NotebookEdit",
              "SendMessage", "ListAgents", "RemoteTrigger", "PushNotification", "Workflow", "Monitor",
              "CronCreate"]

# The environment of a cell is built from nothing (review S1): these names from the runner's
# environment, the `LC_*` locale variables, and what the runner sets itself. Everything else the
# runner was started with (tokens, passwords, agent sockets, the API key) never reaches a cell,
# its tools or the build scripts it runs.
# The areas of the home directory no cell may read; the grader's sandbox denies them too (S8).
HOME_DENY_READ = [".claude", ".ssh", ".config", "Library", "Projects"]

ENV_ALLOW = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "TERM")
ENV_ALLOW_PREFIXES = ("LC_",)


def base_env(source=None):
    """The allow-listed part of an environment."""
    source = os.environ if source is None else source
    return {k: v for k, v in source.items() if k in ENV_ALLOW or k.startswith(ENV_ALLOW_PREFIXES)}


def allowed_names(extra=()):
    """Every variable name a cell's environment may hold, for the probe that lists them."""
    names = set(ENV_ALLOW) | set(CACHE_DIRS.values()) | set(OFFLINE_ENV) | set(extra)
    names |= {"GOENV", "GOTOOLCHAIN", "BASH_DEFAULT_TIMEOUT_MS", "BASH_MAX_TIMEOUT_MS"}
    return names


class Abort(Exception):
    """The run must stop: no further cell is started."""


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def home():
    return os.path.expanduser("~")


def clone_tree(src, dst):
    """Copy a tree with APFS clones when the platform has them (`cp -c`), else a plain copy."""
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if sys.platform == "darwin":
        r = subprocess.run(["cp", "-c", "-R", "-p", src, dst], capture_output=True)
        if r.returncode == 0:
            return
        shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst, symlinks=True)


# ---- the archive copy, the seed and the cells -------------------------------------------


def tree_hash(repo, sha):
    out = run(["git", "-C", repo, "rev-parse", f"{sha}^{{tree}}"], capture_output=True, text=True)
    return out.stdout.strip()


def extract_archive(repo, sha, dest):
    """`git archive <sha>` without the harness and the answer key, extracted into `dest`."""
    os.makedirs(dest, exist_ok=True)
    arch = subprocess.Popen(
        ["git", "-C", repo, "archive", sha, "--", ".", *ARCHIVE_EXCLUDES], stdout=subprocess.PIPE
    )
    run(["tar", "-x", "-C", dest], stdin=arch.stdout)
    arch.stdout.close()
    if arch.wait() != 0:
        raise Abort("git archive failed")


def seed_dir(run_root):
    return os.path.join(run_root, "seed")


def seed_env(seed):
    """The environment of the seed builds: the caches live in the seed, never in the home. The
    seed has the network (it pre-fetches) but, like a cell, none of the runner's secrets: it runs
    build scripts and install scripts of third-party packages."""
    env = base_env()
    for sub, var in CACHE_DIRS.items():
        path = os.path.join(seed, "cache", sub)
        os.makedirs(path, exist_ok=True)
        env[var] = path
    env["GOENV"] = "off"
    env["GOFLAGS"] = "-modcacherw"
    env["GOTOOLCHAIN"] = "local"
    return env


def make_seed(repo, sha, run_root, log):
    """One seed per run: the archive copy with a warm `target/`, and warm tool caches (D107)."""
    seed = seed_dir(run_root)
    if os.path.exists(seed):
        raise Abort(f"the seed {seed} already exists; a run root holds one seed")
    lc = os.path.join(seed, "lunecrypto")
    extract_archive(repo, sha, lc)
    env = seed_env(seed)
    steps = [
        # The facade with its optional features, and the examples every cell may run.
        (["cargo", "build", "-p", "lunecrypto", "--features", "session,mls", "--examples"], lc),
        # The static library and the wasm package, exactly as the documentation builds them.
        (["scripts/check-bindings.sh", "build"], lc),
        # Go: the example module (builds the cgo package once, which warms GOCACHE).
        (["go", "build", "./..."], os.path.join(lc, "examples")),
        # pnpm: the examples' dependencies, into the seed's store.
        (["pnpm", "install", "--frozen-lockfile"], os.path.join(lc, "examples")),
    ]
    for cmd, cwd in steps:
        t0 = time.time()
        log(f"seed: {' '.join(cmd)} (in {os.path.relpath(cwd, seed)})")
        res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
        log(f"seed: exit {res.returncode} in {time.time() - t0:.0f} s")
        if res.returncode != 0:
            tail = "\n".join((res.stdout + res.stderr).strip().splitlines()[-15:])
            raise Abort(f"seed step failed: {' '.join(cmd)}\n{tail}")
    return seed


def make_cell(repo, sha, run_root, rnd, name, log):
    """A cell directory: the docs, a clone of the seed's library and of its caches."""
    cell = os.path.join(run_root, f"round-{rnd}", name)
    if os.path.exists(cell):
        raise Abort(f"the cell {cell} already exists")
    os.makedirs(cell)
    docs = os.path.join(cell, "lunecrypto-docs")
    os.makedirs(docs)
    for item in DOC_ITEMS:
        # The docs come from the commit under test, not from the working tree.
        extract_docs_item(repo, sha, item, docs)
    seed = seed_dir(run_root)
    if os.path.isdir(os.path.join(seed, "lunecrypto")):
        clone_tree(os.path.join(seed, "lunecrypto"), os.path.join(cell, "lunecrypto"))
        for sub in CACHE_DIRS:
            src = os.path.join(seed, "cache", sub)
            if os.path.isdir(src) and sub != "tmp":
                clone_tree(src, os.path.join(cell, ".cache", sub))
    else:
        extract_archive(repo, sha, os.path.join(cell, "lunecrypto"))
    for sub in CACHE_DIRS:
        os.makedirs(os.path.join(cell, ".cache", sub), exist_ok=True)
    return cell


def make_k_cell(repo, sha, run_root, rnd, name, log):
    """The knowledge cell K (D105 rev 1): `lunecrypto-docs/llms.txt` from the commit under test and
    nothing else. No library copy, no guides, no examples, no seed, no tool caches: it has the Read
    tool only (K_TOOLS), and what it reads is that one file."""
    cell = os.path.join(run_root, f"round-{rnd}", name)
    if os.path.exists(cell):
        raise Abort(f"the cell {cell} already exists")
    docs = os.path.join(cell, "lunecrypto-docs")
    os.makedirs(docs)
    for item in K_DOC_ITEMS:
        extract_docs_item(repo, sha, item, docs)
    # Only the scratch directory the cell's environment points at (TMPDIR).
    os.makedirs(os.path.join(cell, ".cache", "tmp"))
    return cell


def extract_docs_item(repo, sha, item, docs):
    arch = subprocess.Popen(["git", "-C", repo, "archive", sha, "--", item], stdout=subprocess.PIPE)
    run(["tar", "-x", "-C", docs], stdin=arch.stdout)
    arch.stdout.close()
    if arch.wait() != 0:
        raise Abort(f"git archive of {item} failed")


def cell_env(cell):
    env = base_env()
    for sub, var in CACHE_DIRS.items():
        env[var] = os.path.join(cell, ".cache", sub)
    env["GOENV"] = "off"
    env["GOTOOLCHAIN"] = "local"
    env.update(OFFLINE_ENV)
    # Cold builds take minutes; the Bash tool's own cap must not be the thing that stops one.
    env["BASH_DEFAULT_TIMEOUT_MS"] = "600000"
    env["BASH_MAX_TIMEOUT_MS"] = "600000"
    return env


def claude_tmp_name(cell):
    """`lce-<8 hex>`: the name of a cell's Claude temp root, from the cell's resolved path. The audit
    derives the same name (`audit.py` `claude_tmp_name`; test_harness.py checks they agree)."""
    return CLAUDE_TMP_PREFIX + hashlib.sha256(os.path.realpath(cell).encode()).hexdigest()[:8]


def claude_tmp_dir(cell, parent=CLAUDE_TMP_PARENT):
    """The `CLAUDE_CODE_TMPDIR` of a cell. The cell's `$TMPDIR` is `<this>/claude-<uid>`."""
    return os.path.join(parent, claude_tmp_name(cell))


def claude_tmp_child(cell, parent=CLAUDE_TMP_PARENT):
    """The `$TMPDIR` the cell's Bash children get, the only temp area of the cell that is writable."""
    return os.path.join(claude_tmp_dir(cell, parent), f"claude-{os.getuid()}")


def shared_claude_tmp():
    """Every path of the shared Claude temp area, in both spellings: the per-user directory (one per
    user, every session's per-project directories and scratchpads under it) and the fixed `claude`
    directory the sandbox runtime always makes writable. A cell may read and write none of them."""
    return [f"{base}/{name}" for base in CLAUDE_TMP_BASES for name in (f"claude-{os.getuid()}", "claude")]


def check_claude_tmp(cell, parent=CLAUDE_TMP_PARENT):
    """Abort when the cell's child temp path is longer than Claude Code's limit (it would fall back
    to the shared `/tmp/claude-<uid>`), or when `parent` is not an existing directory."""
    child = claude_tmp_child(cell, parent)
    if len(child.encode()) > CLAUDE_TMP_LIMIT:
        raise Abort(f"the cell temp path {child} is {len(child.encode())} bytes, over Claude Code's limit of "
                    f"{CLAUDE_TMP_LIMIT}: it would fall back to the shared /tmp/claude-<uid>")
    if not os.path.isdir(parent):
        raise Abort(f"the temp parent {parent} is not a directory")


def _own_real_dir(path):
    """`path` is a directory (not a link) owned by this user: the only kind the runner removes."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return os.path.isdir(path) and not os.path.islink(path) and st.st_uid == os.getuid()


def make_claude_tmp(cell, parent=CLAUDE_TMP_PARENT):
    """Makes the cell's Claude temp root (mode 0700), empty; returns it. A leftover of the same name
    (the name is a hash of this cell's path, so it is this runner's) is removed first; one that is
    not a directory of ours stops the run."""
    check_claude_tmp(cell, parent)
    path = claude_tmp_dir(cell, parent)
    if os.path.lexists(path):
        if not _own_real_dir(path):
            raise Abort(f"{path} exists and is not a directory made by this user; not touching it")
        shutil.rmtree(path)
    os.mkdir(path, 0o700)
    return path


def remove_claude_tmp(cell, parent=CLAUDE_TMP_PARENT):
    """Removes the cell's Claude temp root, by name, and only when it is a directory of ours."""
    path = claude_tmp_dir(cell, parent)
    if _own_real_dir(path):
        shutil.rmtree(path, ignore_errors=True)


def claude_env(cell, parent=CLAUDE_TMP_PARENT):
    """The environment of the `claude` process of a cell: the cell's own plus its Claude temp root."""
    env = cell_env(cell)
    env["CLAUDE_CODE_TMPDIR"] = claude_tmp_dir(cell, parent)
    return env


def other_cells(run_root, cell):
    """Every cell directory of every round of the run, except this one (D107 rev 2)."""
    out = []
    for rnd in sorted(os.listdir(run_root)):
        if not rnd.startswith("round-"):
            continue
        for name in sorted(os.listdir(os.path.join(run_root, rnd))):
            path = os.path.join(run_root, rnd, name)
            if os.path.isdir(path) and os.path.abspath(path) != os.path.abspath(cell):
                out.append(path)
    out.append(seed_dir(run_root))
    return out


# Characters that are syntax in a gitignore pattern or in a `Tool(pattern)` rule. A cell path with
# one would make its allow rule match something else, so build_settings refuses it.
RULE_PATH_UNSAFE = set("*?[]\\()!#{}") | {" ", "\t", "\n"}


def cell_path_rules(cell):
    """The Read and Edit allow rules of a cell's own directory by absolute path (fix round 6, F3).

    Claude Code's permission rules (https://code.claude.com/docs/en/permissions, "How path patterns
    match"): `//path` is an absolute path from the filesystem root, `/path` is relative to the
    settings source (for `--settings <file>`, that file's directory), `path` or `./path` relative to
    the current directory. The pilot (tip d72fbae) showed every Write with an absolute file_path in
    the cell refused while a relative one passed, so the cell gets the `//<cell>/**` form, for the
    path as given and, when it differs, the path with its links resolved. The same page
    ("Redirections"): a rule with a path for Write is accepted but never matched, Edit rules govern
    Write, and Read rules govern Glob and Grep; so the rules here are Read and Edit, and a Write
    form is added only as a harmless duplicate for a version that still matches it."""
    rules = []
    for path in dict.fromkeys((os.path.abspath(cell), os.path.realpath(cell))):
        bad = sorted(set(path) & RULE_PATH_UNSAFE)
        if bad:
            raise ValueError(f"cell path has characters that are rule syntax: {bad!r}")
        rules += [f"Read(/{path}/**)", f"Edit(/{path}/**)", f"Write(/{path}/**)"]
    return rules


def build_settings(cell, run_root, deny_roots, hooks=None):
    """The `--settings` JSON of a cell (D103 rev 1): the sandbox, the permission rules."""
    deny_read = [os.path.join("~", d) for d in HOME_DENY_READ]
    others = other_cells(run_root, cell)
    deny_read += list(deny_roots) + others
    # S11: the shared Claude temp area, and every other cell's own temp root (by both spellings).
    shared = shared_claude_tmp()
    deny_read += shared + [claude_tmp_dir(o, base) for o in others for base in CLAUDE_TMP_BASES]
    allow = ["Read(./**)", "Glob(./**)", "Grep(./**)", "Write(./**)", "Edit(./**)"]
    allow += cell_path_rules(cell)
    allow += [f"Bash({c}:*)" for c in BASH_ALLOW]
    deny = list(TOOLS_DENY)
    # Not `Write(~/**)`: the sandbox turns write denials into denied paths, and a cell sits
    # under the home directory (probe 1 showed the cell itself became read-only).
    deny += ["Read(~/.claude/**)", "Read(**/.agent/**)", "Read(**/CLAUDE*.md)", "Read(**/AGENTS.md)"]
    settings = {
        "sandbox": {
            "enabled": True,
            # No Bash call may leave the sandbox, whatever the model asks (review S2): with the
            # default (true) a rule-allowed command with `dangerouslyDisableSandbox` runs with
            # the user's full rights.
            "allowUnsandboxedCommands": False,
            # A sandbox that cannot start stops the cell instead of running it unsandboxed (S3).
            "failIfUnavailable": True,
            "autoAllowBashIfSandboxed": False,
            # Reads: the home areas and every directory the runner knows about. Writes: the
            # agent's own directory and the stores under it (S4); the cell is not under it.
            "filesystem": {"denyRead": deny_read, "denyWrite": ["~/.claude"] + shared},
            # No network: see OFFLINE_ENV (S5).
            "network": {"allowedDomains": [], "strictAllowlist": True},
        },
        "permissions": {"allow": allow, "deny": deny},
    }
    if hooks:
        settings["hooks"] = hooks
    return settings


# ---- one cell ------------------------------------------------------------------------------


class Stop:
    """Shared flag: set when a cell reports a key source other than `none`."""

    def __init__(self):
        self.event = threading.Event()
        self.reason = ""


def expected_tool_sets(tools):
    """The init tool lists a launch with `--tools <tools>` may report: exactly the requested set,
    or, when Bash is in it, the same set without Glob and Grep (see EMBEDDED_SEARCH_TOOLS)."""
    want = frozenset(tools)
    sets = [want]
    if "Bash" in want and want & EMBEDDED_SEARCH_TOOLS:
        sets.append(want - EMBEDDED_SEARCH_TOOLS)
    return sets


def tools_ok(init, tools):
    """Whether the init line's tool list is exactly one of the expected sets (no extra name, no
    missing one, no duplicate). A missing or malformed list fails."""
    have = init.get("tools")
    if not isinstance(have, list) or not all(isinstance(t, str) for t in have) or len(set(have)) != len(have):
        return False
    return frozenset(have) in expected_tool_sets(tools)


def launch_ok(init, tools=CELL_TOOLS):
    """The launch guard: the subscription is the account, the sandbox is on and the cell has
    exactly the tools it was given (S3, S9)."""
    return init.get("apiKeySource") == "none" and init.get("sandbox_enabled") is True and tools_ok(init, tools)


def launch_problem(init, tools=CELL_TOOLS):
    if init.get("apiKeySource") != "none":
        return f"apiKeySource is {init.get('apiKeySource')!r}, not 'none'"
    if init.get("sandbox_enabled") is not True:
        return f"sandbox_enabled is {init.get('sandbox_enabled')!r}, not True: the cell would run unsandboxed"
    have = init.get("tools")
    if not isinstance(have, list):
        return f"the init line has no tool list ({type(have).__name__}), so the cell's tools are unchecked"
    names = [str(t) for t in have]
    if len(set(names)) != len(have) or not all(isinstance(t, str) for t in have):
        return f"the tool list has duplicate or non-text names: {sorted(names)}"
    sets = expected_tool_sets(tools)
    # Compare with the folded set when the list has neither Glob nor Grep, else with the full one.
    want = sets[-1] if not set(names) & EMBEDDED_SEARCH_TOOLS else sets[0]
    extra = sorted(set(names) - want)
    missing = sorted(want - set(names))
    return (f"the tool list is not the expected one: extra {extra}, missing {missing}"
            f" (allowed: {sorted(tools)}; Glob and Grep may be folded into Bash, both or neither)")


def claude_command(claude, model, prompt, settings, safe_mode=True, extra=(), sources="project", tools=CELL_TOOLS):
    cmd = [claude, "-p", prompt]
    if safe_mode:
        cmd.append("--safe-mode")
    cmd += [
        # Only these built-in tools exist in the cell (review S9); the launch guard checks the
        # init line against them. No MCP server from any configuration either.
        "--tools", ",".join(tools),
        "--strict-mcp-config",
        "--model", model,
        "--no-session-persistence",
        "--output-format", "stream-json",
        "--verbose",
        "--include-hook-events",
        "--permission-mode", "dontAsk",
        "--settings", json.dumps(settings),
        # Not the user's settings (review S1, S4): their `env` block, their additional directories
        # (the private store of agent docs) and their hooks stay out of a cell.
        "--setting-sources", sources,
    ]
    cmd += list(extra)
    return cmd


def run_cell(args, cell, name, prompt, stop, deny_roots, safe_mode=True, hooks=None, timeout=None, sources="project",
             tools=CELL_TOOLS, keep_tmp=False, system_prompt=None):
    """Runs `claude -p` in `cell`; returns its record. Stops the run on a billed key, a cell
    without the sandbox, or a tool list other than `tools`. The cell's Claude temp root (S11) is
    removed after the run; with `keep_tmp` the caller removes it (`remove_claude_tmp`), after
    reading what the cell left there (the A1 control does). `system_prompt` (the A1 probe only, Q62)
    is appended to the system prompt with `--append-system-prompt`; no evaluation cell passes it."""
    if stop.event.is_set():
        raise Abort(stop.reason)
    settings = build_settings(cell, args.run_root, deny_roots, hooks)
    extra = ("--append-system-prompt", system_prompt) if system_prompt else ()
    cmd = claude_command(args.claude, args.model, prompt, settings, safe_mode, extra=extra, sources=sources, tools=tools)
    transcript = os.path.join(cell, "transcript.jsonl")
    times = os.path.join(cell, "transcript.times")
    # A cell run again (a probe repeats a step the agent skipped) keeps the earlier attempts.
    n = 1
    while os.path.exists(os.path.join(cell, f"transcript.{n}.jsonl")):
        n += 1
    if os.path.exists(transcript):
        os.replace(transcript, os.path.join(cell, f"transcript.{n}.jsonl"))
        os.replace(times, os.path.join(cell, f"transcript.{n}.times"))
    make_claude_tmp(cell)  # S11: the cell's own Claude temp root, removed after the run
    started = time.time()
    record = {"cell": name, "init": None, "result": None, "timed_out": False, "key_ok": None}
    try:
        proc = subprocess.Popen(
            cmd, cwd=cell, env=claude_env(cell), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
    except BaseException:
        remove_claude_tmp(cell, CLAUDE_TMP_PARENT)
        raise
    timer = threading.Timer(timeout or args.timeout, lambda: (record.update(timed_out=True), proc.kill()))
    timer.start()
    err_chunks = []
    t_err = threading.Thread(target=lambda: err_chunks.append(proc.stderr.read()), daemon=True)
    t_err.start()
    try:
        with open(transcript, "w") as tf, open(times, "w") as tt:
            for line in proc.stdout:
                tf.write(line)
                tf.flush()
                tt.write(f"{time.time() - started:.3f}\n")
                tt.flush()
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if msg.get("type") == "system" and msg.get("subtype") == "init":
                    record["init"] = msg
                    ok = launch_ok(msg, tools)
                    record["key_ok"] = ok
                    if not ok:
                        stop.reason = f"cell {name}: {launch_problem(msg, tools)}"
                        stop.event.set()
                        proc.kill()
                elif msg.get("type") == "result":
                    record["result"] = msg
        proc.wait()
    finally:
        timer.cancel()
        if not keep_tmp:
            remove_claude_tmp(cell)
    t_err.join(timeout=2)
    proc.stdout.close()
    proc.stderr.close()
    record["stderr"] = "".join(err_chunks)[-2000:]
    record["duration_s"] = round(time.time() - started, 1)
    record["exit"] = proc.returncode
    # A missing init line is as bad as a wrong one: nothing proves the account or the sandbox.
    if record["key_ok"] is not True:
        stop.reason = stop.reason or f"cell {name}: no init line, so the account and the sandbox are unchecked"
        stop.event.set()
        raise Abort(stop.reason)
    return record


# ---- reading a transcript ---------------------------------------------------------------


def load_transcript(cell):
    """The messages and arrival times of every attempt of a cell, in order."""
    msgs, times = [], []
    names = sorted(
        (f for f in os.listdir(cell) if f.startswith("transcript.") and f.endswith(".jsonl")),
        key=lambda f: (f != "transcript.jsonl", f),
    )
    # Earlier attempts are numbered `transcript.<n>.jsonl`; the last one is `transcript.jsonl`.
    numbered = sorted((f for f in names if f != "transcript.jsonl"), key=lambda f: int(f.split(".")[1]))
    order = numbered + (["transcript.jsonl"] if "transcript.jsonl" in names else [])
    for name in order:
        base = name[: -len(".jsonl")]
        with open(os.path.join(cell, name)) as f:
            for line in f:
                try:
                    msgs.append(json.loads(line))
                except ValueError:
                    msgs.append({"type": "unparsed", "raw": line[:200]})
        try:
            with open(os.path.join(cell, base + ".times")) as f:
                times += [float(x) for x in f.read().split()]
        except OSError:
            times += [0.0] * 0
    return msgs, times


def tool_calls(msgs, times):
    """Every tool call: name, input, result text, error flag, and the seconds it took."""
    calls, open_calls = [], {}
    for i, msg in enumerate(msgs):
        t = times[i] if i < len(times) else None
        body = msg.get("message")
        content = body.get("content") if isinstance(body, dict) else None
        if not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict):
                continue
            if msg.get("type") == "assistant" and block.get("type") == "tool_use":
                call = {"name": block.get("name"), "input": block.get("input") or {}, "t0": t,
                        "result": None, "is_error": None, "seconds": None}
                calls.append(call)
                open_calls[block.get("id")] = call
            elif msg.get("type") == "user" and block.get("type") == "tool_result":
                call = open_calls.get(block.get("tool_use_id"))
                if call is None:
                    continue
                body = block.get("content")
                if isinstance(body, list):
                    body = "\n".join(b.get("text", "") for b in body if isinstance(b, dict))
                call["result"] = body if isinstance(body, str) else str(body)
                call["is_error"] = bool(block.get("is_error"))
                if t is not None and call["t0"] is not None:
                    call["seconds"] = round(t - call["t0"], 1)
    return calls


def hook_events(msgs):
    return [m for m in msgs if m.get("type") == "system" and "hook" in str(m.get("subtype", ""))]


# ---- finishing a round -------------------------------------------------------------------


def finish_round(run_root, rnd, dest):
    """Moves a graded round's trees out of the run root (D107 rev 2), to a directory that is
    in every later cell's deny list."""
    src = os.path.join(run_root, f"round-{rnd}")
    if not os.path.isdir(src):
        raise Abort(f"{src} does not exist")
    os.makedirs(dest, exist_ok=True)
    target = os.path.join(dest, f"round-{rnd}")
    if os.path.exists(target):
        raise Abort(f"{target} already exists")
    shutil.move(src, target)
    return target


# ---- the cold-read cells (steps 4 and 5) ------------------------------------------------


def cell_prompt(prompt_file, scenario_file, language):
    """The base prompt, the scenario, the deliverables common to every scenario, the language.
    The knowledge cell K has its own prompt only: no build deliverables, no language."""
    if os.path.basename(scenario_file) == f"{K_SCENARIO}.md":
        with open(scenario_file) as f:
            return f.read().strip() + "\n"
    parts = []
    for path in (prompt_file, scenario_file, os.path.join(os.path.dirname(scenario_file), "_common.md")):
        with open(path) as f:
            parts.append(f.read().strip())
    return "\n\n".join(parts) + f"\n\nLanguage: {language}\n"


def cmd_run(args):
    stop = Stop()
    deny_roots = [args.repo, args.artifacts] + list(args.deny or [])
    cells = []
    for item in args.cells.split(","):
        if item == K_SCENARIO:  # the knowledge cell has no language
            cells.append((K_SCENARIO, K_SCENARIO, ""))
            continue
        scenario, language = item.split(":")
        cells.append((f"{scenario}-{language}", scenario, language))
    tree = tree_hash(args.repo, args.sha)
    names = [c[0] for c in cells]
    # Every cell directory of the round exists before any cell starts (D107 rev 2).
    dirs = {n: (make_k_cell if n == K_SCENARIO else make_cell)(args.repo, args.sha, args.run_root, args.round, n, print)
            for n in names}
    prompt_file = os.path.join(HERE, "prompt.md")

    def one(spec):
        name, scenario, language = spec
        prompt = cell_prompt(prompt_file, os.path.join(HERE, "scenarios", f"{scenario}.md"), language)
        rec = run_cell(args, dirs[name], name, prompt, stop, deny_roots, tools=cell_tools(scenario))
        rec.update(sha=args.sha, tree=tree)
        save_record(args.out, args.round, name, dirs[name], rec)
        return rec

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.parallel) as pool:
        for fut in concurrent.futures.as_completed([pool.submit(one, c) for c in cells]):
            results.append(fut.result())
    return results


def save_record(out, rnd, name, cell, record):
    """The transcript, the record and the candidate tree go to the private output directory."""
    dest = os.path.join(out, f"round-{rnd}", name)
    os.makedirs(dest, exist_ok=True)
    for f in os.listdir(cell):
        if f.startswith("transcript."):
            shutil.copy2(os.path.join(cell, f), dest)
    init = record.get("init") or {}
    result = record.get("result") or {}
    meta = {
        "cell": name, "sha": record.get("sha"), "tree": record.get("tree"),
        "apiKeySource": init.get("apiKeySource"), "model": init.get("model"),
        "duration_s": record.get("duration_s"), "timed_out": record.get("timed_out"),
        "exit": record.get("exit"), "num_turns": result.get("num_turns"),
        "total_cost_usd": result.get("total_cost_usd"), "usage": result.get("usage"),
        "is_error": result.get("is_error"), "permission_denials": result.get("permission_denials"),
        "stderr_tail": record.get("stderr"),
    }
    with open(os.path.join(dest, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2)
    skip = {"lunecrypto", "lunecrypto-docs", ".cache"}
    tree_dest = os.path.join(dest, "candidate")
    os.makedirs(tree_dest, exist_ok=True)
    links = []
    for entry in os.listdir(cell):
        if entry in skip or entry.startswith("transcript."):
            continue
        src = os.path.join(cell, entry)
        # The runner is not sandboxed: a link a cell made to a denied file or directory is
        # recorded, never followed (review S6). Links deeper in a tree are copied as links.
        if os.path.islink(src):
            links.append(f"{entry} -> {os.readlink(src)}")
        elif os.path.isdir(src):
            shutil.copytree(src, os.path.join(tree_dest, entry), symlinks=True, dirs_exist_ok=True)
        else:
            shutil.copy2(src, tree_dest, follow_symlinks=False)
    if links:
        with open(os.path.join(dest, "symlinks.txt"), "w") as f:
            f.write("\n".join(links) + "\n")


# ---- subcommands ----------------------------------------------------------------------


def cmd_seed(args):
    make_seed(args.repo, args.sha, args.run_root, print)


def cmd_grade(args):
    """Grades every cell of a round that is still in the run root: `grade.py` per cell, with the
    cell's transcripts and meta from the private output directory. Run it before `finish-round`
    (the library copy the build needs sits in the cell)."""
    round_dir = os.path.join(args.run_root, f"round-{args.round}")
    deny = [args.repo, args.artifacts] + list(args.deny or [])
    for name in sorted(os.listdir(round_dir)):
        cell = os.path.join(round_dir, name)
        scenario, _, language = name.partition("-")
        rec = os.path.join(args.out, f"round-{args.round}", name)
        # The grader runs the cell's build.sh and app under a sandbox that denies what the cell's
        # sandbox denied, other cells included (review S8).
        cmd = [sys.executable, "-B", "-I", os.path.join(HERE, "grade.py"), "--cell", cell,
               "--scenario", scenario, "--language", language, "--reference", args.reference,
               "--transcripts", rec, "--meta", os.path.join(rec, "meta.json"),
               "--out", os.path.join(rec, "grade.json"),
               "--deny-read", *other_cells(args.run_root, cell), "--roots", *deny]
        res = subprocess.run(cmd, capture_output=True, text=True)
        print(res.stdout.strip() or res.stderr.strip())


def cmd_finish_round(args):
    print(finish_round(args.run_root, args.round, args.dest))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp, need_out=True):
        sp.add_argument("--repo", help="the repository checkout (read only; never a cell's cwd)")
        sp.add_argument("--sha", help="the commit under test")
        sp.add_argument("--run-root", required=True, help="a directory outside $TMPDIR and ~/.claude")
        sp.add_argument("--claude", default="claude")
        sp.add_argument("--model", default="haiku")
        sp.add_argument("--timeout", type=int, default=1800, help="seconds per cell")
        sp.add_argument("--parallel", type=int, default=3)
        if need_out:
            sp.add_argument("--out", required=True, help="private output dir (transcripts, candidates)")
            sp.add_argument("--artifacts", required=True, help="the task's artifacts dir (denied to cells)")
            sp.add_argument("--deny", action="append", help="more directories a cell may not read")

    sp = sub.add_parser("seed")
    common(sp, need_out=False)
    sp.set_defaults(fn=cmd_seed)
    sp = sub.add_parser("run")
    common(sp)
    sp.add_argument("--round", type=int, required=True)
    sp.add_argument("--cells", required=True, help="comma list of <scenario>:<language>, or `k` for the knowledge cell")
    sp.set_defaults(fn=cmd_run)
    sp = sub.add_parser("grade")
    common(sp)
    sp.add_argument("--round", type=int, required=True)
    sp.add_argument("--reference", required=True, help="the eval-reference binary")
    sp.set_defaults(fn=cmd_grade)
    sp = sub.add_parser("finish-round")
    sp.add_argument("--run-root", required=True)
    sp.add_argument("--round", type=int, required=True)
    sp.add_argument("--dest", required=True)
    sp.set_defaults(fn=cmd_finish_round)
    try:
        from probe import add_probe_command  # noqa: PLC0415 (same directory)
    except ImportError:
        add_probe_command = None
    if add_probe_command:
        add_probe_command(sub, common)
    args = p.parse_args(argv)
    for attr in ("repo", "run_root", "out", "artifacts", "dest"):
        if getattr(args, attr, None):
            setattr(args, attr, os.path.abspath(os.path.expanduser(getattr(args, attr))))
    if getattr(args, "deny", None):
        args.deny = [os.path.abspath(os.path.expanduser(d)) for d in args.deny]
    try:
        args.fn(args)
    except Abort as e:
        print(f"run.py: ABORT: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.path.insert(0, HERE)
    sys.exit(main())
