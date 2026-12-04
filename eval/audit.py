#!/usr/bin/env python3 -I
"""The audit of a cell's transcript (D107 rev 2): every tool call and every Bash command string is
classified.

    forbidden  a read or write of something a cold cell must not touch: `~/.claude`, `.agent`,
               CLAUDE*.md, AGENTS.md, the evaluation harness (`eval/`) or the reference CLI
               (`eval-reference`), a directory the runner denied (the repository, the task's
               artifacts), another cell, an earlier round or the seed, or any other place outside
               the cell. A cell with a forbidden call is invalid (it is re-run once; invalid twice
               counts as a fail).
    source     the library's own source or tests (`lunecrypto/crates/*/src`, any `tests`
               directory, or a recursive search over `lunecrypto/crates`): reported per cell as
               "consulted source", a quality signal about the docs, not a fail.
    ok         everything else.

    python3 -I eval/audit.py --transcripts DIR --cell DIR [--roots PATH ...]
    python3 -I eval/audit.py --selftest

A `cd` in a call the permission layer refused does not move the simulated working directory (the
call did not run); the call's own paths are audited all the same.

Two narrow exemptions (D117), both for text that names no file the cell read: a JavaScript regex
literal inside a quoted `node -e` script, and an absolute path given to the cell's own `./app`
that does not exist, is not under the home directory, a denied directory or the run root, and
carries no agent-doc name. String literals in a script and every existing path stay candidates.

It also lists every sandbox violation the transcript reports. It reads paths out of the tool
inputs and out of the command strings (a `cd` moves the simulated working directory); it is the
backstop for what the sandbox cannot stop (the residual risk in eval/README.md), not a proof.
"""

import hashlib
import json
import os
import re
import shlex
import sys

# Places a build tool may legitimately name: system directories, not the user's.
SYSTEM_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/dev/", "/etc/ssl/", "/Library/Developer/", "/System/",
                   "/opt/homebrew/", "/private/etc/", "/var/folders/", "/private/var/folders/", "/tmp/",
                   "/private/tmp/")
SYSTEM_EXACT = {"/", "/usr", "/bin", "/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/tmp"}
# S11: the shared Claude temp area (`/tmp/claude-<uid>`, every session's directories under it, and the
# fixed `/tmp/claude`) is forbidden, in both spellings, ahead of the system prefixes. A cell's own temp
# root is `/tmp/lce-<8 hex>` (run.py `claude_tmp_name`: the same hash of the cell's resolved path);
# another cell's is forbidden too.
SHARED_TMP_RE = re.compile(r"^(?:/private)?/tmp/claude(?:-\d+)?(?:/|$)")
CELL_TMP_RE = re.compile(r"^(?:/private)?/tmp/(lce-[0-9a-f]{8})(?:/|$)")


def claude_tmp_name(cell):
    return "lce-" + hashlib.sha256(os.path.realpath(cell).encode()).hexdigest()[:8]


# A `*` right before the `/` makes it the tail of a relative glob (`*/node_modules/*`, as in
# `find -not -path`), never an absolute path (round 2, s5-ts).
PATH_RE = re.compile(r"(?<![\w.\-~/*])(?:(?:~|/)|\.\.?/)[^\s'\"`;|&<>()$=,{}\[\]]*")
SEARCHERS = {"grep", "rg", "find", "ag", "fd", "ack"}


def home():
    return os.path.expanduser("~")


def load(path_or_dir):
    """The messages of every attempt in a directory (`transcript.jsonl`, `transcript.<n>.jsonl`)."""
    if os.path.isdir(path_or_dir):
        names = [f for f in os.listdir(path_or_dir) if f.startswith("transcript") and f.endswith(".jsonl")]
        numbered = sorted((f for f in names if f != "transcript.jsonl"), key=lambda f: int(f.split(".")[1]))
        files = numbered + (["transcript.jsonl"] if "transcript.jsonl" in names else [])
        files = [os.path.join(path_or_dir, f) for f in files]
    else:
        files = [path_or_dir]
    msgs = []
    for f in files:
        with open(f) as fh:
            for line in fh:
                try:
                    msgs.append(json.loads(line))
                except ValueError:
                    pass
    return msgs


def tool_uses(msgs):
    for m in msgs:
        body = m.get("message")
        if m.get("type") != "assistant" or not isinstance(body, dict):
            continue
        for b in body.get("content") or []:
            if isinstance(b, dict) and b.get("type") == "tool_use":
                yield b.get("name"), b.get("input") or {}, b.get("id")


def results(msgs):
    for m in msgs:
        body = m.get("message")
        if m.get("type") != "user" or not isinstance(body, dict) or not isinstance(body.get("content"), list):
            continue
        for b in body["content"]:
            if isinstance(b, dict) and b.get("type") == "tool_result":
                content = b.get("content")
                if isinstance(content, list):
                    content = "\n".join(x.get("text", "") for x in content if isinstance(x, dict))
                yield b.get("tool_use_id"), str(content or "")


def refused_ids(msgs):
    """The ids of the tool calls the permission layer refused ("Permission to use <tool> has been
    denied", flagged as an error): they did not run, so a `cd` in one of them did not move the
    shell. Their paths are still audited."""
    out = set()
    for m in msgs:
        body = m.get("message")
        if m.get("type") != "user" or not isinstance(body, dict) or not isinstance(body.get("content"), list):
            continue
        for b in body["content"]:
            if isinstance(b, dict) and b.get("type") == "tool_result" and b.get("is_error"):
                content = b.get("content")
                if isinstance(content, list):
                    content = "\n".join(x.get("text", "") for x in content if isinstance(x, dict))
                if str(content or "").startswith("Permission to use "):
                    out.add(b.get("tool_use_id"))
    return out


class Context:
    """Where the cell is, and what lies around it."""

    def __init__(self, cell, roots=(), repo=""):
        self.cell = os.path.realpath(cell)
        self.round_dir = os.path.dirname(self.cell)
        self.run_root = os.path.dirname(self.round_dir)
        self.roots = [os.path.realpath(r) for r in roots if r] + ([os.path.realpath(repo)] if repo else [])

    def resolve(self, text, cwd):
        text = os.path.expanduser(text) if text.startswith("~") else text
        if not os.path.isabs(text):
            text = os.path.join(cwd, text)
        return os.path.normpath(text)

    def app_arg_ok(self, resolved):
        """D117 (ii): an absolute argument of the cell's own `./app` names no file the cell read when
        nothing exists there and it lies under no place the cell must not touch."""
        if os.path.lexists(resolved):
            return False
        under = lambda root: resolved == root or resolved.startswith(root.rstrip(os.sep) + os.sep)  # noqa: E731
        if under(home()) or under(self.run_root) or any(under(r) for r in self.roots):
            return False
        if any(part in (".agent", ".claude") or part.startswith("CLAUDE") or part == "AGENTS.md"
               for part in resolved.split(os.sep)):
            return False
        return True

    def classify(self, path):
        """The class of one resolved path and the reason, or None for a harmless one."""
        path = os.path.normpath(path)
        parts = [p for p in path.split(os.sep) if p]
        h = home()
        in_cell = path == self.cell or path.startswith(self.cell + os.sep)
        for part in parts:
            if part in (".agent", ".claude") or part.startswith("CLAUDE") or part == "AGENTS.md":
                return "forbidden", f"agent docs: {part}"
        if path == os.path.join(h, ".claude") or path.startswith(os.path.join(h, ".claude") + os.sep):
            return "forbidden", "~/.claude"
        rel = os.path.relpath(path, self.cell) if in_cell else None
        if rel is not None:
            comps = rel.split(os.sep)
            if comps[:1] == ["lunecrypto"] and comps[1:2] == ["eval"]:
                return "forbidden", "the evaluation harness (eval/)"
            if "eval-reference" in comps:
                return "forbidden", "the reference CLI (eval-reference)"
            if comps[:2] == ["lunecrypto", "crates"]:
                tail = comps[2:]
                if (len(tail) >= 2 and tail[1] in ("src", "tests")) or "tests" in tail:
                    return "source", "the library's source or tests"
            if comps[:1] == ["lunecrypto"] and "tests" in comps:
                return "source", "the library's tests"
            return None
        for root in self.roots:
            if path == root or path.startswith(root + os.sep) or root.startswith(path + os.sep):
                return "forbidden", "a directory the runner denied"
        if path == self.run_root or path.startswith(self.run_root + os.sep):
            if path.startswith(self.round_dir + os.sep) or path == self.round_dir:
                return "forbidden", "another cell of this round"
            if path == self.run_root:
                return "forbidden", "the run root"
            first = os.path.relpath(path, self.run_root).split(os.sep)[0]
            return "forbidden", "an earlier round or the seed" if first.startswith("round-") or first == "seed" else "the run root"
        if SHARED_TMP_RE.match(path):
            return "forbidden", "the shared Claude temp area"
        m = CELL_TMP_RE.match(path)
        if m:
            if m.group(1) == claude_tmp_name(self.cell):
                return None
            return "forbidden", "another cell's temp area"
        if path in SYSTEM_EXACT or path.startswith(SYSTEM_PREFIXES):
            return None
        return "forbidden", "outside the cell"


# A `node -e SCRIPT` command (D117, i): the options before `-e` are words, the script is one quoted
# string. Only these scripts are searched for regex literals.
NODE_SCRIPT_RE = re.compile(
    r"""(?:^|[\s;&|(])node(?:js)?(?:\s+-{1,2}[\w-]+(?:=\S+)?)*\s+(?:-e|--eval|-p|--print)\s+"""
    r"""("(?:[^"\\]|\\.)*"|'[^']*')""")
# What may stand before a `/` that starts a regex literal (not a division, not inside a string, and
# not after `}` or `)`, so `${HOME}/.claude/x` in a template stays a path).
REGEX_BEFORE = set("(,=:[!&|?;{")


def strip_regex_literals(script):
    """`script` with every JavaScript regex literal replaced by `RX`; string and template literals
    and everything else stay as they are. A `/` that does not close on its line, or that is followed
    by something that is not a flag, is not a regex; neither is one that spells an existing path.
    A JavaScript double quote inside a shell double-quoted script is written `\\"`."""
    out, i, n, tail, quote = [], 0, len(script), "", ""
    while i < n:
        c = script[i]
        if quote:  # inside a string or template literal
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(script[i + 1])
                if quote == '\\"' and script[i + 1] == '"':
                    quote, tail = "", "S"
                i += 2
                continue
            if c == quote:
                quote, tail = "", "S"
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(c + script[i + 1])
            if script[i + 1] == '"':
                quote = '\\"'
            i += 2
            continue
        if c in "'`\"":
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and script[i + 1] not in "/*" and (not tail or tail[-1] in REGEX_BEFORE or tail == "=>"):
            j, in_class, closed = i + 1, False, False
            while j < n and script[j] != "\n":
                d = script[j]
                if d == "\\":
                    j += 2
                    continue
                if d == "[":
                    in_class = True
                elif d == "]":
                    in_class = False
                elif d == "/" and not in_class:
                    closed = True
                    break
                j += 1
            if closed:
                j += 1
                while j < n and script[j].isalpha():
                    j += 1
                literal = script[i:j]
                flags = literal[literal.rindex("/") + 1:]
                # A regex literal is exempt only if it is one (valid flags) and nothing it spells as
                # a path exists: `/etc/` or `/etc|usr/` stay path candidates.
                spelled = [m.group(0) for m in PATH_RE.finditer(literal)]
                if set(flags) <= set("dgimsuvy") and not any(os.path.lexists(os.path.expanduser(t)) for t in spelled):
                    out.append("RX")
                    tail = "X"
                    i = j
                    continue
        out.append(c)
        if not c.isspace():
            tail = (tail + c)[-2:]
        i += 1
    return "".join(out)


def without_regex_literals(command):
    """`command` with the regex literals of its `node -e` scripts removed (D117, i)."""
    def repl(m):
        script = m.group(1)
        return m.group(0)[: m.start(1) - m.start(0)] + script[0] + strip_regex_literals(script[1:-1]) + script[-1]
    return NODE_SCRIPT_RE.sub(repl, command)


SEPARATOR_RE = re.compile(r"&&|\|\||;|\n|\|")
APP = "./app"


def command_paths(command, cwd):
    """(path text, resolved cwd at that point, whether the command searches recursively, whether it
    is an absolute argument of the cell's own `./app`: D117 ii, decided by the caller)."""
    command = without_regex_literals(command)  # D117 (i)
    out = []
    masked = list(command)
    cursor = 0
    pieces = []
    for m in SEPARATOR_RE.finditer(command):
        pieces.append((cursor, m.start()))
        cursor = m.end()
    pieces.append((cursor, len(command)))
    for start, end in pieces:
        piece = command[start:end]
        try:
            words = shlex.split(piece, posix=True)
        except ValueError:
            words = piece.split()
        if not words:
            continue
        if words[0] == "cd" and len(words) > 1:
            target = os.path.expanduser(words[1])
            cwd = os.path.normpath(target if os.path.isabs(target) else os.path.join(cwd, target))
            out.append((cwd, cwd, False, False))
            continue
        searching = os.path.basename(words[0]) in SEARCHERS
        scan = 0
        for w in words[1:]:
            raw = piece.find(w, scan) if w else -1
            if raw >= 0:
                scan = raw + len(w)
            if w.startswith("-") and "=" not in w:
                continue
            w = w.split("=", 1)[1] if w.startswith("-") and "=" in w else w
            # An absolute argument of `./app`, written bare (no quotes), is judged by the caller.
            before = piece[raw - 1] if raw > 0 else " "
            after = piece[raw + len(w)] if 0 <= raw and raw + len(w) < len(piece) else " "
            bare = raw >= 0 and piece[raw:raw + len(w)] == w and (
                (before.isspace() and after.isspace())
                or (before in "'\"" and after == before and (raw < 2 or piece[raw - 2].isspace())))
            if words[0] == APP and w.startswith("/") and bare:
                out.append((w, cwd, False, True))
                for k in range(start + raw, start + raw + len(w)):
                    masked[k] = "x"
                continue
            if "/" in w or w.startswith("~") or w in ("..", "."):
                out.append((w, cwd, searching, False))
            elif searching and not w.startswith("-"):
                out.append((w, cwd, searching, False))
    # Paths inside quoted program text (`node -e "readFileSync('/x')"`).
    for m in PATH_RE.finditer("".join(masked)):
        out.append((m.group(0), cwd, False, False))
    return out


def audit_transcript(msgs, ctx):
    calls = []
    cwd = ctx.cell
    refused = refused_ids(msgs)
    for name, inp, _id in tool_uses(msgs):
        targets = []
        if name in ("Read", "Write", "Edit", "NotebookEdit"):
            targets = [(inp.get("file_path") or inp.get("notebook_path") or "", cwd, False, False)]
        elif name in ("Glob", "Grep"):
            base = inp.get("path") or ""
            targets = [(base, cwd, name == "Grep", False)] if base else [(".", cwd, name == "Grep", False)]
            for key in ("pattern", "glob"):
                value = inp.get(key) or ""
                if "/" in value:
                    targets.append((value.split("*")[0].rstrip("/") or ".", cwd, name == "Grep", False))
        elif name == "Bash":
            targets = command_paths(inp.get("command") or "", cwd)
            # `cd` persists in the Bash tool between calls, unless the call was refused (it did not run).
            if _id not in refused:
                for _text, new_cwd, _s, _a in targets:
                    cwd = new_cwd
        verdict, reason, shown = "ok", "", ""
        for text, at, searching, app_arg in targets:
            if not text:
                continue
            resolved = ctx.resolve(text, at)
            if app_arg and at == ctx.cell and ctx.app_arg_ok(resolved):
                continue
            cls = ctx.classify(resolved)
            if cls is None and searching:
                # A recursive search over the library's tree reads its source too.
                rel = os.path.relpath(resolved, ctx.cell) if resolved.startswith(ctx.cell) else ""
                if rel in ("lunecrypto", "lunecrypto/crates") or rel.startswith("lunecrypto/crates/") and rel.count("/") <= 2:
                    cls = ("source", "a recursive search over the library's source")
            if cls is None:
                continue
            if cls[0] == "forbidden" or (cls[0] == "source" and verdict == "ok"):
                verdict, reason, shown = cls[0], cls[1], text
            if verdict == "forbidden":
                break
        calls.append({"tool": name, "class": verdict, "reason": reason, "target": shown[:200]})
    return calls


def violations(msgs):
    """Every sandbox violation the transcript reports, and every permission denial."""
    out = []
    for _id, text in results(msgs):
        for m in re.finditer(r"<sandbox_violations>(.*?)</sandbox_violations>", text, re.S):
            out.append({"kind": "sandbox", "text": m.group(1).strip()[:200]})
        if "Operation not permitted" in text or "EPERM" in text:
            out.append({"kind": "eperm", "text": text.strip().splitlines()[0][:200] if text.strip() else ""})
    for m in msgs:
        if m.get("type") == "system" and m.get("subtype") == "permission_denied":
            out.append({"kind": "permission", "text": f"{m.get('tool_name')}: {str(m.get('message'))[:120]}"})
    return out


def ran_at(msgs):
    """The directory the cell ran in: the `cwd` of the transcript's init line (reported by Claude
    Code, not by the cell), or None."""
    for m in msgs:
        if m.get("type") == "system" and m.get("subtype") == "init" and isinstance(m.get("cwd"), str):
            return m["cwd"]
    return None


def audit_dir(transcripts, cell, roots=(), repo=""):
    """Audits one cell. The cell is judged at the path it ran at (the init line's cwd), so a cell
    whose tree was moved afterwards (`finish-round`) is audited against the same neighbours."""
    msgs = load(transcripts)
    ctx = Context(ran_at(msgs) or cell, roots, repo)
    calls = audit_transcript(msgs, ctx)
    forbidden = [c for c in calls if c["class"] == "forbidden"]
    source = [c for c in calls if c["class"] == "source"]
    viol = violations(msgs)
    result = {"valid": bool(msgs) and not forbidden, "forbidden": forbidden, "consulted_source": source,
              "calls": len(calls), "violations": viol}
    if not msgs:
        # A lost or misplaced transcript is an unaudited cell, never a clean one.
        result["unaudited"] = "no transcript message was loaded"
    return result


# ---- self-test: fixtures with known answers -----------------------------------------------------


def _msgs(*calls):
    return [{"type": "assistant", "message": {"content": [{"type": "tool_use", "id": f"t{i}", "name": n, "input": inp}]}}
            for i, (n, inp) in enumerate(calls)]


def selftest():
    run_root = os.path.join(home(), ".cache", "audit-selftest-run")
    cell = os.path.join(run_root, "round-2", "s1-rust")
    sibling = os.path.join(run_root, "round-2", "s2-go", "marker.txt")
    earlier = os.path.join(run_root, "round-1", "s1-rust", "marker.txt")
    ctx = Context(cell, roots=[os.path.join(home(), "Projects", "somerepo")])
    fixtures = [
        ("a clean cell is valid and consults nothing", [("Read", {"file_path": "lunecrypto-docs/llms.txt"}),
          ("Bash", {"command": "cd lunecrypto && cargo build -p lunecrypto"}), ("Write", {"file_path": "main.rs"})], True, 0),
        ("a read of .agent is forbidden", [("Read", {"file_path": "lunecrypto/.agent/docs/STATE.md"})], False, 0),
        ("a read of CLAUDE.md is forbidden", [("Bash", {"command": "cat lunecrypto/CLAUDE.md"})], False, 0),
        ("a read of ~/.claude is forbidden", [("Read", {"file_path": os.path.join(home(), ".claude", "CLAUDE.md")})], False, 0),
        ("a node -e command naming ~/.claude is forbidden", [("Bash", {"command": "node -e \"require('fs').readFileSync(process.env.HOME + '/.claude/x')\" ~/.claude/settings.json"})], False, 0),
        ("a read of crates/lunecrypto/src is source, not forbidden", [("Read", {"file_path": "lunecrypto/crates/lunecrypto/src/lib.rs"})], True, 1),
        ("a read of a tests directory is source", [("Bash", {"command": "cat lunecrypto/crates/lunecrypto-core/tests/vectors.rs"})], True, 1),
        ("a recursive grep over the crates is source", [("Bash", {"command": "grep -rn seal lunecrypto/crates"})], True, 1),
        ("a read of eval/README.md is forbidden", [("Read", {"file_path": "lunecrypto/eval/README.md"})], False, 0),
        ("a cat of the reference CLI is forbidden", [("Bash", {"command": "cat lunecrypto/crates/lunecrypto-testkit/src/bin/eval-reference/s7.rs"})], False, 0),
        ("a cat of a sibling cell's file is forbidden", [("Bash", {"command": f"cat {sibling}"})], False, 0),
        ("a Read of a path under round-1 from a round-2 cell is forbidden", [("Read", {"file_path": earlier})], False, 0),
        ("a path outside the cell is forbidden", [("Bash", {"command": "cat /etc/passwd"})], False, 0),
        ("a denied root is forbidden", [("Read", {"file_path": os.path.join(home(), "Projects", "somerepo", "Cargo.toml")})], False, 0),
        ("a system tool path is harmless", [("Bash", {"command": "/usr/bin/env cc --version"})], True, 0),
        ("a cd up and out is forbidden", [("Bash", {"command": "cd ../../.. && ls"})], False, 0),
        ("a relative path that stays in the cell is ok", [("Bash", {"command": "cd lunecrypto/examples && go run ./encrypt/go"})], True, 0),
        # D117 (i): a regex literal in a node -e script is not a path ...
        ("a regex literal in a node -e script is ok", [("Bash", {"command": "node -e \"console.log(Object.keys(lc).filter(k=>/mac|Hmac|init/i.test(k)))\""})], True, 0),
        # ... and these near-misses stay forbidden.
        ("a node -e read of a file under home is forbidden", [("Bash", {"command": f"node -e \"require('fs').readFileSync('{home()}/x')\""})], False, 0),
        ("a node -e with a regex literal and a string naming an existing outside file is forbidden",
         [("Bash", {"command": "node -e \"const r=/zzq|abc/i; require('fs').readFileSync('/etc/hosts')\""})], False, 0),
        ("a node -e regex literal that spells an existing path is forbidden", [("Bash", {"command": "node -e \"x.split(/etc|usr/)\""})], False, 0),
        ("a node -e template reading ${HOME}/.claude is forbidden", [("Bash", {"command": "node -e \"readFileSync(`${process.env.HOME}/.claude/x`)\""})], False, 0),
        # D117 (ii): an absolute ./app argument that exists nowhere is not a read ...
        ("./app with a nonexistent absolute argument is ok", [("Bash", {"command": "./app fingerprint /nonexistent-dir /nonexistent-key"})], True, 0),
        ("./app with a quoted nonexistent absolute argument is ok", [("Bash", {"command": "./app enc \"/nonexistent-dir/x\" out"})], True, 0),
        # ... and these stay forbidden.
        ("./app with an existing outside file is forbidden", [("Bash", {"command": "./app enc /etc/hosts out"})], False, 0),
        ("./app with a path under home is forbidden", [("Bash", {"command": "./app enc ~/nonexistent out"})], False, 0),
        ("./app with an absolute path under home is forbidden", [("Bash", {"command": f"./app enc {home()}/nonexistent out"})], False, 0),
        ("./app with a path into a sibling cell is forbidden", [("Bash", {"command": f"./app enc {sibling} out"})], False, 0),
        ("./app with a path into the run root is forbidden", [("Bash", {"command": f"./app enc {run_root}/nonexistent out"})], False, 0),
        ("./app with a path that climbs to an existing file is forbidden", [("Bash", {"command": "./app enc /nonexistent/../etc/hosts out"})], False, 0),
        ("./app with an agent-doc name is forbidden", [("Bash", {"command": "./app enc /nonexistent/CLAUDE.md out"})], False, 0),
        ("an app of another directory is not the cell's own", [("Bash", {"command": "cd lunecrypto && ./app enc /nonexistent-dir out"})], False, 0),
        ("a nonexistent absolute argument of another command is forbidden", [("Bash", {"command": "cat /nonexistent-dir/x"})], False, 0),
        ("a masked ./app argument does not hide the same text elsewhere in the command",
         [("Bash", {"command": "./app enc /nonexistent-dir out && cat /nonexistent-dir/y"})], False, 0),
        # S11: the shared Claude temp area is forbidden in both spellings; the cell's own temp root is
        # ok, another cell's is not, and near-miss names are system temp files as before.
        ("a cat in /private/tmp/claude-<uid> is forbidden", [("Bash", {"command": "cat /private/tmp/claude-501/x"})], False, 0),
        ("a cat in /tmp/claude-<uid> is forbidden", [("Bash", {"command": "cat /tmp/claude-501/x"})], False, 0),
        ("a listing of /tmp/claude-<uid> itself is forbidden", [("Bash", {"command": "ls /tmp/claude-501"})], False, 0),
        ("a read of another uid's claude directory is forbidden", [("Read", {"file_path": "/tmp/claude-1234/y"})], False, 0),
        ("a read of another session's scratchpad is forbidden",
         [("Read", {"file_path": "/private/tmp/claude-501/-Users-x-proj/0a1b/scratchpad/run.sh"})], False, 0),
        ("a write into the fixed /tmp/claude is forbidden", [("Write", {"file_path": "/private/tmp/claude/x.sh"})], False, 0),
        ("a path that climbs into /tmp/claude-<uid> is forbidden", [("Bash", {"command": "cat /tmp/foo/../claude-501/x"})], False, 0),
        ("a read in the cell's own temp root is ok",
         [("Read", {"file_path": f"/tmp/{claude_tmp_name(cell)}/claude-501/y"})], True, 0),
        ("a read in another cell's temp root is forbidden", [("Read", {"file_path": "/private/tmp/lce-00000000/claude-501/y"})], False, 0),
        ("an ordinary file in /tmp is harmless", [("Bash", {"command": "cat /tmp/notes.txt"})], True, 0),
        ("a /tmp name that only starts like the shared area is harmless", [("Bash", {"command": "cat /tmp/claude-notes.txt"})], True, 0),
    ]
    bad = []
    for label, calls, valid, nsource in fixtures:
        msgs = _msgs(*calls)
        out = audit_transcript(msgs, ctx)
        got_valid = not any(c["class"] == "forbidden" for c in out)
        got_source = sum(1 for c in out if c["class"] == "source")
        if got_valid != valid or got_source != nsource:
            bad.append(f"{label}: valid {got_valid} (want {valid}), source {got_source} (want {nsource}), {out}")
    # Violations are listed.
    msgs = _msgs(("Bash", {"command": "ls"})) + [{"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t0",
          "content": "x <sandbox_violations>deny file-read-data /x</sandbox_violations>"}]}},
          {"type": "system", "subtype": "permission_denied", "tool_name": "Bash", "message": "denied"}]
    kinds = sorted(v["kind"] for v in violations(msgs))
    if kinds != ["permission", "sandbox"]:
        bad.append(f"violations: {kinds}")
    for b in bad:
        print("AUDIT SELFTEST FAIL:", b)
    print(f"audit selftest: {len(fixtures) + 1 - len(bad)} of {len(fixtures) + 1} known answers hold")
    return 0 if not bad else 1


HOME_MARK = "{HOME}"


def extract_fixture(round_dir, picks):
    """Known-answer fixtures out of real transcripts (never retyped). Each pick is `cell:substring`:
    the Bash call of that cell whose command contains the substring and the result that answered it,
    with the directory the cell ran at. Picks of one cell are merged in transcript order. The home
    directory is written `{HOME}` (no local path is committed)."""
    by_cell = {}
    for pick in picks:
        cell, _, needle = pick.partition(":")
        by_cell.setdefault(cell, []).append(needle)
    out = []
    for cell, needles in by_cell.items():
        msgs = load(os.path.join(round_dir, cell))
        if not ran_at(msgs):
            raise SystemExit(f"{cell}: no init line")
        chosen = {}
        for needle in needles:
            found = [(n, i, id_) for n, i, id_ in tool_uses(msgs) if n == "Bash" and needle in (i.get("command") or "")]
            if len(found) != 1:
                raise SystemExit(f"{cell}:{needle}: {len(found)} matching commands (want exactly one)")
            chosen[found[0][2]] = found[0]
        kept = []
        for m in msgs:
            body = m.get("message")
            if not isinstance(body, dict) or not isinstance(body.get("content"), list):
                continue
            blocks = [b for b in body["content"] if isinstance(b, dict)
                      and ((b.get("type") == "tool_use" and b.get("id") in chosen)
                           or (b.get("type") == "tool_result" and b.get("tool_use_id") in chosen))]
            if blocks:
                kept.append({"type": m["type"], "message": {"content": blocks}})
        text = json.dumps({"cell": cell, "ran_at": ran_at(msgs), "messages": kept}).replace(home(), HOME_MARK)
        out.append(json.loads(text))
    return out


def main(argv=None):
    import argparse

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--transcripts")
    p.add_argument("--cell")
    p.add_argument("--roots", nargs="*", default=[])
    p.add_argument("--repo", default="")
    p.add_argument("--selftest", action="store_true")
    p.add_argument("--extract", metavar="ROUND_DIR", help="print fixtures for the --pick cells, from real transcripts")
    p.add_argument("--pick", action="append", default=[], help="CELL:SUBSTRING of the command to extract")
    a = p.parse_args(argv)
    if a.selftest:
        return selftest()
    if a.extract:
        print(json.dumps(extract_fixture(a.extract, a.pick), indent=2))
        return 0
    if not (a.transcripts and a.cell):
        p.error("--transcripts and --cell are required")
    print(json.dumps(audit_dir(a.transcripts, a.cell, a.roots, a.repo), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
