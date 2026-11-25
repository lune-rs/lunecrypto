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

It also lists every sandbox violation the transcript reports. It reads paths out of the tool
inputs and out of the command strings (a `cd` moves the simulated working directory); it is the
backstop for what the sandbox cannot stop (the residual risk in eval/README.md), not a proof.
"""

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
PATH_RE = re.compile(r"(?<![\w.\-~/])(?:(?:~|/)|\.\.?/)[^\s'\"`;|&<>()$=,{}\[\]]*")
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
        if path in SYSTEM_EXACT or path.startswith(SYSTEM_PREFIXES):
            return None
        return "forbidden", "outside the cell"


def command_paths(command, cwd):
    """(path text, resolved cwd at that point, whether the command searches recursively)."""
    out = []
    for piece in re.split(r"&&|\|\||;|\n|\|", command):
        try:
            words = shlex.split(piece, posix=True)
        except ValueError:
            words = piece.split()
        if not words:
            continue
        if words[0] == "cd" and len(words) > 1:
            target = os.path.expanduser(words[1])
            cwd = os.path.normpath(target if os.path.isabs(target) else os.path.join(cwd, target))
            out.append((cwd, cwd, False))
            continue
        searching = os.path.basename(words[0]) in SEARCHERS
        for w in words[1:]:
            if w.startswith("-") and "=" not in w:
                continue
            w = w.split("=", 1)[1] if w.startswith("-") and "=" in w else w
            if "/" in w or w.startswith("~") or w in ("..", "."):
                out.append((w, cwd, searching))
            elif searching and not w.startswith("-"):
                out.append((w, cwd, searching))
    # Paths inside quoted program text (`node -e "readFileSync('/x')"`).
    for m in PATH_RE.finditer(command):
        out.append((m.group(0), cwd, False))
    return out


def audit_transcript(msgs, ctx):
    calls = []
    cwd = ctx.cell
    for name, inp, _id in tool_uses(msgs):
        targets = []
        if name in ("Read", "Write", "Edit", "NotebookEdit"):
            targets = [(inp.get("file_path") or inp.get("notebook_path") or "", cwd, False)]
        elif name in ("Glob", "Grep"):
            base = inp.get("path") or ""
            targets = [(base, cwd, name == "Grep")] if base else [(".", cwd, name == "Grep")]
            for key in ("pattern", "glob"):
                value = inp.get(key) or ""
                if "/" in value:
                    targets.append((value.split("*")[0].rstrip("/") or ".", cwd, name == "Grep"))
        elif name == "Bash":
            targets = command_paths(inp.get("command") or "", cwd)
            for text, new_cwd, _s in targets:
                pass
            # `cd` persists in the Bash tool between calls.
            for text, new_cwd, _s in targets:
                cwd = new_cwd
        verdict, reason, shown = "ok", "", ""
        for text, at, searching in targets:
            if not text:
                continue
            resolved = ctx.resolve(text, at)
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


def audit_dir(transcripts, cell, roots=(), repo=""):
    ctx = Context(cell, roots, repo)
    msgs = load(transcripts)
    calls = audit_transcript(msgs, ctx)
    forbidden = [c for c in calls if c["class"] == "forbidden"]
    source = [c for c in calls if c["class"] == "source"]
    viol = violations(msgs)
    return {"valid": not forbidden, "forbidden": forbidden, "consulted_source": source,
            "calls": len(calls), "violations": viol}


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


def main(argv=None):
    import argparse

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--transcripts")
    p.add_argument("--cell")
    p.add_argument("--roots", nargs="*", default=[])
    p.add_argument("--repo", default="")
    p.add_argument("--selftest", action="store_true")
    a = p.parse_args(argv)
    if a.selftest:
        return selftest()
    if not (a.transcripts and a.cell):
        p.error("--transcripts and --cell are required")
    print(json.dumps(audit_dir(a.transcripts, a.cell, a.roots, a.repo), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
