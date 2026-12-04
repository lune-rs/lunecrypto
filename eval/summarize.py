#!/usr/bin/env python3 -I
"""The table of a round (D105): reads every `grade.json` under a directory and prints a markdown
table, scenario by language, with the per-language and total counts, usage, and the audit state.

    python3 -I eval/summarize.py ROUND_DIR [--out FILE]

ROUND_DIR holds `<scenario>-<language>/grade.json` and `meta.json` beside it. A grade records the
commit and tree of its run at the top level (`grade.py` copies them from `meta.json`); the table
refuses a cell whose grade lacks them or disagrees with its `meta.json`, and a round whose cells
were run at different commits or trees (a verdict counts one full round at one tree), and a cell that is not valid (a forbidden read) is shown as such and is not
counted as a pass. The knowledge cell K (`k/grade.json`) is a line under the table. Knowledge answers and the rubric are not computed here: a judge fills them.
"""

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit  # noqa: E402  (same directory)
import run as runner  # noqa: E402  (the Bash allow-list the refusals are judged against)

SCENARIOS = ["s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"]
LANGUAGES = ["rust", "c", "go", "ts"]


def load(round_dir):
    cells = {}
    for name in sorted(os.listdir(round_dir)):
        path = os.path.join(round_dir, name, "grade.json")
        if os.path.isfile(path):
            with open(path) as f:
                cells[name] = json.load(f)
            meta = os.path.join(round_dir, name, "meta.json")
            if os.path.isfile(meta):
                with open(meta) as f:
                    cells[name]["_meta"] = json.load(f)
    return cells


def record_of(name, cell):
    """The commit and tree a graded cell records (`grade.json`, top level), cross-checked against the
    runner's `meta.json` beside it. A cell without them, or one where the two files disagree, is
    refused: the round could not be shown to be one run at one tree."""
    meta = cell.get("_meta")
    if meta is None:
        raise SystemExit(f"summarize: {name} has no meta.json beside its grade.json; the grade cannot be tied to a run")
    for key in ("sha", "tree"):
        if not cell.get(key):
            raise SystemExit(f"summarize: {name}: grade.json records no {key} (re-grade it with grade.py --meta)")
        if meta.get(key) != cell[key]:
            raise SystemExit(f"summarize: {name}: grade.json says {key} {cell[key]} but meta.json says {meta.get(key)}")
    return cell["sha"], cell["tree"]


def summarize(cells):
    pairs = {name: record_of(name, cell) for name, cell in cells.items()}
    trees = {t for _s, t in pairs.values()}
    shas = {c for c, _t in pairs.values()}
    if len(trees) > 1 or len(shas) > 1:
        raise SystemExit(f"summarize: the cells were run at different trees ({sorted(trees)}) or commits ({sorted(shas)}); "
                         "a verdict counts one full round at one tree")
    rows, per_lang, total = [], {l: 0 for l in LANGUAGES}, 0
    for s in SCENARIOS:
        row, passes = [], 0
        for l in LANGUAGES:
            cell = cells.get(f"{s}-{l}")
            if cell is None:
                row.append("missing")
                continue
            cell_audit = cell.get("audit")
            # No audit (or one that is not exactly valid) is not a pass: unaudited is not clean.
            valid = isinstance(cell_audit, dict) and cell_audit.get("valid") is True
            ok = cell["functional_pass"] and valid
            if cell_audit is None:
                text = "UNAUDITED"
            elif not valid:
                text = "INVALID"
            else:
                text = f"{'PASS' if ok else 'fail'} {cell['passed']}/{cell['total']}"
                if cell.get("audit", {}).get("consulted_source"):
                    text += " (src)"
            row.append(text)
            if ok:
                passes += 1
                per_lang[l] += 1
                total += 1
        rows.append((s, row, passes))
    lines = ["| scenario | " + " | ".join(LANGUAGES) + " | passes |", "|---|" + "---|" * (len(LANGUAGES) + 1)]
    for s, row, passes in rows:
        lines.append(f"| {s} | " + " | ".join(row) + f" | {passes}/4 |")
    lines.append("| passes | " + " | ".join(f"{per_lang[l]}/8" for l in LANGUAGES) + f" | {total}/32 |")
    k = cells.get("k")
    lines.append("")
    if k is None:
        lines.append("knowledge cell K: missing")
    elif k.get("audit") is None:
        lines.append("knowledge cell K: UNAUDITED")
    elif k["audit"].get("valid") is not True:
        lines.append("knowledge cell K: INVALID")
    else:
        lines.append(f"knowledge cell K: {'controls pass' if k['functional_pass'] else 'controls fail'} "
                     f"{k['passed']}/{k['total']}; answers judged by a person")
    usage = [c.get("usage") or c.get("_meta") or {} for c in cells.values()]
    cost = sum((u.get("total_cost_usd") or 0) for u in usage)
    turns = sum((u.get("num_turns") or 0) for u in usage)
    secs = sum((u.get("duration_s") or 0) for u in usage)
    lines += ["", f"cells {len(cells)}; turns {turns}; notional cost {cost:.2f} USD; wall time of the cells {secs / 60:.0f} min",
              f"tree {next(iter(trees), 'unknown')}, commit {next(iter(shas), 'unknown')}"]
    return "\n".join(lines), total, per_lang


# ---- the refusal table (D115) ----------------------------------------------------------------
#
# A refused call is a tool result that starts "Permission to use <tool> has been denied": the
# permission layer said no. (The sandbox's own refusals, "Operation not permitted", come back as an
# ordinary failed command and are listed apart.) Each refusal gets the kind triage F6 used and a
# named shape; the D115 class says whether the cell could not do something its prompt allows
# ("fairness gap") or the refusal is the rule working ("correct refusal").

TEMP_RE = re.compile(r"\$\{?TMPDIR|\bTMPDIR\b|(?<![\w.])/tmp\b|/private/tmp\b|/private/var/folders|\bmktemp\b")
CHECK_BINDINGS_RE = re.compile(r"check-bindings\.sh")
TOOLCHAIN_RE = re.compile(r"\bwhich\b|--version|\brustup\b|~/\.cargo|/\.cargo/|/sdk\b|\bcommand -v\b|/opt/homebrew")
GO_DIAGNOSTIC_RE = re.compile(r"\bgofmt\b|\botool\b|\bgo (?:doc|vet|fmt)\b")
ENV_PREFIX_RE = re.compile(r"(?:^|&&|\|\||;|\|)\s*(?:env\s+)?(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+")

KINDS = ["temp-area", "toolchain-search", "shell-or-absolute-script", "go-diagnostic", "check-bindings", "dd-truncate",
         "env-prefix", "other"]
FAIRNESS_GAP = {"temp-area"}


def classify_refusal(tool, tool_input):
    """(kind, shape) of one refused call. The kinds are triage F6's; the shape names what about the
    call the permission layer cannot allow."""
    if tool != "Bash":
        target = os.path.normpath(tool_input.get("file_path") or tool_input.get("path") or tool_input.get("pattern") or "")
        if TEMP_RE.search(target) or target.startswith("/tmp"):
            return "temp-area", f"{tool} outside the cell, in the system temp area"
        return "other", f"{tool} outside the cell"
    command = (tool_input.get("command") or "").strip()
    first = command.split()[0] if command.split() else ""
    prefixed = bool(ENV_PREFIX_RE.search(command)) or first == "env"
    if TEMP_RE.search(command):
        if prefixed:
            return "temp-area", "variable expansion of the temp directory, with an environment-variable prefix"
        return "temp-area", "the system temp directory or $TMPDIR, outside the cell"
    if first in ("dd", "truncate"):
        return "dd-truncate", f"`{first}` is not on the allow-list (the Write tool makes test input)"
    if first in ("sh", "bash", "zsh") or first.endswith("/build.sh") or first.endswith("/app"):
        what = "sh/bash/zsh is never allowed" if first in ("sh", "bash", "zsh") else "the absolute form of ./build.sh or ./app; only the relative form is allowed"
        return "shell-or-absolute-script", what
    if CHECK_BINDINGS_RE.search(command):
        token = re.search(r"(\S*)check-bindings\.sh", command).group(1)
        if re.search(r"\b(?:sh|bash|zsh)\s+\S*check-bindings\.sh", command):
            return "check-bindings", "through `sh`; sh/bash/zsh is never allowed"
        if token.startswith("/"):
            return "check-bindings", "the absolute path; only the relative forms of the script are allowed"
        return "check-bindings", "a form the allow-list does not match"
    if GO_DIAGNOSTIC_RE.search(command):
        m = GO_DIAGNOSTIC_RE.search(command)
        if prefixed:
            return "go-diagnostic", f"`{m.group(0)}` behind an environment-variable prefix ({'env' if first == 'env' else 'VAR=value'}), not the command itself"
        return "go-diagnostic", f"`{m.group(0)}` is not on the allow-list (binary inspection or a Go tool outside `go`)"
    if TOOLCHAIN_RE.search(command):
        return "toolchain-search", "a search for the toolchain or Cargo home outside the cell, or `which`/`--version`/`rustup`"
    if prefixed:
        return "env-prefix", "an environment-variable prefix on the command"
    if first and first not in runner.BASH_ALLOW:
        return "other", f"`{first}` is not on the allow-list"
    return "other", "a compound command: a part of it is not on the allow-list, or its shape does not match a rule"


def refusals(round_dir):
    """Every refused call of every cell under `round_dir`: dicts with cell, tool, kind, shape, class, command."""
    rows, sandbox = [], []
    for name in sorted(os.listdir(round_dir)):
        path = os.path.join(round_dir, name)
        if not os.path.isdir(path) or not any(f.startswith("transcript") for f in os.listdir(path)):
            continue
        msgs = audit.load(path)
        uses = {i: (n, inp) for n, inp, i in audit.tool_uses(msgs)}
        for tid, text in audit.results(msgs):
            tool, inp = uses.get(tid, ("?", {}))
            command = (inp.get("command") or inp.get("file_path") or inp.get("pattern") or "").replace("\n", " ")
            if text.startswith("Permission to use "):
                kind, shape = classify_refusal(tool, inp)
                rows.append({"cell": name, "tool": tool, "kind": kind, "shape": shape,
                             "class": "fairness gap" if kind in FAIRNESS_GAP else "correct refusal", "command": command[:160]})
            elif "Operation not permitted" in text:
                sandbox.append({"cell": name, "tool": tool, "command": command[:160]})
    return rows, sandbox


def render_refusals(rows, sandbox, expected_total=None):
    lines = ["| kind | D115 class | calls | cells |", "|---|---|---|---|"]
    for kind in KINDS:
        sel = [r for r in rows if r["kind"] == kind]
        if sel:
            lines.append(f"| {kind} | {sel[0]['class']} | {len(sel)} | {len({r['cell'] for r in sel})} |")
    lines.append(f"| total | | {len(rows)} | {len({r['cell'] for r in rows})} |")
    if expected_total is not None:
        lines.append("")
        lines.append(f"Total {len(rows)} refused calls; triage F6 counted {expected_total}: "
                     + ("equal." if len(rows) == expected_total else "NOT EQUAL."))
    lines += ["", "| cell | tool | kind | shape | call (first 160 characters) |", "|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['cell']} | {r['tool']} | {r['kind']} | {r['shape']} | `{r['command'].replace('|', '/')}` |")
    lines += ["", f"Refused by the sandbox (\"Operation not permitted\"), not counted above: {len(sandbox)}"]
    for r in sandbox:
        lines.append(f"- {r['cell']} {r['tool']}: `{r['command'].replace('|', '/')}`")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("round_dir")
    p.add_argument("--out")
    p.add_argument("--refusals", action="store_true", help="print the table of refused calls instead of the round table")
    p.add_argument("--expect-total", type=int, help="with --refusals: the total the table must equal (triage F6: 73)")
    a = p.parse_args(argv)
    if a.refusals:
        rows, sandbox = refusals(a.round_dir)
        text = render_refusals(rows, sandbox, a.expect_total)
        print(text)
        if a.out:
            with open(a.out, "w") as f:
                f.write(text + "\n")
        return 0 if a.expect_total is None or len(rows) == a.expect_total else 1
    text, total, per_lang = summarize(load(a.round_dir))
    print(text)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
