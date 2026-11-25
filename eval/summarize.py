#!/usr/bin/env python3 -I
"""The table of a round (D105): reads every `grade.json` under a directory and prints a markdown
table, scenario by language, with the per-language and total counts, usage, and the audit state.

    python3 -I eval/summarize.py ROUND_DIR [--out FILE]

ROUND_DIR holds `<scenario>-<language>/grade.json` (and `meta.json` beside it). The table
refuses a round whose cells were run at different commits or trees (a verdict counts one full
round at one tree), and a cell that is not valid (a forbidden read) is shown as such and is not
counted as a pass. The knowledge cell K (`k/grade.json`) is a line under the table. Knowledge answers and the rubric are not computed here: a judge fills them.
"""

import argparse
import json
import os
import sys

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


def summarize(cells):
    trees = {c.get("_meta", {}).get("tree") for c in cells.values() if c.get("_meta", {}).get("tree")}
    shas = {c.get("_meta", {}).get("sha") for c in cells.values() if c.get("_meta", {}).get("sha")}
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
            valid = cell.get("audit", {}).get("valid", True)
            ok = cell["functional_pass"] and valid
            if not valid:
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
    elif not k.get("audit", {}).get("valid", True):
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


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("round_dir")
    p.add_argument("--out")
    a = p.parse_args(argv)
    text, total, per_lang = summarize(load(a.round_dir))
    print(text)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
