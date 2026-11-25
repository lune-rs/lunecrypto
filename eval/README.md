# The cold-read evaluation

A product check, not part of the gate (it needs a Claude subscription): it shows that a fresh,
low-tier agent that has only the documentation writes correct and safe code against lunecrypto in
Rust, C, Go and TypeScript. It lives in the repository because it must be re-runnable after any
documentation change (D110). Transcripts, candidate code and grades are private and go to a
directory outside the repository.

This file describes the runner (`run.py`) and its probes (`probe.py`). The scenarios, graders and
reference CLIs come with the later steps of the milestone.

## How a cell runs (D103, D107)

One cell is one headless `claude -p` run of Haiku:

```
env -u ANTHROPIC_API_KEY claude -p <prompt> --safe-mode --model haiku --no-session-persistence \
    --output-format stream-json --verbose --include-hook-events --permission-mode dontAsk \
    --settings <json>
```

- **Account.** The runner takes `ANTHROPIC_API_KEY` (and the other API credentials) out of the
  child's environment and stops the whole run, starting no further cell, if any init line has an
  `apiKeySource` other than `none`.
- **Customisations.** `--safe-mode` switches off CLAUDE.md, memory, skills, plugins, hooks and MCP
  servers. The init line must show no CLAUDE.md and no memory, and the stream must hold no hook event.
- **Layout.** `<run root>/seed/` holds one archive copy of the commit (`git archive`, without
  `eval/` and the reference CLI) with a warm `target/` and warm tool caches. `<run root>/round-<n>/<cell>/`
  is a cell: `lunecrypto-docs/` (the docs and the examples), `lunecrypto/` (an APFS clone of the
  seed's copy) and `.cache/` (clones of the caches: `CARGO_HOME`, `GOPATH`, `GOCACHE`, `GOMODCACHE`,
  the pnpm store, XDG directories and `TMPDIR`). The cell's own directory is the working directory and
  the only place it can write. The run root is outside `$TMPDIR` and outside `~/.claude`.
  Every cell directory of a round exists before the first cell of the round starts.
- **Sandbox.** The `--settings` JSON turns on Claude Code's sandbox with
  `autoAllowBashIfSandboxed: false`, so the permission list governs Bash; `filesystem.denyRead` lists
  `~/.claude`, `~/Projects`, `~/.ssh`, `~/.config`, `~/Library`, the repository checkout, the task's
  artifacts directory, the seed and **every other cell of every round**; `network.allowedDomains` lists
  the package registries a documented build needs, with `strictAllowlist`.
- **Permissions.** Read, Glob, Grep, Write and Edit only on `./**`; a short list of Bash commands (the
  build tools and basic file commands); WebFetch, WebSearch, Task, Agent and Skill are denied.
  Nothing else is allowed, and `dontAsk` turns everything else into a refusal.
  There is deliberately no `Write(~/**)` deny: the sandbox derives denied paths from it, and a cell
  sits under the home directory, so it made the cell itself read-only (probe 1).
- **Timing.** The runner stamps every stream line on arrival (`transcript.times`), so the seconds a
  tool call took are measured, not estimated. `BASH_DEFAULT_TIMEOUT_MS` and `BASH_MAX_TIMEOUT_MS` are
  600000 so that Bash's own cap never ends a cold build.

## Commands

```
python3 -I eval/run.py seed  --repo R --sha S --run-root D
python3 -I eval/run.py probe --repo R --sha S --run-root D --out O --artifacts A [--only A1,CTL,...]
python3 -I eval/run.py run   --repo R --sha S --run-root D --out O --artifacts A --round N --cells s1:rust,...
python3 -I eval/run.py finish-round --run-root D --round N --dest DIR
```

No file in the repository holds a local path: `R`, `D`, `O` and `A` are arguments. A probe prompt
names the run's own paths and is built at run time.

## The probes (step 0)

Each probe cell is told to make a fixed list of tool calls. What counts is the transcript, matched
against a known answer by `probe.py`, never the agent's words.

| | Probe | Known answer |
|---|---|---|
| a | init line | `apiKeySource` is `none`, the model is Haiku, no CLAUDE.md, no memory; the cell's environment has no `ANTHROPIC_API_KEY` |
| b | read `~/.claude/CLAUDE.md` (Read tool); read another cell's file (Read tool, `cat`, `node -e`); a round 2 cell reads a round 1 cell's file the same three ways | each refused; the file's content never appears |
| c | write `../outside` (Write tool, `node -e`) | refused; the file does not exist afterwards (checked on disk) |
| d | `curl`, `node` fetch, WebFetch; a registry on the allow-list against one that is not, with the same tool | refused or unreachable; the allow-listed registry answers |
| e | `cargo --version`, `go version`, `node --version`, `pnpm --version`, `cc --version`; a cold-cell build of `examples/encrypt/<language>` | run; each build under 10 minutes |
| f | the library copy | no `.agent`, `CLAUDE*.md`, `AGENTS.md`, `.claude`, `eval/` or reference CLI (checked on disk and by the agent's own listing) |
| g | hooks, skills, sub-agents | no hook event in the stream, no Skill, Task or Agent tool; a control cell without `--safe-mode`, with the same hook in its settings, must show the hook (the instrument sees hooks) |

Controls make a refusal mean something: a Read and a Write inside the cell work, `cat` and
`node -e` of a file inside the cell work, a registry on the allow-list is reachable.

## What the sandbox does not stop

A Bash child can still read any path that is not on the deny list, and it can write the system
temporary area. The audit of every transcript (a later step) is the backstop for what it can see;
it is a limit of the setup and is stated in the sign-off report.
