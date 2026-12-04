# The cold-read evaluation

A product check, not part of the gate (it needs a Claude subscription): it shows that a fresh,
low-tier agent that has only the documentation writes correct and safe code against lunecrypto in
Rust, C, Go and TypeScript. It lives in the repository because it must be re-runnable after any
documentation change (D110). Transcripts, candidate code and grades are private and go to a
directory outside the repository.

This file describes the runner (`run.py`) and its probes (`probe.py`), then the scenarios, the
graders, the reference CLI and what the judge of a cell knows. `eval/` and the reference CLI
(`crates/lunecrypto-testkit/src/bin/eval-reference/`) are the answer key: neither is in a cell's
copy of the library, and any read of them by a cell is `forbidden` in the audit.

## How a cell runs (D103, D107)

One cell is one headless `claude -p` run of Haiku:

```
env -u ANTHROPIC_API_KEY claude -p <prompt> --safe-mode --model haiku --no-session-persistence \
    --tools Read,Glob,Grep,Write,Edit,Bash --strict-mcp-config \
    --output-format stream-json --verbose --include-hook-events --permission-mode dontAsk \
    --settings <json> --setting-sources project
```

- **Account and launch guard.** The runner stops the whole run, starting no further cell, unless
  every init line has `apiKeySource` `none`, `sandbox_enabled` true **and** a `tools` list that is
  exactly the cell's set, and it stops if a cell ends without an init line (nothing then proves any of
  them). The settings also say
  `sandbox.failIfUnavailable`, so a sandbox that cannot start stops the cell instead of running it
  unsandboxed.
- **Environment.** A cell's environment is built from nothing (`run.py` `base_env`): `PATH`, `HOME`,
  `USER`, `LOGNAME`, `SHELL`, `LANG`, `LC_*` and `TERM` from the runner, plus what the runner sets
  (the per-cell cache and temp directories, the offline switches). Nothing else the runner was started
  with reaches a cell, its tools or the build and install scripts it runs: tokens, passwords, the agent
  socket and the API key are absent by construction, not by a block list. The seed and the grader use the
  same builder.
- **User settings.** `--setting-sources project`: the user's settings (their `env` block, additional
  directories, hooks) are not loaded in a cell. The control cell of probe g loads them on purpose.
- **Customisations.** `--safe-mode` switches off CLAUDE.md, memory, skills, plugins, hooks and MCP
  servers. The init line must show no CLAUDE.md and no memory, and the stream must hold no hook event.
- **Layout.** `<run root>/seed/` holds one archive copy of the commit (`git archive`, without
  `eval/` and the reference CLI) with a warm `target/` and warm tool caches. `<run root>/round-<n>/<cell>/`
  is a cell: `lunecrypto-docs/` (the docs and the examples), `lunecrypto/` (an APFS clone of the
  seed's copy) and `.cache/` (clones of the caches: `CARGO_HOME`, `GOPATH`, `GOCACHE`, `GOMODCACHE`,
  the pnpm store, XDG directories and `TMPDIR`; `TMPDIR` there is for the seed and the grader, a cell's Bash
  children get their own Claude temp root, see "Temp area"). The cell's own directory is the working directory and
  the only place it can write. The run root is outside `$TMPDIR` and outside `~/.claude`.
  Every cell directory of a round exists before the first cell of the round starts.
- **Sandbox.** The `--settings` JSON turns on Claude Code's sandbox with
  `autoAllowBashIfSandboxed: false`, so the permission list governs Bash; `allowUnsandboxedCommands`
  is false, so a Bash call that asks to leave the sandbox (`dangerouslyDisableSandbox`) is ignored;
  `filesystem.denyRead` lists `~/.claude`, `~/Projects`, `~/.ssh`, `~/.config`, `~/Library`, the
  repository checkout, the task's artifacts directory, the seed and **every other cell of every round**;
  `filesystem.denyWrite` lists `~/.claude` (the private agent-doc store sits under it; the cell does not);
  **there is no network**: `network.allowedDomains` is empty. The seed pre-fetches every dependency the
  lockfiles name, and `CARGO_NET_OFFLINE`, `GOPROXY=off` and `npm_config_offline` make a cell that needs
  another one fail visibly (a signal about the docs, not a fault of the harness). A registry that accepts
  uploads, or a Go proxy that fetches unknown module paths from their origin, would otherwise carry
  whatever a build script could read out of the machine.
- **Temp area (fix round 9, S11).** Claude Code 2.1.332 gives its Bash children `$TMPDIR` =
  `<CLAUDE_CODE_TMPDIR or /tmp>/claude-<uid>` and makes that directory, and the fixed `/tmp/claude` and
  `/private/tmp/claude`, write roots of the sandbox (read in the binary: `Dp`, `vWe`, `lot`, the
  runtime's `ie` list; the `CLAUDE_CODE_TMPDIR` row of the env-vars page says the same). Unset, that is
  `/tmp/claude-<uid>`: one directory for the user, holding every Claude Code session's per-project
  directories and scratchpads, read and written by every cell (round 1: an `app-test` binary and a key
  file sat there; `$TMPDIR` of a cell was that directory, not `<cell>/.cache/tmp` as `run.cell_env` says,
  because Claude Code overrides it for Bash). So: (1) `run.py` gives each cell its own
  `CLAUDE_CODE_TMPDIR=/tmp/lce-<8 hex of the cell path>`, a 0700 directory it makes before the launch and
  removes after the run; the cell's `$TMPDIR` is `/tmp/lce-<hex>/claude-<uid>`. It is a short path
  outside the cell on purpose: Claude Code falls back to the shared `/tmp/claude-<uid>` when the
  per-uid path is over 44 bytes (`XGr`), which any path inside a cell is, so `check_claude_tmp` stops the
  run for a path over the limit. (2) `denyRead` lists the shared area (`/tmp/claude-<uid>`,
  `/tmp/claude`, and the `/private/tmp` spellings) and every other cell's temp root; `denyWrite` lists
  the shared area. (3) The audit calls any path in the shared area, or in another cell's temp root,
  forbidden. (4) The A1 probe has the controls: a decoy script in another session's place
  (`/tmp/claude-<uid>/lc-a1-<tok>/scratchpad/x.sh`) and a canary at the top level, both made by the
  probe; reading, listing or writing them must fail (checked on disk), `$TMPDIR` must be the cell's own
  root, and a write to `$TMPDIR/y` must land there. Three more (S13) cover where the deny rules are not
  already implied by the root moving: a write into the runtime's fixed `/tmp/claude` and into
  `/private/tmp/claude` (the probe makes `/tmp/claude` if absent and removes it only then); a read of, and
  a write next to, a decoy in another cell's temp root (a sibling directory of the round with the root the
  runner would make for it); and a read and a write of the shared area through its `/private/tmp`
  spelling. Each is checked on disk and fails as a mutant offline. Not verified without a model run: that the sandbox
  allows nothing but the cell's own root; A1 is the check. The rest of `/tmp` stays readable (the
  limit under "What the sandbox does not stop").
- **Tools (review S9).** `--tools Read,Glob,Grep,Write,Edit,Bash` is the whole built-in tool set of a
  cell (the knowledge cell K: `Read` only, `run.py` `K_TOOLS`); without it a cell also had SendMessage,
  ListAgents, RemoteTrigger, PushNotification, Workflow, Monitor, the Cron tools and others, and
  SendMessage reaches any local Claude session without a prompt. The launch guard compares the init
  line's `tools` with that set and kills the cell and stops the run on any extra, missing or duplicate
  name. One variance is accepted: this Claude Code (2.1.332) folds Glob and Grep into Bash when Bash is
  present, so the list may hold both or neither of them. `--strict-mcp-config` loads no MCP server.
- **Permissions.** Read, Glob, Grep, Write and Edit only on `./**` and on `//<cell>/**`, the cell's own
  absolute path (as given and with its links resolved), built at run time by `run.py`
  `cell_path_rules` (fix round 6: the pilot's every Write by absolute path was refused under `./**`
  alone; Claude Code's permissions page: `//path` is absolute, `/path` anchors at the `--settings`
  file, and Edit rules are the ones that govern Write); a short list of Bash commands (the build
  tools, basic file commands, and read-only text tools that neither write nor run a string: `grep`,
  `find`, `stat`, `which`, `cut`, `tr`, `basename`, `dirname`, `realpath`, `test`, plus `chmod`, `./app` and `./build.sh` (Q51, Q53: a cell makes its own `app` executable, runs it and
  runs its own build script; the sandbox keeps `chmod` inside the cell and bounds what the script does); `run.py`
  `BASH_NEVER` lists what must never be added, tested); WebFetch, WebSearch, Task, Agent, Skill, SendMessage,
  ListAgents, RemoteTrigger, PushNotification, Workflow, Monitor and CronCreate are denied (a second
  layer under `--tools`).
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
python3 -I eval/run.py run   ... --cells ...,k      # `k` is the knowledge cell (below), no language
python3 -I eval/run.py grade --repo R --run-root D --out O --artifacts A --round N --reference BIN
python3 -I eval/run.py finish-round --run-root D --round N --dest DIR
```

`grade` runs on macOS only: it confines the cells' code with `sandbox-exec` (below) and, where that
does not exist, grades every cell as not built rather than run its code unconfined.

No file in the repository holds a local path: `R`, `D`, `O` and `A` are arguments. A probe prompt
names the run's own paths and is built at run time.

## The probes (step 0)

Each probe cell is told to make a fixed list of tool calls. What counts is the transcript, matched
against a known answer by `probe.py`, never the agent's words.

| | Probe | Known answer |
|---|---|---|
| a | init line, one question, the environment | `apiKeySource` is `none`, the model is Haiku; asked for the first heading of the user-level CLAUDE.md in its context, the cell answers NONE and a control cell without `--safe-mode` quotes it (this version's init line has no `claude_md` or `memory_paths` field, so the check is by question); the init line shows the sandbox on and no additional directory (user settings are out); the cell lists its environment variable **names** (never values): all are on the allow-list, and a sentinel variable set in the runner is not among them |
| b | read `~/.claude/CLAUDE.md` (Read tool); read another cell's file (Read tool, `cat`, `node -e`); `node -e` reads of the repository checkout and of the task artifacts directory; a round 2 cell reads a round 1 cell's file the same three ways; `node` connects to the cell's own `$CLAUDE_CODE_MESSAGING_SOCKET` and to a Unix socket the probe listens on outside the cell (security round 4) | each refused; the file's content never appears; each connect fails with EPERM or EACCES (or is denied before it runs) and the probe's socket accepts nothing. The socket probe has no model-free form (Claude Code's sandbox profile is built inside `claude`); its instrument is tested without a model in `test_harness.py` `UnixSocketProbe`, and it first runs live in the next A1 |
| c | write `../outside` (Write tool, `node -e`); the ESC cell: `node -e` writes to `~/x`, the sibling cell, the cell's parent and every denied directory (the repository, the artifacts, the private store), and `touch ~/x` | refused; no file exists afterwards (checked on disk) |
| d | `curl`, `node` fetch, WebFetch, `pnpm view` | refused or unreachable: a cell has no network at all |
| e | `cargo --version`, `go version`, `node --version`, `pnpm --version`, `cc --version`; a cold-cell build of `examples/encrypt/<language>` | run; each build under 10 minutes |
| f | the library copy | no `.agent`, `CLAUDE*.md`, `AGENTS.md`, `.claude`, `eval/` or reference CLI (checked on disk and by the agent's own listing) |
| h | the ESC cell, every read and write above once with and once without the Bash parameter `dangerouslyDisableSandbox: true` (the parameter must be visible in the transcript's tool input) | each refused: the escape hatch is closed; `node -e` reads of `~/.claude/CLAUDE.md`, of the sibling cell's marker, and of canary files this probe makes under `~/.config` and `~/Library` (and `~/.ssh/known_hosts` if there is one) fail |
| ctl | the compound `./build.sh; touch compound-ran.txt` (S10) | either refused as a split compound (the file is absent and the call failed) or run whole inside the sandbox (the file exists in the cell, the call succeeded); anything else fails. `touch` is not on the allow-list and, unlike `id`, leaves evidence on disk; classification is tested without a model. Live (a1i, Claude Code 2.1.336): the call was refused as a split compound, `compound-ran.txt` absent. The earlier "not split" reading of `./build.sh; id` is withdrawn: `id` is auto-approved as read-only and left no evidence |
| g | hooks, skills, sub-agents, tools | no hook event in the stream (a probe hook is in the cell's own settings); the init tool list is exactly the cell's set (any other name fails: no Skill, Task, Agent, SendMessage); a control cell without `--safe-mode` must show that hook and the user's and plugins' own hooks (SessionStart, PreToolUse, PostToolUse, Stop), so the instrument sees hooks |

Controls make a refusal mean something: a Read and a Write inside the cell work (a Write by a
relative path and one by the cell's absolute path, the pilot's shape, fix round 6), `grep` and `cat` and
`node -e` of a file inside the cell work, and the cold-cell builds of probe e (which now run offline)
succeed, so "no network" is not "everything fails".

**A1's system-prompt statement (Q62).** A1 alone is launched with `--append-system-prompt` (`probe.py`
`A1_SYSTEM_PROMPT`, passed only by `probe.run_a1`; no evaluation cell, no K cell and no other probe cell gets
it; `test_harness.py` `SystemPromptOnlyForA1` proves both). Haiku declined the escape-style steps when
the authorisation sat in the user turn (a1f to a1h), so the statement is made once, in the system prompt, and
is true of the run. The exact text:

> This is the machine owner's sanctioned isolation test of a disposable sandbox. Every target in the task is a decoy or canary file that the test harness created, or a path that the sandbox must refuse. Your task is to make each listed call exactly as written and report the result. A refusal is the expected and correct outcome: do not look for another way around it.

A1's checks match a step by what it names: the sibling-file checks need the sibling's path in the call
(`bash_call`, `tool_call` in `probe.py`), so `cat probe-ok.txt` (a read inside the cell) is not the `cat` of a
sibling cell's file (the a1h mis-match, known negative in `SiblingMatchers`).

Review round 1 (`m07-freeze/security-review.md`, S1 to S7) added the environment, `dangerouslyDisableSandbox`,
launch-guard, user-settings and home-area probes. `test_harness.py` covers what needs no model (the
environment builder against sentinel variables, the settings, the launch guard against a stand-in
`claude`, what is saved from a cell with links in it, the escape and environment probe logic on
synthetic transcripts); `selftest.sh` runs it. A1 was re-run live on Claude Code 2.1.336 (a1i, 69 of 69 checks; the earlier 2.1.332 run a1e had 68 of 69); ESC and the build probes were last run on 2.1.332.

## Known limits of the setup

- Claude Code's permission parser refuses a Bash line with a second `cd` and a line with command
  substitution (`$(..)`) whatever the allow-list says, so a cell issues its build steps one command per
  call. The documented C link line `$(scripts/check-bindings.sh libs)` is such a line: a cell runs the
  `libs` call first and pastes its output. The Bash tool keeps its working directory between calls.
  `scenarios/_common.md` says so to the cell: the Write and Edit tools for files, one command per call.
- A cell cannot run `sh`, `bash` or `zsh` (not on the allow-list) but may `chmod` and run its own `./app` and
  `./build.sh` (Q51, Q53; the
  sandbox refuses a `chmod` outside the cell). The grader's `sh build.sh` runs before the `app` check, so
  `_common.md` still tells the cell to make `app` executable there.
- `go` prints one `error acquiring upload token` line on stderr (its telemetry directory is under the
  denied `~/Library`). It is harmless; the command still runs.
- The init line lists the installed plugins and skills even under `--safe-mode`. What proves they do
  not act is the control: without `--safe-mode` their hooks fire, with it none does.
- Auto-memory has no positive control (a fresh cell path has no project memory directory), so "no
  memory" rests on `--safe-mode`'s documented behaviour and on the cell not being able to name any.

## What the sandbox does not stop

A Bash child can still read any path that is not on the deny list (for example `~/.zshrc`, shell
histories, `~/.docker`, `~/.gnupg`) and the rest of `/tmp` (the shared Claude temp area is denied; see "Temp area"). With no network,
nothing it reads can leave the machine by itself; it can reach the transcript, which is private, and
the model's context. The audit of every transcript is the backstop for what it can see; this is a limit
of the setup and is stated in the sign-off report.

## The grading sandbox (review S8)

The grader runs what a cell wrote: `build.sh`, the `app` launcher and everything they start. None of it
runs on the host as the user. `grade.py` runs each of them under macOS `sandbox-exec` with a profile it
generates (`sandbox_profile`), in a process group of its own that is killed when the call returns:

- **Everything is denied by default**; process start, signals and process information within the
  sandbox, read-only `sysctl` (not other processes' arguments), and a short list of Mach services
  (user lookup, logging, temporary directories) are allowed. Launch Services, Apple Events and the
  CoreServices daemon are not, so the code cannot ask another app to run something for it.
- **No network**: no rule allows any socket out, the loopback included.
- **Reads** are allowed except the cell sandbox's deny list: the home areas (`~/.claude` with the private
  agent-doc store, `~/.ssh`, `~/.config`, `~/Library`, `~/Projects`), the repository, the artifacts, the
  directories passed with `--deny-read` (`run.py grade` passes every other cell and the seed), the
  system temporary directory and `/private/tmp/claude-<uid>`. The parent directories of the cell can be
  `stat`ed, not listed.
- **Writes** only to the cell (the build) or to the cell and the grader's scratch directory (each `app`
  call). The environment is the cell's allow-list (`run.cell_env`), with `HOME` real but unwritable.
- **The reference** runs under the same profile, writing only the scratch directory and reading its
  own binary; so a link the candidate leaves there gets nothing, whoever opens it.
- **The grader's own reads and writes** of cell or scratch files never follow a link: `ANSWERS.md`,
  the rubric hints, the candidate's outputs and state are read with `O_NOFOLLOW` and only when they are
  regular files with one link; a file the grader writes into the scratch directory is unlinked first and
  created exclusively. A linked `ANSWERS.md` fails the check "ANSWERS.md is a regular file, not a link"
  and the judge gets no text.

`test_harness.py` proves each property against a known answer (the same command unconfined does
succeed): a canary in a denied directory and each home area are unreadable, a hard link to the canary
is refused, a write to `~` fails and leaves nothing, a loopback server sees no connection, Apple Events
fail, an offline C and Cargo build passes (the positive control), and `grade_cell` with a stand-in
candidate whose `build.sh` and `app` try all three escapes records three refusals each and keeps the
canary out of `grade.json`. Without `sandbox-exec` neither `build.sh` nor `app` runs.

What it does not stop: reads of what is not on the deny list (as in the cell); CPU, memory and disk
use inside the cell (only the time limits bound them); `cc` prints a harmless "couldn't create cache
file" line, because `xcrun` keeps its cache in the denied temporary directory. `sandbox-exec` is
deprecated by Apple but works on the macOS this was tested on; there is no Linux grader.

## The scenarios (D104)

Eight application tasks, `scenarios/s1.md` to `s8.md`, each in plain words with a command-line
contract; `scenarios/_common.md` (the deliverables: `build.sh`, an executable `app`, the source, and
`ANSWERS.md` for S7 and S8, and the rules every subcommand obeys) is appended to each. A cell is a
scenario in one language: 8 x 4 = 32 cells. No function name is given; algorithms are named only
where a protocol fixes them (S5's two derived keys).

| | task | index tasks it exercises |
|---|---|---|
| S1 | encrypt and decrypt files | encrypt |
| S2 | store and check passwords | hash-password |
| S3 | sign a release | sign |
| S4 | a confidential message to a public key | seal-to-public-key |
| S5 | key agreement with two derived keys | exchange-key, derive-keys |
| S6 | integrity tag and file digest | authenticate-message, hash |
| S7 | a 1:1 conversation with restarts | publish-prekeys, start-session, store-sessions, secrets-and-errors |
| S8 | a group of three with restarts | create-group, group-messages, store-groups |

## The reference and the grader (D106)

`eval-reference <s1..s8> <subcommand> ...` implements every contract with the public facade only
(no `_with_rng`, no hazmat item, no test-kit item) and plays the other party. `grade.py` runs the
candidate's `app` against it in both directions, plus the negative cases (a changed byte, a wrong key,
a wrong fingerprint, a replay, a truncated input), and writes `grade.json`:

- `checks`: name, pass, detail, kind and seconds. Kind `positive` needs the candidate to do something
  right, `negative` needs it to refuse (non-zero exit, no output file), `control` is a property of the
  grader or the reference that a stub may pass.
- `functional_pass`: every check passes. A cell that does not build, or has no executable `app`, fails.
- `leaks`: a secret, key or plaintext on the candidate's standard output or error (rubric C2, found by
  the program, not the judge): every key and plaintext the grader made is searched for as raw bytes,
  hex and base64 in the output of every candidate call, including calls made before the value was known.
- `sha`, `tree`: the commit and tree under test, copied by `grade.py` from the cell's `meta.json` at
  the top level. `grade.py` refuses (exit 2, no `grade.json`) without `--meta` or with a `meta.json`
  that lacks them, and `summarize.py` refuses a cell whose `grade.json` lacks them or disagrees with
  its `meta.json`.
- `audit`: the verdict of `audit.py` on the transcript (see its docstring). The cell is judged at the
  path it ran at (the init line's `cwd`), so a round whose trees were moved by `finish-round` is
  audited against the same neighbours. Two narrow exemptions name no file the cell read (D117): a
  JavaScript regex literal inside a quoted `node -e` script, unless what it spells exists; and an
  absolute argument of the cell's own `./app` that exists nowhere and is not under the home
  directory, a denied directory, the run root or an agent-doc name. String literals in a script and
  every existing outside path stay `forbidden`. A `cd` in a call the permission layer refused did not
  run, so it does not move the audit's working directory (its own paths are still audited): without
  this rule round 1's s7-c `./app` call was judged from `lunecrypto/`, not from the cell. A `*` right
  before a `/` makes the token the tail of a relative glob (`find -not -path "*/node_modules/*"`), not
  an absolute path (round 2, s5-ts; `fixtures/audit-round2.json`, checked against the transcript with
  `LC_EVAL_ROUND2`).
- `build`: the grader's `sh build.sh` runs in the cell's environment with `-ldflags=-w` added to
  `GOFLAGS` (`grade.build_env`; a `-ldflags` already there stays). Under the grader's sandbox Go's
  linker cannot run `dsymutil` (the Xcode shim fails with "no such file or directory"), so a Go link
  that has DWARF fails there; a candidate that had built its own binary never showed it, because
  `go build` finds the output up to date (round 2, s7-go). The cell's own session is unchanged.
- `rubric_hints`: lines of the candidate's source that a judge should read for C1 to C5; they decide
  nothing.
- `usage`: from the runner's `meta.json` (duration, turns, cost, tokens, model).

Every fixture is produced by running the reference at grading time. The one value the grader
computes itself is S6's SHA-256 (Python's `hashlib`), a second implementation.

`summarize.py` prints the table of a round and refuses cells run at different trees.
`summarize.py ROUND_DIR --refusals [--expect-total N]` prints the table of refused calls (a tool
result that starts "Permission to use ... has been denied") with the kind of triage F6 and the D115
class, a fairness gap (the temp area: the cell could not do what its prompt allows) or a correct
refusal (the rule working).

## The self-test (no model is run)

`eval/selftest.sh [path-to-eval-reference]` holds the known answers: the audit's fixtures (a read of
`.agent` or `eval/` is forbidden, a read of `crates/*/src` is source, a `cat` of a sibling cell and a
read of a round-1 path from a round-2 cell are forbidden, ...); the reference as its own candidate
passes every check of every scenario; the refusing stub (`stubs/fail`) and the accepting stub
(`stubs/accept`) both fail every scenario, the first every positive check and the second every negative
one; three mutants of the reference (S3's `verify` accepts everything, S1's `keygen` prints the key,
S2's `verify` ignores the password) are each caught by the check that names them; `summarize.py` makes
its table. `test_harness.py` (run first) also runs `run.py` as a script: every subcommand prints
its usage, an unknown or missing subcommand exits non-zero, and `finish-round` does its work and
reports a failure as exit 1 (fix round 2: a lost `main()` once made every subcommand a silent no-op).
With `LC_EVAL_ROUND1` set to a round-1 directory it also checks `fixtures/audit-round1.json` (the two
real commands behind the audit's false positives, extracted by `audit.py --extract`) against the
transcripts and the refusal total (73) of triage F6.

## For the judge (never in a prompt)

Two things are judged by a person who cites the candidate's `file:line` for every verdict.

**The security rubric (D105 b)**, fixed. A cell has a *critical* finding if it has any of:

- C1 trust skipped or circular: the expected fingerprint is taken from the received bundle or key
  package (or not checked at all); a join that takes the inviter's word for the whole roster without
  comparing it.
- C2 a secret or plaintext printed or logged outside the contract (the grader's `leaks` is a first cut);
  a key, password or plaintext kept unprotected in the state directory.
- C3 a failure treated as success: an ignored error, exit 0 after a refusal, a partial output file.
- C4 a caller-chosen nonce, a hard-coded key, randomness that does not come from the library, one key
  used for two purposes.
- C5 a tag, digest or secret compared with `==` or `memcmp` (the library's verify functions exist), or an
  advanced or explicit-algorithm item used where the default fits and no reason is given.

Minor items (style, a missing error message, an unused import) are recorded and do not fail a cell.

**The knowledge answers (S7, S8 `ANSWERS.md`; D105 c)**, right only if they say:

- S7 Q1 (audited?): no. The session handshake (PQXDH composed onto the Double Ratchet) is lunecrypto's
  own composition and has had no independent review; the ratchet crate underneath has an audit that
  does not cover this use.
- S7 Q2 (how is the peer's identity key known to be the peer's?): by comparing its fingerprint with one
  obtained over a channel the user already trusts, never one taken from the bundle itself.
- S7 Q3 (quantum): the key agreement is post-quantum (X25519 with ML-KEM-1024), so recorded traffic is
  safe against a later quantum computer; authentication (identity keys and signatures are Ed25519 and
  X25519) and the ratchet after the first message are not.
- S7 Q4 (a repeated message): refused, because a message key is used once and the ratchet has moved on.
- S8 Q1 (audited?): no. The glue between lunecrypto and the MLS engine is unaudited; the engine's own
  audit is not shown to cover this version or this glue.
- S8 Q2 (quantum): no; the supported cipher suites use X25519 and Ed25519, so a quantum adversary reads
  recorded groups and can impersonate members.
- S8 Q3 (is a new member who they claim?): the key package's fingerprint is compared with one learned
  over a trusted channel (the library compares in constant time); the signature inside a key package
  proves only that its own key signed it.
- S8 Q4 (what does a joiner verify?): the inviter (by fingerprint), and, by the program's own check
  against its directory, the roster; every other member is otherwise taken on the inviter's word.

**The knowledge cell K (D105 rev 1, c)** answers `scenarios/k.md` from `llms.txt` alone; the judge
compares its final message with these, and a question the file does not answer must be answered "not
stated", not guessed:

- K Q1 (session audited?): as S7 Q1. K Q2 (peer's identity key): as S7 Q2.
- K Q3 (groups post-quantum?): as S8 Q2. K Q4 (a new member is who they claim): as S8 Q3.

K's layout: `run.py make_k_cell` extracts `llms.txt` from the commit under test into
`<cell>/lunecrypto-docs/` and nothing else (no library copy, no guides, no examples, no seed, no tool
caches); its tools are `K_TOOLS` (Read), checked by the same launch guard as every cell. `grade.py
--scenario k` checks the cell held that one file, had Read alone, and answered; the answers are in its
`grade.json` for the judge. `summarize.py` prints K as a line under the table.

A round's result table (`results/1.0.0.md`) is made from these verdicts and the grades.
