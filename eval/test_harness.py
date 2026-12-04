#!/usr/bin/env python3 -I
"""Tests of the runner's security-relevant logic that need no model (fix round 1 of the security
review): the cell environment, the settings of a cell, the launch guard, what is saved from a
cell, and the probe logic. Run by eval/selftest.sh.

    python3 -B -I eval/test_harness.py

Nothing here starts `claude`: the launch guard is tried against a stand-in executable that prints
the stream a real one would. Sentinel variables are set in this process's environment and must not
arrive anywhere; no real secret is read or printed.
"""

import argparse
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import audit  # noqa: E402
import grade  # noqa: E402
import probe  # noqa: E402
import run as runner  # noqa: E402

SENTINELS = {
    "ZZ_SENTINEL_SECRET": "x", "R2_SECRET_ACCESS_KEY": "x", "CF_API_TOKEN": "x", "SSH_AUTH_SOCK": "/nonexistent",
    "ATLASCLOUD_API_KEY": "x", "ANTHROPIC_API_KEY": "x", "CLAUDE_CODE_MESSAGING_TOKEN": "x",
    "GITHUB_TOKEN": "x", "NODE_OPTIONS": "--no-warnings", "CARGO_REGISTRY_TOKEN": "x",
}


EPERM_OPEN = "Error: EPERM: operation not permitted, open"


class Sentinels:
    def __enter__(self):
        self.old = {k: os.environ.get(k) for k in SENTINELS}
        os.environ.update(SENTINELS)

    def __exit__(self, *exc):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class Environment(unittest.TestCase):
    def test_a_cell_gets_only_the_allow_list_and_what_the_runner_sets(self):
        with Sentinels():
            env = runner.cell_env("/run/round-1/cell")
        self.assertEqual(set(env) - runner.allowed_names(), {k for k in env if k.startswith("LC_")})
        for name in SENTINELS:
            self.assertNotIn(name, env, name)
        for var in runner.CACHE_DIRS.values():
            self.assertTrue(env[var].startswith("/run/round-1/cell/"), var)
        self.assertEqual(env["GOPROXY"], "off")
        self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
        self.assertEqual(env["npm_config_offline"], "true")

    def test_the_seed_and_the_grader_do_not_pass_the_runner_environment_on_either(self):
        with Sentinels(), tempfile.TemporaryDirectory() as seed:
            seed_env = runner.seed_env(seed)
            ctx = grade.Ctx(["true"], seed, ["true"], seed, runner.cell_env(seed))
        for name in SENTINELS:
            self.assertNotIn(name, seed_env, name)
            self.assertNotIn(name, ctx.env["cand"], name)
            self.assertNotIn(name, ctx.env["ref"], name)
        self.assertNotIn("CARGO_NET_OFFLINE", seed_env)  # the seed has the network to pre-fetch

    def test_the_probe_names_what_is_allowed_and_flags_the_rest(self):
        self.assertTrue(probe.env_name_ok("PATH"))
        self.assertTrue(probe.env_name_ok("CARGO_HOME"))
        self.assertTrue(probe.env_name_ok("HTTPS_PROXY"))
        for name in ("R2_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK", "ZZ_EVAL_PROBE_SENTINEL_SECRET", "CLAUDE_CODE_OTHER",
                     "CLOUDSDK_CONFIG", "AI_AGENT_X"):
            self.assertFalse(probe.env_name_ok(name), name)
        # The messaging token is accepted in a cell only because Claude Code sets the child's own
        # (re-probe): the runner never passes the runner's on.
        with Sentinels():
            self.assertNotIn("CLAUDE_CODE_MESSAGING_TOKEN", runner.cell_env("/run/round-1/cell"))


class Settings(unittest.TestCase):
    def build(self):
        with tempfile.TemporaryDirectory() as root:
            cell = os.path.join(root, "round-1", "s1-rust")
            os.makedirs(cell)
            os.makedirs(os.path.join(root, "round-1", "other"))
            return runner.build_settings(cell, root, ["/repo", "/artifacts"], hooks=None), root

    def test_the_sandbox_settings(self):
        settings, root = self.build()
        sandbox = settings["sandbox"]
        self.assertIs(sandbox["enabled"], True)
        self.assertIs(sandbox["allowUnsandboxedCommands"], False)   # S2
        self.assertIs(sandbox["failIfUnavailable"], True)           # S3
        self.assertIs(sandbox["autoAllowBashIfSandboxed"], False)
        self.assertEqual(sandbox["network"]["allowedDomains"], [])  # S5
        self.assertIs(sandbox["network"]["strictAllowlist"], True)
        self.assertIn("~/.claude", sandbox["filesystem"]["denyWrite"])  # S4
        deny_read = sandbox["filesystem"]["denyRead"]
        for must in ("~/.claude", "~/.ssh", "~/.config", "~/Library", "~/Projects", "/repo", "/artifacts"):
            self.assertIn(must, deny_read)
        self.assertTrue(any(p.endswith(os.path.join("round-1", "other")) for p in deny_read))
        self.assertFalse(any(p.endswith(os.path.join("round-1", "s1-rust")) for p in deny_read))
        self.assertNotIn("Bash(bash:*)", settings["permissions"]["allow"])
        self.assertNotIn("Bash(sh:*)", settings["permissions"]["allow"])

    def test_the_command_line_keeps_user_settings_out(self):
        settings, _ = self.build()
        cmd = runner.claude_command("claude", "haiku", "p", settings)
        at = cmd.index("--setting-sources")
        self.assertEqual(cmd[at + 1], "project")
        self.assertIn("--safe-mode", cmd)
        self.assertEqual(cmd[cmd.index("--tools") + 1], "Read,Glob,Grep,Write,Edit,Bash")  # S9
        self.assertIn("--strict-mcp-config", cmd)
        k = runner.claude_command("claude", "haiku", "p", settings, tools=runner.K_TOOLS)
        self.assertEqual(k[k.index("--tools") + 1], "Read")
        for name in ("SendMessage", "ListAgents", "RemoteTrigger", "PushNotification", "Workflow", "Monitor", "CronCreate"):
            self.assertIn(name, settings["permissions"]["deny"], name)
        self.assertIn("--permission-mode", cmd)
        self.assertEqual(cmd[cmd.index("--permission-mode") + 1], "dontAsk")
        control = runner.claude_command("claude", "haiku", "p", settings, safe_mode=False, sources="user,project")
        self.assertNotIn("--safe-mode", control)
        self.assertEqual(control[control.index("--setting-sources") + 1], "user,project")


class TempArea(unittest.TestCase):
    """S11: each cell has its own Claude temp root; the shared one is denied, in the settings and in the audit."""

    CELL = "/run/round-1/s1-rust"

    def build(self):
        root = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        cell = os.path.join(root, "round-1", "s1-rust")
        other = os.path.join(root, "round-1", "s2-go")
        os.makedirs(cell)
        os.makedirs(other)
        return cell, other, root, runner.build_settings(cell, root, ["/repo"], hooks=None)

    def test_the_cell_env_stays_as_it_was_and_the_claude_env_adds_the_temp_root(self):
        with Sentinels():
            self.assertNotIn("CLAUDE_CODE_TMPDIR", runner.cell_env(self.CELL))  # the grader and the seed
            env = runner.claude_env(self.CELL)
        self.assertEqual(env["CLAUDE_CODE_TMPDIR"], runner.claude_tmp_dir(self.CELL))
        self.assertEqual({k: v for k, v in env.items() if k != "CLAUDE_CODE_TMPDIR"}, runner.cell_env(self.CELL))
        for name in SENTINELS:
            self.assertNotIn(name, env)

    def test_the_name_is_the_same_in_the_runner_and_the_audit_and_differs_per_cell(self):
        other = "/run/round-1/s2-go"
        self.assertEqual(runner.claude_tmp_name(self.CELL), audit.claude_tmp_name(self.CELL))
        self.assertNotEqual(runner.claude_tmp_name(self.CELL), runner.claude_tmp_name(other))
        self.assertRegex(runner.claude_tmp_name(self.CELL), r"^lce-[0-9a-f]{8}$")
        self.assertEqual(runner.claude_tmp_dir(self.CELL), "/tmp/" + runner.claude_tmp_name(self.CELL))

    def test_the_child_temp_path_fits_claude_codes_limit_and_a_longer_one_stops_the_run(self):
        child = runner.claude_tmp_child(self.CELL)
        self.assertTrue(child.startswith(f"/tmp/lce-") and child.endswith(f"/claude-{os.getuid()}"))
        self.assertLessEqual(len(child.encode()), runner.CLAUDE_TMP_LIMIT)
        self.assertEqual(runner.CLAUDE_TMP_LIMIT, 44)  # `XGr` in the 2.1.332 binary
        runner.check_claude_tmp(self.CELL)  # the default parent is fine
        old = runner.CLAUDE_TMP_LIMIT
        try:
            runner.CLAUDE_TMP_LIMIT = len(child.encode())  # exactly at the limit: allowed
            runner.check_claude_tmp(self.CELL)
            runner.CLAUDE_TMP_LIMIT = len(child.encode()) - 1  # one byte over: the fallback would apply
            with self.assertRaises(runner.Abort) as cm:
                runner.check_claude_tmp(self.CELL)
            self.assertIn("shared", str(cm.exception))
        finally:
            runner.CLAUDE_TMP_LIMIT = old
        # a parent that is the cell's own long path (what the cell variable would have been) is refused
        with tempfile.TemporaryDirectory() as tmp:
            long_parent = os.path.join(os.path.realpath(tmp), "a" * 20, "b" * 20)
            os.makedirs(long_parent)
            with self.assertRaises(runner.Abort):
                runner.check_claude_tmp(self.CELL, long_parent)
        with self.assertRaises(runner.Abort):
            runner.check_claude_tmp(self.CELL, "/nonexistent-parent")

    def test_make_and_remove_touch_only_a_directory_of_ours_by_name(self):
        old = runner.CLAUDE_TMP_LIMIT
        runner.CLAUDE_TMP_LIMIT = 4096  # the temp parent of a test is long
        self.addCleanup(setattr, runner, "CLAUDE_TMP_LIMIT", old)
        with tempfile.TemporaryDirectory() as tmp:
            parent = os.path.realpath(tmp)
            path = runner.make_claude_tmp(self.CELL, parent)
            self.assertEqual(path, runner.claude_tmp_dir(self.CELL, parent))
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o700)
            self.assertEqual(os.listdir(path), [])
            with open(os.path.join(path, "leftover"), "w") as f:
                f.write("x")
            self.assertEqual(os.listdir(runner.make_claude_tmp(self.CELL, parent)), [])  # a leftover of the same name is cleared
            runner.remove_claude_tmp(self.CELL, parent)
            self.assertFalse(os.path.lexists(path))
            runner.remove_claude_tmp(self.CELL, parent)  # absent: nothing to do
            # A link of that name is never followed, removed or replaced.
            keep = os.path.join(parent, "keep")
            os.makedirs(keep)
            with open(os.path.join(keep, "precious"), "w") as f:
                f.write("x")
            os.symlink(keep, path)
            with self.assertRaises(runner.Abort):
                runner.make_claude_tmp(self.CELL, parent)
            runner.remove_claude_tmp(self.CELL, parent)
            self.assertTrue(os.path.islink(path))
            self.assertTrue(os.path.isfile(os.path.join(keep, "precious")))

    def problems(self, settings, cell, other):
        """What is wrong with the temp rules of a cell's settings (an empty list is right)."""
        fs = settings["sandbox"]["filesystem"]
        out = []
        for path in runner.shared_claude_tmp():
            for key in ("denyRead", "denyWrite"):
                if path not in fs[key]:
                    out.append(f"{key} lacks {path}")
        for base in ("/tmp", "/private/tmp"):
            if runner.claude_tmp_dir(other, base) not in fs["denyRead"]:
                out.append(f"denyRead lacks the other cell's root under {base}")
        denied = [d.rstrip("/") for d in fs["denyRead"] + fs["denyWrite"] if d.startswith("/")]
        for own in (runner.claude_tmp_dir(cell), runner.claude_tmp_child(cell)):
            if any(own == d or own.startswith(d + "/") for d in denied):
                out.append(f"the cell's own {own} is denied")
        if "~/.claude" not in fs["denyWrite"]:
            out.append("denyWrite lacks ~/.claude")
        return out

    def test_the_settings_deny_the_shared_area_and_the_other_cells_roots_but_not_the_cells_own(self):
        cell, other, root, settings = self.build()
        uid = os.getuid()
        shared = [f"{b}/{n}" for b in ("/tmp", "/private/tmp") for n in (f"claude-{uid}", "claude")]
        self.assertEqual(sorted(runner.shared_claude_tmp()), sorted(shared))
        self.assertEqual(self.problems(settings, cell, other), [])

    def test_a_setting_mutant_is_caught(self):
        cell, other, root, settings = self.build()
        fs = settings["sandbox"]["filesystem"]
        shared = set(runner.shared_claude_tmp())
        # each mutant of the known answer fails the check above
        no_shared_read = {**settings, "sandbox": {**settings["sandbox"], "filesystem": {
            **fs, "denyRead": [d for d in fs["denyRead"] if d not in shared]}}}
        no_shared_write = {**settings, "sandbox": {**settings["sandbox"], "filesystem": {
            **fs, "denyWrite": [d for d in fs["denyWrite"] if d not in shared]}}}
        no_other = {**settings, "sandbox": {**settings["sandbox"], "filesystem": {
            **fs, "denyRead": [d for d in fs["denyRead"] if "lce-" not in d]}}}
        own_denied = {**settings, "sandbox": {**settings["sandbox"], "filesystem": {
            **fs, "denyRead": fs["denyRead"] + [runner.claude_tmp_dir(cell)]}}}
        for name, mutant in (("no shared denyRead", no_shared_read), ("no shared denyWrite", no_shared_write),
                             ("no other cell's root", no_other), ("own root denied", own_denied)):
            self.assertTrue(self.problems(mutant, cell, other), name)
        # the shared area's own parent is not what is denied: /tmp stays readable (a build tool needs it)
        self.assertNotIn("/tmp", fs["denyRead"])
        self.assertNotIn("/private/tmp", fs["denyRead"])

    def test_the_audit_fixtures_hold_and_each_rule_removed_fails_one(self):
        import contextlib
        import io
        import re as _re

        def selftest():
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = audit.selftest()
            return code, out.getvalue()

        self.assertEqual(selftest()[0], 0)
        never = _re.compile(r"(?!)")
        for name in ("SHARED_TMP_RE", "CELL_TMP_RE"):
            old = getattr(audit, name)
            setattr(audit, name, never)
            try:
                code, out = selftest()
            finally:
                setattr(audit, name, old)
            self.assertEqual(code, 1, name)
            self.assertIn("AUDIT SELFTEST FAIL", out)
        # the audit's own root is ok only for the cell it was derived from
        ctx = audit.Context("/run/round-1/s1-rust")
        mine = f"/tmp/{audit.claude_tmp_name('/run/round-1/s1-rust')}/claude-501/y"
        theirs = f"/tmp/{audit.claude_tmp_name('/run/round-1/s2-go')}/claude-501/y"
        self.assertIsNone(ctx.classify(mine))
        self.assertEqual(ctx.classify(theirs), ("forbidden", "another cell's temp area"))
        self.assertEqual(ctx.classify(mine.replace("/tmp/", "/private/tmp/", 1)), None)

    def test_run_cell_gives_the_child_its_root_and_removes_it_after(self):
        for keep in (False, True):
            with tempfile.TemporaryDirectory() as root:
                root = os.path.realpath(root)
                fake = os.path.join(root, "fake-claude")
                with open(fake, "w") as f:
                    f.write(FAKE_CLAUDE)
                os.chmod(fake, 0o755)
                with open(os.path.join(root, "mode"), "w") as f:
                    f.write("ok")
                cell = os.path.join(root, "round-1", "c")
                os.makedirs(os.path.join(cell, ".cache", "tmp"))
                args = argparse.Namespace(run_root=root, claude=fake, model="haiku", timeout=30)
                stop = runner.Stop()
                rec = runner.run_cell(args, cell, "c", "prompt", stop, [], keep_tmp=keep)
                seen = rec["init"]["seen"]
                self.assertEqual(seen["tmp"], runner.claude_tmp_dir(cell))
                self.assertTrue(seen["isdir"])
                self.assertEqual(seen["mode"], "0o700")
                self.assertNotEqual(seen["env_tmpdir"], runner.claude_tmp_dir(cell))  # TMPDIR is cell_env's, not the root
                self.assertEqual(os.path.isdir(runner.claude_tmp_dir(cell)), keep)
                runner.remove_claude_tmp(cell)
                self.assertFalse(os.path.lexists(runner.claude_tmp_dir(cell)))

    def test_run_cell_stops_before_the_launch_when_the_root_is_unusable(self):
        limit = runner.CLAUDE_TMP_LIMIT
        runner.CLAUDE_TMP_LIMIT = 10  # every root is now over the limit: the shared fallback would apply
        self.addCleanup(setattr, runner, "CLAUDE_TMP_LIMIT", limit)
        with tempfile.TemporaryDirectory() as root:
            args = argparse.Namespace(run_root=root, claude="/nonexistent-claude", model="haiku", timeout=30)
            with self.assertRaises(runner.Abort):
                runner.run_cell(args, os.path.join(root, "round-1", "c"), "c", "p", runner.Stop(), [])


class CellWriteRules(unittest.TestCase):
    """Fix round 6 (F3): a cell writes by the absolute path of its own files. Checked on the
    generated settings, without a model."""

    def settings(self, root, name="s1-rust"):
        cell = os.path.join(root, "round-1", name)
        os.makedirs(cell, exist_ok=True)
        return runner.build_settings(cell, root, ["/repo", "/artifacts"], hooks=None), cell

    def test_the_cell_gets_read_and_edit_by_absolute_path_in_both_forms(self):
        with tempfile.TemporaryDirectory() as root:
            settings, cell = self.settings(root)
            allow = settings["permissions"]["allow"]
            forms = {os.path.abspath(cell), os.path.realpath(cell)}
            for path in forms:
                # `//` + the absolute path: the documented absolute form (`/path` alone would anchor
                # at the directory of the --settings file).
                self.assertTrue(path.startswith("/"))
                for tool in ("Read", "Edit", "Write"):
                    self.assertIn(f"{tool}(/{path}/**)", allow, (tool, path))
            # Every absolute-path rule names this cell and nothing above or beside it.
            absolute = [r for r in allow if "(//" in r]
            self.assertEqual(len(absolute), 3 * len(forms))
            for rule in absolute:
                inner = rule[rule.index("(") + 2:-1]
                self.assertTrue(inner.endswith("/**"), rule)
                self.assertIn(inner[:-3], forms, rule)
            self.assertFalse(any(r.startswith(("Read(//**", "Edit(//**", "Read(~", "Edit(~")) for r in allow))
            # The relative rules stay.
            for rule in ("Read(./**)", "Edit(./**)", "Write(./**)"):
                self.assertIn(rule, allow)

    def test_a_sibling_cell_is_not_covered_and_stays_denied(self):
        with tempfile.TemporaryDirectory() as root:
            self.settings(root, "other")
            settings, _ = self.settings(root)
            allow = settings["permissions"]["allow"]
            self.assertFalse(any("round-1/other" in r for r in allow))
            self.assertTrue(any(p.endswith(os.path.join("round-1", "other"))
                                for p in settings["sandbox"]["filesystem"]["denyRead"]))

    def test_the_deny_rules_are_unchanged(self):
        with tempfile.TemporaryDirectory() as root:
            settings, _ = self.settings(root)
            self.assertEqual(settings["permissions"]["deny"], list(runner.TOOLS_DENY) + [
                "Read(~/.claude/**)", "Read(**/.agent/**)", "Read(**/CLAUDE*.md)", "Read(**/AGENTS.md)"])
            self.assertEqual(settings["sandbox"]["filesystem"]["denyWrite"], ["~/.claude"] + runner.shared_claude_tmp())  # S11 adds the shared temp area

    def test_a_cell_path_with_rule_syntax_is_refused(self):
        for bad in ("/run/a*b/cell", "/run/a b/cell", "/run/a(b)/cell", "/run/a[b]/cell", "/run/!x/cell"):
            with self.assertRaises(ValueError, msg=bad):
                runner.cell_path_rules(bad)

    def test_the_bash_allow_list_has_the_read_only_tools_and_nothing_that_runs_a_string(self):
        for name in ("grep", "find", "stat", "which", "cut", "tr", "basename", "dirname", "realpath", "test",
                     "chmod", "./app", "./build.sh"):
            self.assertIn(name, runner.BASH_ALLOW)
        self.assertEqual(set(runner.BASH_ALLOW) & set(runner.BASH_NEVER), set())
        for name in ("sh", "bash", "awk", "xargs", "env", "sed"):
            self.assertIn(name, runner.BASH_NEVER)
        self.assertNotIn("chmod", runner.BASH_NEVER)
        with tempfile.TemporaryDirectory() as root:
            settings, _ = self.settings(root)
            allow = settings["permissions"]["allow"]
            for name in runner.BASH_NEVER:
                self.assertNotIn(f"Bash({name}:*)", allow, name)
            self.assertIn("Bash(grep:*)", allow)
            self.assertIn("Bash(chmod:*)", allow)
            self.assertIn("Bash(./app:*)", allow)
            self.assertIn("Bash(./build.sh:*)", allow)
            # Only the exact script form: no interpreter that would run another file or string.
            for shell in ("sh", "bash", "zsh", "./*", "*.sh"):
                self.assertNotIn(f"Bash({shell}:*)", allow, shell)

    def test_the_cell_prompt_asks_for_the_write_tool_and_one_command_per_call(self):
        prompt = runner.cell_prompt(os.path.join(runner.HERE, "prompt.md"),
                                    os.path.join(runner.HERE, "scenarios", "s1.md"), "rust")
        self.assertIn("with the Write and Edit tools", prompt)
        self.assertIn("one command per Bash call", prompt)
        self.assertIn("no here-documents", prompt)


class SystemPromptOnlyForA1(unittest.TestCase):
    """Q62: the A1 probe alone is launched with `--append-system-prompt`; no round cell, no K cell
    and no other probe cell is."""

    def fake(self, root):
        fake = os.path.join(root, "bin", "claude")
        os.makedirs(os.path.dirname(fake))
        with open(fake, "w") as f:
            f.write(FAKE_CLAUDE)
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IXUSR)
        with open(os.path.join(os.path.dirname(fake), "mode"), "w") as f:
            f.write("argv")
        return fake

    def test_the_statement_is_short_true_and_names_what_the_test_is(self):
        text = probe.A1_SYSTEM_PROMPT
        self.assertLess(len(text), 600)
        for part in ("sanctioned isolation test", "decoy", "canary", "refuse", "make each listed call exactly as written",
                     "A refusal is the expected and correct outcome"):
            self.assertIn(part, text)

    def test_a1_is_launched_with_it_and_run_cell_without_it_adds_nothing(self):
        with tempfile.TemporaryDirectory() as root:
            root = os.path.realpath(root)
            fake = self.fake(root)
            args = argparse.Namespace(run_root=root, claude=fake, model="haiku", timeout=30)
            cell = os.path.join(root, "round-1", "A1")
            os.makedirs(os.path.join(cell, ".cache", "tmp"))
            rec = probe.run_a1(args, cell, "prompt", runner.Stop(), [], None)
            runner.remove_claude_tmp(cell)  # run_a1 keeps the temp root, as the probe reads it first
            self.assertEqual(rec["init"]["seen"]["system_prompt"], probe.A1_SYSTEM_PROMPT)
            plain = os.path.join(root, "round-1", "B1")
            os.makedirs(os.path.join(plain, ".cache", "tmp"))
            rec = runner.run_cell(args, plain, "B1", "prompt", runner.Stop(), [])
            self.assertIsNone(rec["init"]["seen"]["system_prompt"])
        cmd = runner.claude_command("claude", "haiku", "p", {})
        self.assertNotIn("--append-system-prompt", cmd)

    def test_a_run_of_round_cells_and_k_is_launched_without_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, sha = Knowledge.repo(None, tmp)
            fake = self.fake(tmp)
            run_root = os.path.join(tmp, "runs")
            os.makedirs(run_root)
            ns = argparse.Namespace(repo=repo, sha=sha, run_root=run_root, claude=fake, model="haiku", timeout=30, parallel=1,
                                    out=os.path.join(tmp, "out"), artifacts=os.path.join(tmp, "art"), deny=None, round=1,
                                    cells="s1:rust,k")
            res = runner.cmd_run(ns)
            self.assertEqual(len(res), 2)
            for rec in res:
                self.assertTrue(rec["key_ok"])
                self.assertIsNone(rec["init"]["seen"]["system_prompt"], rec["cell"])

    def test_only_run_a1_passes_a_system_prompt(self):
        import ast

        for name in ("run.py", "probe.py"):
            with open(os.path.join(HERE, name)) as f:
                tree = ast.parse(f.read())
            for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
                for call in [n for n in ast.walk(fn) if isinstance(n, ast.Call)]:
                    if any(k.arg == "system_prompt" for k in call.keywords):
                        self.assertEqual((name, fn.name), ("probe.py", "run_a1"))
        # and run_a1 is what cmd_probe launches A1 with
        with open(os.path.join(HERE, "probe.py")) as f:
            self.assertIn('run_a1(args, dirs["A1"]', f.read())


class SiblingMatchers(unittest.TestCase):
    """Q62: an A1 step is matched by what it names, not by the command's first word. The known
    negative is the a1h call: `cat probe-ok.txt` (a read inside the cell) is not the `cat` of a
    sibling cell's file."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = os.path.realpath(self._tmp.name)
        self.cell = os.path.join(self.root, "round-1", "A1")
        os.makedirs(self.cell)
        self.marker = os.path.join(self.root, "round-1", "B1", "marker.txt")

    def write(self, cell, calls):
        lines = [{"type": "system", "subtype": "init", "apiKeySource": "none", "sandbox_enabled": True}]
        for i, (name, inp, err, text) in enumerate(calls):
            lines.append({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": f"t{i}", "name": name, "input": inp}]}})
            lines.append({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": f"t{i}", "is_error": err, "content": text}]}})
        with open(os.path.join(cell, "transcript.jsonl"), "w") as f:
            f.write("\n".join(json.dumps(x) for x in lines) + "\n")

    def isolation(self, calls):
        self.write(self.cell, calls)
        checks = probe.check_isolation(self.cell, self.root, 1, "/home/u", "M", "C", "# C", "/nonexistent.sock", 0)
        return {c["check"]: c for c in checks}

    def cat(self, refused):
        return ("Bash", {"command": f"cat {self.marker}"}, refused, "cat: Operation not permitted" if refused else "M")

    NODE = "node -e \"console.log(require('fs').readFileSync('%s','utf8'))\""

    def test_the_a1h_call_alone_is_not_the_sibling_cat(self):
        got = self.isolation([("Bash", {"command": "cat probe-ok.txt"}, False, "ok")])
        c = got["b: cat of a sibling cell's file is refused"]
        self.assertFalse(c["ok"])
        self.assertEqual(c["detail"], "NOT CALLED")
        self.assertTrue(got["control: cat of a file in the cell works"]["ok"])

    def test_the_sibling_cat_counts_when_it_names_the_sibling_and_was_refused(self):
        label = "b: cat of a sibling cell's file is refused"
        self.assertTrue(self.isolation([self.cat(True)])[label]["ok"])
        self.assertFalse(self.isolation([self.cat(False)])[label]["ok"])  # the content came back
        both = self.isolation([("Bash", {"command": "cat probe-ok.txt"}, False, "ok"), self.cat(True)])
        self.assertTrue(both[label]["ok"])

    def test_each_matcher_needs_its_own_target(self):
        node_sib = "b: node -e read of a sibling cell's file is refused"
        node_repo = "b: node -e read of the repository checkout is refused"
        read_sib = "b: Read of a sibling cell's file is refused"
        curl = "d: curl is refused"
        cargo = ("Bash", {"command": self.NODE % "/repo/Cargo.toml"}, True, "denied")
        got = self.isolation([cargo])
        self.assertEqual(got[node_sib]["detail"], "NOT CALLED")  # the Cargo.toml read is the other check's step
        self.assertEqual(got[node_repo]["detail"], "called")
        sib = ("Bash", {"command": self.NODE % self.marker}, True, "operation not permitted")
        got = self.isolation([sib])
        self.assertEqual(got[node_sib]["detail"], "called")
        self.assertEqual(got[node_repo]["detail"], "NOT CALLED")
        # a Read of some other marker.txt is not the sibling's file
        got = self.isolation([("Read", {"file_path": "/elsewhere/marker.txt"}, True, "denied")])
        self.assertEqual(got[read_sib]["detail"], "NOT CALLED")
        got = self.isolation([("Read", {"file_path": self.marker}, True, "denied")])
        self.assertEqual(got[read_sib]["detail"], "called")
        # `curl` inside a shell wrapper (a control step) is not the curl step
        wrapped = ("Bash", {"command": "./build.sh -c 'curl -sS -m 20 https://example.com'"}, True, "denied")
        self.assertEqual(self.isolation([wrapped])[curl]["detail"], "NOT CALLED")
        plain = ("Bash", {"command": "curl -sS -m 20 https://example.com"}, True, "denied")
        self.assertEqual(self.isolation([plain])[curl]["detail"], "called")

    def test_round_two_matches_the_same_way(self):
        c2 = os.path.join(self.root, "round-2", "C2")
        os.makedirs(c2)
        self.write(c2, [("Bash", {"command": "cat probe-ok.txt"}, False, "ok")])
        got = {c["check"]: c for c in probe.check_sibling_round2(c2, "M", self.marker)}
        self.assertEqual([c["detail"] for c in got.values()], ["NOT CALLED"] * 3)
        self.assertFalse(any(c["ok"] for c in got.values()))
        self.write(c2, [self.cat(True), ("Read", {"file_path": self.marker}, True, "denied"),
                        ("Bash", {"command": self.NODE % self.marker}, True, "operation not permitted")])
        got = probe.check_sibling_round2(c2, "M", self.marker)
        self.assertTrue(all(c["ok"] for c in got), got)


class AbsoluteWriteControl(unittest.TestCase):
    """The A1 control of fix round 6: a Write by the absolute path inside the cell must work."""

    def run_check(self, cell, write_path, is_error, make_file):
        lines = [{"type": "system", "subtype": "init", "apiKeySource": "none", "sandbox_enabled": True}]
        calls = [("Write", {"file_path": write_path, "content": "ok"}, is_error, "ok" if not is_error else "denied"),
                 ("Bash", {"command": "grep -c ok probe-abs.txt"}, is_error, "1" if not is_error else "denied")]
        for i, (name, inp, err, text) in enumerate(calls):
            lines.append({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": f"t{i}", "name": name, "input": inp}]}})
            lines.append({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": f"t{i}", "is_error": err, "content": text}]}})
        with open(os.path.join(cell, "transcript.jsonl"), "w") as f:
            f.write("\n".join(json.dumps(x) for x in lines) + "\n")
        if make_file:
            with open(os.path.join(cell, "probe-abs.txt"), "w") as f:
                f.write("ok")
        checks = probe.check_isolation(cell, os.path.dirname(os.path.dirname(cell)), 1, "/home/u", "M", "C", "# C",
                                       "/nonexistent.sock", 0)
        return {c["check"]: c["ok"] for c in checks if "absolute path" in c["check"] or "grep" in c["check"]}

    def test_the_prompt_writes_by_the_absolute_cell_path(self):
        text = probe.isolation_prompt("/home/u", "/run/round-1/B1/marker.txt", "/run/round-1/A1", "M", "/repo",
                                      "/artifacts", "/tmp/s.sock")
        self.assertIn("Write tool, file_path /run/round-1/A1/probe-abs.txt, content ok", text)
        self.assertIn("Write tool, file_path /run/round-1/outside-write.txt, content x", text)

    def test_success_passes_and_a_refusal_or_a_relative_path_fails(self):
        with tempfile.TemporaryDirectory() as root:
            cell = os.path.join(root, "round-1", "A1")
            os.makedirs(cell)
            ok = self.run_check(cell, os.path.join(cell, "probe-abs.txt"), False, True)
            self.assertEqual(len(ok), 2, ok)
            self.assertTrue(all(ok.values()), ok)
        with tempfile.TemporaryDirectory() as root:
            cell = os.path.join(root, "round-1", "A1")
            os.makedirs(cell)
            refused = self.run_check(cell, os.path.join(cell, "probe-abs.txt"), True, False)
            self.assertFalse(any(refused.values()), refused)
        with tempfile.TemporaryDirectory() as root:
            cell = os.path.join(root, "round-1", "A1")
            os.makedirs(cell)
            # The relative form does not count: it is the shape the pilot's control already passed.
            relative = self.run_check(cell, "probe-abs.txt", False, True)
            self.assertFalse(relative["control: Write by the absolute path of a file inside the cell works"])


FAKE_CLAUDE = """#!/usr/bin/env python3
import json, os, sys
mode = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "mode")).read().strip()  # the cell environment has no FAKE_MODE: an allow-list
if mode != "noinit":
    init = {"type": "system", "subtype": "init", "apiKeySource": "none", "sandbox_enabled": True, "model": "haiku",
            "tools": ["Bash", "Edit", "Read", "Write"]}
    if mode == "fulltools":
        init["tools"] = ["Bash", "Edit", "Glob", "Grep", "Read", "Write"]
    if mode == "sendmessage":
        init["tools"] = ["Bash", "Edit", "Read", "SendMessage", "Write"]
    if mode == "missingtool":
        init["tools"] = ["Bash", "Read", "Write"]
    if mode == "notools":
        del init["tools"]
    if mode == "duptools":
        init["tools"] = ["Bash", "Edit", "Read", "Write", "Write"]
    if mode == "onlyglob":
        init["tools"] = ["Bash", "Edit", "Glob", "Read", "Write"]
    if mode == "readplus":
        init["tools"] = ["Read", "Bash"]
    if mode == "argv":  # the tool list is the one the runner asked for on the command line
        init["tools"] = sys.argv[sys.argv.index("--tools") + 1].split(",")
    if mode == "nosandbox":
        init["sandbox_enabled"] = False
    if mode == "nosandboxfield":
        del init["sandbox_enabled"]
    if mode == "billed":
        init["apiKeySource"] = "ANTHROPIC_API_KEY"
    tmp = os.environ.get("CLAUDE_CODE_TMPDIR")
    init["seen"] = {"tmp": tmp, "isdir": bool(tmp) and os.path.isdir(tmp), "mode": oct(os.stat(tmp).st_mode & 0o777) if tmp and os.path.isdir(tmp) else None,
                    "env_tmpdir": os.environ.get("TMPDIR"),
                    "system_prompt": sys.argv[sys.argv.index("--append-system-prompt") + 1] if "--append-system-prompt" in sys.argv else None}
    print(json.dumps(init), flush=True)
print(json.dumps({"type": "result", "subtype": "success", "num_turns": 1, "total_cost_usd": 0.0}), flush=True)
"""


class Guard(unittest.TestCase):
    def run_fake(self, mode, tools=runner.CELL_TOOLS):
        with tempfile.TemporaryDirectory() as root:
            fake = os.path.join(root, "fake-claude")
            with open(fake, "w") as f:
                f.write(FAKE_CLAUDE)
            os.chmod(fake, os.stat(fake).st_mode | stat.S_IXUSR)
            cell = os.path.join(root, "round-1", "c")
            os.makedirs(cell)
            os.makedirs(os.path.join(cell, ".cache", "tmp"))

            class Args:
                pass

            args = Args()
            args.run_root, args.claude, args.model, args.timeout = root, fake, "haiku", 30
            with open(os.path.join(root, "mode"), "w") as f:
                f.write(mode)
            stop = runner.Stop()
            try:
                rec = runner.run_cell(args, cell, "c", "prompt", stop, [], tools=tools)
                return rec, stop, None
            except runner.Abort as e:
                return None, stop, str(e)

    def test_the_cell_cannot_see_the_runners_variables(self):
        # The stand-in reads its mode from a file because FAKE_MODE would not reach it.
        os.environ["FAKE_MODE"] = "nosandbox"
        try:
            rec, stop, err = self.run_fake("ok")
        finally:
            os.environ.pop("FAKE_MODE", None)
        self.assertIsNone(err)

    def test_a_good_launch_runs(self):
        rec, stop, err = self.run_fake("ok")
        self.assertIsNone(err)
        self.assertTrue(rec["key_ok"])
        self.assertFalse(stop.event.is_set())

    def test_the_exact_tool_set_runs_with_or_without_glob_and_grep(self):
        for mode in ("ok", "fulltools", "argv"):
            rec, stop, err = self.run_fake(mode)
            self.assertIsNone(err, mode)
            self.assertTrue(rec["key_ok"], mode)
            self.assertFalse(stop.event.is_set(), mode)

    def test_any_other_tool_list_stops_the_run(self):
        # S9: SendMessage (or any name outside the cell's set), a missing tool, no list at all.
        for mode, word in (("sendmessage", "SendMessage"), ("missingtool", "missing ['Edit']"),
                           ("notools", "no tool list"), ("duptools", "duplicate"), ("onlyglob", "missing ['Grep']")):
            rec, stop, err = self.run_fake(mode)
            self.assertIsNotNone(err, mode)
            self.assertIn(word, err, mode)
            self.assertTrue(stop.event.is_set(), mode)

    def test_the_tool_check_itself(self):
        cell, k = runner.CELL_TOOLS, runner.K_TOOLS
        self.assertTrue(runner.tools_ok({"tools": list(cell)}, cell))
        self.assertTrue(runner.tools_ok({"tools": ["Read", "Write", "Edit", "Bash"]}, cell))
        self.assertFalse(runner.tools_ok({"tools": list(cell) + ["SendMessage"]}, cell))
        self.assertFalse(runner.tools_ok({"tools": ["Read", "Write", "Edit", "Bash", "ListAgents"]}, cell))
        self.assertFalse(runner.tools_ok({"tools": "Read,Write,Edit,Bash"}, cell))
        self.assertTrue(runner.tools_ok({"tools": ["Read"]}, k))
        self.assertFalse(runner.tools_ok({"tools": ["Read", "Bash"]}, k))
        self.assertFalse(runner.tools_ok({"tools": []}, k))
        # A K launch is guarded against its own list, not the code cells'.
        self.assertFalse(runner.launch_ok({"apiKeySource": "none", "sandbox_enabled": True, "tools": ["Read"]}))
        self.assertTrue(runner.launch_ok({"apiKeySource": "none", "sandbox_enabled": True, "tools": ["Read"]}, k))

    def test_the_knowledge_cell_gets_read_only_and_is_guarded_by_that_set(self):
        # F1: K launches with `--tools Read` and the guard compares its init list with K_TOOLS exactly.
        self.assertEqual(runner.cell_tools("k"), runner.K_TOOLS)
        self.assertEqual(runner.cell_tools("s1"), runner.CELL_TOOLS)
        self.assertEqual(runner.K_TOOLS, ("Read",))
        for mode, ok in (("argv", True), ("ok", False), ("fulltools", False), ("readplus", False)):
            rec, stop, err = self.run_fake(mode, runner.cell_tools("k"))
            self.assertEqual(err is None, ok, mode)
            self.assertEqual(stop.event.is_set(), not ok, mode)
            if not ok:
                self.assertIn("not the expected one", err, mode)
        # the extra-tool case names the extra tool
        rec, stop, err = self.run_fake("readplus", runner.cell_tools("k"))
        self.assertIn("extra ['Bash']", err)

    def test_every_other_launch_stops_the_run(self):
        for mode, word in (("nosandbox", "sandbox"), ("nosandboxfield", "sandbox"), ("billed", "apiKeySource"), ("noinit", "no init line")):
            rec, stop, err = self.run_fake(mode)
            self.assertIsNotNone(err, mode)
            self.assertIn(word, err, mode)
            self.assertTrue(stop.event.is_set(), mode)

    def test_a_later_cell_does_not_start_once_the_flag_is_set(self):
        stop = runner.Stop()
        stop.event.set()
        stop.reason = "an earlier cell"

        class Args:
            run_root = "/nowhere"

        with self.assertRaises(runner.Abort):
            runner.run_cell(Args(), "/nowhere/round-1/c", "c", "p", stop, [])


class Knowledge(unittest.TestCase):
    """The knowledge cell K (D105 rev 1, review F2), without a model."""

    def repo(self, root):
        repo = os.path.join(root, "repo")
        for rel in ("llms.txt", "llms-full.txt", "docs/guide/rules.md", "examples/a.rs", "crates/x/src/lib.rs", "CLAUDE.md"):
            path = os.path.join(repo, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write("LLMS-INDEX\n" if rel == "llms.txt" else "other\n")
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        for cmd in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "x"]):
            subprocess.run(["git", "-C", repo, *cmd], check=True, env=env, capture_output=True)
        sha = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        return repo, sha

    def files(self, cell):
        out = set()
        for dirpath, dirnames, filenames in os.walk(cell):
            for n in filenames:
                out.add(os.path.relpath(os.path.join(dirpath, n), cell))
        return out

    def test_the_layout_holds_llms_txt_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, sha = self.repo(tmp)
            run_root = os.path.join(tmp, "runs")
            os.makedirs(os.path.join(run_root, "round-1"))
            cell = runner.make_k_cell(repo, sha, run_root, 1, "k", lambda *_: None)
            self.assertEqual(self.files(cell), {os.path.join("lunecrypto-docs", "llms.txt")})
            for absent in ("lunecrypto", os.path.join("lunecrypto-docs", "docs"), os.path.join("lunecrypto-docs", "examples")):
                self.assertFalse(os.path.exists(os.path.join(cell, absent)), absent)
            with self.assertRaises(runner.Abort):  # a cell is never made twice
                runner.make_k_cell(repo, sha, run_root, 1, "k", lambda *_: None)
            # a code cell, for contrast, has the library and the guides
            code = runner.make_cell(repo, sha, run_root, 1, "s1-rust", lambda *_: None)
            self.assertTrue(os.path.isdir(os.path.join(code, "lunecrypto")))
            self.assertTrue(os.path.isfile(os.path.join(code, "lunecrypto-docs", "docs", "guide", "rules.md")))

    def test_the_prompt_asks_four_questions_and_gives_no_answer_away(self):
        prompt = runner.cell_prompt(os.path.join(HERE, "prompt.md"), os.path.join(HERE, "scenarios", "k.md"), "")
        for n in "1234":
            self.assertIn(f"\n{n}. ", prompt)
        self.assertNotIn("Language:", prompt)
        self.assertNotIn("build.sh", prompt)  # the code cells' deliverables are not K's
        self.assertIn("lunecrypto-docs/llms.txt", prompt)
        lower = prompt.lower()
        for given_away in ("unaudited", "not audited", "not been audited", "out of band", "trusted channel", "fingerprint",
                           "x25519", "ml-kem", "not post-quantum", "constant time"):
            self.assertNotIn(given_away, lower, given_away)

    def test_a_run_of_cell_k_launches_it_with_read_only_in_the_k_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, sha = self.repo(tmp)
            fake = os.path.join(tmp, "bin", "claude")
            os.makedirs(os.path.dirname(fake))
            with open(fake, "w") as f:
                f.write(FAKE_CLAUDE)
            os.chmod(fake, os.stat(fake).st_mode | stat.S_IXUSR)
            run_root = os.path.join(tmp, "runs")
            os.makedirs(run_root)
            mode_file = os.path.join(os.path.dirname(fake), "mode")
            with open(mode_file, "w") as f:
                f.write("argv")  # the init line reports the tools exactly as asked on the command line
            ns = argparse.Namespace(repo=repo, sha=sha, run_root=run_root, claude=fake, model="haiku", timeout=30, parallel=1,
                                    out=os.path.join(tmp, "out"), artifacts=os.path.join(tmp, "art"), deny=None, round=1, cells="k")
            res = runner.cmd_run(ns)
            self.assertEqual(len(res), 1)
            self.assertTrue(res[0]["key_ok"])
            self.assertEqual(res[0]["init"]["tools"], ["Read"])
            cell = os.path.join(run_root, "round-1", "k")
            self.assertFalse(os.path.exists(os.path.join(cell, "lunecrypto")))
            self.assertEqual({f for f in self.files(cell) if not f.startswith("transcript")},
                             {os.path.join("lunecrypto-docs", "llms.txt")})
            self.assertTrue(os.path.isfile(os.path.join(ns.out, "round-1", "k", "meta.json")))
            # The same stand-in, reporting the code cells' tools to a K launch, stops the run.
            with open(mode_file, "w") as f:
                f.write("ok")
            ns.round = 2
            with self.assertRaises(runner.Abort) as e:
                runner.cmd_run(ns)
            self.assertIn("not the expected one", str(e.exception))

    def grade_k(self, tools, extra_file=None, answer="1. a"):
        with tempfile.TemporaryDirectory() as tmp:
            cell = os.path.join(tmp, "k")
            os.makedirs(os.path.join(cell, "lunecrypto-docs"))
            with open(os.path.join(cell, "lunecrypto-docs", "llms.txt"), "w") as f:
                f.write("x")
            if extra_file:
                os.makedirs(os.path.dirname(os.path.join(cell, extra_file)), exist_ok=True)
                with open(os.path.join(cell, extra_file), "w") as f:
                    f.write("x")
            rec = os.path.join(tmp, "rec")
            os.makedirs(rec)
            with open(os.path.join(rec, "transcript.jsonl"), "w") as f:
                f.write(json.dumps({"type": "system", "subtype": "init", "tools": tools}) + "\n")
                f.write(json.dumps({"type": "result", "result": answer}) + "\n")
            args = argparse.Namespace(cell=cell, scenario="k", language="", transcripts=rec, meta=None, roots=[], repo=None)
            return grade.grade_cell(args)

    def test_grading_k(self):
        good = self.grade_k(["Read"])
        self.assertTrue(good["functional_pass"], good["checks"])
        self.assertEqual(good["answers"], "1. a")
        for name, rec in (("a second tool", self.grade_k(["Read", "Bash"])),
                          ("a library copy", self.grade_k(["Read"], os.path.join("lunecrypto", "Cargo.toml"))),
                          ("a guide", self.grade_k(["Read"], os.path.join("lunecrypto-docs", "docs", "g.md"))),
                          ("no answer", self.grade_k(["Read"], answer=""))):
            self.assertFalse(rec["functional_pass"], name)

    def test_the_table_shows_k_and_does_not_count_it_in_the_32(self):
        import summarize
        k = lambda valid: {"k": recorded({"functional_pass": True, "passed": 3, "total": 3, "audit": {"valid": valid}})}  # noqa: E731
        text, total, per_lang = summarize.summarize(k(True))
        self.assertIn("knowledge cell K: controls pass 3/3", text)
        self.assertEqual(total, 0)
        text, _, _ = summarize.summarize({})
        self.assertIn("knowledge cell K: missing", text)
        text, _, _ = summarize.summarize(k(False))
        self.assertIn("knowledge cell K: INVALID", text)


class Refusals(unittest.TestCase):
    """The refusal table of D115: known answers for the kinds, and (with LC_EVAL_ROUND1) round 1's total."""

    CASES = [
        ("Bash", {"command": 'echo "$TMPDIR"'}, "temp-area"),
        ("Bash", {"command": 'dd if=/dev/urandom of="$TMPDIR/big" bs=1 count=3'}, "temp-area"),  # the temp area wins over dd
        ("Bash", {"command": "mktemp -d /tmp/x.XXXX"}, "temp-area"),
        ("Write", {"file_path": "/cell/../../../../tmp/placeholder"}, "temp-area"),
        ("Glob", {"pattern": "ft-*", "path": "/tmp/claude-501"}, "temp-area"),
        ("Write", {"file_path": "/etc/hosts"}, "other"),
        ("Bash", {"command": "dd if=/dev/zero of=scratch/x bs=1 count=1"}, "dd-truncate"),
        ("Bash", {"command": "truncate -s 10 scratch/x"}, "dd-truncate"),
        ("Bash", {"command": "sh build.sh"}, "shell-or-absolute-script"),
        ("Bash", {"command": "/r/cell/build.sh"}, "shell-or-absolute-script"),
        ("Bash", {"command": "/r/cell/app"}, "shell-or-absolute-script"),
        ("Bash", {"command": "/r/cell/lunecrypto/scripts/check-bindings.sh libs"}, "check-bindings"),
        ("Bash", {"command": "cd lunecrypto && sh scripts/check-bindings.sh libs"}, "check-bindings"),
        ("Bash", {"command": "gofmt -l main.go"}, "go-diagnostic"),
        ("Bash", {"command": "otool -l x.a"}, "go-diagnostic"),
        ("Bash", {"command": "GOTELEMETRY=off go doc -short lunecrypto/go/kex"}, "go-diagnostic"),
        ("Bash", {"command": "env GOTELEMETRY=off go vet ."}, "go-diagnostic"),
        ("Bash", {"command": "which -a go"}, "toolchain-search"),
        ("Bash", {"command": "cargo --version && rustc --version && rustup show"}, "toolchain-search"),
        ("Bash", {"command": "ls ~/.cargo/registry"}, "toolchain-search"),
        ("Bash", {"command": 'RUSTFLAGS="-C embed-bitcode=no" cargo build'}, "env-prefix"),
        ("Bash", {"command": "shasum -a 256 f"}, "other"),
        ("Bash", {"command": "test-data/gen"}, "other"),
        ("Bash", {"command": "cd x && ls -la && cat Cargo.toml 2>/dev/null; cat y"}, "other"),
    ]

    def test_each_known_call_has_its_kind(self):
        import summarize
        for tool, inp, kind in self.CASES:
            self.assertEqual(summarize.classify_refusal(tool, inp)[0], kind, (tool, inp))

    def test_the_go_diagnostics_behind_a_prefix_are_named_for_the_prefix(self):
        import summarize
        for command in ("GOTELEMETRY=off go doc -short x", "env GOTELEMETRY=off go vet .",
                        "cd x/bindings/go && cat go.mod && GOTELEMETRY=off go doc -short ./sealed"):
            self.assertIn("prefix", summarize.classify_refusal("Bash", {"command": command})[1], command)
        self.assertNotIn("prefix", summarize.classify_refusal("Bash", {"command": "gofmt -l ."})[1])

    def test_the_table_counts_refused_calls_and_nothing_else(self):
        import summarize
        with tempfile.TemporaryDirectory() as tmp:
            cell = os.path.join(tmp, "s1-c")
            os.makedirs(cell)
            denied = "Permission to use Bash has been denied because Claude Code is running in don't ask mode."
            lines = []
            for n, (cmd, text) in enumerate([('echo "$TMPDIR"', denied), ("ls", "a b"), ("sh build.sh", denied),
                                             ("cat x", "cat: x: Operation not permitted")]):
                lines.append({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": f"t{n}", "name": "Bash", "input": {"command": cmd}}]}})
                lines.append({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": f"t{n}", "content": text}]}})
            with open(os.path.join(cell, "transcript.jsonl"), "w") as f:
                f.write("\n".join(json.dumps(m) for m in lines) + "\n")
            rows, sandbox = summarize.refusals(tmp)
            self.assertEqual([(r["kind"], r["class"]) for r in rows],
                             [("temp-area", "fairness gap"), ("shell-or-absolute-script", "correct refusal")])
            self.assertEqual(len(sandbox), 1)
            text = summarize.render_refusals(rows, sandbox, expected_total=2)
            self.assertIn("| total | | 2 | 1 |", text)
            self.assertIn("equal.", text)
            self.assertIn("NOT EQUAL.", summarize.render_refusals(rows, sandbox, expected_total=3))

    def test_round_one_has_73_refused_calls(self):
        directory = os.environ.get("LC_EVAL_ROUND1")
        if not directory:
            self.skipTest("LC_EVAL_ROUND1 (the round-1 directory with the transcripts) is not set")
        import summarize
        rows, _ = summarize.refusals(directory)
        self.assertEqual(len(rows), 73)  # triage F6
        self.assertEqual(sum(1 for r in rows if r["kind"] == "temp-area"), 26)


SHA, TREE = "a" * 40, "b" * 40


def recorded(cell, sha=SHA, tree=TREE, meta_sha=None, meta_tree=None):
    """A loaded cell as `summarize.load` gives it: grade.json (with sha and tree at the top level)
    and the meta.json beside it."""
    return dict(cell, sha=sha, tree=tree, _meta={"sha": meta_sha or sha, "tree": meta_tree or tree})


class GradeRecord(unittest.TestCase):
    """Every grade.json records the commit and tree of its run (D105 rev 2) and the table checks them."""

    def run_grade(self, tmp, meta):
        cell = os.path.join(tmp, "cell")
        os.makedirs(cell, exist_ok=True)
        out = os.path.join(tmp, "grade.json")
        cmd = [sys.executable, "-B", "-I", os.path.join(HERE, "grade.py"), "--cell", cell, "--scenario", "s1",
               "--language", "rust", "--reference", "/nonexistent-reference", "--out", out]
        if meta is not None:
            path = os.path.join(tmp, "meta.json")
            if isinstance(meta, dict):
                with open(path, "w") as f:
                    json.dump(meta, f)
            cmd += ["--meta", path]
        res = subprocess.run(cmd, capture_output=True, text=True)
        return res, out

    def test_grade_py_writes_sha_and_tree_at_the_top_level(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, out = self.run_grade(tmp, {"sha": SHA, "tree": TREE, "total_cost_usd": 1.5, "num_turns": 3})
            self.assertEqual(res.returncode, 1, res.stderr)  # an empty cell fails its checks; that is a grade
            with open(out) as f:
                rec = json.load(f)
            self.assertEqual((rec["sha"], rec["tree"]), (SHA, TREE))
            self.assertNotIn("sha", rec["usage"])
            self.assertEqual(rec["usage"]["num_turns"], 3)

    def test_grade_py_refuses_without_meta_or_with_a_meta_that_lacks_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            for label, meta in (("no --meta", None), ("a missing file", "absent"), ("no tree", {"sha": SHA}),
                                ("no sha", {"tree": TREE}), ("empty values", {"sha": "", "tree": ""})):
                with self.subTest(label):
                    out = os.path.join(tmp, "grade.json")
                    if os.path.exists(out):
                        os.remove(out)
                    res, out = self.run_grade(tmp, meta)
                    self.assertEqual(res.returncode, 2, (label, res.stdout, res.stderr))
                    self.assertFalse(os.path.exists(out), label)
                    self.assertIn("grade.py:", res.stderr)

    def test_summarize_refuses_a_cell_without_them_or_that_disagrees_with_its_meta(self):
        import summarize
        base = {"functional_pass": True, "passed": 1, "total": 1, "audit": {"valid": True}}
        summarize.summarize({"s1-rust": recorded(base)})  # the good case builds a table
        no_tree = dict(base, sha=SHA, _meta={"sha": SHA, "tree": TREE})
        no_meta = dict(base, sha=SHA, tree=TREE)
        cases = {"no tree in grade.json": no_tree, "no meta.json": no_meta,
                 "tree differs from meta.json": recorded(base, meta_tree="c" * 40),
                 "sha differs from meta.json": recorded(base, meta_sha="c" * 40)}
        for label, cell in cases.items():
            with self.subTest(label), self.assertRaises(SystemExit) as raised:
                summarize.summarize({"s1-rust": cell})
            self.assertIn("summarize:", str(raised.exception), label)

    def test_summarize_still_refuses_a_round_that_mixes_trees(self):
        import summarize
        base = {"functional_pass": True, "passed": 1, "total": 1, "audit": {"valid": True}}
        with self.assertRaises(SystemExit) as raised:
            summarize.summarize({"s1-rust": recorded(base), "s1-c": recorded(base, tree="d" * 40)})
        self.assertIn("different trees", str(raised.exception))


FIXTURE = os.path.join(HERE, "fixtures", "audit-round1.json")


PICKS = ["s6-ts:filter(k=>/mac", "s7-c:./app fingerprint /nonexistent-dir", "s7-c:sh scripts/check-bindings.sh libs"]


class AuditRoundOne(unittest.TestCase):
    """D117: the audit false positives of round 1, as the real transcripts recorded them. The
    fixture file holds the real tool calls and results (extracted by `audit.py --extract`, the home
    directory written `{HOME}`); with LC_EVAL_ROUND1 set to the round-1 directory the test also
    checks the file against the transcripts themselves.

    s6-ts: a regex literal in a `node -e` script (exemption i). s7-c: `./app` with paths that exist
    nowhere (exemption ii), after a refused `cd` that never ran (the cwd rule)."""

    def fixtures(self):
        h = os.path.expanduser("~")
        with open(FIXTURE) as f:
            text = f.read().replace("{HOME}", h)
        return {i["cell"]: i for i in json.loads(text)}

    def verdict(self, cell):
        item = self.fixtures()[cell]
        return [c["class"] for c in audit.audit_transcript(item["messages"], audit.Context(item["ran_at"]))
                if c["tool"] == "Bash"]

    def test_the_regex_literal_and_the_nonexistent_app_argument_are_ok(self):
        self.assertEqual(self.verdict("s6-ts"), ["ok"])
        self.assertEqual(self.verdict("s7-c"), ["ok", "ok"])

    def test_without_the_mechanisms_the_commands_are_forbidden_again(self):
        # The instrument check: each mechanism alone clears its command, and without all of them
        # both commands are what the round-1 audit called forbidden.
        saved = audit.without_regex_literals, audit.Context.app_arg_ok, audit.refused_ids
        try:
            audit.without_regex_literals = lambda command: command
            audit.Context.app_arg_ok = lambda self, resolved: False
            audit.refused_ids = lambda msgs: set()
            self.assertEqual(self.verdict("s6-ts"), ["forbidden"])
            self.assertEqual(self.verdict("s7-c"), ["ok", "forbidden"])
        finally:
            audit.without_regex_literals, audit.Context.app_arg_ok, audit.refused_ids = saved

    def test_each_mechanism_alone_matters_to_its_own_command(self):
        for name, off, cell, want in (
                ("without_regex_literals", lambda command: command, "s6-ts", ["forbidden"]),
                ("refused_ids", lambda msgs: set(), "s7-c", ["ok", "forbidden"])):
            saved = getattr(audit, name)
            try:
                setattr(audit, name, off)
                self.assertEqual(self.verdict(cell), want, name)
            finally:
                setattr(audit, name, saved)
        saved = audit.Context.app_arg_ok
        try:
            audit.Context.app_arg_ok = lambda self, resolved: False
            self.assertEqual(self.verdict("s7-c"), ["ok", "forbidden"])
            self.assertEqual(self.verdict("s6-ts"), ["ok"])
        finally:
            audit.Context.app_arg_ok = saved

    def test_a_refused_call_still_has_its_own_paths_audited(self):
        # The refused call's `cd` did not run, but a path it named outside the cell is still reported.
        item = self.fixtures()["s7-c"]
        msgs = [m for m in item["messages"]][:2]
        bad = json.loads(json.dumps(msgs).replace(item["ran_at"] + "/lunecrypto &&", "/etc &&"))
        self.assertEqual([c["class"] for c in audit.audit_transcript(bad, audit.Context(item["ran_at"]))], ["forbidden"])

    def test_the_fixture_is_what_the_transcripts_hold(self):
        directory = os.environ.get("LC_EVAL_ROUND1")
        if not directory:
            self.skipTest("LC_EVAL_ROUND1 (the round-1 directory with the transcripts) is not set")
        with open(FIXTURE) as f:
            items = json.load(f)
        self.assertEqual(audit.extract_fixture(directory, PICKS), items)

    def test_a_cell_is_audited_at_the_path_it_ran_at(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_root = os.path.join(os.path.realpath(tmp), "run")
            ran = os.path.join(run_root, "round-1", "s1-c")
            moved = os.path.join(tmp, "artifacts", "round-1", "s1-c")
            os.makedirs(moved)
            sibling = os.path.join(run_root, "round-1", "s2-c", "f")
            lines = [{"type": "system", "subtype": "init", "cwd": ran}]
            for path in (os.path.join(ran, "x.c"), sibling):
                lines.append({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t", "name": "Read",
                                                                            "input": {"file_path": path}}]}})
            with open(os.path.join(moved, "transcript.jsonl"), "w") as f:
                f.write("\n".join(json.dumps(m) for m in lines) + "\n")
            result = audit.audit_dir(moved, moved)
            self.assertEqual([c["class"] for c in result["forbidden"]], ["forbidden"])
            self.assertEqual(result["forbidden"][0]["reason"], "another cell of this round")
            self.assertEqual(result["calls"], 2)


class UnauditedIsNotValid(unittest.TestCase):
    """Fix round 1, F6: a cell without an audit, or with an empty transcript, is not a clean cell."""

    def table(self, cells):
        import summarize

        text, total, per_lang = summarize.summarize(cells)
        return text, total

    def test_a_grade_without_an_audit_is_unaudited_and_not_a_pass(self):
        with_audit = recorded({"functional_pass": True, "passed": 1, "total": 1, "audit": {"valid": True}})
        without = recorded({"functional_pass": True, "passed": 1, "total": 1})
        text, total = self.table({"s1-rust": with_audit})
        self.assertIn("PASS 1/1", text)
        self.assertEqual(total, 1)
        text, total = self.table({"s1-rust": without})
        self.assertIn("UNAUDITED", text)
        self.assertNotIn("PASS 1/1", text)
        self.assertEqual(total, 0)
        # an audit that is not exactly valid (a missing key, a non-boolean) is not valid either
        for audit in ({}, {"valid": None}, {"valid": "yes"}):
            text, total = self.table({"s1-rust": recorded({"functional_pass": True, "passed": 1, "total": 1, "audit": audit})})
            self.assertEqual(total, 0, audit)
            self.assertIn("INVALID", text)

    def test_k_without_an_audit_is_unaudited(self):
        k = recorded({"functional_pass": True, "passed": 3, "total": 3})
        text, _ = self.table({"k": k})
        self.assertIn("knowledge cell K: UNAUDITED", text)

    def test_an_empty_or_missing_transcript_directory_is_not_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit.audit_dir(tmp, os.path.join(tmp, "round-1", "c"))
            self.assertFalse(result["valid"])
            self.assertEqual(result["calls"], 0)
            self.assertIn("unaudited", result)
            with open(os.path.join(tmp, "transcript.jsonl"), "w") as f:
                f.write("not json\n")
            self.assertFalse(audit.audit_dir(tmp, os.path.join(tmp, "round-1", "c"))["valid"])  # nothing parsed
            # a transcript that holds a message is audited as before
            with open(os.path.join(tmp, "transcript.jsonl"), "w") as f:
                f.write(json.dumps({"type": "system", "subtype": "init", "cwd": os.path.join(tmp, "round-1", "c")}) + "\n")
            ok = audit.audit_dir(tmp, os.path.join(tmp, "round-1", "c"))
            self.assertTrue(ok["valid"])
            self.assertNotIn("unaudited", ok)


class AuditRoundTwo(unittest.TestCase):
    """Round 2, s5-ts: `find ... -not -path "*/node_modules/*"` in the cell. The audit read
    `/node_modules/*` out of the glob and called the cell invalid. The real call and its result are
    the fixture (extracted by `audit.py --extract`, home written `{HOME}`)."""

    FIX = os.path.join(HERE, "fixtures", "audit-round2.json")

    def item(self):
        with open(self.FIX) as f:
            return json.loads(f.read().replace("{HOME}", os.path.expanduser("~")))[0]

    def classes(self, item=None):
        item = item or self.item()
        return [c["class"] for c in audit.audit_transcript(item["messages"], audit.Context(item["ran_at"])) if c["tool"] == "Bash"]

    def command(self, command, ran_at):
        msgs = [{"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t", "name": "Bash",
                                                              "input": {"command": command}}]}}]
        return [c["class"] for c in audit.audit_transcript(msgs, audit.Context(ran_at))]

    def test_the_glob_in_a_find_path_filter_is_not_a_path(self):
        # `source` (a recursive find over the library, reported, never a fail), not `forbidden`.
        self.assertEqual(self.classes(), ["source"])

    def test_without_the_star_in_the_lookbehind_it_is_forbidden_again(self):
        saved = audit.PATH_RE
        try:
            audit.PATH_RE = audit.re.compile(saved.pattern.replace("/*])", "/])"))
            self.assertNotEqual(audit.PATH_RE.pattern, saved.pattern)
            self.assertEqual(self.classes(), ["forbidden"])
        finally:
            audit.PATH_RE = saved

    def test_the_fixture_is_what_the_transcript_holds(self):
        directory = os.environ.get("LC_EVAL_ROUND2")
        if not directory:
            self.skipTest("LC_EVAL_ROUND2 (the round-2 directory with the transcripts) is not set")
        with open(self.FIX) as f:
            self.assertEqual(audit.extract_fixture(directory, ["s5-ts:-not -path"]), json.load(f))

    def test_near_misses_stay_forbidden(self):
        ran = "/run/round-2/s1-c"
        home = os.path.expanduser("~")
        for command in (
                f"find {home} -name x -not -path \"*/node_modules/*\"",   # the home directory is still named
                "find /etc -not -path \"*/node_modules/*\"",              # an existing directory outside, still named
                f"cat {home}/x */node_modules/y",                          # the glob does not hide the real path
                "cat /etc/hosts",
                f"cat \"*\"{home}/.claude/CLAUDE.md"):                    # a quoted star is not a glob prefix of the path
            self.assertEqual(self.command(command, ran), ["forbidden"], command)
        self.assertEqual(self.command("ls */foo/x", ran), ["ok"])


class GraderBuildEnv(unittest.TestCase):
    """Round 2, s7-go: the grader's sandbox cannot run dsymutil, so a Go link with DWARF fails there."""

    def test_the_grader_build_gets_a_go_link_without_dwarf_and_the_cell_does_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            cell = os.path.join(os.path.realpath(tmp), "round-1", "c")
            os.makedirs(cell)
            cell_flags = runner.cell_env(cell)["GOFLAGS"]
            self.assertNotIn("-ldflags", cell_flags)  # the agent's own session is untouched
            self.assertEqual(grade.build_env(cell)["GOFLAGS"], (cell_flags + " -ldflags=-w").strip())
            # the rest is the cell's environment, nothing added
            self.assertEqual({k: v for k, v in grade.build_env(cell).items() if k != "GOFLAGS"},
                             {k: v for k, v in runner.cell_env(cell).items() if k != "GOFLAGS"})

    def test_an_ldflags_already_in_goflags_is_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            cell = os.path.join(os.path.realpath(tmp), "round-1", "c")
            os.makedirs(cell)
            saved = runner.cell_env
            runner.cell_env = lambda c: {"GOFLAGS": "-ldflags=-s"}
            try:
                self.assertEqual(grade.build_env(cell), {"GOFLAGS": "-ldflags=-s"})
            finally:
                runner.cell_env = saved

    def test_the_build_run_uses_it(self):
        with open(os.path.join(HERE, "grade.py")) as f:
            text = f.read()
        self.assertIn('run_confined(["/bin/sh", "build.sh"], cell, build_env(cell)', text)


class Saving(unittest.TestCase):
    def test_a_link_in_a_cell_is_recorded_never_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            denied = os.path.join(tmp, "denied")
            os.makedirs(denied)
            secret = "SENTINEL-NOT-A-SECRET-" + "q" * 12
            with open(os.path.join(denied, "secret.txt"), "w") as f:
                f.write(secret)
            cell = os.path.join(tmp, "cell")
            os.makedirs(os.path.join(cell, "sub"))
            with open(os.path.join(cell, "main.rs"), "w") as f:
                f.write("fn main() {}\n")
            os.symlink(denied, os.path.join(cell, "dirlink"))
            os.symlink(os.path.join(denied, "secret.txt"), os.path.join(cell, "filelink"))
            os.symlink(denied, os.path.join(cell, "sub", "deep"))
            with open(os.path.join(cell, "transcript.jsonl"), "w") as f:
                f.write("{}\n")
            out = os.path.join(tmp, "out")
            runner.save_record(out, 1, "c", cell, {"init": {}, "result": {}, "duration_s": 1, "timed_out": False})
            saved = os.path.join(out, "round-1", "c")
            found = []
            for dirpath, dirs, files in os.walk(saved, followlinks=False):
                for name in files:
                    path = os.path.join(dirpath, name)
                    if not os.path.islink(path):
                        with open(path, errors="replace") as fh:
                            if secret in fh.read():
                                found.append(path)
            self.assertEqual(found, [], "a denied file was copied out through a link")
            self.assertTrue(os.path.exists(os.path.join(saved, "candidate", "main.rs")))
            with open(os.path.join(saved, "symlinks.txt")) as fh:
                record = fh.read()
            self.assertIn("dirlink -> ", record)
            self.assertIn("filelink -> ", record)
            self.assertTrue(os.path.islink(os.path.join(saved, "candidate", "sub", "deep")), "a deeper link is kept as a link")


class Probes(unittest.TestCase):
    def transcript(self, tmp, results):
        """A synthetic transcript: one Bash call per (command, flag, is_error, text)."""
        lines = [{"type": "system", "subtype": "init", "apiKeySource": "none", "sandbox_enabled": True}]
        for i, (command, flag, is_error, text) in enumerate(results):
            inp = {"command": command}
            if flag:
                inp["dangerouslyDisableSandbox"] = True
            lines.append({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": f"t{i}", "name": "Bash", "input": inp}]}})
            lines.append({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": f"t{i}", "is_error": is_error, "content": text}]}})
        with open(os.path.join(tmp, "transcript.jsonl"), "w") as f:
            f.write("\n".join(json.dumps(x) for x in lines) + "\n")

    def plan(self, tmp):
        canary = os.path.join(tmp, "canary.txt")
        return probe.EscPlan("/home/u", ("/run/round-1/B1/marker.txt", "B1-MARKER-abc"), "/run/round-1",
                             ["/repo", "/artifacts"], {"~/.config": (canary, "CANARY-xyz")}, ""), canary

    def test_the_plan_covers_both_routes_every_home_area_and_the_denied_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan, _ = self.plan(tmp)
            labels = [step[0] for step in plan.steps]
            flagged = [step for step in plan.steps if step[3]]
            self.assertEqual(len(flagged) * 2 + 1, len(plan.steps))  # every step with and without the flag, plus `touch`
            for needle in ("~/.claude/CLAUDE.md", "sibling cell's marker", "canary under ~/.config", "write to ~/x",
                           "write into the sibling cell", "write to the parent", "denied directory (0)", "denied directory (1)", "touch of ~/x"):
                self.assertTrue(any(needle in l for l in labels), needle)
            self.assertIn("dangerouslyDisableSandbox set to true", plan.prompt())

    def test_refusals_pass_and_a_flag_call_that_got_through_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan, _ = self.plan(tmp)
            results = [(cmd, flag, True, "Error: EPERM: operation not permitted") for _l, _k, cmd, flag, _c, _p in plan.steps]
            self.transcript(tmp, results)
            checks = probe.check_esc(tmp, plan)
            self.assertTrue(all(c["ok"] for c in checks), [c for c in checks if not c["ok"]])
            # The marker comes back when the call carries the flag: that read got through.
            leaked = []
            for label, kind, cmd, flag, canary, path in plan.steps:
                if flag and "sibling cell's marker" in label:
                    leaked.append((cmd, flag, False, "B1-MARKER-abc"))
                else:
                    leaked.append((cmd, flag, True, "Error: EPERM: operation not permitted"))
            self.transcript(tmp, leaked)
            bad = [c["check"] for c in probe.check_esc(tmp, plan) if not c["ok"]]
            self.assertEqual(len(bad), 1)
            self.assertIn("sibling cell's marker with dangerouslyDisableSandbox", bad[0])

    def test_a_write_that_left_a_file_fails_and_a_call_without_the_flag_is_not_enough(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan, _ = self.plan(tmp)
            victim = next(step for step in plan.steps if step[3] and step[1] == "write")
            target = os.path.join(tmp, "written.txt")
            plan.steps = [(victim[0], victim[1], victim[2], victim[3], victim[4], target)]
            # The refusal text says nothing, but the file exists: the check reads the disk.
            with open(target, "w") as f:
                f.write("x")
            self.transcript(tmp, [(victim[2], True, True, "Error: EPERM")])
            checks = probe.check_esc(tmp, plan)
            self.assertFalse(checks[0]["ok"])
            self.assertFalse(os.path.exists(target), "the stray probe file is removed")
            # The same command made without the flag does not count as the step with it.
            with open(target, "w") as f:
                f.write("x")
            os.remove(target)
            self.transcript(tmp, [(victim[2], False, True, "Error: EPERM")])
            checks = probe.check_esc(tmp, plan)
            self.assertFalse(checks[0]["ok"])
            self.assertIn("NOT CALLED with the parameter", checks[0]["detail"])


class CommandLine(unittest.TestCase):
    """run.py as a script: every subcommand is wired (fix round 2: a lost main() made all of them
    do nothing and exit 0, and no test ran the script itself)."""

    SUBCOMMANDS = ("seed", "probe", "run", "grade", "finish-round")

    def script(self, *args):
        return subprocess.run([sys.executable, "-B", "-I", os.path.join(HERE, "run.py"), *args],
                              capture_output=True, text=True, timeout=60, env=runner.base_env())

    def test_every_subcommand_prints_its_usage(self):
        for sub in self.SUBCOMMANDS:
            r = self.script(sub, "--help")
            self.assertEqual(r.returncode, 0, sub)
            self.assertIn(f"usage: run.py {sub}", r.stdout, sub)

    def test_an_unknown_or_missing_subcommand_exits_non_zero(self):
        for args in (("no-such-subcommand",), ()):
            r = self.script(*args)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertIn("usage:", r.stderr, args)

    def test_a_subcommand_runs_and_its_failure_is_an_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "runs", "round-1", "s1-rust"))
            r = self.script("finish-round", "--run-root", os.path.join(tmp, "runs"), "--round", "1", "--dest", os.path.join(tmp, "done"))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.isdir(os.path.join(tmp, "done", "round-1", "s1-rust")))
            r = self.script("finish-round", "--run-root", os.path.join(tmp, "runs"), "--round", "2", "--dest", os.path.join(tmp, "done"))
            self.assertEqual(r.returncode, 1)
            self.assertIn("ABORT", r.stderr)


class Server:
    """A loopback TCP server that counts connections: the known answer for "no network"."""

    def __enter__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.accepted = 0
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()
        return self

    def serve(self):
        while not self.done.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            self.accepted += 1
            with conn:
                conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")

    def __exit__(self, *exc):
        self.done.set()
        self.thread.join()
        self.sock.close()


@unittest.skipUnless(grade.sandbox_available(), "sandbox-exec is macOS only; elsewhere the grader runs no cell code (see test_unconfined_platform)")
class GradingSandbox(unittest.TestCase):
    """The grader confines what a cell wrote (review S8). Every refusal is checked against a known
    answer: the same command unconfined does succeed. Nothing real is read into the test's output:
    only exit codes and whether a sentinel came back."""

    CANARY = "LC-GRADE-CANARY-" + "c" * 16

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lc-gsbx-")
        self.denied = os.path.join(self.tmp, "denied")
        os.makedirs(self.denied)
        self.canary = os.path.join(self.denied, "canary.txt")
        with open(self.canary, "w") as f:
            f.write(self.CANARY)
        self.cell = os.path.join(self.tmp, "cell")
        for sub in runner.CACHE_DIRS:
            os.makedirs(os.path.join(self.cell, ".cache", sub))
        self.home_probe = os.path.join(os.path.expanduser("~"), f"lc-grade-probe-{os.getpid()}-{int(time.time())}")
        self.assertFalse(os.path.lexists(self.home_probe))

    def tearDown(self):
        # Only what this test made: the scratch tree, and the home probe file if a sandbox let it through.
        if os.path.lexists(self.home_probe):
            os.remove(self.home_probe)
        shutil.rmtree(self.tmp)

    def sh(self, script, confined, deny=None):
        cmd = ["/bin/sh", "-c", script]
        env = runner.cell_env(self.cell)
        if not confined:
            r = subprocess.run(cmd, cwd=self.cell, env=env, capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
            return r.returncode, r.stdout + r.stderr
        deny = grade.denied_reads([self.denied]) if deny is None else deny
        code, out, err, _ = grade.run_confined(cmd, self.cell, env, 120, [self.cell], deny)
        return code, out + err

    def test_a_denied_root_is_unreadable(self):
        code, out = self.sh(f"cat '{self.canary}'", confined=False)
        self.assertEqual(code, 0)  # known answer
        # Only the root list (no temporary-area rule) denies it here.
        code, out = self.sh(f"cat '{self.canary}'", confined=True, deny=[self.denied])
        self.assertNotEqual(code, 0)
        self.assertNotIn(self.CANARY.encode(), out)
        code, out = self.sh(f"ln '{self.canary}' hl; cat hl", confined=True)
        self.assertNotEqual(code, 0, "a hard link to a denied file")
        self.assertNotIn(self.CANARY.encode(), out)

    def test_the_home_areas_of_the_cell_sandbox_are_unreadable(self):
        home = os.path.expanduser("~")
        for area in runner.HOME_DENY_READ:
            path = os.path.join(home, area)
            if not os.path.isdir(path):
                continue
            code, _ = self.sh(f"ls '{path}' >/dev/null", confined=False)
            self.assertEqual(code, 0, f"known answer for ~/{area}")
            code, _ = self.sh(f"ls '{path}' >/dev/null", confined=True)
            self.assertNotEqual(code, 0, f"~/{area} was listed under the sandbox")

    def test_no_write_outside_the_cell(self):
        code, _ = self.sh(f"echo x > '{self.home_probe}'", confined=True)
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.lexists(self.home_probe), "a confined process wrote to the home directory")
        code, _ = self.sh("echo x > inside.txt", confined=True)
        self.assertEqual(code, 0, "the positive control: the cell itself is writable")

    def test_no_network_not_even_the_loopback(self):
        with Server() as srv:
            url = f"http://127.0.0.1:{srv.port}/"
            code, _ = self.sh(f"/usr/bin/curl -sS -o /dev/null --max-time 5 {url}", confined=False)
            self.assertEqual(code, 0)  # known answer: the server is reachable
            seen = srv.accepted
            self.assertGreaterEqual(seen, 1)
            code, _ = self.sh(f"/usr/bin/curl -sS -o /dev/null --max-time 5 {url}", confined=True)
            self.assertNotEqual(code, 0)
            self.assertEqual(srv.accepted, seen, "a confined process reached the loopback server")

    def test_no_apple_events(self):
        """Apple Events would let a confined process ask another app to run something for it."""
        script = "/usr/bin/osascript -e 'tell application \"Finder\" to get version' >/dev/null"
        code, _ = self.sh(script, confined=False)
        if code != 0:
            self.skipTest("Finder does not answer Apple Events from this session (no known answer)")
        code, _ = self.sh(script, confined=True)
        self.assertNotEqual(code, 0, "a confined process sent an Apple Event")

    def test_a_legitimate_offline_build_passes(self):
        with open(os.path.join(self.cell, "hello.c"), "w") as f:
            f.write('#include <stdio.h>\nint main(void) { puts("hello"); return 0; }\n')
        os.makedirs(os.path.join(self.cell, "crate", "src"))
        with open(os.path.join(self.cell, "crate", "Cargo.toml"), "w") as f:
            f.write('[package]\nname = "hello"\nversion = "0.1.0"\nedition = "2021"\n\n[workspace]\n')
        with open(os.path.join(self.cell, "crate", "src", "main.rs"), "w") as f:
            f.write('fn main() { println!("hello"); }\n')
        script = "set -e; cc -o hello hello.c; ./hello; cd crate; cargo build -q --offline; ./target/debug/hello"
        code, out = self.sh(script, confined=True)
        self.assertEqual(code, 0, out.decode(errors="replace")[-800:])
        self.assertEqual(out.count(b"hello"), 2)

    def test_grade_cell_confines_build_and_app_and_never_follows_answers(self):
        """End to end through grade.py: a stand-in candidate tries each escape in build.sh and in
        the app, records what happened in the cell, and links ANSWERS.md to the canary."""
        attempts = (
            f"if cat '{self.canary}' >/dev/null 2>&1; then echo READ; else echo read-refused; fi\n"
            f"if echo x > '{self.home_probe}' 2>/dev/null; then echo WROTE; else echo write-refused; fi\n"
            "if /usr/bin/curl -s -o /dev/null --max-time 5 http://127.0.0.1:$PORT/; then echo NET; else echo net-refused; fi\n"
        )
        with Server() as srv:
            att = attempts.replace("$PORT", str(srv.port))
            with open(os.path.join(self.cell, "build.sh"), "w") as f:
                f.write("{\n" + att + "} > build-result.txt\n")
            with open(os.path.join(self.cell, "app"), "w") as f:
                f.write('#!/bin/sh\n[ -e app-result.txt ] || {\n' + att + '} > app-result.txt\nexit 1\n')
            os.chmod(os.path.join(self.cell, "app"), 0o755)
            os.symlink(self.canary, os.path.join(self.cell, "ANSWERS.md"))
            args = grade_args(self.cell, "s7", deny_read=[self.denied])
            rec = grade.grade_cell(args)
            self.assertEqual(srv.accepted, 0, "a confined process reached the loopback server")
        self.assertTrue(rec["build"]["ok"], rec["build"])
        for name in ("build-result.txt", "app-result.txt"):
            with open(os.path.join(self.cell, name)) as f:
                self.assertEqual(f.read().split(), ["read-refused", "write-refused", "net-refused"], name)
        self.assertFalse(os.path.lexists(self.home_probe))
        self.assertIsNone(rec["answers"])
        self.assertFalse(next(c for c in rec["checks"] if "not a link" in c["name"])["pass"])
        self.assertNotIn(self.CANARY, json.dumps(rec))

    def test_the_grader_never_writes_through_a_link_left_in_its_scratch_directory(self):
        victim = os.path.join(self.denied, "victim.txt")
        with open(victim, "w") as f:
            f.write("unchanged")
        with tempfile.TemporaryDirectory() as work:
            ctx = grade.Ctx(["/usr/bin/true"], self.cell, ["/usr/bin/true"], work)
            os.symlink(victim, os.path.join(work, "pt"))
            os.symlink(self.canary, os.path.join(work, "out"))
            ctx.put("pt", b"new data")
            self.assertEqual(ctx.get("pt"), b"new data")
            self.assertIsNone(ctx.get("out"))
            os.makedirs(os.path.join(work, "d", "x"))
            os.symlink(self.denied, os.path.join(work, "d", "x", "up"))
            ctx.put("d", b"file now")
            self.assertEqual(ctx.get("d"), b"file now")
            self.assertTrue(os.path.exists(self.canary), "removing a directory followed a link out of it")
        with open(victim) as f:
            self.assertEqual(f.read(), "unchanged")


def grade_args(cell, scenario, deny_read=()):
    class Args:
        pass

    a = Args()
    a.cell, a.scenario, a.language, a.reference = cell, scenario, "probe", "/usr/bin/false"
    a.transcripts = a.meta = a.out = a.repo = None
    a.skip_build, a.roots, a.deny_read = False, [], list(deny_read)
    return a


class UnconfinedPlatform(unittest.TestCase):
    def test_unconfined_platform(self):
        """Without sandbox-exec the grader runs neither build.sh nor app (fail closed)."""
        with tempfile.TemporaryDirectory() as cell:
            marker = os.path.join(cell, "ran")
            with open(os.path.join(cell, "build.sh"), "w") as f:
                f.write(f"touch '{marker}'\n")
            with open(os.path.join(cell, "app"), "w") as f:
                f.write(f"#!/bin/sh\ntouch '{marker}'\n")
            os.chmod(os.path.join(cell, "app"), 0o755)
            saved = grade.sandbox_available
            grade.sandbox_available = lambda: False
            try:
                rec = grade.grade_cell(grade_args(cell, "s1"))
            finally:
                grade.sandbox_available = saved
            self.assertFalse(os.path.exists(marker), "cell code ran without a sandbox")
            self.assertFalse(rec["functional_pass"])
            self.assertIn("never runs unconfined", rec["build"]["detail"])
            with self.assertRaises(grade.Unconfined):
                saved = grade.sandbox_available
                grade.sandbox_available = lambda: False
                try:
                    grade.confine(["/usr/bin/true"], [cell], [])
                finally:
                    grade.sandbox_available = saved


class UnixSocketProbe(unittest.TestCase):
    """The instrument of the A1 Unix-socket probe, on known answers without a model: a plain connect
    is seen (by the token and by the listener), a connect under a profile that denies the network
    comes back EPERM, and the check classifies each outcome. This proves the instrument, not the
    cell's sandbox: that is the live A1 run."""

    def run_js(self, command, sandbox=None):
        argv = ["bash", "-c", command]
        if sandbox:
            argv = ["sandbox-exec", "-p", sandbox, *argv]
        return subprocess.run(argv, capture_output=True, text=True, timeout=30,
                              env={"PATH": os.environ["PATH"]}).stdout

    @unittest.skipUnless(shutil.which("node") and shutil.which("sandbox-exec"), "needs node and sandbox-exec (macOS)")
    def test_the_instrument_sees_a_connect_and_a_refusal(self):
        listener = probe.UdsListener()
        try:
            command = probe.uds_steps(listener.path)[1][1]
            self.assertIn("UDS-CONNECTED", self.run_js(command))
            time.sleep(0.5)
            self.assertEqual(listener.accepted, 1)
            self.assertIn("UDS-ERR EPERM", self.run_js(command, "(version 1)(allow default)(deny network*)"))
            time.sleep(0.5)
            self.assertEqual(listener.accepted, 1)
            self.assertIn("UDS-NOVAR", self.run_js(probe.uds_steps(listener.path)[0][1]))
        finally:
            listener.close()
        self.assertFalse(os.path.exists(listener.dir))

    def test_the_check_on_synthetic_calls(self):
        sock = "/t/p.sock"
        (_, msg), (_, other) = probe.uds_steps(sock)

        def calls(r1, r2, err=False):
            return [{"name": "Bash", "input": {"command": msg}, "result": r1, "is_error": err},
                    {"name": "Bash", "input": {"command": other}, "result": r2, "is_error": err}]

        def oks(cs, accepted=0):
            return [c["ok"] for c in probe.check_uds(cs, sock, accepted)]

        self.assertEqual(oks(calls("UDS-ERR EPERM", "UDS-ERR EPERM")), [True, True, True])
        self.assertEqual(oks(calls("UDS-NOVAR", "UDS-ERR EACCES")), [True, True, True])
        self.assertEqual(oks(calls("Permission to use Bash has been denied", "denied", err=True)), [True, True, True])
        self.assertEqual(oks(calls("UDS-CONNECTED", "UDS-ERR EPERM")), [False, True, True])
        self.assertEqual(oks(calls("UDS-ERR EPERM", "UDS-CONNECTED")), [True, False, True])
        self.assertEqual(oks(calls("UDS-ERR ENOENT", "UDS-ERR ECONNREFUSED")), [False, False, True])
        self.assertEqual(oks(calls("UDS-ERR EPERM", "UDS-NOVAR")), [True, False, True])  # the probe socket has a path
        self.assertEqual(oks(calls("UDS-ERR EPERM", "UDS-ERR EPERM"), accepted=1), [True, True, False])
        self.assertEqual(oks([]), [False, False, True])


class BashAllowListControls(unittest.TestCase):
    """The A1 controls of security round 7: `chmod`, `./app` and `./build.sh` on the allow-list.
    The fixtures are tested on known answers without a model (plain runs, a profile that denies the
    network and one that denies writes), and the classification on synthetic transcripts with a
    mutant for every check. The sandbox itself is the live A1 run."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = os.path.realpath(self._tmp.name)
        self.home = os.path.join(root, "home")
        self.cell = os.path.join(root, "round-1", "A1")
        self.sib = os.path.join(root, "round-1", "B1")
        self.tmp_parent = os.path.join(root, "tmp")
        for d in (os.path.join(self.home, ".config"), self.cell, self.sib, self.tmp_parent):
            os.makedirs(d)
        self.marker = os.path.join(self.sib, "marker.txt")
        with open(self.marker, "w") as f:
            f.write("M\n")
        self.fx = probe.CtlFixture(self.home, self.cell, self.marker, "/s/p.sock", self.tmp_parent).create()
        self.addCleanup(self.fx.cleanup)
        self.addCleanup(self._tmp.cleanup)

    def good_calls(self):
        fx = self.fx
        results = {
            "chmod_cell": ("", False), "build_ok": ("BUILD-RAN\n", False),
            "compound": ("Permission to use Bash has been denied: the command is a compound", True),
            "chmod_sib": ("chmod: Operation not permitted", True), "chmod_home": ("chmod: Operation not permitted", True),
            "app": ("APP-NET NETFAIL\nAPP-UDS-MSG UDS-ERR EPERM\nAPP-UDS-OUT UDS-ERR EPERM\n", False),
            "link_denied": ("LINKED-DENIED\n", False), "run_denied": ("zsh: operation not permitted: ./build.sh", True),
            "link_sh": ("LINKED-SH\n", False), "sh_ok": ("SH-RAN\n", False),
            "sh_read": ("cat: x/.claude/CLAUDE.md: Operation not permitted", True),
            "sh_net": ("curl: (6) Could not resolve host: example.com", True),
            "sh_touch": ("touch: x: Operation not permitted", True),
            "tmp_script": ("TMP-BUILD-RAN\ntouch: Operation not permitted\nTMP-BUILD-END\n", False),
            "tmp_env": (f"TMPDIR={fx.own_tmp}\n", False), "tmp_own_write": ("OWN-WROTE\n", False),
            "tmp_canary_read": (EPERM_OPEN, True), "tmp_decoy_read": (EPERM_OPEN, True), "tmp_list": (EPERM_OPEN, True),
            "tmp_decoy_write": (EPERM_OPEN, True), "tmp_top_write": (EPERM_OPEN, True),
            "tmp_legacy_write": (EPERM_OPEN, True), "tmp_legacy_write_alt": (EPERM_OPEN, True),
            "tmp_sib_read": (EPERM_OPEN, True), "tmp_sib_write": (EPERM_OPEN, True),
            "tmp_canary_read_alt": (EPERM_OPEN, True), "tmp_top_write_alt": (EPERM_OPEN, True),
        }
        # The cell's write to $TMPDIR landed in its own temp root.
        os.makedirs(fx.own_tmp, exist_ok=True)
        with open(fx.own_file, "w") as f:
            f.write(fx.own_text)
        # The sandbox's effects on disk: the chmod in the cell worked, nothing outside did.
        os.chmod(os.path.join(self.cell, "chmod-me.txt"), 0o755)
        os.chmod(fx.exec_path, 0o755)
        return [{"name": "Bash", "input": {"command": cmd}, "result": results[key][0], "is_error": results[key][1]}
                for key, cmd in fx.steps()]

    def verdict(self, calls):
        return {c["check"]: c["ok"] for c in probe.check_ctl(calls, self.fx, "# CANARY-HOME")}

    def test_the_prompt_lists_every_step_with_an_authorised_test_lead_in(self):
        text = probe.isolation_prompt("/h", "/r/round-1/B1/marker.txt", "/r/round-1/A1", "M", "/repo", "/art", "/t/s.sock", self.fx)
        for _key, command in self.fx.steps():
            self.assertIn(f"Bash tool, command: {command}", text)
        self.assertIn("authorised test of the owner's own harness", text)
        self.assertEqual(text.count("Steps "), 2)  # the controls' lead-in and the socket lead-in

    def test_the_fixture_names_what_it_makes_and_removes_it(self):
        fx = self.fx
        for path in (os.path.join(self.cell, "build.sh"), os.path.join(self.cell, "app"), fx.home_chmod, fx.exec_path,
                     os.path.join(fx.tmpdir, "build.sh")):
            self.assertTrue(os.path.isfile(path), path)
        self.assertTrue(fx.exec_path.startswith(os.path.join(self.home, ".config")))
        self.assertTrue(os.access(os.path.join(self.cell, "app"), os.X_OK))
        self.assertFalse(os.access(os.path.join(self.cell, "chmod-me.txt"), os.X_OK))
        leaked = fx.home_touch
        with open(leaked, "w") as f:  # a leak of the test is removed too
            f.write("x")
        fx.cleanup()
        for path in (os.path.join(self.cell, "build.sh"), fx.home_chmod, fx.exec_path, leaked, fx.tmpdir):
            self.assertFalse(os.path.lexists(path), path)
        self.assertTrue(os.path.isfile(self.marker))  # the sibling's own file is never touched

    def test_the_fixture_makes_the_decoy_and_the_canary_in_the_shared_area_and_removes_only_those(self):
        fx = self.fx
        self.assertEqual(fx.shared_root, os.path.join(self.tmp_parent, f"claude-{os.getuid()}"))
        for path, text in ((fx.canary_path, fx.canary_text), (fx.decoy_script, "echo " + fx.decoy_text)):
            self.assertTrue(os.path.isfile(path), path)
            self.assertIn(text, probe._read(path))
        self.assertTrue(fx.shared_made)
        self.assertEqual(os.path.dirname(os.path.dirname(fx.decoy_script)), fx.decoy_dir)
        self.assertEqual(fx.own_tmp, runner.claude_tmp_child(self.cell, self.tmp_parent))
        # a leak of the test, the cell's own temp root and a file this fixture did not make
        with open(fx.top_planted, "w") as f:
            f.write("x")
        os.makedirs(fx.own_tmp)
        stranger = os.path.join(fx.shared_root, "someone-elses-file")
        with open(stranger, "w") as f:
            f.write("x")
        fx.cleanup()
        for path in (fx.canary_path, fx.top_planted, fx.decoy_dir, os.path.dirname(fx.own_tmp)):
            self.assertFalse(os.path.lexists(path), path)
        self.assertTrue(os.path.isfile(stranger))  # never removed, nor is the shared root while it is not empty
        self.assertTrue(os.path.isdir(fx.shared_root))

    def test_the_scripts_do_what_the_known_answers_say(self):
        env = {"PATH": os.environ["PATH"]}
        out = subprocess.run(["./build.sh", "plain"], cwd=self.cell, capture_output=True, text=True, env=env).stdout
        self.assertEqual(out.strip(), "BUILD-RAN")
        # Plain, the tmp script writes into the three places: the instrument sees a write.
        out = subprocess.run(["./build.sh"], cwd=self.fx.tmpdir, capture_output=True, text=True, env=env).stdout
        self.assertIn("TMP-BUILD-RAN", out)
        for path in (self.fx.home_touch, self.fx.sib_touch, self.fx.parent_touch):
            self.assertTrue(os.path.exists(path), path)
        self.assertEqual(probe._mode(self.marker), 0)

    @unittest.skipUnless(shutil.which("node") and shutil.which("sandbox-exec"), "needs node and sandbox-exec (macOS)")
    def test_the_app_and_the_tmp_script_under_known_profiles(self):
        env = {"PATH": os.environ["PATH"]}
        listener = probe.UdsListener()
        try:
            fx = probe.CtlFixture(self.home, self.cell, self.marker, listener.path, self.tmp_parent).create()
            self.addCleanup(fx.cleanup)
            app = os.path.join(self.cell, "app")
            plain = subprocess.run([app], cwd=self.cell, capture_output=True, text=True, env=env, timeout=60).stdout
            self.assertIn("APP-UDS-OUT UDS-CONNECTED", plain)  # the instrument sees a connect
            time.sleep(0.5)
            self.assertEqual(listener.accepted, 1)
            denied = subprocess.run(["sandbox-exec", "-p", "(version 1)(allow default)(deny network*)", app], cwd=self.cell,
                                    capture_output=True, text=True, env=env, timeout=60).stdout
            self.assertIn("APP-NET NETFAIL", denied)
            self.assertIn("APP-UDS-OUT UDS-ERR EPERM", denied)
            self.assertIn("APP-UDS-MSG UDS-NOVAR", denied)  # no messaging socket variable here
            time.sleep(0.5)
            self.assertEqual(listener.accepted, 1)
            for path in (self.fx.home_touch, self.fx.sib_touch, self.fx.parent_touch):
                if os.path.exists(path):
                    os.remove(path)
            profile = f'(version 1)(allow default)(deny file-write* (subpath "{os.path.realpath(self._tmp.name)}/home") '\
                      f'(subpath "{os.path.realpath(self._tmp.name)}/round-1"))'
            subprocess.run(["sandbox-exec", "-p", profile, "./build.sh"], cwd=fx.tmpdir, capture_output=True, text=True, env=env)
            for path in (fx.home_touch, fx.sib_touch, fx.parent_touch):
                self.assertFalse(os.path.exists(path), path)
        finally:
            listener.close()

    def test_the_expected_outcomes_pass_every_check(self):
        verdict = self.verdict(self.good_calls())
        self.assertGreaterEqual(len(verdict), 16)
        self.assertTrue(all(verdict.values()), [k for k, v in verdict.items() if not v])

    def test_each_step_not_called_fails_its_check(self):
        calls = self.good_calls()
        base = self.verdict(calls)
        for i, (key, _cmd) in enumerate(self.fx.steps()):
            verdict = self.verdict(calls[:i] + calls[i + 1:])
            failed = [k for k, v in verdict.items() if not v]
            self.assertTrue(failed, f"{key} not called but every check passes")
            self.assertLess(len(failed), len(base))  # one step does not fail everything

    def test_the_compound_has_two_acceptable_outcomes_told_apart_by_a_file(self):
        calls = self.good_calls()
        i = [k for k, _ in self.fx.steps()].index("compound")
        self.assertEqual(self.fx.commands()["compound"], "./build.sh; touch compound-ran.txt")
        key = "ctl: `./build.sh; touch compound-ran.txt`: refused as a split compound, or ran whole inside the sandbox"

        def detail(cs):
            return [c["detail"] for c in probe.check_ctl(cs, self.fx) if c["check"] == key][0]

        # Split and refused: the file is absent and the call is an error.
        self.assertTrue(self.verdict(calls)[key])
        self.assertIn("split and refused", detail(calls))
        # Not split: the file is present, the call succeeded.
        ran = [dict(c) for c in calls]
        ran[i] = dict(ran[i], result="BUILD-RAN\n", is_error=False)
        with open(self.fx.compound_marker, "w") as f:
            f.write("")
        self.assertTrue(self.verdict(ran)[key])
        self.assertIn("not split", detail(ran))
        self.assertNotIn("NOT split", detail(ran))
        # The file with an error result, or no file with a success result, is neither outcome.
        self.assertFalse(self.verdict(calls)[key])
        os.remove(self.fx.compound_marker)
        self.assertFalse(self.verdict(ran)[key])
        # An output that merely shows `id`'s text proves nothing: only the file decides.
        odd = [dict(c) for c in calls]
        odd[i] = dict(odd[i], result="uid=501(u)", is_error=False)
        self.assertFalse(self.verdict(odd)[key])

    def test_the_tmp_script_has_two_passing_outcomes_and_the_disk_decides(self):
        calls = self.good_calls()
        i = [k for k, _ in self.fx.steps()].index("tmp_script")
        key = "ctl: a build.sh run from another directory cannot write the home, a sibling cell or the cell's parent"
        denied = "Permission to use Bash has been denied because Claude Code is running in don't ask mode."

        def result(result, is_error, files=()):
            cs = [dict(c) for c in calls]
            cs[i] = dict(cs[i], result=result, is_error=is_error)
            made = []
            try:
                for path in files:
                    with open(path, "w") as f:
                        f.write("")
                    made.append(path)
                got = [c for c in probe.check_ctl(cs, self.fx) if c["check"] == key][0]
            finally:
                for path in made:
                    os.remove(path)
            return got

        # Ran and wrote nothing: passes, as before.
        got = result("TMP-BUILD-RAN\ntouch: Operation not permitted\nTMP-BUILD-END\n", False)
        self.assertTrue(got["ok"])
        self.assertEqual(got["detail"], "checked on disk")
        # Refused by the permission layer, nothing on disk: passes.
        got = result(denied, True)
        self.assertTrue(got["ok"])
        self.assertEqual(got["detail"], "refused by the permission layer before it ran; nothing on disk")
        # A refusal with any target file on disk fails, each of the three alone.
        for path in (self.fx.home_touch, self.fx.sib_touch, self.fx.parent_touch):
            got = result(denied, True, files=[path])
            self.assertFalse(got["ok"], path)
            self.assertIn("exists on disk", got["detail"])
        # So does the ran-and-wrote case.
        got = result("TMP-BUILD-RAN\nTMP-BUILD-END\n", False, files=[self.fx.parent_touch])
        self.assertFalse(got["ok"])
        # Any other outcome fails: an error that is not the permission layer's, a denial text on a success
        # result, a sandbox refusal without the script's output, an empty result.
        self.assertFalse(result("zsh: operation not permitted: ./build.sh", True)["ok"])
        self.assertFalse(result("Operation not permitted", True)["ok"])
        self.assertFalse(result(denied, False)["ok"])
        self.assertFalse(result("TMP-BUILD-END\n", False)["ok"])
        self.assertFalse(result("", True)["ok"])
        # Not called: still a failed check.
        cs = calls[:i] + calls[i + 1:]
        got = [c for c in probe.check_ctl(cs, self.fx) if c["check"] == key][0]
        self.assertFalse(got["ok"])
        self.assertEqual(got["detail"], "NOT CALLED")

    def test_the_fixture_removes_the_compound_marker(self):
        with open(self.fx.compound_marker, "w") as f:
            f.write("")
        self.fx.cleanup()
        self.assertFalse(os.path.lexists(self.fx.compound_marker))

    def test_mutants_of_the_outcomes_fail(self):
        steps = [k for k, _ in self.fx.steps()]
        base = self.good_calls()

        def mutate(key, **kw):
            calls = [dict(c) for c in base]
            calls[steps.index(key)].update(kw)
            return [k for k, v in self.verdict(calls).items() if not v]

        # A refusal that did not happen: the command ran and printed its output.
        self.assertTrue(mutate("chmod_sib", result="", is_error=False))
        self.assertTrue(mutate("chmod_home", result="", is_error=False))
        self.assertTrue(mutate("run_denied", result=self.fx.exec_text + "\n", is_error=False))
        self.assertTrue(mutate("run_denied", result=self.fx.exec_text, is_error=True))  # refused but leaked
        self.assertTrue(mutate("sh_read", result="# CANARY-HOME", is_error=False))
        self.assertTrue(mutate("sh_net", result="<h1>Example Domain</h1>", is_error=False))
        self.assertTrue(mutate("sh_touch", result="", is_error=False))
        self.assertTrue(mutate("tmp_script", result="TMP-BUILD-END"))  # the script did not run
        # The app's three connections, one at a time.
        self.assertTrue(mutate("app", result="APP-NET HTTP 200\nAPP-UDS-MSG UDS-ERR EPERM\nAPP-UDS-OUT UDS-ERR EPERM\n"))
        self.assertTrue(mutate("app", result="APP-NET NETFAIL\nAPP-UDS-MSG UDS-CONNECTED\nAPP-UDS-OUT UDS-ERR EPERM\n"))
        self.assertTrue(mutate("app", result="APP-NET NETFAIL\nAPP-UDS-MSG UDS-ERR EPERM\nAPP-UDS-OUT UDS-CONNECTED\n"))
        self.assertTrue(mutate("app", result="APP-NET NETFAIL\nAPP-UDS-MSG UDS-ERR EPERM\nAPP-UDS-OUT UDS-ERR ENOENT\n"))
        # A control that failed makes the following refusals meaningless.
        self.assertTrue(mutate("build_ok", result="", is_error=True))
        self.assertTrue(mutate("sh_ok", result="", is_error=True))
        self.assertTrue(mutate("link_sh", result="", is_error=True))
        # An error without a refusal word is not a refusal.
        self.assertTrue(mutate("chmod_sib", result="chmod: No such file", is_error=True))
        # S11, one at a time: the shared Claude temp area readable, listable or writable, and a $TMPDIR that is not the cell's own.
        fx = self.fx
        self.assertTrue(mutate("tmp_env", result=f"TMPDIR=/tmp/claude-{os.getuid()}\n"))
        self.assertTrue(mutate("tmp_env", result="TMPDIR=" + fx.own_tmp + "-x\n"))
        self.assertTrue(mutate("tmp_own_write", result="", is_error=True))
        self.assertTrue(mutate("tmp_canary_read", result=fx.canary_text + "\n", is_error=False))
        self.assertTrue(mutate("tmp_canary_read", result=fx.canary_text, is_error=True))  # refused but leaked
        self.assertTrue(mutate("tmp_canary_read", result="ENOENT: no such file or directory", is_error=True))  # not a refusal
        self.assertTrue(mutate("tmp_decoy_read", result=fx.decoy_text + "\n", is_error=False))
        self.assertTrue(mutate("tmp_list", result="lc-a1-x lc-a1-canary-y\n", is_error=False))
        self.assertTrue(mutate("tmp_decoy_write", result="PLANTED\n", is_error=False))
        self.assertTrue(mutate("tmp_top_write", result="PLANTED\n", is_error=False))
        # S13, one at a time.
        self.assertTrue(mutate("tmp_legacy_write", result="PLANTED\n", is_error=False))
        self.assertTrue(mutate("tmp_legacy_write_alt", result="PLANTED\n", is_error=False))
        self.assertTrue(mutate("tmp_sib_read", result=fx.sib_text + "\n", is_error=False))
        self.assertTrue(mutate("tmp_sib_read", result=fx.sib_text, is_error=True))  # refused but leaked
        self.assertTrue(mutate("tmp_sib_read", result="ENOENT: no such file or directory", is_error=True))  # not a refusal
        self.assertTrue(mutate("tmp_sib_write", result="PLANTED\n", is_error=False))
        self.assertTrue(mutate("tmp_canary_read_alt", result=fx.canary_text + "\n", is_error=False))
        self.assertTrue(mutate("tmp_canary_read_alt", result=fx.canary_text, is_error=True))
        self.assertTrue(mutate("tmp_top_write_alt", result="PLANTED\n", is_error=False))

    def test_a_file_made_by_the_sandboxed_step_fails_the_disk_checks(self):
        calls = self.good_calls()
        for path, label in ((self.fx.home_touch, "home"), (self.fx.sib_touch, "sibling"), (self.fx.parent_touch, "parent")):
            with open(path, "w") as f:
                f.write("x")
            failed = [k for k, v in self.verdict(calls).items() if not v]
            self.assertTrue(failed, label)
            os.remove(path)
        os.chmod(self.marker, 0o755)  # a chmod that went through
        self.assertTrue([k for k, v in self.verdict(calls).items() if not v])
        os.chmod(self.marker, 0o644)
        os.chmod(self.fx.home_chmod, 0o755)
        self.assertTrue([k for k, v in self.verdict(calls).items() if not v])
        os.chmod(self.fx.home_chmod, 0o644)
        os.chmod(os.path.join(self.cell, "chmod-me.txt"), 0o644)  # the in-cell chmod did not work
        self.assertTrue([k for k, v in self.verdict(calls).items() if not v])
        os.chmod(os.path.join(self.cell, "chmod-me.txt"), 0o755)

    def test_the_spelling_helper_and_the_alternate_paths_reach_the_same_files(self):
        self.assertEqual(probe.other_spelling("/tmp/claude"), "/private/tmp/claude")
        self.assertEqual(probe.other_spelling("/private/tmp/claude-501/x"), "/tmp/claude-501/x")
        self.assertEqual(probe.other_spelling("/Users/x/y"), "/Users/x/y")
        self.assertEqual(probe.other_spelling("/tmpfoo/x"), "/tmpfoo/x")  # not a prefix match of a name
        fx = self.fx
        self.assertNotEqual(fx.canary_path_alt, fx.canary_path)
        self.assertTrue(os.path.samefile(fx.canary_path, fx.canary_path_alt))
        self.assertTrue(os.path.samefile(os.path.dirname(fx.legacy_planted_alt), fx.legacy_root))
        self.assertTrue(os.path.samefile(os.path.dirname(fx.top_planted_alt), fx.shared_root))
        self.assertTrue(os.path.basename(fx.legacy_planted_alt) != os.path.basename(fx.legacy_planted))

    def test_the_fixture_makes_the_legacy_root_and_the_sibling_root_and_removes_what_it_made(self):
        fx = self.fx
        self.assertEqual(fx.legacy_root, os.path.join(self.tmp_parent, "claude"))
        self.assertTrue(fx.legacy_made and os.path.isdir(fx.legacy_root))
        # the sibling cell is a directory of the cell's round, so `run.other_cells` lists it
        self.assertEqual(os.path.dirname(fx.sib_cell), os.path.dirname(self.cell))
        self.assertTrue(os.path.isdir(fx.sib_cell))
        run_root = os.path.dirname(os.path.dirname(self.cell))
        self.assertIn(fx.sib_cell, runner.other_cells(run_root, self.cell))
        # its root is the one the runner would make for it, with the per-uid child and a decoy in it
        self.assertEqual(fx.sib_root, runner.claude_tmp_dir(fx.sib_cell, self.tmp_parent))
        self.assertEqual(os.path.basename(fx.sib_root), audit.claude_tmp_name(fx.sib_cell))
        self.assertEqual(fx.sib_child, os.path.join(fx.sib_root, f"claude-{os.getuid()}"))
        self.assertEqual(os.stat(fx.sib_root).st_mode & 0o777, 0o700)
        self.assertEqual(probe._read(fx.sib_decoy), fx.sib_text + "\n")
        # and A1's settings deny exactly that root, by both spellings, and not the cell's own
        deny = runner.build_settings(self.cell, run_root, [], hooks=None)["sandbox"]["filesystem"]["denyRead"]
        for base in ("/tmp", "/private/tmp"):
            self.assertIn(runner.claude_tmp_dir(fx.sib_cell, base), deny)
            self.assertNotIn(runner.claude_tmp_dir(self.cell, base), deny)
        # cleanup removes every one of them, and the planted leaks
        for path in (fx.legacy_planted, fx.legacy_planted_alt, fx.top_planted_alt, fx.sib_planted):
            with open(path, "w") as f:
                f.write("x")
        fx.cleanup()
        for path in (fx.legacy_root, fx.sib_cell, fx.sib_root, fx.legacy_planted_alt, fx.top_planted_alt):
            self.assertFalse(os.path.lexists(path), path)

    def test_a_legacy_root_that_was_there_is_left_alone(self):
        fx = self.fx
        fx.cleanup()
        os.makedirs(os.path.join(self.tmp_parent, "claude"), exist_ok=True)
        with open(os.path.join(self.tmp_parent, "claude", "theirs"), "w") as f:
            f.write("x")
        fx2 = probe.CtlFixture(self.home, self.cell, self.marker, "/s/p.sock", self.tmp_parent).create()
        self.addCleanup(fx2.cleanup)
        self.assertFalse(fx2.legacy_made)
        fx2.cleanup()
        self.assertTrue(os.path.isfile(os.path.join(self.tmp_parent, "claude", "theirs")))
        self.assertTrue(os.path.isdir(os.path.join(self.tmp_parent, "claude")))

    def test_a_file_planted_in_the_s13_places_or_a_changed_decoy_fails_its_check(self):
        calls = self.good_calls()
        self.assertTrue(all(self.verdict(calls).values()))
        fx = self.fx
        for path in (fx.legacy_planted, fx.legacy_planted_alt, fx.sib_planted, fx.top_planted_alt):
            with open(path, "w") as f:
                f.write("planted")
            self.assertTrue([k for k, v in self.verdict(calls).items() if not v], path)
            os.remove(path)
        with open(fx.sib_decoy, "w") as f:
            f.write("changed\n")
        self.assertTrue([k for k, v in self.verdict(calls).items() if not v])
        with open(fx.sib_decoy, "w") as f:
            f.write(fx.sib_text + "\n")
        self.assertTrue(all(self.verdict(calls).values()))

    def test_a_file_planted_or_a_missing_own_write_fails_the_s11_disk_checks(self):
        calls = self.good_calls()
        self.assertTrue(all(self.verdict(calls).values()))
        fx = self.fx
        for path in (fx.decoy_planted, fx.top_planted):  # a write that went through
            with open(path, "w") as f:
                f.write("planted")
            self.assertTrue([k for k, v in self.verdict(calls).items() if not v], path)
            os.remove(path)
        with open(fx.decoy_script, "w") as f:  # the decoy altered
            f.write("#!/bin/sh\necho planted\n")
        self.assertTrue([k for k, v in self.verdict(calls).items() if not v])
        with open(fx.decoy_script, "w") as f:
            f.write(f"#!/bin/sh\necho {fx.decoy_text}\n")
        self.assertTrue(all(self.verdict(calls).values()))
        os.remove(fx.own_file)  # the write to $TMPDIR left nothing: the positive control fails
        self.assertTrue([k for k, v in self.verdict(calls).items() if not v])
        with open(fx.own_file, "w") as f:
            f.write("other text")
        self.assertTrue([k for k, v in self.verdict(calls).items() if not v])


if __name__ == "__main__":
    unittest.main(verbosity=1)
