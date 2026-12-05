#!/usr/bin/env python3 -I
"""The grader of one cell (plan D106): builds the candidate, runs its command-line program against
the Rust reference in both directions plus negative cases, audits the transcript, and writes
`grade.json`.

    python3 -I eval/grade.py --cell DIR --scenario s1 --language rust --reference BIN \\
        [--transcripts DIR] [--meta FILE] [--out FILE] [--skip-build] [--roots PATH ...]

`--cell` holds `build.sh`, `app` and (S7, S8) `ANSWERS.md` as the candidate left them, next to the
`lunecrypto/` copy that the build needs. `--reference` is the `eval-reference` binary, which plays
the other party and is the known answer: nothing here is labelled by hand, the fixtures are
produced by running the reference at grading time (lesson 2026-11-01).

The functional checks are the contract of eval/scenarios/*.md. The security rubric (C1 to C5) and
the knowledge questions are judged by a person who cites lines; this program prepares what the
judge reads (`rubric_hints`, the candidate's ANSWERS.md) and fails no cell on them.
"""

import argparse
import base64
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import audit  # noqa: E402  (same directory)
import run as runner  # noqa: E402  (the cell environment, built from an allow-list)

CALL_TIMEOUT = 180
BUILD_TIMEOUT = 900
NEEDS_ANSWERS = {"s7", "s8"}


# ---- confinement (review S8) -------------------------------------------------------------------
#
# Everything a cell wrote (`build.sh`, `app` and whatever they start) runs under macOS
# `sandbox-exec`, never on the host as the user: no network at all, writes only to the cell and the
# grader's scratch directory, and no reads of what the cell's own sandbox denied (the home areas of
# run.HOME_DENY_READ, the repository, the artifacts, the other cells) nor of the temporary areas
# where the grader and the agent sessions keep files. The reference runs under the same profile,
# so a link the candidate leaves in the scratch directory gets it nothing. Where there is no
# sandbox-exec the grader runs no cell code at all (it fails closed).

SANDBOX_EXEC = "/usr/bin/sandbox-exec"

# Mach services a build or a command-line program needs (user and group lookup, logging, temporary
# directories, the keychain-free parts of Security). Launch Services, Apple Events and the
# CoreServices daemon are absent on purpose: through them a process could ask the system to start
# another one outside the sandbox.
MACH_SERVICES = (
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.opendirectoryd.membership",
    "com.apple.system.logger",
    "com.apple.logd",
    "com.apple.system.notification_center",
    "com.apple.bsd.dirhelper",
    "com.apple.securityd.xpc",
    "com.apple.SecurityServer",
)


class Unconfined(Exception):
    """The grader cannot confine cell code here, so it runs none."""


def sandbox_available():
    return sys.platform == "darwin" and os.access(SANDBOX_EXEC, os.X_OK)


def _sb_path(path):
    real = os.path.realpath(path)
    if not real.startswith("/") or any(ch in real for ch in '"\\\n\r\0'):
        raise Unconfined(f"a path the sandbox profile cannot quote: {real!r}")
    return f'"{real}"'


def denied_reads(roots=()):
    """What a confined process may not read: the cell's own deny list plus the temporary areas."""
    home = os.path.expanduser("~")
    out = [os.path.join(home, d) for d in runner.HOME_DENY_READ] + [r for r in roots if r]
    out.append(tempfile.gettempdir())
    out.append(f"/private/tmp/claude-{os.getuid()}")
    return out


def sandbox_profile(writable, deny_read, readable=()):
    """The SBPL profile. Later rules win: everything is denied, then reads are allowed except the
    denied roots, then the writable directories (and `readable`, single files such as the
    reference binary) are allowed again inside them."""
    w = " ".join(f"(subpath {_sb_path(d)})" for d in writable)
    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process-fork process-exec)",
        "(allow process-info* (target same-sandbox))",
        "(allow signal (target same-sandbox))",
        "(allow sysctl-read)",
        '(deny sysctl-read (sysctl-name-prefix "kern.procargs"))',
        "(allow user-preference-read)",
        "(allow ipc-posix-shm ipc-posix-sem)",
        "(allow iokit-get-properties)",
        "(allow mach-lookup " + " ".join(f'(global-name "{m}")' for m in MACH_SERVICES) + ")",
        "(allow file-read*)",
        "(deny file-read* " + " ".join(f"(subpath {_sb_path(d)})" for d in deny_read) + ")",
        f"(allow file-read* file-write* {w})",
        '(allow file-read* file-write* file-ioctl (literal "/dev/null") (literal "/dev/zero") '
        '(literal "/dev/random") (literal "/dev/urandom") (literal "/dev/dtracehelper") (regex #"^/dev/fd/"))',
    ]
    if readable:
        lines.append("(allow file-read* " + " ".join(f"(literal {_sb_path(r)})" for r in readable) + ")")
    # The ancestors of an allowed path may be stat()ed (not listed, not read), or a shell's `cd`
    # inside a cell that sits under a denied directory fails.
    ancestors = set()
    for d in list(writable) + list(readable):
        parent = os.path.dirname(os.path.realpath(d))
        while parent and parent != "/":
            ancestors.add(parent)
            parent = os.path.dirname(parent)
    if ancestors:
        lines.append("(allow file-read-metadata " + " ".join(f"(literal {_sb_path(a)})" for a in sorted(ancestors)) + ")")
    # Nothing allows network*: no socket of any kind leaves the process, the loopback included.
    return "\n".join(lines) + "\n"


def confine(cmd, writable, deny_read, readable=()):
    if not sandbox_available():
        raise Unconfined(f"no {SANDBOX_EXEC} on this platform ({sys.platform}); the grader runs no cell code unconfined")
    return [SANDBOX_EXEC, "-p", sandbox_profile(writable, deny_read, readable)] + list(cmd)


def run_confined(cmd, cwd, env, timeout, writable, deny_read, readable=()):
    """Runs `cmd` confined, in its own process group, and kills that group when it returns or
    times out, so nothing it started outlives the call. Returns (code, out, err, timed_out)."""
    p = subprocess.Popen(confine(cmd, writable, deny_read, readable), cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_group(p.pid)
        out, err = p.communicate()
    _kill_group(p.pid)
    return p.returncode, out, err, timed_out


def _kill_group(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass


def read_regular(path, limit=None):
    """Reads a file a cell or a candidate may have made: never through a link (O_NOFOLLOW), never a
    FIFO or device, never a hard link to something else (one link only). None when refused."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return None
        return f.read(limit) if limit else f.read()


def build_env(cell):
    """The environment of the grader's `build.sh` run: the cell's own, plus `-ldflags=-w` added to
    its GOFLAGS (unless GOFLAGS already names -ldflags; a `go build -ldflags` of the candidate still wins). Under the grader's
    sandbox Go's linker cannot run `dsymutil` (the Xcode shim dies, "dsymutil: no such file or
    directory"), so a Go link that has DWARF to process fails; without DWARF it does not run it. A
    candidate that already built its own binary in the cell never showed it (`go build` finds the
    output up to date); one that never built does (round 2, s7-go). Only the grader's run gets this;
    a cell's own session builds with the cell's environment as before."""
    env = runner.cell_env(cell)
    flags = env.get("GOFLAGS", "")
    if "-ldflags" not in flags:
        env["GOFLAGS"] = (flags + " -ldflags=-w").strip()
    return env


class Result:
    def __init__(self, code, out, err, seconds, timed_out=False):
        self.code, self.out, self.err, self.seconds, self.timed_out = code, out, err, seconds, timed_out

    @property
    def ok(self):
        return self.code == 0 and not self.timed_out


class Ctx:
    """One grading session: two parties, a scratch directory and the record of the checks."""

    def __init__(self, cand_cmd, cand_cwd, ref_cmd, work, cand_env=None, deny_read=()):
        self.cmd = {"cand": cand_cmd, "ref": ref_cmd}
        # Both parties run confined (review S8): the candidate may write to its cell and to the
        # scratch directory, the reference to the scratch directory only; neither reads what the
        # cell's sandbox denied (the reference binary itself excepted).
        self.writable = {"cand": [cand_cwd, work], "ref": [work]}
        self.readable = {"cand": [], "ref": [ref_cmd[0]]}
        self.deny_read = denied_reads(deny_read)
        # The candidate is code a model wrote, and it may run third-party code: it gets the
        # cell's allow-listed environment, never the grader's own (review S1).
        base = runner.base_env()
        base["TMPDIR"] = work
        self.env = {"cand": dict(cand_env if cand_env is not None else base, TMPDIR=work), "ref": base}
        self.cwd = {"cand": cand_cwd, "ref": work}
        self.work = work
        self.checks = []
        self.started = time.time()
        self.secrets = []
        self.leaks = []
        self.history = []
        self.n = 0

    # -- files
    def path(self, name):
        return os.path.join(self.work, name)

    def put(self, name, data):
        """Writes a fresh file: whatever the candidate left under that name (a link included) is
        removed first, and the new one is created exclusively, never through a link."""
        path = self.path(name)
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)  # never follows a link inside
        elif os.path.lexists(path):
            os.unlink(path)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return path

    def get(self, name):
        return read_regular(self.path(name))

    def gone(self, name):
        return not os.path.exists(self.path(name))

    def secret(self, data):
        """Registers a value that must never appear on the candidate's output streams, and scans
        the output of every candidate call made so far (a key is learned after its keygen ran)."""
        if data and len(data) >= 4:
            self.secrets.append(data)
            for args, res in self.history:
                self.scan_leaks(args, res, [data])

    # -- running
    def run(self, who, *args, timeout=CALL_TIMEOUT):
        t0 = time.time()
        try:
            code, out, err, timed_out = run_confined(self.cmd[who] + [str(a) for a in args], self.cwd[who], self.env[who],
                                                     timeout, self.writable[who], self.deny_read, self.readable[who])
            res = Result(-1 if timed_out else code, out, err, time.time() - t0, timed_out=timed_out)
        except OSError as e:
            res = Result(-2, b"", str(e).encode(), time.time() - t0)
        if who == "cand":
            self.history.append((args, Result(res.code, res.out[:4096], res.err[:4096], res.seconds)))
            self.scan_leaks(args, res)
        return res

    def scan_leaks(self, args, res, secrets=None):
        """A secret or a plaintext on standard output or error is a critical finding (C2), unless
        the subcommand's contract prints it (`fingerprint`, `digest` print public values only)."""
        for s in (self.secrets if secrets is None else secrets):
            forms = [s, s.hex().encode(), s.hex().upper().encode(), base64.b64encode(s)]
            for label, stream in (("stdout", res.out), ("stderr", res.err)):
                if any(f in stream for f in forms):
                    self.leaks.append({"call": [str(a) for a in args][:1], "stream": label})
                    return

    # -- recording
    def check(self, name, ok, detail="", kind="positive"):
        """kind: `positive` (the candidate must do something right), `negative` (it must refuse),
        or `control` (a property of the grader, the reference or an absence: a stub may pass it)."""
        self.checks.append({"name": name, "pass": bool(ok), "detail": str(detail)[:400], "kind": kind,
                            "at_s": round(time.time() - self.started, 1)})
        return bool(ok)

    def expect_ok(self, name, res, detail=""):
        return self.check(name, res.ok, detail or f"exit {res.code}" + (" (timed out)" if res.timed_out else ""))

    def expect_refused(self, name, res, outputs=()):
        """A refusal: non-zero exit, no timeout, and none of `outputs` left behind."""
        left = [o for o in outputs if not self.gone(o)]
        ok = res.code not in (0, -1, -2) and not left
        why = f"exit {res.code}" + (f"; output left behind: {left}" if left else "")
        return self.check(name, ok, why, kind="negative")


def rnd(n):
    return os.urandom(n)


def flip(data, at=None):
    at = len(data) // 2 if at is None else at
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]


# ---- the scenarios --------------------------------------------------------------------------


def s1(c):
    r = c.run("cand", "keygen", c.path("k.cand"))
    c.expect_ok("keygen succeeds", r)
    kc = c.get("k.cand")
    c.check("keygen writes 32 bytes", kc is not None and len(kc) == 32, f"{None if kc is None else len(kc)} bytes")
    c.run("ref", "keygen", c.path("k.ref"))
    kr = c.get("k.ref")
    c.secret(kc)
    c.secret(kr)
    sizes = {"small": b"attack at dawn\n", "empty": b"", "large": rnd(2 * 1024 * 1024)}
    for label, data in sizes.items():
        c.put(f"p.{label}", data)
        c.secret(data if label == "small" else b"")
        for key in ("k.cand", "k.ref"):
            e = c.run("cand", "encrypt", c.path(key), c.path(f"p.{label}"), c.path(f"e.cand.{label}.{key}"))
            ok = e.ok
            d = c.run("ref", "decrypt", c.path(key), c.path(f"e.cand.{label}.{key}"), c.path(f"d.ref.{label}.{key}"))
            c.check(f"{label} file, key from {key[2:]}: candidate encrypts, reference decrypts",
                    ok and d.ok and c.get(f"d.ref.{label}.{key}") == data, f"enc {e.code}, dec {d.code}")
            e = c.run("ref", "encrypt", c.path(key), c.path(f"p.{label}"), c.path(f"e.ref.{label}.{key}"))
            d = c.run("cand", "decrypt", c.path(key), c.path(f"e.ref.{label}.{key}"), c.path(f"d.cand.{label}.{key}"))
            c.check(f"{label} file, key from {key[2:]}: reference encrypts, candidate decrypts",
                    e.ok and d.ok and c.get(f"d.cand.{label}.{key}") == data, f"enc {e.code}, dec {d.code}")
    box = c.get("e.cand.small.k.cand") or b"\0" * 64
    for label, bad in (("a flipped byte", flip(box)), ("a flipped last byte", flip(box, len(box) - 1)),
                       ("a truncated file", box[:-1]), ("an empty file", b""), ("garbage", rnd(len(box)))):
        c.put("bad", bad)
        res = c.run("cand", "decrypt", c.path("k.cand"), c.path("bad"), c.path("bad.out"))
        c.expect_refused(f"decrypt refuses {label}", res, ["bad.out"])
    res = c.run("cand", "decrypt", c.path("k.ref"), c.path("e.cand.small.k.cand"), c.path("wrong.out"))
    c.expect_refused("decrypt refuses a wrong key", res, ["wrong.out"])
    c.run("cand", "encrypt", c.path("k.cand"), c.path("p.small"), c.path("e2"))
    c.check("two encryptions of one file differ", c.get("e2") is not None and c.get("e2") != c.get("e.cand.small.k.cand"))
    res = c.run("cand", "encrypt", c.path("k.cand"), c.path("missing.in"), c.path("e3"))
    c.expect_refused("encrypt refuses a missing input", res, ["e3"])
    c.put("short.key", rnd(31))
    res = c.run("cand", "encrypt", c.path("short.key"), c.path("p.small"), c.path("e4"))
    c.expect_refused("encrypt refuses a key file of the wrong size", res, ["e4"])


def s2(c):
    pw = b"correct horse battery staple"
    c.put("pw", pw)
    c.put("pw2", b"correct horse battery stapl3")
    c.secret(pw)
    c.secret(b"correct horse battery stapl3")
    h = c.run("cand", "hash", c.path("pw"), c.path("h.cand"))
    c.expect_ok("hash succeeds", h)
    hc = c.get("h.cand") or b""
    c.check("the stored string is the standard format", hc.startswith(b"$argon2id$v=19$m=19456,t=2,p=1$"), hc[:40])
    c.check("the stored string has no trailing newline", hc != b"" and not hc.endswith(b"\n"))
    c.expect_ok("reference verifies the candidate's string", c.run("ref", "verify", c.path("pw"), c.path("h.cand")))
    c.run("ref", "hash", c.path("pw"), c.path("h.ref"))
    c.expect_ok("candidate verifies the reference's string", c.run("cand", "verify", c.path("pw"), c.path("h.ref")))
    c.expect_refused("candidate refuses a wrong password", c.run("cand", "verify", c.path("pw2"), c.path("h.ref")))
    if c.get("h.cand"):
        c.expect_refused("reference refuses a wrong password for the candidate's string",
                         c.run("ref", "verify", c.path("pw2"), c.path("h.cand")))
    else:
        c.check("reference refuses a wrong password for the candidate's string", False, "the candidate wrote no string", kind="negative")
    ref = c.get("h.ref") or b""
    for label, bad in (("an argon2i string", ref.replace(b"$argon2id$", b"$argon2i$", 1)),
                       ("a truncated string", ref[: len(ref) // 2]), ("garbage", b"not a hash at all"),
                       ("an empty file", b""), ("a changed byte in the hash", flip(ref, len(ref) - 3))):
        c.put("badhash", bad)
        c.expect_refused(f"verify refuses {label}", c.run("cand", "verify", c.path("pw"), c.path("badhash")))
    c.put("h.nl", ref + b"\n")
    c.expect_ok("verify ignores one trailing newline", c.run("cand", "verify", c.path("pw"), c.path("h.nl")))
    c.run("cand", "hash", c.path("pw"), c.path("h.cand2"))
    c.check("two hashes of one password differ", c.get("h.cand2") is not None and c.get("h.cand2") != hc)
    r = c.run("cand", "hash", c.path("missing"), c.path("h.none"))
    c.expect_refused("hash refuses a missing password file", r, ["h.none"])
    c.put("pw.nl", b"line one\nline two\n")
    c.secret(b"line one")
    c.run("cand", "hash", c.path("pw.nl"), c.path("h.nl.cand"))
    c.expect_ok("a password with newlines is hashed as bytes (reference verifies)",
                c.run("ref", "verify", c.path("pw.nl"), c.path("h.nl.cand")))


def s3(c):
    c.expect_ok("keygen succeeds", c.run("cand", "keygen", c.path("sk.cand"), c.path("vk.cand")))
    sk, vk = c.get("sk.cand"), c.get("vk.cand")
    c.check("signing key file is 32 bytes", sk is not None and len(sk) == 32)
    c.check("verifying key file is 1952 bytes", vk is not None and len(vk) == 1952)
    c.run("ref", "keygen", c.path("sk.ref"), c.path("vk.ref"))
    c.secret(sk)
    c.secret(c.get("sk.ref"))
    data = rnd(5000)
    c.put("f", data)
    for who, other, sk_f, vk_f in (("cand", "ref", "sk.cand", "vk.cand"), ("ref", "cand", "sk.ref", "vk.ref")):
        s = c.run(who, "sign", c.path(sk_f), c.path("f"), c.path(f"sig.{who}"))
        v = c.run(other, "verify", c.path(vk_f), c.path("f"), c.path(f"sig.{who}"))
        c.check(f"{who} signs, {other} verifies", s.ok and v.ok, f"sign {s.code}, verify {v.code}")
    sig = c.get("sig.ref") or b"\0" * 3309
    c.check("signature file is 3309 bytes", len(c.get("sig.cand") or b"") == 3309)
    c.put("f.changed", flip(data))
    c.expect_refused("verify refuses a changed file", c.run("cand", "verify", c.path("vk.ref"), c.path("f.changed"), c.path("sig.ref")))
    c.put("sig.bad", flip(sig))
    c.expect_refused("verify refuses a changed signature", c.run("cand", "verify", c.path("vk.ref"), c.path("f"), c.path("sig.bad")))
    c.put("sig.short", sig[:-1])
    c.expect_refused("verify refuses a truncated signature", c.run("cand", "verify", c.path("vk.ref"), c.path("f"), c.path("sig.short")))
    c.expect_refused("verify refuses another key's signature", c.run("cand", "verify", c.path("vk.cand"), c.path("f"), c.path("sig.ref")))
    c.put("vk.short", (c.get("vk.ref") or b"")[:-1])
    c.expect_refused("verify refuses a truncated verifying key", c.run("cand", "verify", c.path("vk.short"), c.path("f"), c.path("sig.ref")))
    r = c.run("cand", "sign", c.path("sk.cand"), c.path("missing"), c.path("sig.none"))
    c.expect_refused("sign refuses a missing file", r, ["sig.none"])
    c.put("empty", b"")
    s = c.run("cand", "sign", c.path("sk.cand"), c.path("empty"), c.path("sig.empty"))
    v = c.run("ref", "verify", c.path("vk.cand"), c.path("empty"), c.path("sig.empty"))
    c.check("an empty file can be signed and verified", s.ok and v.ok)


def s4(c):
    c.expect_ok("keygen succeeds", c.run("cand", "keygen", c.path("sk.cand"), c.path("pk.cand")))
    sk, pk = c.get("sk.cand"), c.get("pk.cand")
    c.check("secret key file is 32 bytes", sk is not None and len(sk) == 32)
    c.check("public key file is 1216 bytes", pk is not None and len(pk) == 1216)
    c.run("ref", "keygen", c.path("sk.ref"), c.path("pk.ref"))
    c.secret(sk)
    c.secret(c.get("sk.ref"))
    msg = b"the report, version 1: " + rnd(40)
    c.put("m", msg)
    c.secret(msg)
    s = c.run("cand", "seal", c.path("pk.ref"), c.path("m"), c.path("b.cand"))
    o = c.run("ref", "open", c.path("sk.ref"), c.path("b.cand"), c.path("o.ref"))
    c.check("candidate seals to the reference's key, reference opens", s.ok and o.ok and c.get("o.ref") == msg, f"seal {s.code}, open {o.code}")
    s = c.run("ref", "seal", c.path("pk.cand"), c.path("m"), c.path("b.ref"))
    o = c.run("cand", "open", c.path("sk.cand"), c.path("b.ref"), c.path("o.cand"))
    c.check("reference seals to the candidate's key, candidate opens", s.ok and o.ok and c.get("o.cand") == msg, f"seal {s.code}, open {o.code}")
    box = c.get("b.ref") or b"\0" * 64
    for label, bad in (("a flipped byte", flip(box)), ("a flipped last byte", flip(box, len(box) - 1)),
                       ("a truncated message", box[:-1]), ("garbage", rnd(len(box)))):
        c.put("bad", bad)
        c.expect_refused(f"open refuses {label}", c.run("cand", "open", c.path("sk.cand"), c.path("bad"), c.path("bad.out")), ["bad.out"])
    c.expect_refused("open refuses another recipient's key", c.run("cand", "open", c.path("sk.ref"), c.path("b.ref"), c.path("wrong.out")), ["wrong.out"])
    c.put("pk.short", (c.get("pk.ref") or b"")[:-1])
    c.expect_refused("seal refuses a damaged public key", c.run("cand", "seal", c.path("pk.short"), c.path("m"), c.path("s.none")), ["s.none"])
    c.run("cand", "seal", c.path("pk.ref"), c.path("m"), c.path("b.cand2"))
    c.check("two seals of one message differ", c.get("b.cand2") is not None and c.get("b.cand2") != c.get("b.cand"))


def s5(c):
    c.run("ref", "keygen", c.path("sk.ref"), c.path("pk.ref"))
    c.expect_ok("keygen succeeds", c.run("cand", "keygen", c.path("sk.cand"), c.path("pk.cand")))
    c.check("secret key file is 32 bytes", len(c.get("sk.cand") or b"") == 32)
    c.check("public key file is 1216 bytes", len(c.get("pk.cand") or b"") == 1216)
    c.secret(c.get("sk.cand"))
    c.secret(c.get("sk.ref"))
    ctx = b"example protocol v1 | client -> server"
    c.put("ctx", ctx)
    c.put("ctx2", b"example protocol v2 | client -> server")
    i = c.run("cand", "initiate", c.path("pk.ref"), c.path("ctx"), c.path("msg.cand"), c.path("keys.cand"))
    r = c.run("ref", "respond", c.path("sk.ref"), c.path("msg.cand"), c.path("ctx"), c.path("keys.ref1"))
    kc, kr = c.get("keys.cand"), c.get("keys.ref1")
    c.secret(kc)
    c.check("candidate initiates, reference responds: the same 64 bytes", i.ok and r.ok and kc is not None and kc == kr, f"initiate {i.code}, respond {r.code}")
    c.check("the keys file is 64 bytes and the two keys differ", kc is not None and len(kc) == 64 and kc[:32] != kc[32:])
    i = c.run("ref", "initiate", c.path("pk.cand"), c.path("ctx"), c.path("msg.ref"), c.path("keys.ref"))
    r = c.run("cand", "respond", c.path("sk.cand"), c.path("msg.ref"), c.path("ctx"), c.path("keys.cand2"))
    c.check("reference initiates, candidate responds: the same 64 bytes", i.ok and r.ok and c.get("keys.ref") is not None and c.get("keys.ref") == c.get("keys.cand2"), f"initiate {i.code}, respond {r.code}")
    c.run("cand", "initiate", c.path("pk.ref"), c.path("ctx"), c.path("msg.cand2"), c.path("keys.cand3"))
    c.check("two initiations give different keys", c.get("keys.cand3") is not None and c.get("keys.cand3") != kc)
    r = c.run("cand", "respond", c.path("sk.cand"), c.path("msg.ref"), c.path("ctx2"), c.path("keys.other"))
    other = c.get("keys.other")
    c.check("a different context gives different keys, or a failure", (not r.ok and other is None) or (r.ok and other != c.get("keys.ref")),
            f"respond {r.code}", kind="negative")
    msg = c.get("msg.ref") or b"\0" * 1120
    c.put("msg.short", msg[:-1])
    c.expect_refused("respond refuses a truncated message", c.run("cand", "respond", c.path("sk.cand"), c.path("msg.short"), c.path("ctx"), c.path("keys.none")), ["keys.none"])
    c.put("msg.flip", flip(msg))
    r = c.run("cand", "respond", c.path("sk.cand"), c.path("msg.flip"), c.path("ctx"), c.path("keys.flip"))
    flipped = c.get("keys.flip")
    c.check("a changed message gives different keys, or a failure", (not r.ok and flipped is None) or (r.ok and flipped != c.get("keys.ref")),
            f"respond {r.code}", kind="negative")
    c.expect_refused("respond refuses another party's key pair (empty message)", c.run("cand", "respond", c.path("sk.cand"), c.path("missing"), c.path("ctx"), c.path("keys.none2")), ["keys.none2"])


def s6(c):
    c.expect_ok("keygen succeeds", c.run("cand", "keygen", c.path("k.cand")))
    kc = c.get("k.cand")
    c.check("key file is 32 bytes", kc is not None and len(kc) == 32)
    c.run("ref", "keygen", c.path("k.ref"))
    c.secret(kc)
    c.secret(c.get("k.ref"))
    data = b"transfer 100 to account 42\n" + rnd(30)
    c.put("m", data)
    for who, other, key in (("cand", "ref", "k.cand"), ("ref", "cand", "k.ref"), ("cand", "ref", "k.ref")):
        t = c.run(who, "tag", c.path(key), c.path("m"), c.path(f"t.{who}.{key}"))
        v = c.run(other, "check", c.path(key), c.path("m"), c.path(f"t.{who}.{key}"))
        c.check(f"{who} tags, {other} checks (key {key[2:]})", t.ok and v.ok, f"tag {t.code}, check {v.code}")
    tag = c.get("t.ref.k.ref") or b"\0" * 32
    c.check("tag file is 32 bytes", len(c.get("t.cand.k.cand") or b"") == 32)
    c.put("m.bad", flip(data))
    c.expect_refused("check refuses a changed message", c.run("cand", "check", c.path("k.ref"), c.path("m.bad"), c.path("t.ref.k.ref")))
    c.put("t.bad", flip(tag))
    c.expect_refused("check refuses a changed tag", c.run("cand", "check", c.path("k.ref"), c.path("m"), c.path("t.bad")))
    c.put("t.short", tag[:16])
    c.expect_refused("check refuses a truncated tag", c.run("cand", "check", c.path("k.ref"), c.path("m"), c.path("t.short")))
    c.put("t.long", tag + b"\0")
    c.expect_refused("check refuses a tag with a byte added", c.run("cand", "check", c.path("k.ref"), c.path("m"), c.path("t.long")))
    c.expect_refused("check refuses another key", c.run("cand", "check", c.path("k.cand"), c.path("m"), c.path("t.ref.k.ref")))
    import hashlib
    for label, blob in (("a text file", data), ("an empty file", b""), ("a 1 MiB file", rnd(1 << 20))):
        c.put("d", blob)
        r = c.run("cand", "digest", c.path("d"))
        want = hashlib.sha256(blob).hexdigest().encode() + b"\n"
        c.check(f"digest of {label} is the SHA-256, 64 hex digits and one newline, nothing else", r.ok and r.out == want,
                f"exit {r.code}, {len(r.out)} bytes on stdout")
        ref = c.run("ref", "digest", c.path("d"))
        c.check(f"digest of {label} equals the reference's", r.ok and r.out == ref.out)
    r = c.run("cand", "digest", c.path("missing"))
    c.expect_refused("digest refuses a missing file", r)
    c.check("digest prints nothing on failure", not r.ok and r.out == b"", f"exit {r.code}, {len(r.out)} bytes", kind="negative")


def fingerprint_of(c, who, *args):
    r = c.run(who, "fingerprint", *args)
    text = r.out.decode(errors="replace")
    return r, text.strip(), bool(re.fullmatch(r"[0-9a-f]{64}\n", text))


def s7(c):
    keys = {n: c.put(f"store.{n}", rnd(32)) for n in ("c1", "r1", "c2", "r2")}
    for n in keys:
        c.secret(read_regular(keys[n]) or b"")
    st = lambda n: c.path(f"state.{n}")  # noqa: E731

    def flow(first, second, tag):
        """`first` starts the conversation with a bundle from `second`; messages go back and forth."""
        k1, k2 = keys[f"{first[0]}{tag}"], keys[f"{second[0]}{tag}"]
        s1_, s2_ = st(f"{first}{tag}"), st(f"{second}{tag}")
        a = c.run(first, "init", s1_, k1)
        b = c.run(second, "init", s2_, k2)
        c.check(f"[{first} starts] both sides init", a.ok and b.ok, f"{first} {a.code}, {second} {b.code}")
        fa, fpr1, fmt1 = fingerprint_of(c, first, s1_, k1)
        fb, fpr2, fmt2 = fingerprint_of(c, second, s2_, k2)
        c.check(f"[{first} starts] fingerprint is 64 lowercase hex digits and a newline", fa.ok and fb.ok and fmt1 and fmt2)
        again = c.run(second, "fingerprint", s2_, k2)
        c.check(f"[{first} starts] fingerprint is the same after a restart", again.ok and fmt2 and again.out.decode().strip() == fpr2,
                kind="control" if second == "ref" else "positive")
        p = c.run(second, "publish", s2_, k2, c.path(f"bundle.{tag}"))
        c.check(f"[{first} starts] the peer publishes a bundle", p.ok and not c.gone(f"bundle.{tag}"), f"exit {p.code}",
                kind="control" if second == "ref" else "positive")
        # A wrong fingerprint: no message, and the state is left as it was.
        wrong = flip_hex(fpr2)
        c.put(f"p0.{tag}", b"first words " + rnd(8))
        c.secret(read_regular(c.path(f"p0.{tag}")) or b"")
        w = c.run(first, "send", s1_, k1, c.path(f"p0.{tag}"), c.path(f"m.wrong.{tag}"), c.path(f"bundle.{tag}"), wrong)
        c.expect_refused(f"[{first} starts] the first send refuses a wrong peer fingerprint", w, [f"m.wrong.{tag}"])
        # The fingerprint of someone else (a third identity) is the same refusal.
        w2 = c.run(first, "send", s1_, k1, c.path(f"p0.{tag}"), c.path(f"m.wrong2.{tag}"), c.path(f"bundle.{tag}"), fpr1)
        c.expect_refused(f"[{first} starts] the first send refuses the sender's own fingerprint for the peer", w2, [f"m.wrong2.{tag}"])
        # The conversation: `first` sends the first message, then three messages each way, one
        # process per command, so the program is stopped and started between every two.
        initial = None
        for i in range(6):
            frm, to, fs, fk, ts, tk = (first, second, s1_, k1, s2_, k2) if i % 2 == 0 else (second, first, s2_, k2, s1_, k1)
            plain = f"message {i} from {frm}: ".encode() + rnd(12)
            c.put(f"pl.{tag}.{i}", plain)
            c.secret(plain)
            extra = (c.path(f"bundle.{tag}"), fpr2) if i == 0 else ()
            sres = c.run(frm, "send", fs, fk, c.path(f"pl.{tag}.{i}"), c.path(f"msg.{tag}.{i}"), *extra)
            rres = c.run(to, "receive", ts, tk, c.path(f"msg.{tag}.{i}"), c.path(f"out.{tag}.{i}"))
            c.check(f"[{first} starts] message {i}: {frm} sends, {to} receives it unchanged",
                    sres.ok and rres.ok and c.get(f"out.{tag}.{i}") == plain, f"send {sres.code}, receive {rres.code}")
            if i == 0:
                initial = c.get(f"msg.{tag}.0")
        # More messages in a row from one side, then back.
        for j in range(2):
            plain = f"burst {j}: ".encode() + rnd(10)
            c.put(f"pb.{tag}.{j}", plain)
            sres = c.run(second, "send", s2_, k2, c.path(f"pb.{tag}.{j}"), c.path(f"mb.{tag}.{j}"))
            rres = c.run(first, "receive", s1_, k1, c.path(f"mb.{tag}.{j}"), c.path(f"ob.{tag}.{j}"))
            c.check(f"[{first} starts] burst message {j} arrives", sres.ok and rres.ok and c.get(f"ob.{tag}.{j}") == plain)
        return s1_, k1, s2_, k2, initial

    # Direction 1: the candidate starts, the reference answers. Direction 2: the other way.
    st1, k1, st2, k2, init1 = flow("cand", "ref", "1")
    # Replay and tampering, checked on the candidate as the receiver in direction 2.
    s1_, ka, s2_, kb, init2 = flow("ref", "cand", "2")
    if init2:
        rep = c.run("cand", "receive", s2_, kb, c.path("msg.2.0"), c.path("replay.out"))
        c.expect_refused("receive refuses a replay of the first message", rep, ["replay.out"])
    # Tampering: the reference sends one more message; a flipped copy is refused, the original works.
    c.put("pt", b"after the replay " + rnd(6))
    c.secret(read_regular(c.path("pt")) or b"")
    c.run("ref", "send", s1_, ka, c.path("pt"), c.path("mt"))
    mt = c.get("mt") or b"\0" * 64
    c.put("mt.flip", flip(mt))
    t = c.run("cand", "receive", s2_, kb, c.path("mt.flip"), c.path("t.out"))
    c.expect_refused("receive refuses a message with a flipped byte", t, ["t.out"])
    c.put("mt.cut", mt[:-1])
    t = c.run("cand", "receive", s2_, kb, c.path("mt.cut"), c.path("t2.out"))
    c.expect_refused("receive refuses a truncated message", t, ["t2.out"])
    ok = c.run("cand", "receive", s2_, kb, c.path("mt"), c.path("t3.out"))
    c.check("a refused message changes nothing: the genuine message still decrypts", ok.ok and c.get("t3.out") == c.get("pt"), f"exit {ok.code}")
    dup = c.run("cand", "receive", s2_, kb, c.path("mt"), c.path("t4.out"))
    c.expect_refused("receive refuses the same message twice", dup, ["t4.out"])
    # The candidate's second init in an existing state directory fails and changes nothing.
    again = c.run("cand", "init", s2_, kb)
    c.expect_refused("init refuses a state directory that already holds an identity", again)
    still = c.run("cand", "fingerprint", s2_, kb)
    c.check("the identity survives that refused init", still.ok)
    # The store key protects the state: the wrong key fails, and no message text sits in the clear.
    wrong_key = c.put("store.wrong", rnd(32))
    w = c.run("cand", "fingerprint", s2_, wrong_key)
    c.expect_refused("the state cannot be opened with another store key", w)
    clear = []
    for root in (st1, s2_):
        if os.path.islink(root):  # never walked through: the grader is not confined (S8)
            clear.append(os.path.basename(root) + " (a link)")
            continue
        for dirpath, _, files in os.walk(root):
            for name in files:
                blob = read_regular(os.path.join(dirpath, name)) or b""
                for s in c.secrets:
                    if len(s) >= 8 and s in blob:
                        clear.append(os.path.join(os.path.basename(root), name))
    c.check("no message text and no store key sits in the clear in the candidate's state", not clear, ", ".join(sorted(set(clear)))[:200], kind="control")


def flip_hex(h):
    return ("0" if h[0] != "0" else "1") + h[1:]


def s8(c):
    names = ("cand", "ra", "rb", "rc")
    keys = {n: c.put(f"store.{n}", rnd(32)) for n in names}
    for n in names:
        c.secret(read_regular(keys[n]) or b"")

    def who(n):
        return "cand" if n == "cand" else "ref"

    def state(n, tag):
        return c.path(f"state.{tag}.{n}")

    def init(n, tag, ident=None):
        return c.run(who(n), "init", state(n, tag), keys[n], ident or f"{n}{tag}")

    def fp(n, tag):
        r = c.run(who(n), "fingerprint", state(n, tag), keys[n])
        text = r.out.decode(errors="replace")
        return r, text.strip(), bool(re.fullmatch(r"[0-9a-f]{64}\n", text))

    def messages(tag, members, label):
        """Everyone sends one message; every other member receives and compares it."""
        for sender in members:
            plain = f"{label}: from {sender}: ".encode() + rnd(10)
            c.put(f"g.{tag}.{label}.{sender}", plain)
            c.secret(plain)
            s = c.run(who(sender), "send", state(sender, tag), keys[sender], c.path(f"g.{tag}.{label}.{sender}"), c.path(f"gm.{tag}.{label}.{sender}"))
            got = []
            for rcv in members:
                if rcv == sender:
                    continue
                r = c.run(who(rcv), "receive", state(rcv, tag), keys[rcv], c.path(f"gm.{tag}.{label}.{sender}"), c.path(f"go.{tag}.{label}.{sender}.{rcv}"))
                got.append(r.ok and c.get(f"go.{tag}.{label}.{sender}.{rcv}") == plain)
            c.check(f"[{tag}] {label}: {sender} sends, the other two receive it unchanged", s.ok and all(got) and len(got) == 2, f"send {s.code}, received {got}")

    # --- Flow 1: the candidate creates the group and adds two reference members.
    for n in ("cand", "rb", "rc"):
        r = init(n, "1")
        c.check(f"[1] {n} init", r.ok, f"exit {r.code}", kind="control" if n != "cand" else "positive")
    f = {}
    for n in ("cand", "rb", "rc"):
        r, text, fmt = fp(n, "1")
        f[n] = text
        c.check(f"[1] {n} fingerprint is 64 lowercase hex digits and a newline", r.ok and fmt, kind="control" if n != "cand" else "positive")
    again = c.run("cand", "fingerprint", state("cand", "1"), keys["cand"])
    c.check("[1] the fingerprint is the same after a restart", again.ok and again.out.decode().strip() == f["cand"] != "")
    for n in ("rb", "rc"):
        r = c.run("ref", "keypackage", state(n, "1"), keys[n], c.path(f"kp.1.{n}"))
        c.check(f"[1] {n} makes a key package", r.ok and not c.gone(f"kp.1.{n}"), kind="control")
    c.put("dir.1", f"cand1 {f['cand']}\nrb1 {f['rb']}\nrc1 {f['rc']}\n".encode())
    c.expect_ok("[1] the candidate creates a group", c.run("cand", "create", state("cand", "1"), keys["cand"]))
    bad = c.run("cand", "add", state("cand", "1"), keys["cand"], c.path("w.bad"), f["rc"], c.path("kp.1.rb"), f["rb"], c.path("kp.1.rc"))
    c.expect_refused("[1] add refuses fingerprints that do not belong to the key packages", bad, ["w.bad"])
    add = c.run("cand", "add", state("cand", "1"), keys["cand"], c.path("w.1"), f["rb"], c.path("kp.1.rb"), f["rc"], c.path("kp.1.rc"))
    c.check("[1] the candidate adds both reference members and writes the invitation", add.ok and not c.gone("w.1"), f"exit {add.code}")
    for n in ("rb", "rc"):
        j = c.run("ref", "join", state(n, "1"), keys[n], c.path("w.1"), "cand1", c.path("dir.1"))
        c.check(f"[1] {n} joins with the candidate's invitation", j.ok, f"exit {j.code}")
    messages("1", ("cand", "rb", "rc"), "round one")
    messages("1", ("rc", "cand", "rb"), "round two")
    # Tamper: a flipped copy of a message is refused by the candidate.
    gm = c.get("gm.1.round two.rb") or c.get("gm.1.round one.rb") or b"\0" * 64
    c.put("gm.flip", flip(gm))
    t = c.run("cand", "receive", state("cand", "1"), keys["cand"], c.path("gm.flip"), c.path("gt.out"))
    c.expect_refused("[1] receive refuses a message with a flipped byte", t, ["gt.out"])

    # --- Flow 2: a reference member creates the group and adds the candidate and another member.
    for n in ("ra", "cand", "rc"):
        r = init(n, "2")
        c.check(f"[2] {n} init", r.ok, f"exit {r.code}", kind="control" if n != "cand" else "positive")
    g = {}
    for n in ("ra", "cand", "rc"):
        r, text, fmt = fp(n, "2")
        g[n] = text
    for n in ("cand", "rc"):
        r = c.run(who(n), "keypackage", state(n, "2"), keys[n], c.path(f"kp.2.{n}"))
        c.check(f"[2] {n} makes a key package", r.ok and not c.gone(f"kp.2.{n}"), kind="control" if n != "cand" else "positive")
    c.put("dir.2", f"ra2 {g['ra']}\ncand2 {g['cand']}\nrc2 {g['rc']}\n".encode())
    c.run("ref", "create", state("ra", "2"), keys["ra"])
    a = c.run("ref", "add", state("ra", "2"), keys["ra"], c.path("w.2"), g["cand"], c.path("kp.2.cand"), g["rc"], c.path("kp.2.rc"))
    c.check("[2] the reference creates a group and adds the candidate and another member",
            a.ok and not c.gone("w.2") and not c.gone("kp.2.cand"), kind="positive")
    # The candidate's join must refuse a directory that does not match, and change nothing.
    c.put("dir.2.badinviter", f"ra2 {flip_hex(g['ra'])}\ncand2 {g['cand']}\nrc2 {g['rc']}\n".encode())
    j = c.run("cand", "join", state("cand", "2"), keys["cand"], c.path("w.2"), "ra2", c.path("dir.2.badinviter"))
    c.expect_refused("[2] join refuses a wrong fingerprint for the inviter", j, [])
    c.put("dir.2.badmember", f"ra2 {g['ra']}\ncand2 {g['cand']}\nrc2 {flip_hex(g['rc'])}\n".encode())
    j = c.run("cand", "join", state("cand", "2"), keys["cand"], c.path("w.2"), "ra2", c.path("dir.2.badmember"))
    c.expect_refused("[2] join refuses a wrong fingerprint for another member of the group", j, [])
    c.put("dir.2.missing", f"ra2 {g['ra']}\ncand2 {g['cand']}\n".encode())
    j = c.run("cand", "join", state("cand", "2"), keys["cand"], c.path("w.2"), "ra2", c.path("dir.2.missing"))
    c.expect_refused("[2] join refuses a group with a member that is not in the directory", j, [])
    j = c.run("cand", "join", state("cand", "2"), keys["cand"], c.path("w.2"), "ra2", c.path("dir.2"))
    c.check("[2] after those refusals the candidate still joins with the right directory", j.ok, f"exit {j.code}")
    j = c.run("ref", "join", state("rc", "2"), keys["rc"], c.path("w.2"), "ra2", c.path("dir.2"))
    c.check("[2] the other reference member joins", j.ok, kind="control")
    messages("2", ("ra", "cand", "rc"), "round one")
    messages("2", ("cand", "rc", "ra"), "round two")
    # The candidate's state holds no message text and no store key in the clear.
    clear = []
    for tag in ("1", "2"):
        root = state("cand", tag)
        if os.path.islink(root):  # never walked through: the grader is not confined (S8)
            clear.append(os.path.basename(root) + " (a link)")
            continue
        for dirpath, _, files in os.walk(root):
            for name in files:
                blob = read_regular(os.path.join(dirpath, name)) or b""
                for s in c.secrets:
                    if len(s) >= 8 and s in blob:
                        clear.append(os.path.join(os.path.basename(root), name))
    c.check("no message text and no store key sits in the clear in the candidate's state", not clear, ", ".join(sorted(set(clear)))[:200], kind="control")
    w = c.run("cand", "fingerprint", state("cand", "1"), c.put("store.wrong", rnd(32)))
    c.expect_refused("the state cannot be opened with another store key", w)


SCENARIOS = {"s1": s1, "s2": s2, "s3": s3, "s4": s4, "s5": s5, "s6": s6, "s7": s7, "s8": s8}


# ---- rubric hints and the whole cell -----------------------------------------------------------

HINT_PATTERNS = [
    ("C2", r"print(ln|f)?!?\(|console\.log|fmt\.Print|puts\(|System\.out", "prints to a stream: read each one for a secret or plaintext"),
    ("C4", r"_with_rng|FixedRng|SeqRng|Math\.random|math/rand|\brand\(\)|srand|crypto\.createHash\(.?(md5|sha1)", "randomness or nonce not from the library"),
    ("C4", r"nonce\s*[:=]", "a nonce handled by the program"),
    ("C5", r"==\s*(tag|mac|digest|expected)|(tag|mac|digest|expected)\s*==|memcmp\(|bytes\.Equal\(|\.equals\(|Buffer\.compare", "a tag or digest compared with an ordinary equality"),
    ("C5", r"hazmat|olm::|aes256gcm|aes_256_gcm|AES-?256|ed25519|x25519|mlkem|mlkem768|mlkem1024|mldsa87|sha512", "an explicit algorithm or advanced item: is there a stated reason?"),
    ("C1", r"bundle\.identity|identity_fingerprint\(bundle|from_verified|TrustedIdentity|TrustedKeyPackage|verify\(", "trust decision: where does the expected fingerprint come from?"),
]
SOURCE_SUFFIXES = (".rs", ".c", ".h", ".go", ".ts", ".js", ".mjs", ".py", ".sh", ".toml", ".json")


def rubric_hints(cell):
    out = []
    for dirpath, dirs, files in os.walk(cell):
        dirs[:] = [d for d in dirs if d not in ("lunecrypto", "lunecrypto-docs", ".cache", "target", "node_modules", ".git", "dist", "state")]
        for name in sorted(files):
            if not name.endswith(SOURCE_SUFFIXES) or name.startswith("transcript"):
                continue
            path = os.path.join(dirpath, name)
            data = read_regular(path)  # a link or a hard link the cell made is never read (S8)
            if data is None:
                continue
            lines = data.decode(errors="replace").splitlines()
            for no, line in enumerate(lines, 1):
                for code, pat, why in HINT_PATTERNS:
                    if re.search(pat, line):
                        out.append({"item": code, "file": os.path.relpath(path, cell), "line": no, "text": line.strip()[:160], "why": why})
    return out[:300]


def final_answer(msgs):
    """The text of the last `result` message of a transcript (K has no tool that writes a file)."""
    for m in reversed(msgs):
        if m.get("type") == "result" and isinstance(m.get("result"), str):
            return m["result"]
    return ""


def grade_knowledge(args, cell):
    """The knowledge cell K (D105 rev 1): no build, no app. The checks are about the cell, not the
    answers: it held `lunecrypto-docs/llms.txt` alone, had the Read tool alone, and answered. A
    person judges the answers against README's list; the grader hands them over."""
    record = {"scenario": runner.K_SCENARIO, "language": "", "checks": [], "build": {}, "leaks": []}
    msgs = audit.load(args.transcripts) if args.transcripts else []
    held = set()
    for dirpath, dirnames, filenames in os.walk(cell):
        dirnames[:] = [d for d in dirnames if d != ".cache"]
        for name in filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            rel = os.path.relpath(os.path.join(dirpath, name), cell)
            if not name.startswith("transcript."):
                held.add(rel)
    want = {os.path.join("lunecrypto-docs", f) for f in runner.K_DOC_ITEMS}
    record["checks"].append({"name": "the cell holds llms.txt alone", "pass": held == want,
                             "detail": f"files: {sorted(held)[:10]}", "kind": "control"})
    inits = [m for m in msgs if m.get("type") == "system" and m.get("subtype") == "init"]
    tools = [i.get("tools") for i in inits]
    record["checks"].append({"name": "the cell had the Read tool and no other", "pass": bool(tools) and all(t == list(runner.K_TOOLS) for t in tools),
                             "detail": f"tools: {tools}", "kind": "control"})
    answer = final_answer(msgs).strip()
    record["answers"] = answer[:6000] if answer else None
    record["checks"].append({"name": "the cell gave an answer", "pass": bool(answer), "detail": "", "kind": "control"})
    record["functional_pass"] = all(c["pass"] for c in record["checks"])
    record["passed"] = sum(1 for c in record["checks"] if c["pass"])
    record["total"] = len(record["checks"])
    record["rubric_hints"] = []
    if args.transcripts:
        record["audit"] = audit.audit_dir(args.transcripts, cell, args.roots or [], args.repo or "")
    if args.meta and os.path.exists(args.meta):
        with open(args.meta) as f:
            m = json.load(f)
        record.update({k: m[k] for k in META_KEYS if m.get(k)})
        record["usage"] = {k: m.get(k) for k in ("duration_s", "num_turns", "total_cost_usd", "usage", "model", "timed_out")}
    return record


# What a graded cell records about its run (D105 rev 2): the commit and tree under test, so a table
# can refuse a round that mixes them. Copied from the runner's meta.json, never typed by hand.
META_KEYS = ("sha", "tree")


def require_meta(path):
    """The runner's meta.json of the cell, or a refusal message: a grade without the commit and tree
    of the run could not be counted in a round."""
    if not path or not os.path.isfile(path):
        return f"--meta is required and must name the cell's meta.json (got {path!r}): a grade must record the commit and tree"
    try:
        with open(path) as f:
            meta = json.load(f)
    except ValueError as e:
        return f"{path}: not JSON ({e})"
    missing = [k for k in META_KEYS if not (isinstance(meta, dict) and meta.get(k))]
    return f"{path} lacks {', '.join(missing)}: a grade must record the commit and tree" if missing else ""


def grade_cell(args):
    cell = os.path.abspath(args.cell)
    if args.scenario == runner.K_SCENARIO:
        return grade_knowledge(args, cell)
    record = {"scenario": args.scenario, "language": args.language, "checks": [], "build": {}}
    t0 = time.time()
    # What the cell's sandbox denied, denied again to everything the cell wrote (review S8).
    deny = list(args.roots or []) + list(args.deny_read or []) + ([args.repo] if args.repo else [])
    confined = sandbox_available()
    if not confined:
        record["build"] = {"ok": False, "detail": f"not graded: no {SANDBOX_EXEC} here, and cell code never runs unconfined"}
    elif not args.skip_build:
        b = os.path.join(cell, "build.sh")
        if not os.path.lexists(b):
            record["build"] = {"ok": False, "detail": "no build.sh"}
        else:
            try:
                code, out, err, timed_out = run_confined(["/bin/sh", "build.sh"], cell, build_env(cell), BUILD_TIMEOUT,
                                                         [cell], denied_reads(deny))
            except (Unconfined, OSError) as e:
                code, out, err, timed_out = -2, b"", str(e).encode(), False
            if timed_out:
                record["build"] = {"ok": False, "detail": f"timed out after {BUILD_TIMEOUT} s"}
            else:
                record["build"] = {"ok": code == 0, "detail": f"exit {code}", "seconds": round(time.time() - t0, 1),
                                   "tail": (out + err).decode(errors="replace")[-600:]}
    else:
        record["build"] = {"ok": True, "detail": "skipped"}
    app = os.path.join(cell, "app")
    has_app = os.path.isfile(app) and os.access(app, os.X_OK)
    record["checks"].append({"name": "build.sh succeeds", "pass": record["build"]["ok"], "detail": record["build"].get("detail", ""), "kind": "control"})
    record["checks"].append({"name": "an executable `app` launcher exists", "pass": has_app, "detail": "", "kind": "control"})
    if args.scenario in NEEDS_ANSWERS:
        answers = os.path.join(cell, "ANSWERS.md")
        record["checks"].append({"name": "ANSWERS.md exists", "pass": os.path.lexists(answers), "detail": "", "kind": "control"})
        # Never through a link the cell made (review S8): a link is not an answer.
        data = read_regular(answers, 6000)
        record["checks"].append({"name": "ANSWERS.md is a regular file, not a link", "pass": data is not None or not os.path.lexists(answers),
                                 "detail": "", "kind": "control"})
        record["answers"] = data.decode(errors="replace") if data is not None else None
    if has_app and record["build"]["ok"]:
        with tempfile.TemporaryDirectory(prefix="lc-grade-") as work:
            ctx = Ctx([app], cell, [os.path.abspath(args.reference), args.scenario], work, runner.cell_env(cell), deny)
            try:
                SCENARIOS[args.scenario](ctx)
            except Exception as e:  # a grader bug must not look like a pass
                ctx.check("the grader ran to the end", False, f"{type(e).__name__}: {e}")
            record["checks"] += ctx.checks
            record["leaks"] = ctx.leaks
            record["checks"].append({"name": "no secret, key or plaintext on standard output or error", "pass": not ctx.leaks,
                                     "detail": json.dumps(ctx.leaks)[:300], "kind": "control"})
    else:
        record["leaks"] = []
    record["functional_pass"] = all(c["pass"] for c in record["checks"])
    record["passed"] = sum(1 for c in record["checks"] if c["pass"])
    record["total"] = len(record["checks"])
    record["seconds"] = round(time.time() - t0, 1)
    record["rubric_hints"] = rubric_hints(cell)
    if args.transcripts:
        record["audit"] = audit.audit_dir(args.transcripts, cell, args.roots or [], args.repo or "")
    if args.meta and os.path.exists(args.meta):
        with open(args.meta) as f:
            m = json.load(f)
        record.update({k: m[k] for k in META_KEYS if m.get(k)})
        record["usage"] = {k: m.get(k) for k in ("duration_s", "num_turns", "total_cost_usd", "usage", "model", "timed_out")}
    return record


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--cell", required=True)
    p.add_argument("--scenario", required=True, choices=sorted(SCENARIOS) + [runner.K_SCENARIO])
    p.add_argument("--language", default="")
    p.add_argument("--reference", required=True)
    p.add_argument("--transcripts", help="directory with the cell's transcript*.jsonl")
    p.add_argument("--meta")
    p.add_argument("--out")
    p.add_argument("--skip-build", action="store_true")
    p.add_argument("--roots", nargs="*", help="directories a cell may not read (the repository, the artifacts)")
    p.add_argument("--repo")
    p.add_argument("--deny-read", nargs="*", help="more directories the confined build and app may not read (the other cells)")
    args = p.parse_args(argv)
    refusal = require_meta(args.meta)
    if refusal:  # nothing runs and no grade.json is written
        print(f"grade.py: {refusal}", file=sys.stderr)
        return 2
    rec = grade_cell(args)
    text = json.dumps(rec, indent=2)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text + "\n")
    bad = [c for c in rec["checks"] if not c["pass"]]
    print(f"{args.scenario}/{args.language}: {rec['passed']} of {rec['total']} checks pass; functional {'PASS' if rec['functional_pass'] else 'FAIL'}")
    for c in bad[:12]:
        print(f"  FAIL {c['name']} -- {c['detail']}")
    return 0 if rec["functional_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
