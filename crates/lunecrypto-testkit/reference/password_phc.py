"""Independent reference for lunecrypto's Argon2id PHC strings (plan D43, D50).

Two checks, both through libsodium (PyNaCl), never through the Rust code:

1. Every PHC string in ../goldens/password_phc_v1.json (written by the library) verifies
   with libsodium's own `crypto_pwhash_str_verify` for its password, and a wrong password
   does not. Each verified golden (`id`, `password`, `phc`, as read from the goldens file)
   is written to the output as `goldens_verified`, so the Rust test can check that the
   strings libsodium verified are the strings in the goldens file.
2. libsodium-made strings for lunecrypto to accept. libsodium's `crypto_pwhash_str` draws
   its salt itself, so its output is not reproducible; instead each string is the raw
   libsodium Argon2id output (`crypto_pwhash`, fixed salt, OPSLIMIT_INTERACTIVE /
   MEMLIMIT_INTERACTIVE, which fit D43's bounds) written in the PHC format below, and each
   is checked with `crypto_pwhash_str_verify` before it is written. One random-salt
   `crypto_pwhash_str` string is made at run time to check that libsodium writes the same
   prefix as this script (it is not written out).

PHC format (P-H-C/phc-string-format):

    $argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<B64 salt>$<B64 hash>

with B64 = standard base64 alphabet, no padding.

Writes password_phc.out.json next to this file; the Rust test
`cargo test -p lunecrypto-testkit --test goldens` checks that `lunecrypto::password::verify`
accepts every string there and refuses each with a wrong password.

Run:  python3 -I crates/lunecrypto-testkit/reference/password_phc.py   (from the repo root;
any working directory works)
"""

import base64
import json
import os

from nacl import bindings as sodium
from nacl.exceptions import InvalidkeyError

HERE = os.path.dirname(os.path.abspath(__file__))
GOLDENS = os.path.join(HERE, "..", "goldens", "password_phc_v1.json")
OUT = os.path.join(HERE, "password_phc.out.json")

ALG = sodium.crypto_pwhash_ALG_ARGON2ID13
OPSLIMIT = sodium.crypto_pwhash_argon2id_OPSLIMIT_INTERACTIVE
MEMLIMIT = sodium.crypto_pwhash_argon2id_MEMLIMIT_INTERACTIVE
LANES = 1  # libsodium always uses one lane

PASSWORDS = [
    ("empty", b""),
    ("ascii", b"correct horse battery staple"),
    ("non-ascii", "pässwörd ✓ 密码".encode("utf-8")),
    ("binary-64", bytes((i * 7 + 200) % 256 for i in range(64))),
]
# Output lengths: libsodium's usual 32, D43's lower edge 16, and 48 (a 64-byte hash would
# make the string longer than the 127 bytes PyNaCl's crypto_pwhash_str_verify accepts).
OUTPUT_LENS = [32, 16, 48]


def b64(data):
    return base64.b64encode(data).decode("ascii").rstrip("=")


def phc(m_kib, t, p, salt, digest):
    return "$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s" % (m_kib, t, p, b64(salt), b64(digest))


def sodium_verifies(string, password):
    try:
        return sodium.crypto_pwhash_str_verify(string.encode("ascii"), password)
    except InvalidkeyError:
        return False


def check_goldens():
    with open(GOLDENS, encoding="utf-8") as f:
        goldens = json.load(f)
    if goldens["format"] != "password_phc_v1" or not goldens["cases"]:
        raise SystemExit("not a password_phc_v1 goldens file, or it has no cases")
    verified = []
    for case in goldens["cases"]:
        password = bytes.fromhex(case["password"])
        if not sodium_verifies(case["phc"], password):
            raise SystemExit("libsodium refuses golden %s" % case["id"])
        if sodium_verifies(case["phc"], password + b"x"):
            raise SystemExit("libsodium accepts a wrong password for golden %s" % case["id"])
        verified.append({"id": case["id"], "password": case["password"], "phc": case["phc"]})
    return verified


def check_prefix():
    made = sodium.crypto_pwhash_str_alg(b"prefix check", OPSLIMIT, MEMLIMIT, ALG).decode("ascii")
    expected = "$argon2id$v=19$m=%d,t=%d,p=%d$" % (MEMLIMIT // 1024, OPSLIMIT, LANES)
    if not made.startswith(expected):
        raise SystemExit("libsodium writes %r, this script %r" % (made[: len(expected)], expected))


# gitleaks flags hex test passwords as keys; JSON has no comments, so the marker rides on
# the same line as the password.
PASSWORD_NOTE = "test password, not a secret; gitleaks:allow"


def case_text(c):
    d = json.dumps
    return (
        '    {\n      "id": %s,\n      "password": %s, "password_note": %s,\n      "phc": %s\n    }'
        % (d(c["id"]), d(c["password"]), d(PASSWORD_NOTE), d(c["phc"]))
    )


def to_text(goldens_verified, cases):
    """JSON, one member per line, the note on each password line, a trailing newline."""
    return (
        '{\n  "format": "password_phc_v1",\n  "reference": "password_phc.py",\n'
        '  "goldens_verified": [\n%s\n  ],\n  "cases": [\n%s\n  ]\n}\n'
        % (",\n".join(case_text(c) for c in goldens_verified), ",\n".join(case_text(c) for c in cases))
    )


def main():
    goldens_verified = check_goldens()
    check_prefix()
    cases = []
    for out_len in OUTPUT_LENS:
        for index, (name, password) in enumerate(PASSWORDS):
            if out_len != 32 and name != "ascii":
                continue
            salt = bytes((0x40 + 16 * index + out_len + i) % 256 for i in range(16))
            digest = sodium.crypto_pwhash_alg(out_len, password, salt, OPSLIMIT, MEMLIMIT, ALG)
            string = phc(MEMLIMIT // 1024, OPSLIMIT, LANES, salt, digest)
            if not sodium_verifies(string, password):
                raise SystemExit("libsodium refuses its own string for %s" % name)
            cases.append({"id": "%s-out%d" % (name, out_len), "password": password.hex(), "phc": string})
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(to_text(goldens_verified, cases))
    print("verified %d goldens; wrote %d libsodium strings to %s" % (len(goldens_verified), len(cases), OUT))


if __name__ == "__main__":
    main()
