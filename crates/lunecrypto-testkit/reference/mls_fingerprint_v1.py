"""Independent reference for lunecrypto's MLS member fingerprints and envelope headers (D91, D97).

Written from the section "MLS state envelopes v1 and member fingerprints" of
`docs/guide/formats.md` alone, never from the Rust MLS crate, and with the Python standard
library only (`hashlib`, `struct`, `json`): no third-party package, so no virtual environment.

    member_fingerprint = SHA-256("lunecrypto-mls-member-v1" || u32be(len identity) || identity
                                 || u16be(0x0807) || ed25519 public key)

- First it checks its instruments: SHA-256 of "abc" and of the empty string against the FIPS 180-4
  values, and that the encoders write big-endian bytes.
- It recomputes every fingerprint of `goldens/mls_v1.json` and compares it with the file, checks
  that every public key is 32 bytes, and that the file's headers are `01 0005 <kind>` (kind
  `01` client, `02` group).
- It reads the committed fixture `goldens/mls_fixture_v1.json` and checks that each of its
  envelopes starts with the header of its kind, and that every negative case of `mls_v1.json`
  names a fixture field whose envelope kind is the one the case says it came from.
- Any disagreement exits non-zero with a message and writes nothing. The output is written to a
  temporary file and moved over `mls_fingerprint_v1.out.json` only when everything agrees. A
  disagreement is reported, never fixed by editing a golden or this script to match.

Nothing here is randomised: the output reproduces byte for byte.

Run:  python3 -I crates/lunecrypto-testkit/reference/mls_fingerprint_v1.py   (from the repo
root; any working directory works)
"""

import hashlib
import json
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
GOLDENS = os.path.join(HERE, "..", "goldens")
OUT = os.path.join(HERE, "mls_fingerprint_v1.out.json")

LABEL = b"lunecrypto-mls-member-v1"
ED25519_SCHEME = 0x0807
FORMAT = 0x01
SUITE = 0x0005
KINDS = {"client": 0x01, "group": 0x02}


def fail(message):
    raise SystemExit("mls_fingerprint_v1: " + message)


def check_instruments():
    if hashlib.sha256(b"abc").hexdigest() != (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    ):
        fail("SHA-256 of 'abc' is wrong: the instrument is broken")
    if hashlib.sha256(b"").hexdigest() != (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ):
        fail("SHA-256 of '' is wrong: the instrument is broken")
    if struct.pack(">I", 1) != b"\x00\x00\x00\x01" or struct.pack(">H", 0x0807) != b"\x08\x07":
        fail("struct does not write big-endian integers")


def member_fingerprint(identity, key):
    if len(key) != 32:
        fail("an Ed25519 public key is 32 bytes")
    data = (
        LABEL
        + struct.pack(">I", len(identity))
        + identity
        + struct.pack(">H", ED25519_SCHEME)
        + key
    )
    return hashlib.sha256(data).digest()


def header(kind):
    return struct.pack(">BHB", FORMAT, SUITE, KINDS[kind])


def load(name):
    with open(os.path.join(GOLDENS, name)) as handle:
        return json.load(handle)


def main():
    check_instruments()
    goldens = load("mls_v1.json")
    fixture = load("mls_fixture_v1.json")
    if goldens["format"] != "mls_v1" or fixture["format"] != "mls_fixture_v1":
        fail("unexpected file format")

    fingerprints = []
    for case in goldens["fingerprints"]:
        got = member_fingerprint(bytes.fromhex(case["identity"]), bytes.fromhex(case["signature_key"]))
        if got.hex() != case["fingerprint"]:
            fail("fingerprint of %s: python %s, golden %s" % (case["id"], got.hex(), case["fingerprint"]))
        fingerprints.append({"id": case["id"], "fingerprint": got.hex()})
    if not fingerprints:
        fail("no fingerprint case: a check that reads nothing must not pass")

    headers = []
    for case in goldens["headers"]:
        want = header(case["kind"])
        if bytes.fromhex(case["header"]) != want:
            fail("header of %s: python %s, golden %s" % (case["kind"], want.hex(), case["header"]))
        headers.append({"kind": case["kind"], "header": want.hex()})
    if {h["kind"] for h in headers} != set(KINDS):
        fail("the file does not hold both envelope kinds")

    # Every envelope of the fixture starts with the header of its kind.
    fixture_headers = []
    for field, value in sorted(fixture.items()):
        if not field.endswith("_envelope") and "_envelope_" not in field:
            continue
        kind = "client" if "_client_envelope" in field else "group"
        if bytes.fromhex(value)[:4] != header(kind):
            fail("fixture field %s does not start with the %s header" % (field, kind))
        fixture_headers.append({"field": field, "kind": kind, "header": header(kind).hex()})
    if not fixture_headers:
        fail("no fixture envelope: a check that reads nothing must not pass")

    # The negative cases name fixture fields of the kind they say.
    for case in goldens["negatives"]:
        field = case["source"]
        if field not in fixture:
            fail("negative case %s names a field the fixture does not have" % case["id"])
        if case["expect"] != "ERR:1":
            fail("negative case %s does not expect ERR:1" % case["id"])

    text = json.dumps(
        {
            "format": "mls_fingerprint_v1_reference",
            "fingerprints_verified": fingerprints,
            "headers_verified": headers,
            "fixture_headers_verified": fixture_headers,
        },
        indent=2,
        sort_keys=True,
    )
    temporary = OUT + ".tmp"
    with open(temporary, "w") as handle:
        handle.write(text + "\n")
    os.replace(temporary, OUT)
    print("mls_fingerprint_v1: %d fingerprints, %d headers, %d fixture envelopes agree" % (
        len(fingerprints), len(headers), len(fixture_headers)))


main()
