"""Independent reference for lunecrypto's Ed25519 seeds and signatures (RFC 8032).

The vendored Wycheproof file pins verification only. This script pins the other half
through libsodium (PyNaCl), never through the Rust code:

- seed -> public key: `crypto_sign_seed_keypair` (RFC 8032 section 5.1.5);
- signing: `crypto_sign` (deterministic, empty context, section 5.1.6), keeping the
  64-byte signature (`R || S`), each checked with `crypto_sign_open` and refused by it
  after one flipped signature bit.

Seeds and messages come from fixed formulas below (no randomness), so the output
reproduces byte for byte. The Rust test
`cargo test -p lunecrypto-testkit --test ed25519_reference` asserts that
`lunecrypto::sign::ed25519::verifying_key` and `sign` give exactly these bytes and that
`verify` accepts them.

Run:  python3 -I crates/lunecrypto-testkit/reference/ed25519_sign.py   (from the repo root;
any working directory works)
"""

import json
import os

from nacl import bindings as sodium
from nacl.exceptions import BadSignatureError

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "ed25519_sign.out.json")

# Seeds: all-zero, all-0xff, and three from a fixed formula.
SEEDS = [("zero", bytes(32)), ("ff", bytes([0xFF] * 32))] + [
    ("formula-%d" % i, bytes((31 * i + 7 * j + 0x11) % 256 for j in range(32))) for i in range(3)
]
MESSAGES = [
    ("empty", b""),
    ("abc", b"abc"),
    ("one-byte-ff", b"\xff"),
    ("pattern-1000", bytes((3 * k + 1) % 256 for k in range(1000))),
]


def sign(seed, msg):
    public_key, secret_key = sodium.crypto_sign_seed_keypair(seed)
    signed = sodium.crypto_sign(msg, secret_key)
    signature = signed[: sodium.crypto_sign_BYTES]
    if signed[sodium.crypto_sign_BYTES :] != msg:
        raise SystemExit("crypto_sign did not return signature || message")
    if sodium.crypto_sign_open(signed, public_key) != msg:
        raise SystemExit("libsodium refuses its own signature")
    flipped = bytes([signature[0] ^ 1]) + signature[1:] + msg
    try:
        sodium.crypto_sign_open(flipped, public_key)
    except BadSignatureError:
        pass
    else:
        raise SystemExit("libsodium accepts a flipped signature")
    return public_key, signature


# gitleaks flags hex test seeds as keys; JSON has no comments, so the marker rides on the
# same line as the seed.
SEED_NOTE = "test seed, not a secret; gitleaks:allow"


def case_text(c):
    d = json.dumps
    return (
        '    {\n      "id": %s,\n      "seed": %s, "seed_note": %s,\n'
        '      "public_key": %s,\n      "msg": %s,\n      "signature": %s\n    }'
        % (d(c["id"]), d(c["seed"]), d(SEED_NOTE), d(c["public_key"]), d(c["msg"]), d(c["signature"]))
    )


def main():
    if sodium.crypto_sign_SEEDBYTES != 32 or sodium.crypto_sign_BYTES != 64:
        raise SystemExit("unexpected libsodium Ed25519 sizes")
    cases = []
    for seed_name, seed in SEEDS:
        for msg_name, msg in MESSAGES:
            public_key, signature = sign(seed, msg)
            cases.append(
                {
                    "id": "%s/%s" % (seed_name, msg_name),
                    "seed": seed.hex(),
                    "public_key": public_key.hex(),
                    "msg": msg.hex(),
                    "signature": signature.hex(),
                }
            )
    text = (
        '{\n  "format": "ed25519_sign_v1",\n  "reference": "ed25519_sign.py",\n  "cases": [\n%s\n  ]\n}\n'
        % ",\n".join(case_text(c) for c in cases)
    )
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print("wrote %d libsodium Ed25519 cases to %s" % (len(cases), OUT))


if __name__ == "__main__":
    main()
