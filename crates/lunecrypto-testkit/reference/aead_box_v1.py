"""Independent reference for the lunecrypto AEAD box v1 (plan D31, D37).

Written from the format text only, not from the Rust code:

    box = 0x01 || suite (u16 BE) || nonce || AEAD(key, nonce, aad = header(3) || caller_aad, plaintext)

where the AEAD output is `ciphertext || tag(16)` and the header is the first three bytes
of the box. Suites: 0x0001 XChaCha20-Poly1305 (24-byte nonce), 0x0002 AES-256-GCM
(12-byte nonce).

It reads only the inputs of ../goldens/aead_box_v1.json (suite, key, nonce, aad,
plaintext), recomputes every box with pyca `cryptography` (AES-GCM) and PyNaCl
(XChaCha20-Poly1305), and writes aead_box_v1.out.json next to this file. It never reads
the golden `box` values.

Run:  python3 -I reference/aead_box_v1.py   (from crates/lunecrypto-testkit)
"""

import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt

HERE = os.path.dirname(os.path.abspath(__file__))
GOLDENS = os.path.join(HERE, "..", "goldens", "aead_box_v1.json")
OUT = os.path.join(HERE, "aead_box_v1.out.json")

VERSION = 0x01
SUITE_XCHACHA20POLY1305 = 0x0001
SUITE_AES256GCM = 0x0002
NONCE_LEN = {SUITE_XCHACHA20POLY1305: 24, SUITE_AES256GCM: 12}


def seal(suite, key, nonce, aad, plaintext):
    if suite not in NONCE_LEN:
        raise ValueError("unknown suite %#06x" % suite)
    if len(nonce) != NONCE_LEN[suite]:
        raise ValueError("wrong nonce length for suite %#06x" % suite)
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    header = bytes([VERSION]) + suite.to_bytes(2, "big")
    full_aad = header + aad
    if suite == SUITE_XCHACHA20POLY1305:
        body = crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, full_aad, nonce, key)
    else:
        body = AESGCM(key).encrypt(nonce, plaintext, full_aad)
    return header + nonce + body


def main():
    with open(GOLDENS, encoding="utf-8") as f:
        goldens = json.load(f)
    if goldens["format"] != "aead_box_v1" or not goldens["cases"]:
        raise SystemExit("not an aead_box_v1 goldens file, or it has no cases")
    cases = []
    for case in goldens["cases"]:
        sealed = seal(
            case["suite"],
            bytes.fromhex(case["key"]),
            bytes.fromhex(case["nonce"]),
            bytes.fromhex(case["aad"]),
            bytes.fromhex(case["plaintext"]),
        )
        cases.append({"id": case["id"], "box": sealed.hex()})
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump({"format": "aead_box_v1", "reference": "aead_box_v1.py", "cases": cases}, f, indent=2)
        f.write("\n")
    print("wrote %d boxes to %s" % (len(cases), OUT))


if __name__ == "__main__":
    main()
