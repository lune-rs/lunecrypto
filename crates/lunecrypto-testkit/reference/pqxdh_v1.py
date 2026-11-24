"""Independent reference for the lunecrypto session objects v1, suite 0x0004 (plan D26).

Written from the PQXDH specification (Signal, Revision 3, sections 2 and 3), the Double Ratchet
specification (section 3.3 and 7.1), the Olm specification (docs/olm.md) and the section
"Session objects v1" of docs/guide/formats.md alone. It was written without reading the Rust
crate, and it shares no code with it.

What it does
------------
1. Instrument checks: RFC 5869 test case 1 for the HKDF written here, the RFC 8032 empty-message
   signature, and kyber-py 1.2.0 against vendored NIST ACVP ML-KEM-1024 cases (encapsulation,
   decapsulation, and the key derivation from a 64-byte seed `d || z`).
2. For both scenarios of ../goldens/session_v1.json (`one-time`, `last-resort`):
   - parses the bundle and verifies its three strict Ed25519 signatures;
   - parses both initial messages, verifies Alice's identity self-signature;
   - decapsulates with Bob's ML-KEM seed, recomputes SK, k0, R, (R1, C1) with Bob's secrets and
     compares them with the file's test-only intermediates;
   - opens each initial box with the recomputed AD, parses the inner Olm v1 message, rebuilds the
     message key from C1 and checks the MAC, decrypts, and compares the plaintext;
   - recomputes the session id and both fingerprints;
   - opens every envelope of the file (account before/after accept, Bob's two session envelopes,
     Alice's) with the store key and checks the inner layouts of formats.md field by field
     against the other values of the file.
3. Cross-produces one initial message per scenario (with and without an OPK) as a fresh Alice from
   this process's own randomness, with an Olm v1 inner message on chain C1, index 0. The Rust
   test makes Bob accept them. This section differs on every run, by design.
4. Writes pqxdh_v1.out.json next to this file, through a temporary file and a rename. Any
   disagreement is printed and the script exits non-zero without writing anything: a
   disagreement is reported, never fixed by editing a golden or this script to match.

Not covered: the ratchet fixture (goldens/session_ratchet_fixture_v1.json): its bytes come from
vodozemac's own randomness and are only ever decrypted by the library.

Run (documented venv, see README.md):  python3 -I reference/pqxdh_v1.py
"""

import hashlib
import hmac
import json
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from kyber_py.ml_kem import ML_KEM_1024
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)

HERE = os.path.dirname(os.path.abspath(__file__))
TESTKIT = os.path.join(HERE, "..")
GOLDENS = os.path.join(TESTKIT, "goldens", "session_v1.json")
ACVP_ENCAP_DECAP = os.path.join(
    TESTKIT, "vectors", "acvp", "ML-KEM-encapDecap-FIPS203", "internalProjection.json"
)
ACVP_KEYGEN = os.path.join(
    TESTKIT, "vectors", "acvp", "ML-KEM-keyGen-FIPS203", "internalProjection.json"
)
OUT = os.path.join(HERE, "pqxdh_v1.out.json")

# ---- Constants of the format (formats.md, "Session objects v1") --------------------------------

VERSION = 0x01
SUITE = 0x0004
KIND_BUNDLE, KIND_INITIAL, KIND_NORMAL, KIND_SESSION, KIND_ACCOUNT = 1, 2, 3, 4, 5


def header(kind):
    return bytes([VERSION]) + SUITE.to_bytes(2, "big") + bytes([kind])


LABEL_IDENTITY = b"lunecrypto-pqxdh-v1 identity"
LABEL_SPK = b"lunecrypto-pqxdh-v1 spk"
LABEL_PQPK = b"lunecrypto-pqxdh-v1 pqpk"
LABEL_FINGERPRINT = b"lunecrypto-pqxdh-v1 fingerprint"
LABEL_SESSION = b"lunecrypto-pqxdh-v1 session"
INFO_KDF = b"lunecrypto-pqxdh-v1_CURVE25519_SHA-256_ML-KEM-1024"
INFO_K0 = b"lunecrypto-pqxdh-v1 initial-aead"
INFO_ROOT = b"lunecrypto-pqxdh-v1 olm-root"

TYPE_EC, TYPE_KEM, TYPE_IDENTITY = 0x01, 0x02, 0x03
KEM_EK_LEN, KEM_CT_LEN, KEM_SEED_LEN = 1568, 1568, 64
BOX_HEADER = b"\x01\x00\x01"  # AEAD box v1, suite 0x0001 (XChaCha20-Poly1305)
BOX_NONCE_LEN, BOX_TAG_LEN = 24, 16

ED25519_L = 2**252 + 27742317777372353535851937790883648493

# The seven encodings that are the small-order points of Curve25519's group (the top bit of the
# last byte, a sign, is ignored). A strict verifier refuses a public key or R equal to any.
SMALL_ORDER = {
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
}


class Disagreement(Exception):
    """The reference and the library (or the format text) do not agree."""


def need(condition, message):
    if not condition:
        raise Disagreement(message)


# ---- Primitives, written here from RFC 5869, RFC 7748, RFC 8032 and FIPS 203 ------------------


def hmac_sha256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf(salt, ikm, info, length):
    """HKDF-SHA-256 (RFC 5869): Extract then Expand."""
    prk = hmac_sha256(salt if salt else bytes(32), ikm)
    return hkdf_expand(prk, info, length)


def hkdf_expand(prk, info, length):
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac_sha256(prk, block + info + bytes([counter]))
        okm += block
        counter += 1
    return okm[:length]


def x25519_public(secret):
    return X25519PrivateKey.from_private_bytes(secret).public_key().public_bytes_raw()


def x25519(secret, public):
    """RFC 7748 X25519; an all-zero output is an error."""
    out = X25519PrivateKey.from_private_bytes(secret).exchange(
        X25519PublicKey.from_public_bytes(public)
    )
    need(out != bytes(32), "X25519 produced an all-zero output")
    return out


def ed25519_public(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def ed25519_sign(seed, message):
    return Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def small_order(encoded):
    masked = encoded[:31] + bytes([encoded[31] & 0x7F])
    return masked in SMALL_ORDER


def ed25519_verify_strict(public, signature, message):
    """RFC 8032 pure Ed25519, empty context, strict: refuses a small-order public key or R, and
    a non-canonical S (S >= L)."""
    if len(public) != 32 or len(signature) != 64:
        return False
    if small_order(public) or small_order(signature[:32]):
        return False
    if int.from_bytes(signature[32:], "little") >= ED25519_L:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def box_seal(key, nonce, plaintext, caller_aad):
    """AEAD box v1, suite 0x0001: 01 00 01 || nonce || ciphertext || tag, aad = header || aad."""
    body = crypto_aead_xchacha20poly1305_ietf_encrypt(
        plaintext, BOX_HEADER + caller_aad, nonce, key
    )
    return BOX_HEADER + nonce + body


def box_open(key, box, caller_aad):
    need(len(box) >= 3 + BOX_NONCE_LEN + BOX_TAG_LEN, "box too short")
    need(box[:3] == BOX_HEADER, "box header is not 01 00 01")
    nonce = box[3 : 3 + BOX_NONCE_LEN]
    try:
        return crypto_aead_xchacha20poly1305_ietf_decrypt(
            box[3 + BOX_NONCE_LEN :], BOX_HEADER + caller_aad, nonce, key
        )
    except Exception as e:  # nacl raises RuntimeError on a failed tag
        raise Disagreement("the box does not open: %s" % e)


# ---- Encodings and signed messages --------------------------------------------------------------


def encode_ec(public):
    need(len(public) == 32, "X25519 public key is not 32 bytes")
    return bytes([TYPE_EC]) + public


def encode_kem(ek):
    need(len(ek) == KEM_EK_LEN, "ML-KEM-1024 key is not 1568 bytes")
    return bytes([TYPE_KEM]) + ek


def identity_key(ed_public, x_public):
    return bytes([TYPE_IDENTITY]) + ed_public + x_public


def u32(n):
    return n.to_bytes(4, "big")


def fingerprint(ik):
    return hashlib.sha256(LABEL_FINGERPRINT + ik).digest()


def session_id(h):
    return hashlib.sha256(LABEL_SESSION + h).digest()


def identity_message(ik):
    return LABEL_IDENTITY + ik


def spk_message(spk_id, spk_enc):
    return LABEL_SPK + u32(spk_id) + spk_enc


def pqpk_message(pq_id, pq_enc):
    return LABEL_PQPK + u32(pq_id) + pq_enc


# ---- Cursor over a byte string, for fixed-field layouts -----------------------------------------


class Cursor:
    def __init__(self, data, what):
        self.data, self.pos, self.what = data, 0, what

    def take(self, n):
        need(self.pos + n <= len(self.data), "%s: truncated at %d" % (self.what, self.pos))
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return int.from_bytes(self.take(2), "big")

    def u32(self):
        return int.from_bytes(self.take(4), "big")

    def done(self):
        need(self.pos == len(self.data), "%s: %d trailing bytes" % (self.what, len(self.data) - self.pos))


# ---- Bundle and initial message (formats.md: "Prekey bundle", "Initial message") ----------------


def parse_signed_identity_fields(ik, sig):
    need(len(ik) == 65 and ik[0] == TYPE_IDENTITY, "identity key is not 03 || 32 || 32")
    need(
        ed25519_verify_strict(ik[1:33], sig, identity_message(ik)),
        "identity self-signature does not verify",
    )


def parse_bundle(b):
    """Parses a prekey bundle (kind 0x01) and verifies its three signatures."""
    need(len(b) in (1872, 1909), "bundle length %d" % len(b))
    need(b[:4] == header(KIND_BUNDLE), "bundle header")
    ik, ik_sig = b[4:69], b[69:133]
    spk_id = int.from_bytes(b[133:137], "big")
    spk_enc, spk_sig = b[137:170], b[170:234]
    pq_id = int.from_bytes(b[234:238], "big")
    pq_enc, pq_sig = b[238:1807], b[1807:1871]
    flag = b[1871]
    need(flag in (0, 1), "opk_flag %d" % flag)
    need((flag == 0) == (len(b) == 1872), "opk_flag does not match the length")
    need(spk_enc[0] == TYPE_EC and pq_enc[0] == TYPE_KEM, "prekey type bytes")
    parse_signed_identity_fields(ik, ik_sig)
    ed_pub = ik[1:33]
    need(
        ed25519_verify_strict(ed_pub, spk_sig, spk_message(spk_id, spk_enc)),
        "signed prekey signature does not verify",
    )
    need(
        ed25519_verify_strict(ed_pub, pq_sig, pqpk_message(pq_id, pq_enc)),
        "PQ prekey signature does not verify",
    )
    out = {
        "ik": ik,
        "ik_sig": ik_sig,
        "spk_id": spk_id,
        "spk_enc": spk_enc,
        "pq_id": pq_id,
        "pq_enc": pq_enc,
        "opk_id": None,
        "opk_enc": None,
    }
    if flag == 1:
        out["opk_id"] = int.from_bytes(b[1872:1876], "big")
        out["opk_enc"] = b[1876:1909]
        need(out["opk_enc"][0] == TYPE_EC, "one-time prekey type byte")
    return out


def parse_initial(m):
    """Parses an initial message (kind 0x02) up to the box; verifies Alice's self-signature."""
    need(len(m) >= 1743 + len(BOX_HEADER) + BOX_NONCE_LEN + BOX_TAG_LEN, "initial message too short")
    need(m[:4] == header(KIND_INITIAL), "initial message header")
    ik_a, sig = m[4:69], m[69:133]
    ek_enc = m[133:166]
    ct = m[166:1734]
    spk_id = int.from_bytes(m[1734:1738], "big")
    pq_id = int.from_bytes(m[1738:1742], "big")
    flag = m[1742]
    need(flag in (0, 1), "opk_flag %d" % flag)
    need(ek_enc[0] == TYPE_EC, "EK_A type byte")
    parse_signed_identity_fields(ik_a, sig)
    h_len = 1743
    opk_id = None
    if flag == 1:
        opk_id = int.from_bytes(m[1743:1747], "big")
        h_len = 1747
    need(len(m) - h_len >= 3 + BOX_NONCE_LEN + BOX_TAG_LEN, "no room for a box")
    return {
        "ik_a": ik_a,
        "sig": sig,
        "ek_enc": ek_enc,
        "ct": ct,
        "spk_id": spk_id,
        "pq_id": pq_id,
        "opk_id": opk_id,
        "h": m[:h_len],
        "box": m[h_len:],
    }


def box_aad(ik_a, ik_b, pq_enc, h):
    """caller aad = IK_A || IK_B || EncodeKEM(PQPK_B) || H (formats.md, "Initial message")."""
    return ik_a + ik_b + pq_enc + h


# ---- Key agreement (formats.md "Key agreement", PQXDH section 3.3) ------------------------------


def sk_from_parts(dhs, ss):
    """SK = HKDF(salt = 0 * 32, ikm = 0xFF * 32 || DH1 || DH2 || DH3 [|| DH4] || SS, info, 32)."""
    return hkdf(bytes(32), b"\xff" * 32 + b"".join(dhs) + ss, INFO_KDF, 32)


def schedule(sk):
    return hkdf_expand(sk, INFO_K0, 32), hkdf_expand(sk, INFO_ROOT, 32)


def olm_ratchet(root, dh_output):
    """(R1, C1) = HKDF(salt = R, ikm = DH, info = "OLM_RATCHET", L = 64)."""
    out = hkdf(root, dh_output, b"OLM_RATCHET", 64)
    return out[:32], out[32:]


# ---- The inner Olm message (formats.md "The inner Olm message", olm.md) -------------------------


def varint(n):
    out = bytearray()
    while True:
        low, n = n & 0x7F, n >> 7
        out.append(low | (0x80 if n else 0))
        if not n:
            return bytes(out)


def read_varint(data, pos):
    value, shift = 0, 0
    while True:
        need(pos < len(data) and shift < 35, "bad varint")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            need(byte != 0 or shift == 7, "non-minimal varint")
            return value, pos


def olm_message_keys(chain_key, index):
    """Walks C_0 = chain_key to C_index, with M_i = HMAC(C_i, 0x01), C_(i+1) = HMAC(C_i, 0x02);
    returns (aes_key, mac_key, iv) of message `index`."""
    chain = chain_key
    for _ in range(index):
        chain = hmac_sha256(chain, b"\x02")
    message_key = hmac_sha256(chain, b"\x01")
    keys = hkdf(b"\x00", message_key, b"OLM_KEYS", 80)
    return keys[:32], keys[32:64], keys[64:80]


def olm_build(ratchet_pub, index, chain_key, plaintext):
    aes_key, mac_key, iv = olm_message_keys(chain_key, index)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    body = (
        b"\x03"
        + b"\x0a\x20"
        + ratchet_pub
        + b"\x10"
        + varint(index)
        + b"\x22"
        + varint(len(ciphertext))
        + ciphertext
    )
    return body + hmac_sha256(mac_key, body)[:8]


def olm_parse(m):
    need(len(m) >= 1 + 34 + 2 + 2 + 8, "olm message too short")
    need(m[0] == 0x03, "olm version byte %#x (suite 0x0004 has the 8-byte MAC only)" % m[0])
    need(m[1:3] == b"\x0a\x20", "olm ratchet key tag")
    ratchet = m[3:35]
    need(m[35] == 0x10, "olm chain index tag")
    index, pos = read_varint(m, 36)
    need(m[pos] == 0x22, "olm ciphertext tag")
    length, pos = read_varint(m, pos + 1)
    ciphertext = m[pos : pos + length]
    pos += length
    need(len(m) - pos == 8, "olm message: %d bytes after the ciphertext, want the 8-byte MAC" % (len(m) - pos))
    return {"ratchet": ratchet, "index": index, "ciphertext": ciphertext, "body": m[:pos], "mac": m[pos:]}


def olm_open(m, chain_key):
    parsed = olm_parse(m)
    aes_key, mac_key, iv = olm_message_keys(chain_key, parsed["index"])
    expected = hmac_sha256(mac_key, parsed["body"])[:8]
    need(hmac.compare_digest(expected, parsed["mac"]), "olm MAC does not verify")
    need(len(parsed["ciphertext"]) % 16 == 0 and parsed["ciphertext"], "olm ciphertext length")
    decryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(parsed["ciphertext"]) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return parsed, unpadder.update(padded) + unpadder.finalize()


# ---- Envelopes (formats.md "Envelopes") ----------------------------------------------------------


def envelope_open(store_key, envelope, kind):
    need(envelope[:4] == header(kind), "envelope header is not kind %#x" % kind)
    return box_open(store_key, envelope[4:], envelope[:4])


def envelope_seal(store_key, kind, inner, nonce):
    head = header(kind)
    return head + box_seal(store_key, nonce, inner, head)


def decode_account(inner):
    c = Cursor(inner, "account inner")
    acc = {
        "identity_signing": c.take(32),
        "identity_dh": c.take(32),
        "identity_signature": c.take(64),
        "next_id": c.u32(),
        "generations": [],
    }
    gen_count = c.u16()
    need(1 <= gen_count <= 4, "generation count %d" % gen_count)
    for _ in range(gen_count):
        gen = {
            "spk_id": c.u32(),
            "spk": c.take(32),
            "spk_signature": c.take(64),
            "pq_id": c.u32(),
            "pq_seed": c.take(64),
            "pq_signature": c.take(64),
            "replay": [],
        }
        replay_count = c.u16()
        need(replay_count <= 4096, "replay count %d" % replay_count)
        for _ in range(replay_count):
            gen["replay"].append(c.take(32))
        need(gen["replay"] == sorted(set(gen["replay"])), "replay entries not strictly increasing")
        acc["generations"].append(gen)
    opk_count = c.u16()
    need(opk_count <= 2048, "one-time key count %d" % opk_count)
    acc["opks"] = [(c.u32(), c.take(32)) for _ in range(opk_count)]
    pq_count = c.u16()
    need(pq_count <= 2048, "one-time PQ key count %d" % pq_count)
    acc["pqs"] = [(c.u32(), c.take(64)) for _ in range(pq_count)]
    c.done()
    for ids in ([i for i, _ in acc["opks"]], [i for i, _ in acc["pqs"]]):
        need(ids == sorted(set(ids)), "one-time ids not strictly increasing")
    all_ids = []
    for gen in acc["generations"]:
        all_ids += [gen["spk_id"], gen["pq_id"]]
    all_ids += [i for i, _ in acc["opks"]] + [i for i, _ in acc["pqs"]]
    need(len(all_ids) == len(set(all_ids)), "an id is used twice in the account")
    need(all(i < acc["next_id"] for i in all_ids), "an id is not below next_id")
    return acc


def encode_account(acc):
    out = acc["identity_signing"] + acc["identity_dh"] + acc["identity_signature"] + u32(acc["next_id"])
    out += len(acc["generations"]).to_bytes(2, "big")
    for gen in acc["generations"]:
        out += u32(gen["spk_id"]) + gen["spk"] + gen["spk_signature"]
        out += u32(gen["pq_id"]) + gen["pq_seed"] + gen["pq_signature"]
        out += len(gen["replay"]).to_bytes(2, "big") + b"".join(gen["replay"])
    out += len(acc["opks"]).to_bytes(2, "big") + b"".join(u32(i) + s for i, s in acc["opks"])
    out += len(acc["pqs"]).to_bytes(2, "big") + b"".join(u32(i) + s for i, s in acc["pqs"])
    return out


def decode_session(inner):
    c = Cursor(inner, "session inner")
    sess = {"role": c.u8(), "k0": c.take(32), "ad_prefix": c.take(1699)}
    need(sess["role"] in (1, 2), "role %d" % sess["role"])
    h_len = c.u16()
    need(h_len in (1743, 1747), "header_len %d" % h_len)
    sess["h"] = c.take(h_len)
    pickle_len = c.u32()
    need(pickle_len <= 1_048_576, "pickle length %d" % pickle_len)
    sess["pickle"] = c.take(pickle_len)
    c.done()
    return sess


def encode_session(sess):
    return (
        bytes([sess["role"]])
        + sess["k0"]
        + sess["ad_prefix"]
        + len(sess["h"]).to_bytes(2, "big")
        + sess["h"]
        + len(sess["pickle"]).to_bytes(4, "big")
        + sess["pickle"]
    )


# ---- Instrument checks ---------------------------------------------------------------------------


def check_instruments():
    # RFC 5869, Appendix A.1 (test case 1).
    okm = hkdf(
        bytes.fromhex("000102030405060708090a0b0c"),
        bytes.fromhex("0b" * 22),
        bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
        42,
    )
    need(
        okm.hex()
        == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        "HKDF does not match RFC 5869 test case 1",
    )
    # An empty salt, one zero byte and 32 zero bytes are the same HMAC key.
    need(
        hkdf(b"", b"ikm", b"info", 32) == hkdf(b"\x00", b"ikm", b"info", 32) == hkdf(bytes(32), b"ikm", b"info", 32),
        "HKDF zero-salt equivalence",
    )
    # RFC 8032, 7.1, TEST 1: empty message.
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    need(ed25519_public(seed) == public, "Ed25519 public key does not match RFC 8032")
    need(ed25519_sign(seed, b"") == signature, "Ed25519 signature does not match RFC 8032")
    need(ed25519_verify_strict(public, signature, b""), "strict verify refused the RFC 8032 signature")
    bad = bytearray(signature)
    bad[40] ^= 1
    need(not ed25519_verify_strict(public, bytes(bad), b""), "strict verify accepted a flipped signature")
    non_canonical = signature[:32] + (int.from_bytes(signature[32:], "little") + ED25519_L).to_bytes(32, "little")
    need(
        not ed25519_verify_strict(public, non_canonical, b""),
        "strict verify accepted S + L",
    )
    need(
        not ed25519_verify_strict(bytes.fromhex("01" + "00" * 31), signature, b""),
        "strict verify accepted a small-order public key",
    )
    # RFC 7748, 6.1.
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b_pub = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    shared = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    need(x25519(a, b_pub) == shared, "X25519 does not match RFC 7748 section 6.1")

    # kyber-py 1.2.0 against NIST ACVP ML-KEM-1024 (vendored, offline).
    with open(ACVP_ENCAP_DECAP, encoding="utf-8") as f:
        encap_decap = json.load(f)
    groups = {g["tgId"]: g for g in encap_decap["testGroups"]}
    encaps_group, decaps_group = groups[3], groups[6]
    need(
        encaps_group["parameterSet"] == "ML-KEM-1024" and encaps_group["function"] == "encapsulation",
        "ACVP group 3 is not ML-KEM-1024 encapsulation",
    )
    need(
        decaps_group["parameterSet"] == "ML-KEM-1024" and decaps_group["function"] == "decapsulation",
        "ACVP group 6 is not ML-KEM-1024 decapsulation",
    )
    for case in encaps_group["tests"][:3]:
        shared_secret, ciphertext = ML_KEM_1024._encaps_internal(
            bytes.fromhex(case["ek"]), bytes.fromhex(case["m"])
        )
        need(
            shared_secret.hex() == case["k"].lower() and ciphertext.hex() == case["c"].lower(),
            "kyber-py disagrees with ACVP ML-KEM-1024 encapsulation case %d" % case["tcId"],
        )
    for case in decaps_group["tests"]:
        got = ML_KEM_1024.decaps(bytes.fromhex(case["dk"]), bytes.fromhex(case["c"]))
        need(
            got.hex() == case["k"].lower(),
            "kyber-py disagrees with ACVP ML-KEM-1024 decapsulation case %d (%s)" % (case["tcId"], case["reason"]),
        )
    with open(ACVP_KEYGEN, encoding="utf-8") as f:
        keygen = json.load(f)
    group = [g for g in keygen["testGroups"] if g["parameterSet"] == "ML-KEM-1024"][0]
    for case in group["tests"][:3]:
        ek, dk = ML_KEM_1024.key_derive(bytes.fromhex(case["d"]) + bytes.fromhex(case["z"]))
        need(
            ek.hex() == case["ek"].lower() and dk.hex() == case["dk"].lower(),
            "kyber-py key_derive(d || z) disagrees with ACVP ML-KEM-1024 keyGen case %d" % case["tcId"],
        )
    # The box primitive round-trips and refuses a flipped bit.
    key, nonce = os.urandom(32), os.urandom(24)
    sealed = box_seal(key, nonce, b"probe", b"aad")
    need(box_open(key, sealed, b"aad") == b"probe", "box round trip")
    flipped = bytearray(sealed)
    flipped[-1] ^= 1
    try:
        box_open(key, bytes(flipped), b"aad")
    except Disagreement:
        pass
    else:
        raise Disagreement("the box instrument accepted a flipped tag")


# ---- Scenarios ------------------------------------------------------------------------------------


def hx(name, obj):
    return bytes.fromhex(obj[name])


def check_equal(problems, label, got, want):
    if isinstance(got, bytes):
        got = got.hex()
    if isinstance(want, bytes):
        want = want.hex()
    if got != want:
        problems.append("%s: reference %s, golden %s" % (label, got, want))


def verify_scenario(store_key, s, problems):
    """Recomputes everything of one scenario from Bob's secrets and the messages."""
    sid = s["id"]
    label = lambda what: "%s/%s" % (sid, what)  # noqa: E731
    bundle_bytes = hx("bundle", s)
    bundle = parse_bundle(bundle_bytes)
    bob_ik = bundle["ik"]
    check_equal(problems, label("bob_identity_key"), bob_ik, s["bob_identity_key"])
    check_equal(problems, label("bob_fingerprint"), fingerprint(bob_ik), s["bob_fingerprint"])

    # Bob's secrets belong to the bundle: the X25519 identity half, SPK, the PQ seed, the OPK.
    bob_dh_secret, spk_secret = hx("bob_identity_dh", s), hx("bob_spk", s)
    need(x25519_public(bob_dh_secret) == bob_ik[33:65], label("bob_identity_dh is not the identity's X25519 half"))
    need(encode_ec(x25519_public(spk_secret)) == bundle["spk_enc"], label("bob_spk is not the bundle's signed prekey"))
    pq_seed = hx("bob_pq_seed", s)
    need(len(pq_seed) == KEM_SEED_LEN, label("bob_pq_seed length"))
    pq_ek, pq_dk = ML_KEM_1024.key_derive(pq_seed)
    need(encode_kem(pq_ek) == bundle["pq_enc"], label("the PQ seed does not derive the bundle's PQ prekey"))
    opk_secret = hx("bob_opk", s)
    if bundle["opk_enc"] is None:
        need(opk_secret == b"", label("last-resort scenario has a one-time secret"))
    else:
        need(
            encode_ec(x25519_public(opk_secret)) == bundle["opk_enc"],
            label("bob_opk is not the bundle's one-time prekey"),
        )

    alice_ik_golden = hx("alice_identity_key", s)
    check_equal(problems, label("alice_fingerprint"), fingerprint(alice_ik_golden), s["alice_fingerprint"])

    parsed_messages, sks = [], []
    plaintexts = []
    for number in (1, 2):
        m = hx("initial_message_%d" % number, s)
        im = parse_initial(m)
        need(im["ik_a"] == alice_ik_golden, label("message %d: IK_A is not alice_identity_key" % number))
        need(im["spk_id"] == bundle["spk_id"] and im["pq_id"] == bundle["pq_id"], label("message %d: key ids" % number))
        need(im["opk_id"] == bundle["opk_id"], label("message %d: opk_id" % number))
        check_equal(problems, label("session_id (message %d)" % number), session_id(im["h"]), s["session_id"])
        # Key agreement, Bob's side.
        ek_a = im["ek_enc"][1:]
        ss = ML_KEM_1024.decaps(pq_dk, im["ct"])
        dhs = [
            x25519(spk_secret, alice_ik_golden[33:65]),  # DH1 = X25519(IK_A.x, SPK_B)
            x25519(bob_dh_secret, ek_a),  # DH2 = X25519(EK_A, IK_B.x)
            x25519(spk_secret, ek_a),  # DH3 = X25519(EK_A, SPK_B)
        ]
        if bundle["opk_enc"] is not None:
            dhs.append(x25519(opk_secret, ek_a))  # DH4 = X25519(EK_A, OPK_B)
        sk = sk_from_parts(dhs, ss)
        k0, root = schedule(sk)
        check_equal(problems, label("sk (message %d)" % number), sk, s["sk"])
        check_equal(problems, label("k0 (message %d)" % number), k0, s["k0"])
        check_equal(problems, label("r (message %d)" % number), root, s["r"])
        aad = box_aad(im["ik_a"], bob_ik, bundle["pq_enc"], im["h"])
        inner = box_open(k0, im["box"], aad)
        olm = olm_parse(inner)
        r1, c1 = olm_ratchet(root, x25519(spk_secret, olm["ratchet"]))
        check_equal(problems, label("r1 (message %d)" % number), r1, s["r1"])
        check_equal(problems, label("c1 (message %d)" % number), c1, s["c1"])
        olm_parsed, plaintext = olm_open(inner, c1)
        need(olm_parsed["index"] == number - 1, label("message %d: chain index %d" % (number, olm_parsed["index"])))
        check_equal(problems, label("plaintext_%d" % number), plaintext, s["plaintext_%d" % number])
        # A flipped bit anywhere in the box, or a changed AD, must not open.
        for tampered_aad in (aad[:-1] + bytes([aad[-1] ^ 1]), aad[1:]):
            try:
                box_open(k0, im["box"], tampered_aad)
            except Disagreement:
                continue
            raise Disagreement(label("a box opened under a changed AD"))
        parsed_messages.append(im)
        sks.append((sk, k0, root, r1, c1, olm["ratchet"], inner))
        plaintexts.append(plaintext)
    need(parsed_messages[0]["h"] == parsed_messages[1]["h"], label("the two messages have different H"))
    need(parsed_messages[0]["box"] != parsed_messages[1]["box"], label("the two boxes are equal"))
    sk, k0, root, r1, c1, a_pub, inner_1 = sks[0]
    inner_2 = sks[1][6]
    need(sks[0][5] == sks[1][5], label("the two messages use different ratchet keys"))
    h = parsed_messages[0]["h"]
    ad_prefix = alice_ik_golden + bob_ik + bundle["pq_enc"]

    # Envelopes.
    verify_envelopes(store_key, s, bundle, parsed_messages[0], ad_prefix, k0, h, problems)

    return {
        "id": sid,
        "bob_identity_key": bob_ik.hex(),
        "bob_fingerprint": fingerprint(bob_ik).hex(),
        "alice_fingerprint": fingerprint(alice_ik_golden).hex(),
        "session_id": session_id(h).hex(),
        "sk": sk.hex(),
        "k0": k0.hex(),
        "r": root.hex(),
        "r1": r1.hex(),
        "c1": c1.hex(),
        "ratchet_key": a_pub.hex(),
        "inner_1": inner_1.hex(),
        "inner_2": inner_2.hex(),
        "plaintext_1": plaintexts[0].hex(),
        "plaintext_2": plaintexts[1].hex(),
    }


def check_account_secrets(sid, label, acc, bundle, s):
    ik = identity_key(ed25519_public(acc["identity_signing"]), x25519_public(acc["identity_dh"]))
    need(ik == bundle["ik"], label("account identity is not the bundle's identity"))
    need(
        ed25519_verify_strict(ik[1:33], acc["identity_signature"], identity_message(ik)),
        label("the account's identity signature does not verify"),
    )
    need(acc["identity_dh"] == hx("bob_identity_dh", s), label("account identity_dh vs bob_identity_dh"))
    for gen in acc["generations"]:
        spk_enc = encode_ec(x25519_public(gen["spk"]))
        need(
            ed25519_verify_strict(ik[1:33], gen["spk_signature"], spk_message(gen["spk_id"], spk_enc)),
            label("a stored signed-prekey signature does not verify"),
        )
        pq_ek, _ = ML_KEM_1024.key_derive(gen["pq_seed"])
        need(
            ed25519_verify_strict(ik[1:33], gen["pq_signature"], pqpk_message(gen["pq_id"], encode_kem(pq_ek))),
            label("a stored PQ-prekey signature does not verify"),
        )
    current = acc["generations"][-1]
    need(current["spk_id"] == bundle["spk_id"] and current["spk"] == hx("bob_spk", s), label("current generation is not the bundle's"))


def verify_envelopes(store_key, s, bundle, first, ad_prefix, k0, h, problems):
    sid = s["id"]
    label = lambda what: "%s/%s" % (sid, what)  # noqa: E731
    one_time = bundle["opk_enc"] is not None

    before_inner = envelope_open(store_key, hx("bob_account_envelope_before", s), KIND_ACCOUNT)
    before = decode_account(before_inner)
    need(encode_account(before) == before_inner, label("account before: encode(decode(x)) != x"))
    check_account_secrets(sid, label, before, bundle, s)
    after_inner = envelope_open(store_key, hx("bob_account_envelope_after_accept", s), KIND_ACCOUNT)
    after = decode_account(after_inner)
    need(encode_account(after) == after_inner, label("account after: encode(decode(x)) != x"))
    check_account_secrets(sid, label, after, bundle, s)

    current_before, current_after = before["generations"][-1], after["generations"][-1]
    need(current_before["replay"] == [], label("replay set is not empty before the accept"))
    need(
        (before["identity_signing"], before["identity_dh"], before["next_id"])
        == (after["identity_signing"], after["identity_dh"], after["next_id"]),
        label("the identity or next_id changed by an accept"),
    )
    ek_a = first["ek_enc"][1:]
    if one_time:
        need(len(before["opks"]) == 1 and before["opks"][0] == (bundle["opk_id"], hx("bob_opk", s)), label("the one-time key before"))
        need(len(before["pqs"]) == 1, label("one-time PQ key count before"))
        need(before["pqs"][0] == (bundle["pq_id"], hx("bob_pq_seed", s)), label("the one-time PQ key before"))
        need(after["opks"] == [] and after["pqs"] == [], label("one-time keys remain after the accept"))
        need(current_after["replay"] == [], label("a one-time accept recorded a replay entry"))
    else:
        need(before["opks"] == [] and before["pqs"] == [], label("one-time keys in the last-resort account"))
        need(current_before["pq_id"] == bundle["pq_id"] and current_before["pq_seed"] == hx("bob_pq_seed", s), label("the last-resort PQ key"))
        need(current_after["replay"] == [ek_a], label("the replay set is not [EK_A] after a last-resort accept"))
        need(after["opks"] == [] and after["pqs"] == [], label("one-time keys after a last-resort accept"))

    bob_pickles = []
    for name in ("bob_session_envelope_after_accept", "bob_session_envelope_after_second"):
        inner = envelope_open(store_key, hx(name, s), KIND_SESSION)
        sess = decode_session(inner)
        need(encode_session(sess) == inner, label("%s: encode(decode(x)) != x" % name))
        need(sess["role"] == 2, label("%s: role is not responder" % name))
        need(sess["k0"] == k0, label("%s: k0" % name))
        need(sess["ad_prefix"] == ad_prefix, label("%s: ad_prefix" % name))
        need(sess["h"] == h, label("%s: H" % name))
        need(isinstance(json.loads(sess["pickle"]), dict), label("%s: pickle is not a JSON object" % name))
        bob_pickles.append(sess["pickle"])
    need(bob_pickles[0] != bob_pickles[1], label("Bob's pickle did not change after the second message"))
    inner = envelope_open(store_key, hx("alice_session_envelope_before_receiving", s), KIND_SESSION)
    sess = decode_session(inner)
    need(encode_session(sess) == inner, label("alice envelope: encode(decode(x)) != x"))
    need(sess["role"] == 1, label("alice envelope: role is not initiator"))
    need(sess["k0"] == k0 and sess["ad_prefix"] == ad_prefix and sess["h"] == h, label("alice envelope: k0, ad_prefix or H"))
    need(isinstance(json.loads(sess["pickle"]), dict), label("alice envelope: pickle is not a JSON object"))


def cross_produce(scenario_id, bundle_bytes, plaintext):
    """A fresh Alice from this process's randomness: starts a session against `bundle_bytes` and
    returns one initial message (kind 0x02) with an Olm v1 inner message, chain C1, index 0."""
    b = parse_bundle(bundle_bytes)
    ed_seed, x_secret = os.urandom(32), os.urandom(32)
    ik_a = identity_key(ed25519_public(ed_seed), x25519_public(x_secret))
    ik_sig = ed25519_sign(ed_seed, identity_message(ik_a))
    ek_secret = os.urandom(32)
    ek_pub = x25519_public(ek_secret)
    ss, ct = ML_KEM_1024._encaps_internal(b["pq_enc"][1:], os.urandom(32))
    spk, ik_b_x = b["spk_enc"][1:], b["ik"][33:65]
    dhs = [x25519(x_secret, spk), x25519(ek_secret, ik_b_x), x25519(ek_secret, spk)]
    if b["opk_enc"] is not None:
        dhs.append(x25519(ek_secret, b["opk_enc"][1:]))
    sk = sk_from_parts(dhs, ss)
    k0, root = schedule(sk)
    a_secret = os.urandom(32)
    a_pub = x25519_public(a_secret)
    r1, c1 = olm_ratchet(root, x25519(a_secret, spk))
    olm = olm_build(a_pub, 0, c1, plaintext)
    h = (
        header(KIND_INITIAL)
        + ik_a
        + ik_sig
        + encode_ec(ek_pub)
        + ct
        + u32(b["spk_id"])
        + u32(b["pq_id"])
        + (b"\x00" if b["opk_enc"] is None else b"\x01" + u32(b["opk_id"]))
    )
    need(len(h) == (1743 if b["opk_enc"] is None else 1747), "constructed H has the wrong length")
    box = box_seal(k0, os.urandom(BOX_NONCE_LEN), olm, box_aad(ik_a, b["ik"], b["pq_enc"], h))
    message = h + box
    # The message must parse back, and Alice's own view of the plaintext must agree.
    parsed = parse_initial(message)
    need(parsed["h"] == h and parsed["box"] == box, "the constructed message does not parse back")
    need(olm_open(olm, c1)[1] == plaintext, "the constructed Olm message does not open")
    return {
        "scenario": scenario_id,
        "alice_identity_key": ik_a.hex(),
        "message": message.hex(),
        "plaintext": plaintext.hex(),
        "session_id": session_id(h).hex(),
        "olm": olm.hex(),
    }


# Members that look like key material to the repository's secret scanner. Each gets a
# `<name>_note` member on the same line, the marker the scanner honours (as in the goldens files).
SECRET_NOTE = "test-only value recomputed from FixedRng test keys, not a secret; gitleaks:allow"
PUBLIC_NOTE = "public key of a test identity, not a secret; gitleaks:allow"
NOTES = {
    "sk": SECRET_NOTE,
    "k0": SECRET_NOTE,
    "r": SECRET_NOTE,
    "r1": SECRET_NOTE,
    "c1": SECRET_NOTE,
    "bob_identity_key": PUBLIC_NOTE,
    "alice_identity_key": PUBLIC_NOTE,
    "ratchet_key": PUBLIC_NOTE,
}


def render(out):
    """JSON text, one member per line; a scanner-visible member carries its note on its own line."""

    def member(key, value, pad):
        text = "%s%s: %s" % (pad, json.dumps(key), json.dumps(value))
        if key in NOTES:
            text += ", %s: %s" % (json.dumps(key + "_note"), json.dumps(NOTES[key]))
        return text

    def obj(d, pad):
        inner = ",\n".join(member(k, v, pad + "  ") for k, v in d.items())
        return "{\n" + inner + "\n" + pad + "}"

    def lst(items, pad):
        return "[\n" + ",\n".join(pad + "  " + obj(i, pad + "  ") for i in items) + "\n" + pad + "]"

    lines = [
        "  %s: %s" % (json.dumps("format"), json.dumps(out["format"])),
        "  %s: %s" % (json.dumps("reference"), json.dumps(out["reference"])),
        "  %s: %s" % (json.dumps("scenarios_verified"), lst(out["scenarios_verified"], "  ")),
        "  %s: %s" % (json.dumps("python_initial_messages"), lst(out["python_initial_messages"], "  ")),
    ]
    return "{\n" + ",\n".join(lines) + "\n}\n"


def main():
    problems = []
    check_instruments()
    with open(GOLDENS, encoding="utf-8") as f:
        goldens = json.load(f)
    need(goldens["format"] == "session_v1", "not a session_v1 goldens file")
    need([s["id"] for s in goldens["scenarios"]] == ["one-time", "last-resort"], "unexpected scenarios")
    store_key = bytes.fromhex(goldens["store_key"])
    need(len(store_key) == 32, "store_key is not 32 bytes")

    verified, produced = [], []
    for s in goldens["scenarios"]:
        try:
            verified.append(verify_scenario(store_key, s, problems))
        except Disagreement as e:
            problems.append("%s: %s" % (s["id"], e))
    if not problems:
        for s in goldens["scenarios"]:
            text = ("python reference message to Bob (%s)" % s["id"]).encode()
            produced.append(cross_produce(s["id"], bytes.fromhex(s["bundle"]), text))
    if problems:
        sys.stderr.write("DISAGREEMENT (nothing written):\n")
        for p in problems:
            sys.stderr.write("  - %s\n" % p)
        sys.exit(1)

    out = {
        "format": "pqxdh_v1_reference",
        "reference": "pqxdh_v1.py",
        # Deterministic: a pure function of session_v1.json.
        "scenarios_verified": verified,
        # Differs on every run, by design: a fresh Alice from this process's randomness.
        "python_initial_messages": produced,
    }
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(render(out))
    os.replace(tmp, OUT)
    print(
        "verified %d scenarios (all values agree), cross-produced %d initial messages, wrote %s"
        % (len(verified), len(produced), OUT)
    )


if __name__ == "__main__":
    try:
        main()
    except Disagreement as e:
        sys.stderr.write("DISAGREEMENT (nothing written): %s\n" % e)
        sys.exit(1)
