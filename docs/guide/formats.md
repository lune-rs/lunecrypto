# Wire formats and the suite registry

## AEAD box v1

`aead::seal` writes, and `aead::open` reads, one self-describing byte string:

```
box = 0x01 || suite (u16, big-endian) || nonce || ciphertext || tag(16)
```

- The first byte is the format version, `0x01`.
- The next two bytes are the suite id (below). Together these three bytes are the *header*.
- The nonce has a fixed length that the suite determines. It is drawn at random by `seal`; no
  caller chooses it.
- The rest is the AEAD output, `ciphertext || tag`, where the tag is 16 bytes.
- The AEAD is called as `AEAD(key, nonce, aad = header || caller_aad, plaintext)`. The header
  is part of the authenticated data, so changing the suite or the version of a box fails the
  tag check instead of selecting another algorithm (no downgrade by suite swap).

`open` accepts a box only if the header is exactly the version and suite of the key's type, the
nonce is present at its fixed length, and at least 16 bytes remain for the tag. Anything else,
and every failed tag check, is the single error `Rejected`. Bytes appended to a box are read as
ciphertext and fail the tag.

Length of a box: `3 + nonce + plaintext + 16` bytes.

| Suite | Id (hex) | Algorithm | Key | Nonce | Tag |
|---|---|---|---|---|---|
| `aead::xchacha20poly1305` (default) | `0x0001` | XChaCha20-Poly1305 | 32 bytes | 24 bytes | 16 bytes |
| `aead::aes256gcm` | `0x0002` | AES-256-GCM | 32 bytes | 12 bytes | 16 bytes |

The box is **not key-committing**: a box can be crafted that opens under two different keys.
It does not hide the plaintext length. The additional authenticated data is not stored in the
box; the caller supplies the same `aad` to `open`.

The format is checked by `crates/lunecrypto-testkit/goldens/aead_box_v1.json`, which an
independent Python implementation (`reference/aead_box_v1.py`) reproduces byte for byte. The
goldens are frozen: a change to the format needs a new version byte, never a regenerated file.

## Sealed box v1

`sealed::seal` writes, and `sealed::open` reads, one self-describing byte string: an HPKE
(RFC 9180) single-shot message in base mode, with a lunecrypto header.

```
box = 0x01 || suite (u16, big-endian) || enc (1120 bytes) || ciphertext || tag(16)
HPKE: SealBase(pk, info = "lunecrypto sealed box v1", aad = header || caller_aad, plaintext)
```

- The first byte is the format version, `0x01` (the same byte as every v1 format). The next two
  bytes are the suite id, `0x0003`. Together these three bytes are the *header*.
- `enc` is the encapsulated key: the 1120-byte X-Wing ciphertext, exactly as the KEM defines it.
- The rest is the HPKE ciphertext with its 16-byte tag.
- The suite is X-Wing (KEM `0x647a`, draft-ietf-hpke-pq), HKDF-SHA256 (KDF `0x0001`) and
  ChaCha20-Poly1305 (AEAD `0x0003`). Those are HPKE's own ids; the lunecrypto suite id `0x0003`
  names the whole combination.
- The HPKE `info` is the fixed ASCII string `lunecrypto sealed box v1`. The HPKE `aad` is the
  header followed by the caller's `aad`, so changing the version or the suite of a box fails the
  tag check instead of selecting another algorithm (no downgrade by suite swap).

`open` accepts a box only if its length is at least `3 + 1120 + 16`, byte 0 is `0x01` and bytes
1 and 2 are `0x0003`. Anything else, and every failed tag check (wrong key, wrong `aad`, modified
byte), is the single error `Rejected`. Bytes appended to a box are read as ciphertext and fail
the tag.

Length of a box: `1139 + plaintext` bytes.

Properties, stated once:

- Anyone who has the public key can seal. The box does **not** authenticate the sender, and it is
  **not a signature**.
- It does not hide the plaintext length.
- The additional authenticated data is not stored in the box; the caller supplies the same `aad`
  to `open`.
- The recipient's key is not named in the header, so a box does not reveal who it is for beyond
  the KEM ciphertext itself.

The format is checked by the frozen goldens `crates/lunecrypto-testkit/goldens/sealed_box_v1.json`,
which an independent Go program (`reference/oneshot_v1/`, standard-library `crypto/hpke` only)
opens, and which also produces boxes the library opens ("opened and cross-produced by"). The
RFC 9180 and hpke-pq draft test vectors (vendored from the `hpke` crate's repository, which copies
the IETF files) cover the suite itself. A change to the format
needs a new version byte or suite id, never a regenerated file.

## kex v1

`kex::initiate` and `kex::respond` use HPKE's secret export (RFC 9180 §5.3), not a key schedule
of lunecrypto's own:

```
initiator: (enc, ctx) = SetupBaseS(pk, info = "lunecrypto kex v1")
           key = ctx.Export(exporter_context = context, L = 32)
           message = enc
responder: ctx = SetupBaseR(enc = message, sk, info = "lunecrypto kex v1")
           key = ctx.Export(exporter_context = context, L = 32)
```

- The HPKE suite is the sealed box's (X-Wing, HKDF-SHA256, ChaCha20-Poly1305); the AEAD key HPKE
  also derives is unused and wiped.
- `message` is the 1120-byte X-Wing ciphertext, with **no header and no version byte**: it is the
  standard KEM encoding, so another implementation can read it.
- `context` is any byte string, empty allowed. It is the HPKE exporter context, so it is bound into
  the key: a different `context` gives a different key. Put the protocol name, its version and both
  parties' identities in it.
- The key is 32 bytes. Derive more keys from it with `kdf::derive`.

`respond` returns `Rejected` for a message that is not 1120 bytes. A message of the right length
that was modified, or made for another key, gives a **different key and no error** (implicit
rejection); so does a different `context`.

What follows from having no version byte: "v1" lives only in the function and in its `info` label.
A peer that runs another kex variant, or that calls the wrong function, derives a different key
**without an error**, and the mismatch shows only when the key is first used (for example, an AEAD
`open` returns `Rejected`). A later variant is therefore a new function with a new label, never a
change to this one. Neither side is authenticated and the key is not confirmed; see
`docs/guide/rules.md`.

The derivation is checked by the frozen goldens `crates/lunecrypto-testkit/goldens/kex_v1.json`,
which the Go reference reproduces from `(seed, message, context)` byte for byte, and whose
`(message, key)` pairs the library reproduces ("reproduced and cross-produced by").

## Encodings of the asymmetric primitives and passwords (M2)

The signature, key-encapsulation, key-agreement and password modules add **no lunecrypto wire
format and no suite id**. Every key, signature and ciphertext they read or write is the
standard encoding of its algorithm, so the bytes interoperate with any implementation of that
standard, and nothing here is versioned by lunecrypto. (Formats that wrap these bytes, the sealed
box v1 and kex v1 above, have their own version byte or label and suite id.)

| Module | Secret key (what you store) | Public key | Signature or ciphertext | Standard |
|---|---|---|---|---|
| `sign::ed25519` | 32-byte seed | 32 bytes | 64 bytes, `R ‖ S` | RFC 8032 (empty context) |
| `sign::mldsa44` | 32-byte seed `ξ` | 1312 bytes | 2420 bytes | FIPS 204, ML-DSA-44 |
| `sign::mldsa65` (default `sign`) | 32-byte seed `ξ` | 1952 bytes | 3309 bytes | FIPS 204, ML-DSA-65 |
| `sign::mldsa87` | 32-byte seed `ξ` | 2592 bytes | 4627 bytes | FIPS 204, ML-DSA-87 |
| `sign::ecdsa_p256` (compatibility only) | 32-byte scalar, big-endian | 65 bytes, `04 ‖ x ‖ y` | strict DER, at most 72 bytes | FIPS 186-5 and SEC 1, ES256 |
| `kem::mlkem768` | 64-byte seed `d ‖ z` | 1184 bytes | 1088 bytes | FIPS 203, ML-KEM-768 |
| `kem::mlkem1024` | 64-byte seed `d ‖ z` | 1568 bytes | 1568 bytes | FIPS 203, ML-KEM-1024 |
| `kem::xwing` (default `kem`) | 32-byte seed | 1216 bytes | 1120 bytes | draft-connolly-cfrg-xwing-kem-11 |
| `kex::x25519` | 32 bytes | 32 bytes | (shared secret, 32 bytes) | RFC 7748 |

- **Secret keys are seeds.** A signing or decapsulation key is the short seed the standard
  derives the full key from (the FIPS 203 and FIPS 204 seed forms, the RFC 8032 and RFC 7748
  32-byte secret, the X-Wing 32-byte seed), not the expanded private-key encoding. The library
  rebuilds the full key from the seed on every call. Keys written in an expanded private-key
  form are not read.
- **Public keys, signatures and ciphertexts are the standard byte strings**, with no length
  prefix or header added. Building a key type checks only the length; the full check runs when
  the key is used (`verify`, `encapsulate`, `diffie_hellman`) and fails with `Rejected`: the
  ML-KEM modulus check, the Ed25519 point decompression, ML-DSA signature decoding. The ES256
  key types are the exception: they exist only after the bytes have been checked to be a key.
- **ES256** (`sign::ecdsa_p256`) is for protocols that require it: NIST deprecated P-256 on
  2026-12-30 and disallows new signatures with it after 2027; use ML-DSA for anything new.
  These are standard formats with **no lunecrypto version byte**:
  - private key: exactly 32 bytes, the scalar, big-endian, from 1 to n - 1;
  - public key: exactly 65 bytes, `04 || x || y` (`x` at offset 1, `y` at offset 33), a point on
    the curve; compressed points are refused;
  - signature: a strict DER `Ecdsa-Sig-Value`, at most 72 bytes; the raw 64-byte `r || s` form is
    refused.

  Signing emits a low `s` and both halves are accepted on verification. PKCS#8 and ECDH are not
  offered.
- **Ed25519** is deprecated by NIST since 2026-12-30, with no new signatures after 2027 (see
  [security](security.md)); ML-DSA is the replacement. The bytes do not change.
- **ML-DSA** signs with the empty context and the hedged variant of FIPS 204 (fresh randomness
  per signature, so two signatures of one message differ and both verify). The pure ML-DSA
  signature is meant; HashML-DSA (a pre-hashed message) is not offered.
- **Ed25519** is the pure algorithm of RFC 8032 (no context, no pre-hash) and is deterministic.
  `verify` is strict: it refuses a small-order public key or `R` and a non-canonical `S`.
- **X-Wing** follows the individual Internet-Draft draft-connolly-cfrg-xwing-kem (latest version
  -11 when this page was written). Its test vectors are identical to the draft repository's
  current ones (checked when they were vendored), although the `x-wing` crate's README names an
  earlier draft number (06): the test vectors are the evidence that the bytes match, not the
  number. If a later draft changes the bytes, that is a new algorithm and a new suite id, never a
  silent change.
- **A KEM ciphertext of the wrong length is `Rejected`; one of the right length that was
  modified is not**: `decapsulate` returns a different secret (implicit rejection).
- **X25519**: `diffie_hellman` returns `Rejected` when the result would be all zeros (a
  low-order peer key, RFC 7748 §6.1).

### Password strings: PHC

`password::hash` writes, and `password::verify` reads, one ASCII string in the PHC format of
Argon2id (RFC 9106, version 0x13), the same format libsodium and the reference implementation
use:

```
$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
```

`<salt>` (16 random bytes) and `<hash>` (32 bytes) are standard-alphabet base64 without
padding. The defaults are m = 19456 KiB, t = 2, p = 1.

`verify` treats the string as stored data that an attacker may have changed, so it does not let
the string choose the algorithm or the cost. It accepts a string only if all of this holds, and
checks it before any Argon2 work; anything else is `Rejected`:

| Field | Accepted |
|---|---|
| whole string | at most 256 bytes; exactly the six `$`-separated fields above (no whitespace, no trailing `$`) |
| identifier | exactly `argon2id` (`argon2i`, `argon2d` and any other case are refused) |
| version | `v=19` present |
| parameters | exactly `m`, `t`, `p`, each once, in any order, as plain decimal digits (no sign, no leading zero); no `keyid`, no `data`, no other key |
| cost | 8·p ≤ m ≤ 262144 KiB (256 MiB), 1 ≤ t ≤ 16, 1 ≤ p ≤ 16 |
| salt | 8 to 48 bytes, canonical unpadded base64 |
| hash | 16 to 64 bytes, canonical unpadded base64 |

A string that fits these rules verifies whichever tool wrote it (the checked-in
`password_phc.out.json` holds libsodium-made strings the tests verify). The input type is
`&str`, so non-UTF-8 bytes cannot reach the parser. The defaults of a later release verify as
long as they fit these bounds; changing a bound is a documented behaviour change.

## Session objects v1 (suite `0x0004`)

`lunecrypto::session` (feature `session`, milestone M5) composes PQXDH (Signal, Revision 3,
`signal.org/docs/specifications/pqxdh`) with the Olm Double Ratchet. This section is the whole
byte-level definition of its objects: an implementation written from it, the PQXDH specification
(§2–§3), the Double Ratchet specification (§3.3, §7.1) and the Olm specification
(`gitlab.matrix.org/matrix-org/olm`, `docs/olm.md`) interoperates with the library. All the
formats are frozen at 1.0; a change is a new suite id.

Suite `0x0004` is: PQXDH over X25519, SHA-256 and ML-KEM-1024; Ed25519 + X25519 identities;
XChaCha20-Poly1305 for the initial box; the Olm v1 Double Ratchet of vodozemac 0.11.2 with the
8-byte-MAC configuration. The authentication is Ed25519 and X25519, so it is not post-quantum
(PQXDH §4.8); the confidentiality of the key agreement is. NIST deprecated Ed25519, and curves
smaller than 384 bits generally, on 2026-12-30, and disallows new Ed25519 signatures after 2027;
ML-DSA is the replacement, which session identities do not offer (see [Moving sessions and groups
off Ed25519](security.md#moving-sessions-and-groups-off-ed25519)).

Notation: `‖` is concatenation. Integers are big-endian. A *key id* is a `u32`. "Strict Ed25519"
is RFC 8032 pure Ed25519 with the empty context, verifying with the strict rules (a small-order
public key or `R`, and a non-canonical `S`, are refused). HKDF is HKDF-SHA-256 (RFC 5869);
`HKDF(salt, ikm, info, L)` is Extract then Expand; `Expand(prk, info, L)` is Expand alone.
`X25519(a, B)` is RFC 7748; an all-zero output is an error everywhere it can occur.

### Header and kinds

Every session object starts with the 4-byte header `0x01 ‖ 0x0004 ‖ kind`:

| Kind | Object |
|---|---|
| `0x01` | prekey bundle |
| `0x02` | initial message |
| `0x03` | normal message |
| `0x04` | session envelope |
| `0x05` | account envelope |

Each parser accepts exactly one layout per kind. A wrong version, suite or kind, an unknown type
or flag byte, a truncation, a trailing byte, or any other length is the single error `Rejected`.

### Encodings

| Name | Bytes | Length |
|---|---|---|
| `EncodeEC(P)` | `0x01 ‖ P` (X25519 public key, 32 bytes, RFC 7748) | 33 |
| `EncodeKEM(K)` | `0x02 ‖ K` (ML-KEM-1024 encapsulation key, FIPS 203, 1568 bytes) | 1569 |
| `IdentityKey` | `0x03 ‖ ed25519 (32) ‖ x25519 (32)` | 65 |
| `SignedIdentity` | `IdentityKey ‖ signature (64)` | 129 |

An ML-KEM-1024 *ciphertext* inside an initial message is the raw FIPS 203 ciphertext (1568
bytes) with no type byte. The ML-KEM-1024 secret key the library stores is the 64-byte seed
`d ‖ z` (FIPS 203 `KeyGen_internal(d, z)`), as in the table of M2 encodings above.

### Signed messages and derived names

Every signature is strict Ed25519 over a message that starts with a fixed ASCII label (no
separator, no length prefix):

| Signature | Signer | Message |
|---|---|---|
| identity self-signature | the identity's own Ed25519 key | `"lunecrypto-pqxdh-v1 identity" ‖ IdentityKey` |
| signed prekey | the identity's Ed25519 key | `"lunecrypto-pqxdh-v1 spk" ‖ spk_id (u32) ‖ EncodeEC(SPK)` |
| PQ prekey | the identity's Ed25519 key | `"lunecrypto-pqxdh-v1 pqpk" ‖ pq_id (u32) ‖ EncodeKEM(PQPK)` |

The one-time prekey `OPK` is not signed, as in PQXDH.

- **Fingerprint**: `SHA-256("lunecrypto-pqxdh-v1 fingerprint" ‖ IdentityKey)`, 32 bytes. It covers
  the keys only, so a re-signed identity keeps it.
- **Session id**: `SHA-256("lunecrypto-pqxdh-v1 session" ‖ H)` where `H` is every byte of an
  initial message before its box (`1743` or `1747` bytes, see below), 32 bytes.

Key ids are `u32`, handed out sequentially from a random offset; a signature covers its id, so a
substituted id is refused.

### Prekey bundle (kind `0x01`)

Exactly 1872 bytes without a one-time prekey (the *last-resort* bundle) and 1909 with one.

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | header `01 00 04 01` |
| 4 | 65 | `IdentityKey` of Bob |
| 69 | 64 | identity self-signature |
| 133 | 4 | `spk_id` |
| 137 | 33 | `EncodeEC(SPK_B)` (signed prekey) |
| 170 | 64 | signature over `spk` message |
| 234 | 4 | `pq_id` |
| 238 | 1569 | `EncodeKEM(PQPK_B)` |
| 1807 | 64 | signature over `pqpk` message |
| 1871 | 1 | `opk_flag`: `0x00` none, `0x01` present; any other value is refused |
| 1872 | 4 | `opk_id` (only if `opk_flag = 0x01`) |
| 1876 | 33 | `EncodeEC(OPK_B)` (only if `opk_flag = 0x01`) |

A bundle is accepted only if the three signatures verify under Bob's Ed25519 key. A
*one-time bundle* carries a fresh `OPK_B` and a fresh one-time `PQPK_B`; a server hands each out
once. The *last-resort bundle* carries the current signed prekey and the last-resort PQ prekey
and no `OPK_B`.

### Initial message (kind `0x02`)

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | header `01 00 04 02` |
| 4 | 65 | `IdentityKey` of Alice (`IK_A`) |
| 69 | 64 | identity self-signature of Alice |
| 133 | 33 | `EncodeEC(EK_A)`, Alice's ephemeral key |
| 166 | 1568 | `CT`, the ML-KEM-1024 ciphertext (raw) |
| 1734 | 4 | `spk_id` of the signed prekey used |
| 1738 | 4 | `pq_id` of the PQ prekey used |
| 1742 | 1 | `opk_flag` |
| 1743 | 4 | `opk_id` (only if `opk_flag = 0x01`) |
| `H` length | rest | the *initial box* (below), at least 44 bytes (the 43-byte box overhead of AEAD box v1 plus one byte, because an inner Olm message is never empty) |

`H`, the part before the box, is 1743 bytes without and 1747 with an `opk_id`. The
**initial box** is an AEAD box v1 (above, suite `0x0001`): `01 00 01 ‖ nonce (24) ‖ ciphertext ‖
tag (16)`, sealed under the key `k0` (below) with the inner Olm message (below) as plaintext, a
fresh random 24-byte nonce per message, and

```
caller aad = IK_A ‖ IK_B ‖ EncodeKEM(PQPK_B) ‖ H          (65 + 65 + 1569 + |H| bytes)
AEAD aad   = 01 00 01 ‖ caller aad                         (the box rule above)
```

`IK_B` and `PQPK_B` are Bob's own stored values (Alice takes them from the bundle), never the
sender's copy, which is what binds both identities and the KEM key into the box (PQXDH §4.12).

Until Alice has decrypted a first message from Bob, **every** message she sends is an initial
message with the same `H` and its own nonce and Olm message, so a lost or late first message does
not break the session. Bob's session accepts initial messages whose `H` hashes to its session id.

### Normal message (kind `0x03`)

`01 00 04 03 ‖ olm`, where `olm` (at least one byte) is an Olm v1 message (below). After Alice
has decrypted a message from Bob, both sides send only these.

### Key agreement

Alice picks `EK_A` (X25519) and encapsulates to `PQPK_B`: `(CT, SS) = ML-KEM-1024.Encaps(PQPK_B)`
with fresh randomness `m` of 32 bytes (FIPS 203; `SS` is 32 bytes). With `IK_A.x` and `IK_B.x` the X25519 halves
of the identities, `SPK_B` and the optional `OPK_B`:

```
DH1 = X25519(IK_A.x secret, SPK_B)        DH2 = X25519(EK_A secret, IK_B.x)
DH3 = X25519(EK_A secret, SPK_B)          DH4 = X25519(EK_A secret, OPK_B)   (only with an OPK)
SK  = HKDF(salt = 0x00 * 32,
           ikm  = 0xFF * 32 ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS,
           info = "lunecrypto-pqxdh-v1_CURVE25519_SHA-256_ML-KEM-1024",
           L = 32)
k0  = Expand(prk = SK, info = "lunecrypto-pqxdh-v1 initial-aead", 32)
R   = Expand(prk = SK, info = "lunecrypto-pqxdh-v1 olm-root", 32)
```

`SK` is used as an HKDF pseudorandom key as it is (no second Extract), and keys nothing itself.
Bob computes the same values with his secrets (`SPK_B`, `IK_B.x`, `OPK_B`, the PQ secret) and the
public values in the message. Bob refuses a message whose `EK_A` or `IK_A.x` makes a DH output
all-zero.

### The ratchet start (Olm `KDF_RK`)

The Double Ratchet is initialised as in the Double Ratchet specification §3.3 (RatchetInitAlice)
and §7.1 (Bob's signed prekey is his first ratchet key), with Olm's root-key function:

```
a            Alice's ratchet key pair (X25519), fresh at initiate; a_pub is the "ratchet key" of
             every Olm message she sends on this chain
(R1 ‖ C1)  = HKDF(salt = R, ikm = X25519(a secret, SPK_B), info = "OLM_RATCHET", L = 64)
             R1 = bytes 0..32 (the next root key), C1 = bytes 32..64 (Alice's first chain key)
```

Bob derives the same `(R1, C1)` as `HKDF(salt = R, ikm = X25519(SPK_B secret, a_pub), …)` when
the first inner message arrives.

### The inner Olm message

The plaintext of an initial box, and the body of a normal message, is an Olm v1 message with a
truncated MAC (Olm specification, "Message format", version 3):

| Bytes | Field |
|---|---|
| `03` | version (MAC truncated to 8 bytes) |
| `0A 20` ‖ 32 bytes | the sender's ratchet public key (`a_pub` for Alice's first chain), raw X25519 |
| `10` ‖ varint | chain index `i`, **always present**, also for 0 (protobuf varint) |
| `22` ‖ varint length ‖ bytes | ciphertext: AES-256-CBC with PKCS#7 padding |
| 8 bytes | MAC |

Per message on the chain that starts at `C1` (message `i` uses chain key `C_i`, `C_0 = C1`):

```
message key M_i = HMAC-SHA256(key = C_i, 0x01)
C_(i+1)         = HMAC-SHA256(key = C_i, 0x02)
keys            = HKDF(salt = 0x00 (one byte), ikm = M_i, info = "OLM_KEYS", L = 80)
                  AES-256 key = keys[0..32], MAC key = keys[32..64], CBC IV = keys[64..80]
MAC             = HMAC-SHA256(MAC key, every byte of the message before the MAC)[0..8]
```

Alice's pre-reply messages are chain indexes 0, 1, 2, … on the one ratchet key `a_pub`. The MAC
size is fixed by the version byte: a message with another version byte is refused (the 32-byte
MAC variant, version 4, is not part of suite `0x0004`).

### Envelopes (kinds `0x04` and `0x05`)

```
envelope = header (4, kind 0x05 account / 0x04 session) ‖ AEAD box v1 (suite 0x0001)
box      = seal(key = the caller's aead::Key, plaintext = inner, caller aad = header)
```

The AEAD aad is `01 00 01 ‖ header`. `import` refuses a wrong key, any changed byte, an envelope of
the other kind, and an inner layout that is not exactly the one below. Inner layouts are
fixed-field, big-endian, with bounded counts; a count over its bound is refused before anything
is read for it, and no byte may follow the layout. They are canonical: `encode(decode(x)) = x`.

**Account inner layout**

```
identity_signing (32, Ed25519 seed) ‖ identity_dh (32, X25519 secret) ‖ identity_signature (64)
‖ next_id (u32)
‖ gen_count (u16, 1..=4) × [ spk_id (u32) ‖ spk (32, X25519 secret) ‖ spk_signature (64)
                             ‖ pq_id (u32) ‖ pq_seed (64) ‖ pq_signature (64)
                             ‖ replay_count (u16, 0..=4096) × ek (32), strictly increasing bytewise ]
‖ opk_count (u16, 0..=2048) × [ opk_id (u32) ‖ secret (32) ]   ids strictly increasing
‖ pq_count (u16, 0..=2048)  × [ pq_id (u32) ‖ seed (64) ]       ids strictly increasing
```

Generations are oldest first; the last is current. The stored `identity_signature` must verify
over the identity derived from the two secrets. Every id (signed prekey, PQ prekey, one-time
prekey, one-time PQ prekey) is distinct within the account, and every one is below `next_id`.
`replay` holds the `EK_A` of every message accepted against that generation's last-resort keys
alone (no one-time key), the replay mitigation of PQXDH §4.2.

**Session inner layout**

```
role (u8: 0x01 initiator, 0x02 responder) ‖ k0 (32)
‖ ad_prefix (1699 = IK_A ‖ IK_B ‖ EncodeKEM(PQPK_B))
‖ header_len (u16, 1743 or 1747) ‖ H (header_len bytes, the initial message's part before the box)
‖ pickle_len (u32, at most 1 048 576) ‖ pickle (vodozemac 0.11.2 SessionPickle as JSON)
```

`H` must parse as an initial message's header whose sender identity is the `IK_A` of `ad_prefix`.
The peer's identity and the session id are derived from `ad_prefix` and `H`, never stored twice.
The pickle is vodozemac's own serde format; a different vodozemac version may not read it, which
is why the version is pinned exactly.

### Details a second implementation needs

Points an independent implementation (the Python reference) had to settle, stated here so nobody
infers them from the Rust code:

1. **"Strict Ed25519" reject set.** The library verifies with `ed25519-dalek` 3.0.0
   `verify_strict`: a signature is refused when the point that the public key's or `R`'s 32 bytes
   decode to has order dividing 8 (one of the eight torsion points), or when `S` is not below the
   group order `L`. Decoding reduces `y` modulo `p`, so a non-canonical `y` and either sign bit are
   refused too wherever they decode to such a point. A verifier that refuses libsodium's seven
   blacklisted encodings with the sign bit ignored refuses a subset; the goldens and the vectors
   do not separate the two.
2. **`ek` in the account's replay lists** is a raw X25519 public key of 32 bytes, with no
   `EncodeEC` type byte.
3. **Raw secrets are clamped on use.** The `identity_dh`, `spk` and one-time secret fields hold
   32 bytes exactly as stored; RFC 7748 clamping is applied when the key is used (as every
   X25519 implementation does), never when it is stored, so the stored bytes need not be clamped.
4. **The initial box minimum** is 44 bytes: 3 (box header) + 24 (nonce) + 16 (tag) + at least one
   byte of inner Olm message.
5. **ML-KEM encapsulation-key check.** `Bundle::parse` checks the bundle's length and its three
   signatures and stores the PQ prekey's 1568 bytes unread. Alice's `initiate` runs the FIPS 203
   §7.2 modulus check on it when she encapsulates and refuses a failing key with `Rejected`
   before drawing any randomness. Bob's own PQ keys come from his stored seeds and need no
   check.
6. **The session pickle** inside a session envelope is vodozemac 0.11.2's own serde JSON: an
   independent implementation can check only that it is a JSON object of the stated length and
   that the fields around it are right. A different vodozemac version may not read it.

### What a golden pins, and what it cannot

The ratchet crate draws a fresh ratchet key from the operating system whenever an inactive
ratchet activates, which is each side's first `encrypt` after it has received a message. So:

- **Producer-equal goldens** (`goldens/session_v1.json`): a bundle, the initial messages, and
  every envelope taken **before** either side's first send after a receive: Bob's account before
  and after accept, Bob's session after accept and after decrypting a second pre-reply message,
  Alice's session before she receives. The library produces them byte for byte under `FixedRng`,
  and `reference/pqxdh_v1.py` recomputes the key agreement and opens every box.
- **A recorded fixture** (`goldens/session_ratchet_fixture_v1.json`): Bob's first reply, Alice's
  next message and the envelopes around them. It was recorded once by the real producer and is
  only ever decrypted; it is never compared with a fresh run, which differs on every run.
- **Test-only intermediates** (`SK`, `k0`, `R`, `R1`, `C1`, Bob's secrets) are in the first file
  so an independent implementation can compare its own values. They are test keys, not secrets.

Fields of `session_v1.json` (every value is lowercase hex, except `format`, which is the text
`session_v1`, and `id`; a `<name>_note` member beside a test key only marks it for the secret
scanner; a scenario is `one-time`, a bundle with an `OPK`, or `last-resort`, one without):

| Field | Content |
|---|---|
| `store_key` | the 32-byte key every envelope in the file is sealed under (`FixedRng`, test key) |
| `id` | `one-time` or `last-resort` |
| `bob_seed`, `alice_seed`, `envelope_seed` | the 32-byte `FixedRng` seeds of Bob's account, Alice's account and session, and the envelope nonces (`FixedRng`: block `i` is `SHA-256(seed ‖ i as u64)`; the draw order is the library's, not part of the format) |
| `bob_identity_key`, `alice_identity_key` | the two `IdentityKey`s (65 bytes) |
| `bob_fingerprint`, `alice_fingerprint` | their fingerprints (32 bytes) |
| `bundle` | the bundle Alice started from (1909 or 1872 bytes) |
| `initial_message_1`, `plaintext_1` | Alice's first initial message and its plaintext |
| `initial_message_2`, `plaintext_2` | her second initial message, sent before any reply, and its plaintext |
| `session_id` | the session id (32 bytes), equal for both messages |
| `bob_account_envelope_before` | Bob's account envelope before he accepted anything |
| `bob_account_envelope_after_accept` | Bob's account envelope after he accepted `initial_message_1` |
| `bob_session_envelope_after_accept` | Bob's session envelope right after that accept |
| `bob_session_envelope_after_second` | Bob's session envelope after he also decrypted `initial_message_2` |
| `alice_session_envelope_before_receiving` | Alice's session envelope after sending both messages |
| `bob_identity_dh`, `bob_spk`, `bob_pq_seed`, `bob_opk` | Bob's X25519 identity secret, the secret of the signed prekey the bundle names, the 64-byte ML-KEM seed of its PQ prekey, and the one-time secret (empty for `last-resort`) |
| `sk`, `k0`, `r`, `r1`, `c1` | `SK`, `k0`, `R`, `R1` and `C1` of the key agreement and ratchet start above |

Fields of `session_ratchet_fixture_v1.json`: `format` (the text `session_ratchet_fixture_v1`); `store_key`; `alice_envelope_before_receiving`
(Alice's session after sending her first message); `bob_reply` and `reply_plaintext` (Bob's
first normal message and its plaintext, decryptable by that envelope); `alice_envelope_after_reply`
(Alice after decrypting it); `alice_next` and `next_plaintext` (Alice's next normal message,
sent after the previous envelope was taken); `bob_envelope` (Bob's session after sending the
reply, which decrypts `alice_next`).

The session cross-language file `goldens/session_cross_language_v1.txt` has the line format of
`cross_language_v1.txt` (header comment of the file) and the ops `session_bundle_identity`,
`session_identity_fingerprint`, `session_message_session_id`, `session_account_accept`,
`session_decrypt` and `rt_session`; its header states each op's arguments and expectation.
Until M5 merges to `main` the two session goldens are unpublished: a confirmed defect in the
producer may be corrected in place with the user's decision; after the merge, never.

## MLS state envelopes and member fingerprints (suite `0x0005`)

`lunecrypto::mls` (feature `mls`, milestone M6) runs RFC 9420 groups through openmls 0.10.0. Two
things in it are lunecrypto's own and are defined here: the **member fingerprint** and the **state
envelopes** that persist a client and a group. Everything the protocol puts on the wire (key
packages, Welcomes, commits, application messages) is a plain RFC 9420 `MLSMessage` with no
lunecrypto header and no suite id, so any MLS implementation reads and writes it; this page does
not version it. The two definitions below are frozen at 1.0; a change is a new suite id.

The default cipher suite of a group is MLS `0x0003`
(`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`); `0x0001`
(`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, RFC 9420's mandatory suite) is accepted to join
and interoperate. Neither is post-quantum, and NIST deprecated curves smaller than 384 bits
(Ed25519 by name) on 2026-12-30 and disallows new Ed25519 signatures after 2027; ML-DSA is the
replacement, which MLS here does not offer (see [Moving sessions and groups off
Ed25519](security.md#moving-sessions-and-groups-off-ed25519)). Do not confuse the MLS
code point (a protocol value) with lunecrypto's suite id `0x0005` (the envelope format below).

Notation: `‖` is concatenation. Integers are big-endian.

### Member fingerprint

```
member_fingerprint = SHA-256( "lunecrypto-mls-member-v1" ‖ u32(len identity) ‖ identity
                              ‖ u16(0x0807) ‖ ed25519 public key (32) )
```

32 bytes. `identity` is the application identity of the member's Basic credential (1 to 1024 bytes
for a client; the function itself accepts any length below 2³²); `0x0807` is the MLS signature
scheme code of Ed25519; the key is the member's raw Ed25519 public key. Every trust decision of
the API compares a fingerprint the caller learned out of band with this value in constant time:
`TrustedKeyPackage::verify` before an add, `PendingJoin::accept` before a join (the inviter) and
`Group::merge_staged` before an incoming commit that adds a member or changes one's credential or
key. The fingerprint covers the identity and the signing key only, so it survives a new key
package.

`goldens/mls_v1.json` holds nine fingerprint cases (fixed identity and key patterns, and clients
generated under `FixedRng` seeds), each with `identity`, `signature_key` and `fingerprint` in hex;
`reference/mls_fingerprint_v1.py` (Python standard library only) recomputes every one from this
definition alone.

### Envelope (kinds `0x01` and `0x02`)

Every envelope starts with the 4-byte header `0x01 ‖ 0x0005 ‖ kind`:

| Kind | Object |
|---|---|
| `0x01` | client envelope |
| `0x02` | group envelope |

```
envelope = header (4) ‖ AEAD box v1 (suite 0x0001, XChaCha20-Poly1305)
box      = seal(key = the caller's aead::Key, plaintext = inner, caller aad = header)
```

The AEAD aad is `01 00 01 ‖ header` (box header, then the envelope header). `import` refuses a
wrong key, any changed byte, an envelope of the other kind, and an inner layout that is not exactly
the one below, always with the single error `Rejected`; the inner layout is parsed only after the
box opens, and an envelope longer than a box around a maximal inner layout is refused before
anything is read.

```
inner = inner_version u8 = 1 ‖ storage_version u16 = 1 ‖ signing seed (32, Ed25519)
        ‖ identity_len u16 (1..=1024) ‖ identity
        ‖ [group envelope only: group_id_len u16 ‖ group_id]
        ‖ entry_count u32 ‖ entry*
entry = table u8 ‖ key_len u32 ‖ key ‖ value_len u32 ‖ value
```

An entry is one record of the store behind openmls's storage trait (storage version 1, the
`StorageProvider<1>`); `key` and `value` are openmls's own `serde_json` bytes.
`table` is one of:

| `table` | Records | `table` | Records |
|---|---|---|---|
| 1 | join config | 10 | message secrets |
| 2 | own leaf nodes | 11 | resumption PSK |
| 3 | queued proposal | 12 | own leaf index |
| 4 | proposal queue refs | 13 | epoch secrets |
| 5 | tree | 14 | signature key pair |
| 6 | interim transcript hash | 15 | encryption key pair |
| 7 | group context | 16 | epoch key pairs |
| 8 | confirmation tag | 17 | key package |
| 9 | group state | 18 | PSK |

The form is canonical: entries are strictly increasing by `(table, key)`, keys compared as bytes,
so `encode(decode(x)) = x`. A duplicate or out-of-order entry, an unknown table, a
`storage_version` other than 1, a truncation, a trailing byte and any bound below are `Rejected`:

| Bound | Value |
|---|---|
| inner layout | at most 32 MiB |
| entries | at most 1 048 576 |
| key | at most 64 KiB |
| value | at most 16 MiB |
| key packages in one client | at most 2048 |

A client envelope holds the client's signing key, its identity and its unused key packages. A group
envelope holds one group's state, its own copy of the signing key and credential, and the group id.
A key package moves from the client to the group's store when a join succeeds (the client is
exported again afterwards).

**Export rules.** A group exports while its own outgoing commit is pending: the pending commit is
part of the stored state, so an import can confirm it or discard it (`has_pending_commit`). It
does not export while an incoming commit is staged (`InvalidParameter`): a staged commit is
transient, and the previous export plus the same message from the delivery service is the recovery.
The outgoing commit and Welcome bytes themselves are not stored.

**Stored private keys.** The X25519 HPKE private keys in the entries are in the clamped form that
the `hpke` crate (0.15) serializes. It differs from the unclamped private key RFC 9180 appendix A.1
lists for the same `ikm`; the public key is the same, and either form opens a ciphertext sealed to
it. Only public keys are exchanged with other implementations, and an envelope is read only by
lunecrypto.

### What a golden pins, and what it cannot

openmls reads the clock and, on native targets, encrypts the nodes of an update path in parallel
(rayon), each one a draw from the injected `Rng` in scheduler order. So, under a fixed `Rng`:

- the group state carries a timestamp (`added_at`, in the message-secrets entry), so no two
  exports are byte-equal;
- a commit that carries an update path differs between runs on native targets, and so does
  everything derived from it: later application messages, the epoch secrets, the confirmation tag
  and the transcript hash;
- a key package and its leaf node depend on the clock through their lifetime, which runs from one
  hour before it was made for about 84 days.

MLS bytes are therefore **compared by behaviour, never byte for byte**, between runs, and between
native and wasm. No golden, vector line or test compares a commit, Welcome, key package,
application message or envelope that a run produced.

- **Deterministic goldens** (`goldens/mls_v1.json`): the member fingerprints, the two envelope
  headers, and negative parser cases. A negative case names a fixture field and a mutation
  (flip the format, suite or kind byte, flip a body byte, truncate, empty, add a trailing byte) and
  the importer it goes to; the mutated bytes are not stored. Every one is `Rejected`, and each
  envelope given to the importer of the other kind is too.
- **A recorded fixture** (`goldens/mls_fixture_v1.json`): recorded once by
  `write-goldens --record-mls-fixture`, which refuses when the file exists, and never regenerated.
  It holds three clients and a three-member group (Alice creates it, adds Bob and Carol in one
  commit, both join): the three client envelopes and the three group envelopes at epoch 1, an
  application message from Alice and one from Carol with their plaintexts, and two commits made
  from epoch 1: Carol's self-update (with her envelope while it was pending) and Alice's removal of
  Carol (with her envelope while it was pending, and Bob's after he merged it), each with the epoch
  authenticator every member reaches. It also holds the key package Bob left unused, which expires
  and so is only ever mutated. Tests import every envelope and process every message and commit,
  and the group continues from the restored state. The same file is imported by the wasm binding.
- **The MLS cross-language file** (`goldens/mls_cross_language_v1.txt`) has the line format of
  `cross_language_v1.txt` and the ops `mls_member_fingerprint`, `mls_key_package_info`,
  `mls_group_process` and `rt_mls`; its header states each op's arguments and expectation. Every
  MLS byte string in it comes from the fixture, and every `mls_key_package_info` line is a
  refusal.

## Pairing message v1 (suite `0x0006`)

`lunecrypto::pairing` lets two devices that already share a 48-byte random secret agree on keys
through ML-KEM-1024, confirm that both hold the same keys, and keep a new secret for a later
reconnect. The exchange is RFC 9180 HPKE in PSK mode (`mode_psk`) followed by six standard HPKE
secret exports (§5.3). lunecrypto defines no key schedule or KDF of its own here. It defines only
the message header, the HPKE `info` string, the six export contexts and the two confirmation tags.
The composition is unaudited.

All strings below are ASCII with no length prefix and no terminating byte; `||` is concatenation.

### HPKE suite

| Part | HPKE id | Sizes |
|---|---|---|
| KEM ML-KEM-1024 (draft-ietf-hpke-pq) | `0x0042` | public key 1568 bytes; private key the 64-byte seed `d \|\| z`; `enc` 1568 bytes (the ML-KEM ciphertext); the KEM shared secret is ML-KEM's 32-byte secret |
| KDF HKDF-SHA384 | `0x0002` | |
| AEAD AES-256-GCM | `0x0002` | nothing is sealed: only `Export` is used, and the AEAD key HPKE also derives is unused and wiped |

The mode is `mode_psk`. `psk` is the 48-byte secret; `psk_id` is 1 to 255 bytes that the
application chooses and both sides must agree on.

### Message

```
message = 0x01 || 0x00 0x06 || kind || enc                                  (1572 bytes)
```

- The first byte is the format version, `0x01`. The next two bytes are the suite id, `0x0006`,
  big-endian.
- `kind` is `0x01` for a first pairing (`psk` is the one-time secret) and `0x02` for a reconnect
  (`psk` is the saved key of an earlier exchange).
- `enc` is the encapsulated key, exactly as the KEM defines it.

The one message goes from the initiator to the responder, who holds the ML-KEM private key.

### Key schedule

```
info      = "lunecrypto pairing v1" || 0x01 || 0x00 0x06 || kind || context
initiator : (enc, ctx) = SetupPSKS(pk, info, psk, psk_id)
responder : ctx = SetupPSKR(enc, sk, info, psk, psk_id)
both      : x(label, L) = ctx.Export(exporter_context = "lunecrypto pairing v1 " || label || transcript_hash,
                                     L)
```

- `context` is 0 to 65,000 bytes that the application chooses. It is bound into the key schedule
  through `info`.
- `transcript_hash` is exactly 64 bytes (for example SHA-512 of the application's transcript).
- Note the space after `v1` in the exporter context; `info` has none.

| `label` | `L` | Use |
|---|---|---|
| `initiator key` | 32 | XChaCha20-Poly1305 key, initiator to responder |
| `responder key` | 32 | XChaCha20-Poly1305 key, responder to initiator |
| `initiator confirmation` | 32 | HMAC key of the initiator's tag |
| `responder confirmation` | 32 | HMAC key of the responder's tag |
| `comparison secret` | 32 | input for the application's comparison code |
| `saved key` | 48 | `psk` of a later reconnect |

The hash has a fixed length and labels of equal length differ, so no two `(label, hash)` pairs
give the same exporter context.

The initiator sends with the `initiator key` and receives with the `responder key`; the responder
does the opposite.

### Confirmation

```
initiator tag = HMAC-SHA-256(initiator confirmation, transcript_hash)
responder tag = HMAC-SHA-256(responder confirmation, transcript_hash)
```

Each side sends its own 32-byte tag to the other and checks the peer's tag, in constant time,
against the key of the peer's role. A side's own tag sent back to it is therefore refused. The
library defines no framing for the tags.

### What is refused

- A `psk_id` of 0 or more than 255 bytes, or a `context` of more than 65,000 bytes, is
  `InvalidParameter`, checked before anything else.
- A message that is not 1572 bytes, or whose first four bytes are not `0x01 0x00 0x06` and the
  `kind` of the function called (first pairing or reconnect), is `Rejected`.
- A modified `enc`, or a wrong secret, `psk_id`, `context` or `transcript_hash`, gives **no error**
  when the message is read: the two sides hold different keys, and the confirmation tags fail with
  `Rejected`.

The format is checked by the frozen goldens `crates/lunecrypto-testkit/goldens/pairing_v1.json`
(first pairings and reconnects, with every derived value), which two independent references
recompute: `reference/pairing_v1/` (Go standard library, with its own RFC 9180 PSK key schedule,
first checked against the RFC 9180 `mode_psk` vectors) and `reference/pairing_v1_hpkejs/`
(hpke-js). Each also initiates exchanges of its own, which the library must accept. The vectors
shared with the bindings are `goldens/pairing_cross_language_v1.txt`.

## The suite registry

Suite ids form one registry for every lunecrypto wire format, in
`lunecrypto_core::wire::SuiteId`. Rules:

- An id is two bytes, written big-endian.
- `0x0000` is never assigned.
- An id is never reused for another algorithm, and a later format takes new ids rather than
  sharing a number with a different meaning.

| Id | Meaning | Since |
|---|---|---|
| `0x0000` | reserved, never assigned | |
| `0x0001` | XChaCha20-Poly1305 AEAD | AEAD box v1 |
| `0x0002` | AES-256-GCM AEAD | AEAD box v1 |
| `0x0003` | HPKE: X-Wing, HKDF-SHA256, ChaCha20-Poly1305 (sealed box) | Sealed box v1 |
| `0x0004` | Sessions: PQXDH (X25519, SHA-256, ML-KEM-1024), Ed25519 + X25519 identities, XChaCha20-Poly1305 initial box, Olm v1 Double Ratchet (vodozemac 0.11.2) | Session objects v1 (M5) |
| `0x0005` | MLS state envelopes: openmls storage v1 entries in an XChaCha20-Poly1305 box under the caller's key; kinds `0x01` client and `0x02` group | MLS envelopes v1 (M6) |
| `0x0006` | Pairing: HPKE PSK mode with ML-KEM-1024, HKDF-SHA384 and AES-256-GCM (export only); header of the pairing message | Pairing message v1 |

M2 adds no id: its algorithms have no lunecrypto format. Id `0x0004` is assigned to the session objects of M5 ("Session objects v1" above); their layouts are frozen at 1.0. Id `0x0005` is assigned to the MLS state envelopes of M6 ("MLS state envelopes and member fingerprints" above); their layout is frozen at 1.0. MLS messages themselves (key packages, Welcomes, commits, application messages) are RFC 9420 bytes with no lunecrypto header and no suite id. Id `0x0006` is assigned to the pairing message ("Pairing message v1" above); like every v1 layout it only gains, never changes. `kex` writes no id (its message is the bare
KEM ciphertext). Later milestones add ids here in the same commit that adds the algorithm.
