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

## Encodings of the asymmetric primitives and passwords (M2)

The signature, key-encapsulation, key-agreement and password modules add **no lunecrypto wire
format and no suite id**. Every key, signature and ciphertext they read or write is the
standard encoding of its algorithm, so the bytes interoperate with any implementation of that
standard, and nothing here is versioned by lunecrypto. (A format that wraps these bytes, such as
a sealed box, arrives with its own version byte and suite ids in a later milestone.)

| Module | Secret key (what you store) | Public key | Signature or ciphertext | Standard |
|---|---|---|---|---|
| `sign::ed25519` | 32-byte seed | 32 bytes | 64 bytes, `R ‖ S` | RFC 8032 (empty context) |
| `sign::mldsa65` (default `sign`) | 32-byte seed `ξ` | 1952 bytes | 3309 bytes | FIPS 204, ML-DSA-65 |
| `sign::mldsa87` | 32-byte seed `ξ` | 2592 bytes | 4627 bytes | FIPS 204, ML-DSA-87 |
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
  ML-KEM modulus check, the Ed25519 point decompression, ML-DSA signature decoding.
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

M2 adds no id: its algorithms have no lunecrypto format. Later milestones add ids here in the
same commit that adds the algorithm.
