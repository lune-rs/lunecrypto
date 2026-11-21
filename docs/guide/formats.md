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

Later milestones add ids here in the same commit that adds the algorithm.
