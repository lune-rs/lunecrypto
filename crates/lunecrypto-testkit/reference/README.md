# AEAD box v1 reference

`aead_box_v1.py` recomputes every box of `../goldens/aead_box_v1.json` independently of
the Rust code (plan D31, D37). It was written from the format text alone, reads only each
case's suite, key, nonce, aad and plaintext, and uses pyca `cryptography` (AES-256-GCM)
and PyNaCl (XChaCha20-Poly1305).

Run, from `crates/lunecrypto-testkit`:

```
python3 -I reference/aead_box_v1.py
```

The output, `aead_box_v1.out.json`, is committed. The Rust test
`cargo test -p lunecrypto-testkit --test goldens` asserts that the library's output, the
goldens and this output agree byte for byte, so the gate needs no Python.

Versions of the one-time run: Python 3.12.8, `cryptography` 43.0.3, PyNaCl 1.5.0.

The goldens are frozen. If they ever differ from the library, the format changed: bump the
format version (hard rule 9). Do not regenerate them as a fix.
