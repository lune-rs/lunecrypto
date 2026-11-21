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

# Password PHC v1 reference

`password_phc.py` checks the library's Argon2id PHC strings against libsodium (plan D43,
D50), through PyNaCl only:

- every string of `../goldens/password_phc_v1.json` verifies with libsodium's
  `crypto_pwhash_str_verify` for its password, and not for a wrong one (each verified
  golden's id, password and string is written as `goldens_verified`, and the Rust test
  compares that list with the goldens file);
- it writes libsodium-made strings for the library to accept: the raw libsodium Argon2id
  output (`crypto_pwhash`, a fixed salt, `OPSLIMIT_INTERACTIVE`/`MEMLIMIT_INTERACTIVE`,
  i.e. m = 65536 KiB, t = 2, p = 1) in the PHC format, each verified by libsodium before
  it is written. libsodium's `crypto_pwhash_str` picks its own salt, so it is used only for
  a run-time check that libsodium writes the same prefix; its output is not reproducible
  and is not written.

Run, from the repo root (any directory works):

```
python3 -I crates/lunecrypto-testkit/reference/password_phc.py
```

The output, `password_phc.out.json`, is committed and reproduces byte for byte. The Rust
test `cargo test -p lunecrypto-testkit --test goldens` checks that the library writes the
goldens, that libsodium verified all of them, and that `lunecrypto::password::verify`
accepts every libsodium string and refuses it with a wrong password.

Versions of the one-time run: Python 3.12.8, PyNaCl 1.5.0.

# Ed25519 signing reference

`ed25519_sign.py` pins Ed25519 key derivation and signing against libsodium, through
PyNaCl only (the vendored Wycheproof file pins verification only): for fixed seeds
(all-zero, all-0xff and three from a formula) and four fixed messages, it writes the
public key from `crypto_sign_seed_keypair` (RFC 8032 §5.1.5) and the 64-byte signature
from `crypto_sign` (§5.1.6, empty context), each checked by `crypto_sign_open` and refused
by it after a flipped signature bit.

Run, from the repo root (any directory works):

```
python3 -I crates/lunecrypto-testkit/reference/ed25519_sign.py
```

The output, `ed25519_sign.out.json`, is committed and reproduces byte for byte. The Rust
test `cargo test -p lunecrypto-testkit --test ed25519_reference` rebuilds the seeds and
messages from the same formulas, and asserts that `lunecrypto::sign::ed25519::verifying_key`
and `sign` give exactly the file's public keys and signatures and that `verify` accepts
them. The file is never regenerated to make the test pass.

Versions of the one-time run: Python 3.12.8, PyNaCl 1.5.0.
