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

# Sealed box v1 and kex v1 reference

`oneshot_v1/main.go` (package main, Go standard library only: `crypto/hpke`, which has the
X-Wing KEM `MLKEM768X25519`) is the independent reference for `../goldens/sealed_box_v1.json`
and `../goldens/kex_v1.json` (plan D52, D53, D56). It was written from the format text
(`docs/guide/formats.md`) and reads only each case's key seed, public key, inputs and outputs:

- for every sealed box golden it rebuilds the key from its 32-byte seed, checks the public key,
  opens the box (header `01 00 03`, `enc`, `info` = `lunecrypto sealed box v1`, AAD = header ‖
  caller AAD) and checks the plaintext;
- for every kex golden it rebuilds the key, derives the key from the message with `info` =
  `lunecrypto kex v1` and `Export(context, 32)`, and checks that it equals the golden;
- each verified golden's id and bytes are written as `sealed_verified` and `kex_verified`, and
  the Rust test compares those lists with the goldens files (a golden Go did not verify fails);
- it then writes boxes and kex `(message, key)` pairs of its own, with Go's own randomness, for
  two fixed key seeds (`go_boxes`, `go_kex`), each checked by Go itself before it is written. The
  library must open every box and reproduce every key. This section differs on every run, by
  design; the Go encapsulation randomness is internal, so Go cannot reproduce the seal
  direction byte for byte. That direction is covered by the upstream hpke-pq vector, run through
  the adapter's own functions (D55).

Run, from `crates/lunecrypto-testkit/reference/oneshot_v1` (Go 1.26 or later):

```
go run . > ../oneshot_v1.out.json.tmp && mv ../oneshot_v1.out.json.tmp ../oneshot_v1.out.json
```

The output goes to a temporary file that is moved over `oneshot_v1.out.json` only when Go
exits zero: a plain `> ../oneshot_v1.out.json` would truncate the committed file before Go
runs, so a disagreement would leave it empty. Any disagreement exits non-zero with a message
and the committed file stays as it was. The output,
`oneshot_v1.out.json`, is committed. `cargo test -p lunecrypto-testkit --test goldens` asserts
that the library's output, the goldens and Go's verified lists agree byte for byte, and that
the library accepts everything Go made, so the gate needs no Go. Re-running it reproduces
`sealed_verified` and `kex_verified` exactly and replaces `go_boxes` and `go_kex`.

Version of the one-time run: Go 1.27.4 (darwin/arm64).

The goldens are frozen. If they ever differ from the library, the format changed: bump the
format version (hard rule 9). Do not regenerate them as a fix.

# Session objects v1 reference (PQXDH + Olm)

`pqxdh_v1.py` is the independent reference for `../goldens/session_v1.json` (plan D26). It was
written from the PQXDH specification (Signal, Revision 3, sections 2 and 3), the Double Ratchet
specification (section 3.3), the Olm specification (`docs/olm.md`) and the section "Session
objects v1" of `docs/guide/formats.md` alone, never from the Rust session crate, and it shares
no code with it. It uses pyca `cryptography` (X25519, Ed25519, AES-256-CBC), PyNaCl
(XChaCha20-Poly1305) and `kyber-py` (ML-KEM-1024, pure Python); its HKDF is its own RFC 5869
code over HMAC-SHA-256.

- First it checks its instruments: RFC 5869 test case 1, the RFC 8032 empty-message signature
  (and that its strict verify refuses a flipped signature, `S + L` and a small-order key),
  RFC 7748 section 6.1, and kyber-py 1.2.0 against the vendored NIST ACVP ML-KEM-1024 cases
  (encapsulation, every decapsulation case, and the key derivation from `d || z`).
- For both scenarios of the goldens it verifies the bundle's three signatures and Alice's
  self-signature (strict Ed25519); decapsulates with Bob's ML-KEM seed; recomputes `SK`, `k0`,
  `R`, `R1` and `C1` from Bob's secrets and the messages, and compares each with the file;
  opens both initial boxes with the recomputed AD; parses the inner Olm v1 message, checks its
  MAC, decrypts it and compares the plaintext; recomputes the session id and both fingerprints;
  and opens every envelope of the file with the store key, checking each inner layout
  (including `encode(decode(x)) = x`) against the other values of the file.
- It then cross-produces one initial message per scenario (with and without an `OPK`) as a
  fresh Alice from its own randomness, with an Olm v1 inner message on chain `C1`, index 0.
- Any disagreement exits non-zero with a message and writes nothing. The output is written to
  a temporary file and moved over `pqxdh_v1.out.json` only when everything agrees. A
  disagreement is reported, never fixed by editing a golden or the reference to match.

The ratchet fixture (`../goldens/session_ratchet_fixture_v1.json`) is out of scope: its bytes
come from vodozemac's own randomness and are only ever decrypted by the library.

Set up the pinned environment once (any directory), then run from `crates/lunecrypto-testkit`:

```
python3 -m venv /path/to/pqxdh-venv
/path/to/pqxdh-venv/bin/pip install cryptography==43.0.3 PyNaCl==1.5.0 kyber-py==1.2.0
/path/to/pqxdh-venv/bin/python -I reference/pqxdh_v1.py
```

The output, `pqxdh_v1.out.json`, is committed. Its `scenarios_verified` part is a pure function
of `session_v1.json` and reproduces byte for byte; `python_initial_messages` is made from the
script's own randomness and differs on every run, by design. The Rust test
`cargo test -p lunecrypto-testkit --test goldens` asserts that every recomputed value equals the
golden's, and that Bob, from the golden account envelope, accepts both Python-made messages and
returns Python's plaintext, so the gate needs no Python.

Versions of the one-time run: Python 3.12.8, `cryptography` 43.0.3, PyNaCl 1.5.0, kyber-py 1.2.0.

The goldens are unpublished until M5 merges (plan D81) and frozen after it. If the reference
and a golden ever disagree, the format changed or one side is defective: report it, do not
regenerate either to make them agree (hard rule 9).

# MLS member fingerprints and envelope headers (M6)

`mls_fingerprint_v1.py` is the independent reference for `../goldens/mls_v1.json` (plan D97). It
was written from the section "MLS state envelopes and member fingerprints" of
`docs/guide/formats.md` alone, never from the Rust MLS crate, and uses only the Python standard
library (`hashlib`, `struct`, `json`): no virtual environment.

- First it checks its instruments: SHA-256 of `abc` and of the empty string against the FIPS 180-4
  values, and that `struct` writes big-endian integers.
- It recomputes every member fingerprint of the file (`SHA-256("lunecrypto-mls-member-v1" ‖
  u32be(len identity) ‖ identity ‖ u16be(0x0807) ‖ key)`) and compares it with the golden, checks
  that every key is 32 bytes, and that the two headers are `01 0005 01` (client) and `01 0005 02`
  (group).
- It reads the committed fixture `../goldens/mls_fixture_v1.json` and checks that each of its nine
  envelopes starts with the header of its kind, and that every negative case of `mls_v1.json` names
  a fixture field and expects `ERR:1`.
- Any disagreement exits non-zero with a message and writes nothing. The output is written to a
  temporary file and moved over `mls_fingerprint_v1.out.json` only when everything agrees.

MLS commits, Welcomes, key packages, messages and envelopes are not reproducible (openmls's clock,
rayon's scheduling: D95 rev 2), so the reference covers the deterministic producers only; the rest
is the recorded fixture, which is imported and processed, never compared.

Run (any directory):

```
python3 -I crates/lunecrypto-testkit/reference/mls_fingerprint_v1.py
```

The output, `mls_fingerprint_v1.out.json`, is committed and reproduces byte for byte. The Rust
test `cargo test -p lunecrypto-testkit --test goldens` asserts that the verified fingerprints and
headers equal the golden's, so the gate needs no Python.

Version of the one-time run: Python 3.12.8.

The goldens are frozen. If the reference and a golden ever disagree, the format changed or one
side is defective: report it, do not regenerate either to make them agree (hard rule 9).

# Pairing message v1 references

Two independent references for `../goldens/pairing_v1.json` (suite `0x0006`), both written from
the section "Pairing message v1" of `docs/guide/formats.md`, never from the Rust crates. Each:

- recomputes every output of every golden as the responder (public key, both direction keys, both
  tags, comparison secret, saved key) from the case's inputs, and writes what it computed as
  `verified`; the Rust test compares that list with the goldens, value for value;
- writes exchanges of its own, one per kind, with its own encapsulation randomness, as
  `exchanges`; the library, as the responder, must accept each. This section differs on every run;
- exits non-zero and writes nothing on any disagreement. A disagreement is reported, never fixed
  by editing a golden or a reference to match.

`cargo test -p lunecrypto-testkit --test goldens` reads the committed outputs, so the gate needs
neither Go nor Node.

## `pairing_v1/main.go` (Go standard library only)

`crypto/hpke` has no PSK mode, so the program carries its own RFC 9180 §5.1 key schedule and §5.3
export over `crypto/hkdf`, with ML-KEM-1024 from `crypto/mlkem`. Before it reads a golden it
reproduces all 32 `mode_psk` entries of `../vectors/hpke-rfc9180/test-vectors.json` with that
code, and checks its mode-0 result for this suite (ML-KEM-1024, HKDF-SHA384, AES-256-GCM) against
`crypto/hpke`.

Run, from `crates/lunecrypto-testkit/reference/pairing_v1` (Go 1.26 or later):

```
go run . > ../pairing_v1.out.json.tmp && mv ../pairing_v1.out.json.tmp ../pairing_v1.out.json
```

Version of the one-time run: Go 1.27.4 (darwin/arm64).

## `pairing_v1_hpkejs/main.mjs` (hpke-js)

HPKE, its PSK mode and ML-KEM-1024 are `@hpke/core` 1.10.1 and `@hpke/ml-kem` 0.3.1, pinned
exact (their two dependencies are pinned by `pnpm-lock.yaml`); the tags are `node:crypto`.
`node_modules` is never committed. hpke-js refuses a `psk_id` or exporter context over 8192
bytes, above anything this format uses.

Run, from `crates/lunecrypto-testkit/reference/pairing_v1_hpkejs`:

```
pnpm install --frozen-lockfile --ignore-scripts --ignore-workspace
node main.mjs > ../pairing_v1_hpkejs.out.json.tmp \
  && mv ../pairing_v1_hpkejs.out.json.tmp ../pairing_v1_hpkejs.out.json
```

Versions of the one-time run: Node 26.14.0, pnpm 12.26.0.

# ML-DSA-44, ES256, HMAC-SHA-512 and HMAC-SHA-1 reference

`sign_mac_v1/main.go` (package main, Go standard library only: `crypto/mldsa`, `crypto/ecdsa`,
`crypto/hmac`; Go 1.27 or later) is the independent reference for
`../goldens/sign_mac_cross_language_v1.txt`. Without arguments it writes keys, messages, tags and
signatures to stdout; the keys and messages are fixed, ML-DSA-44 signs with `SignDeterministic`
and ES256 with a nil random source (RFC 6979), so every run gives the same bytes. Go does not
normalize `s`, so its ES256 signatures cover both forms (if one were missing it would add it by
replacing `s` with `n - s`).

The output, `sign_mac_v1.out.json`, is committed, and the writer of the shared file builds on it.
Each case is one line that ends with a note saying its values are public test values, which marks
the line for the repository's secret scan (JSON has no comments).
`go run . check <file>` checks every line of the shared file against the Go standard library,
including the signatures the library made, and prints the number of lines it checked (round-trip
lines draw their own keys, so there is nothing to compare). The one rule it applies that is
lunecrypto's and not the algorithm's: an HMAC key of no bytes is refused. The gate needs only the
committed output, never Go for this.

Run, from `crates/lunecrypto-testkit/reference/sign_mac_v1`:

```
go run . > ../sign_mac_v1.out.json
go run . check ../../goldens/sign_mac_cross_language_v1.txt
```

Version of the one-time run: Go 1.27.4.
