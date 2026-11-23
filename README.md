# lunecrypto

The standard cryptography library for all our projects, written in Rust.
A wrapper over audited, stable cryptography crates — encryption (including
end-to-end), native post-quantum cryptography, hashing and key derivation —
with documentation designed to be read and used correctly by AI agents.

Status: pre-release (0.x). In: AEAD (XChaCha20-Poly1305 by default, AES-256-GCM explicitly), hashes,
HMAC-SHA-256, HKDF-SHA-256, Argon2id passwords, signatures (ML-DSA, Ed25519), key encapsulation
(X-Wing by default, ML-KEM), **sealed boxes** (encrypt a message to a public key: HPKE with X-Wing)
and **key exchange** (`kex`: HPKE with X-Wing and a caller context; neither side is authenticated).
Several of the cryptography crates it wraps have no independent audit; [the security
page](docs/guide/security.md) says which, with sources.

## Using it

Import only from the `lunecrypto` crate. For an AI agent or a person starting out, read
[`llms.txt`](llms.txt) (the index) and the guides in [`docs/guide/`](docs/guide/): the
[rules](docs/guide/rules.md), [which function to use](docs/guide/choose.md), the
[errors](docs/guide/errors.md), the [wire formats](docs/guide/formats.md) and the
[dependency and security page](docs/guide/security.md). Runnable examples are in
[`examples/`](examples/), one directory per task.

## Crate map

| Crate | Role |
|---|---|
| `lunecrypto` | The facade: the only API an application imports (`aead`, `hash`, `mac`, `kdf`, `password`, `sign`, `kem`, `sealed`, `kex`, `rng`). |
| `lunecrypto-core` | Error type, secret containers, the `Rng` trait, typed keys, the algorithm traits (the SPI), the AEAD box v1 and sealed box v1 formats and the kex v1 functions. Depends on no other lunecrypto crate. |
| `lunecrypto-backend-rustcrypto` | Adapters over the RustCrypto crates; the only crate that names them. |
| `lunecrypto-testkit` | Test support: deterministic test Rngs, contract suites, runners over the vendored upstream vectors, the box goldens. Never published. |
| `xtask` | Repository tooling: the boundary checker, vector and docs checks (`cargo xtask <subcommand>`). |

## Build and test

```
cargo build --workspace
cargo test --workspace
scripts/gate.sh   # the full gate: fmt, clippy, tests, vectors, wasm build, docs, MSRV, deny, boundaries, doc contract, examples
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
