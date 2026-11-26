# lunecrypto

The standard cryptography library for all our projects, written in Rust.
A wrapper over audited, stable cryptography crates — encryption (including
end-to-end), native post-quantum cryptography, hashing and key derivation —
with documentation designed to be read and used correctly by AI agents.

Status: 1.0. The Rust, C, Go and JavaScript interfaces and every wire format are stable: later
1.x versions only add, and a break needs a new major version. Minimum Rust version raises are
minor releases. Nothing is published yet (no crates.io, Go proxy or npm release). In: AEAD (XChaCha20-Poly1305 by default, AES-256-GCM explicitly), hashes,
HMAC-SHA-256, HKDF-SHA-256, Argon2id passwords, signatures (ML-DSA, Ed25519), key encapsulation
(X-Wing by default, ML-KEM), **sealed boxes** (encrypt a message to a public key: HPKE with X-Wing)
and **key exchange** (`kex`: HPKE with X-Wing and a caller context; neither side is authenticated).
The same surface is available from **C** (a header and a static library), **Go** (a module over cgo)
and **JavaScript/TypeScript** (an npm package over WASM): see [bindings](docs/guide/bindings.md).
Several of the cryptography crates it wraps have no independent audit; [the security
page](docs/guide/security.md) says which, with sources.

## Using it

Import only from the `lunecrypto` crate. For an AI agent or a person starting out, read
[`llms.txt`](llms.txt) (the index) and the guides in [`docs/guide/`](docs/guide/): the
[rules](docs/guide/rules.md), [which function to use](docs/guide/choose.md), the
[errors](docs/guide/errors.md), the [wire formats](docs/guide/formats.md) and the
[dependency and security page](docs/guide/security.md). To set up your project (a Rust `Cargo.toml`, or C, Go or JavaScript), read
[using lunecrypto from your project](docs/guide/bindings.md) too. Runnable examples are in
[`examples/`](examples/), one directory per task, each in Rust, C, Go and TypeScript.

## The 1.0 freeze

[`api/`](api/) holds one snapshot per surface, a line per fact: the public Rust items (`rust.txt`),
the C header (`c.txt`), the Go packages (`go.txt`), the TypeScript declarations (`ts.txt`) and the
SHA-256 of every golden file (`goldens.txt`); `excluded.txt` lists the `#[doc(hidden)]` Rust items,
which are not API. `api/baseline-1.0.0/` is the frozen copy of the five surfaces, pinned by hash in
`xtask`. `cargo xtask api` rewrites the snapshots and `cargo xtask api --check` (part of
`scripts/gate.sh`) fails when a snapshot is stale, and when any line of the baseline is gone or
changed: later versions only add.

## Crate map

| Crate | Role |
|---|---|
| `lunecrypto` | The facade: the only API an application imports (`aead`, `hash`, `mac`, `kdf`, `password`, `sign`, `kem`, `sealed`, `kex`, `rng`). |
| `lunecrypto-core` | Error type, secret containers, the `Rng` trait, typed keys, the algorithm traits (the SPI), the AEAD box v1 and sealed box v1 formats and the kex v1 functions. Depends on no other lunecrypto crate. |
| `lunecrypto-backend-rustcrypto` | Adapters over the RustCrypto crates; the only crate that names them. |
| `lunecrypto-testkit` | Test support: deterministic test Rngs, contract suites, runners over the vendored upstream vectors, the box goldens. Never published. |
| `lunecrypto-ffi` | The C ABI (`lc_*` functions, a static library and the generated header `bindings/c/include/lunecrypto.h`). The only crate allowed `unsafe` (with `// SAFETY:` comments). Makes no cryptographic decision. |
| `lunecrypto-wasm` | The WASM binding behind the npm package in `bindings/js` (wasm-bindgen glue; `unsafe` forbidden). Makes no cryptographic decision. |
| `xtask` | Repository tooling: the boundary checker, vector and docs checks (`cargo xtask <subcommand>`). |

## Build and test

```
cargo build --workspace
cargo test --workspace
scripts/check-bindings.sh   # the C ABI, Go, JavaScript and browser tests, the header and .d.ts drift checks, the mobile targets
scripts/gate.sh   # the full gate: fmt, clippy, tests, vectors, wasm build, docs, MSRV, deny, boundaries, doc contract, bindings, examples
```

The bindings need cbindgen 0.29.4, `wasm-bindgen` at the version in `Cargo.lock`, Go 1.26 or later,
Node 22.18 or later and pnpm; `scripts/check-bindings.sh` checks each and stops if one is missing.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
