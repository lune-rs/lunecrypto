# lunecrypto

The standard cryptography library for all our projects, written in Rust.
A wrapper over audited, stable cryptography crates — encryption (including
end-to-end), native post-quantum cryptography, hashing and key derivation —
with documentation designed to be read and used correctly by AI agents.

Status: scaffold. Backend selection research pending.

## Build and test

```
cargo build --workspace
cargo test --workspace
scripts/gate.sh   # the full gate: fmt, clippy, tests, wasm build, docs
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
