# lunecrypto

Cryptography that is hard to misuse: encryption, hashing, passwords, post-quantum signatures and key
exchange, encryption to a public key, and optional end-to-end 1:1 sessions and MLS groups. A thin
wrapper over established cryptography crates, with one safe default per task and no algorithm menu
where one default is enough.

> [!WARNING]
> - Several of the wrapped crates have **no independent audit**, and the session, MLS and pairing
>   layers add unaudited glue of lunecrypto's own. The [security page](https://github.com/lune-rs/lunecrypto/blob/main/docs/guide/security.md)
>   lists every dependency and its audit status. Read it before you rely on this library.
> - 1:1 sessions are post-quantum for the key agreement only: authentication and the ratchet after
>   the first message are classical. MLS groups are not post-quantum.
> - NIST deprecated the curves P-256 and Ed25519 on 2026-12-30 and disallows new signatures with
>   them after 2027. The default `sign` is ML-DSA-65.
> - The cryptography crates and their support crates (such as `zeroize`, `subtle` and `getrandom`)
>   are pinned to exact versions. Cargo may therefore refuse a newer patch release that another of
>   your dependencies needs, and a fix in a pinned crate reaches you through a new lunecrypto release.

## Install

```sh
cargo add lunecrypto
cargo add lunecrypto --features session,mls   # 1:1 sessions and MLS groups
```

Both features are off by default. The minimum Rust version is 1.94.

## Example

Encrypt and decrypt with a shared key:

```rust
use lunecrypto::{Error, aead};

fn main() -> Result<(), Error> {
    // A fresh random key. Keep it somewhere protected; never log it.
    let key = aead::generate_key()?;

    // The aad is authenticated but not stored: `open` needs the same value.
    let sealed = aead::seal(&key, b"attack at dawn", b"example record 1")?;

    // `open` returns the plaintext as a `SecretVec`, zeroized on drop.
    let opened = aead::open(&key, &sealed, b"example record 1")?;
    assert_eq!(opened.expose_secret(), b"attack at dawn");

    // Any change (wrong key, wrong aad, damaged box) is `Rejected` and nothing more.
    assert_eq!(
        aead::open(&key, &sealed, b"example record 2").map(|_| ()),
        Err(Error::Rejected)
    );
    println!("encrypt: ok ({} byte box)", sealed.len());
    Ok(())
}
```

## Tasks and defaults

| Task | Module | Default |
| --- | --- | --- |
| Encrypt data | `aead` | XChaCha20-Poly1305, random nonces (AES-256-GCM explicit) |
| Hash, authenticate | `hash`, `mac` | SHA-256, HMAC-SHA-256 |
| Derive keys | `kdf` | HKDF-SHA-256 |
| Store passwords | `password` | Argon2id |
| Sign | `sign` | ML-DSA-65 |
| Send a shared secret | `kem` | X-Wing (X25519 + ML-KEM-768) |
| Encrypt to a public key | `sealed` | HPKE with X-Wing |
| Agree a key | `kex` | HPKE secret export with X-Wing |
| Pair two devices | `pairing` | HPKE PSK mode with ML-KEM-1024 |
| 1:1 sessions (feature `session`) | `session` | PQXDH and the Double Ratchet |
| Groups (feature `mls`) | `mls` | MLS (RFC 9420) |

## Documentation

- [API reference](https://docs.rs/lunecrypto)
- [Rules](https://github.com/lune-rs/lunecrypto/blob/main/docs/guide/rules.md): read them before you write code
- [Which function to use](https://github.com/lune-rs/lunecrypto/blob/main/docs/guide/choose.md)
- [Security page](https://github.com/lune-rs/lunecrypto/blob/main/docs/guide/security.md): every dependency and its audit status
- [C, Go and JavaScript bindings](https://github.com/lune-rs/lunecrypto/blob/main/docs/guide/bindings.md)

## License

MIT or Apache-2.0, at your option: [LICENSE-MIT](https://github.com/lune-rs/lunecrypto/blob/main/LICENSE-MIT), [LICENSE-APACHE](https://github.com/lune-rs/lunecrypto/blob/main/LICENSE-APACHE).
