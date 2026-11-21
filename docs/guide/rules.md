# Rules for code that uses lunecrypto

Short do and never lists for an agent (or a person) writing code against the library. Every
rule has a reason, and the [which-function page](choose.md) and the [error page](errors.md)
cover the rest.

## Do

- **Import only from `lunecrypto`.** The facade is the whole public API. `lunecrypto-core` and
  `lunecrypto-backend-rustcrypto` are implementation crates; do not name them, and never name a
  cryptography crate such as `sha2` or `chacha20poly1305`.
- **Start from the default function.** `aead::seal` and `aead::open` (XChaCha20-Poly1305),
  `hash::digest` (SHA-256), `mac::compute` and `mac::verify` (HMAC-SHA-256), `kdf::derive`
  (HKDF-SHA-256). They are the recommended algorithms, and the explicit submodules exist only for
  protocols that name an algorithm.
- **Generate keys with `generate_key()`.** It draws from the operating system. A key built with
  `from_bytes` or `try_from_slice` must itself come from a secure source.
- **Bind context with the `aad` argument.** `seal` and `open` take additional authenticated
  data. Put the header, the record id or the protocol version there; `open` fails if it differs.
- **Treat `Error::Rejected` as the only signal from `open` and `verify`.** It covers a wrong key,
  a wrong `aad`, a damaged or truncated box, a box from the other suite and a bad tag, and it does
  not say which. Do not try to tell the causes apart, and do not retry with other inputs to find
  out.
- **Keep secrets in `Secret` and `SecretVec`.** `open` and `kdf::derive` return `SecretVec`, which
  is zeroized on drop. Read it with `expose_secret()` as late as possible and do not copy it into
  a buffer that is not zeroized.
- **Pick AES-256-GCM only when a protocol, standard or compliance rule names it.** Use
  `aead::aes256gcm`, and retire a key before it seals 2^32 messages (random 96-bit nonces).
- **Give each use of one secret its own HKDF `info`.** Two derivations with the same `info` give
  the same key. Use a distinct, versioned string such as `"myapp v1 session key"`.
- **Inject randomness only in tests.** `*_with_rng(rng, ..)` takes a deterministic or failing
  `Rng` for reproducible output and for the `Error::Rng` path. Production code calls the plain
  function, which uses `OsRng`.
- **Store the box as it is.** The output of `seal` is self-describing (version, suite, nonce,
  ciphertext, tag). Keep and transmit it whole; see [formats](formats.md).

## Never

- **Never choose, store or reuse a nonce.** No function in the facade takes one. Random nonces are
  drawn for you.
- **Never log, print, serialize or compare a key.** `Debug` prints `[redacted]`. `expose_secret()`
  exports raw bytes: use it only where bytes must leave the type.
- **Never compare tags or secrets with `==` on raw bytes.** Use `mac::verify`, `Tag`'s own equality,
  or the equality of `Secret` and `SecretVec`, which is constant-time.
- **Never use the box as a key commitment.** A box is not key-committing: one box can be crafted to
  open under two keys. Where the key itself must be bound to the data, add a separate commitment.
- **Never use a hash or a MAC to protect a password, and never derive a key from a password with
  HKDF.** None of them is a password hash, and this release has none.
- **Never use an injected `Rng` outside tests.** A predictable source makes every key and nonce
  drawn from it predictable.
- **Never use the SPI traits as application API.** The SPI traits in `lunecrypto-core`
  (`Aead::encrypt` takes a caller-chosen nonce) are for backend authors.
- **Never add a dependency on a cryptography crate to application code to "fill a gap".** If a
  primitive is missing, it is a library gap: say so, do not hand-roll it.
