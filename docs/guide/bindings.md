# Using lunecrypto from your project: Rust, C, Go and JavaScript

The Rust crate `lunecrypto` (`crates/lunecrypto`, on crates.io, see [Rust](#rust)), the C header `bindings/c/include/lunecrypto.h`, the Go module `lunecrypto/go` (`bindings/go`)
and the npm package `lunecrypto` (`bindings/js`, for JavaScript and TypeScript) are the same
surface: the stateless `aead`, `hash`, `mac`, `kdf`, `password`, `sign`, `kem`,
`kex` and `sealed`, `pairing` (four handles that step through one exchange; see
[Pairing](#pairing-handles-and-secrets)), and the stateful `session` (end-to-end sessions, the first objects with a
lifetime; see [Sessions](#sessions-handles-lifetime-and-threads)). They are thin: none of them
makes a cryptographic decision, they all call the same Rust code, and they all draw randomness
from the operating system (a session's ratchet draws some itself, see below). The names per task are
in [which function do I use](choose.md); a runnable example of every task in each language is in
[`examples/`](../../examples/) (`examples/<task>/c/main.c`, `go/main.go`, `ts/main.ts`).

Everything here is stable at 1.0: names, struct layouts and the buffer protocol only gain items
in 1.x, and a break needs a new major version. The Rust crate is on crates.io. The Go module and
the npm package are not in a registry (no Go proxy or npm release yet).

Read the [rules](rules.md) first; every rule there holds in every language. What differs is the
form: a key is a typed struct in C (the HMAC key is a byte buffer), a typed value in Go and a class in TypeScript, a failure is
a status code in C and an error value in Go and JavaScript, and **wiping memory works
differently in each** (see [What is wiped](#what-is-wiped)).

## What is not exposed

- The `_with_rng` functions and methods (of the primitives, of `pairing`, of sessions and of
  groups) and `rng::Rng` / `rng::OsRng` (task `inject-randomness`) are Rust only. A binding never takes a random source from its caller and never takes a nonce;
  the randomness lunecrypto draws is always the operating system's (`getrandom`; `crypto.getRandomValues` in a
  browser).
- `Secret` and `SecretVec` become each language's byte value (a caller buffer or a typed struct
  in C, a typed value or `[]byte` in Go, a `Uint8Array` in JavaScript), and `Error` becomes each
  language's error form.

## Build and link

One script builds everything the bindings need and runs their tests (run it from anywhere in
the repository):

```
scripts/check-bindings.sh build     # the static library and the wasm package only
scripts/check-bindings.sh           # build, then the C/C++, Go, JS, reduced-wasm, browser and mobile checks
```

`build` makes `target/release/liblunecrypto_ffi.a` (the C ABI, a static library) and
`bindings/js/dist/` (the wasm package, one build for Node and one for browsers). It rebuilds
every time (cargo is incremental, so an unchanged tree costs seconds), so a later step never
reads a leftover artefact. The tools are checked and a missing or wrong one stops the script:
the toolchain in `rust-toolchain.toml` (a distribution's `cargo` on `PATH` is refused), cbindgen
0.29.4, `wasm-bindgen` at the version in `Cargo.lock`, Go 1.26 or later with cgo, Node 22.18 or
later and pnpm.

### Rust

Take the crate from crates.io (or run `cargo add lunecrypto --features session,mls`):

```toml
[dependencies]
# Both features are off by default; drop a feature you do not use.
lunecrypto = { version = "1.1", features = ["session", "mls"] }
```

Import only from `lunecrypto` (`use lunecrypto::aead;`). It needs Rust 1.94 or later.

To build against a checkout of this repository instead, use the crate by path. Put the checkout of
this repository and your project side by side:

```
work/
  lunecrypto/     the checkout of this repository
  myapp/          your project
    Cargo.toml
    src/main.rs
```

Your `work/myapp/Cargo.toml`:

<!-- consumer-check: rust Cargo.toml -->
```toml
[package]
name = "myapp"
version = "0.1.0"
edition = "2024"

[dependencies]
# Features: "session" for end-to-end sessions, "mls" for groups. The primitives (aead, hash,
# mac, kdf, password, sign, kem, kex, sealed, pairing) need none; drop a feature you do not use.
lunecrypto = { path = "../lunecrypto/crates/lunecrypto", features = ["session", "mls"] }
```

Then `cargo build` in `work/myapp`. The
checkout builds with Rust 1.94 or later (the minimum supported version; the repository itself is
built with 1.99.1 through `rust-toolchain.toml`, which does not apply to your project).

- **Keep the checkout beside your project, not inside it.** If it lies inside your project
  directory (say `myapp/lunecrypto`, with `path = "lunecrypto/crates/lunecrypto"`), do not add a
  `[workspace]` table to `Cargo.toml`: a path dependency under a workspace root becomes a member
  of that workspace, it cannot inherit the `edition` and other settings from the library's own
  workspace, and the build stops with
  ``error inheriting `edition` from workspace root manifest's `workspace.package.edition` ``
  (after ``failed to load manifest for dependency `lunecrypto` ``). If you need the table, add
  `exclude = ["lunecrypto"]` to it.
- If your project already is a workspace, keep the checkout outside the workspace directory, or
  list it in the root manifest: `[workspace] exclude = ["lunecrypto"]`.

### C and C++

Include `bindings/c/include/lunecrypto.h` (it has `extern "C"` guards, and compiles as C11 and
as C++17 without warnings) and link `target/release/liblunecrypto_ffi.a` plus the libraries the
Rust standard library needs on your platform. Those differ per host, so read them instead of
hard-coding them:

```
scripts/check-bindings.sh libs      # prints the extra link flags for this host
cc -std=c11 -Wall -Wextra -Werror -pedantic -Ibindings/c/include main.c \
   target/release/liblunecrypto_ffi.a $(scripts/check-bindings.sh libs) -o main
```

### Go

Module `lunecrypto/go`, `go 1.26`, standard library only. The module uses cgo and links the static
library by a path relative to its own source (`target/release/liblunecrypto_ffi.a` in the
checkout), so build the library in the checkout first (`scripts/check-bindings.sh build`), and use
the module through a `replace` directive that points at the checkout. The module is not in a
registry, so that is the only way. cgo and `unsafe` appear in one package only, `internal/ffi`.

Put the checkout beside your Go module, as for [Rust](#rust):

```
work/
  lunecrypto/     the checkout of this repository
  myapp/          your Go module
    go.mod
    main.go
```

Your `work/myapp/go.mod`:

<!-- consumer-check: go go.mod -->
```
module myapp

go 1.26

require lunecrypto/go v0.0.0

replace lunecrypto/go => ../lunecrypto/bindings/go
```

Then run `go build` in `work/myapp` (`main.go` imports `lunecrypto/go` and the packages below it,
for instance `lunecrypto/go/aead`; [`examples/encrypt/go/main.go`](../../examples/encrypt/go/main.go)
is a complete program).

**The checkout must not lie inside the directory you run `go build`, `go run` or `go test` in,
nor in Go's module cache or the temp directory.** So `myapp/lunecrypto` with
`replace lunecrypto/go => ./lunecrypto/bindings/go` (a git submodule inside your module, say) does
not build; the layout above does. The reason: since Go 1.26.11 and 1.27.4 (2026-11-02) `go`
refuses a `#cgo` library under those directories when it holds LLVM bitcode, and Rust's prebuilt
standard library puts bitcode into `liblunecrypto_ffi.a`; building the library with other flags
does not remove it. Go 1.26.0 to 1.26.10 and 1.27.0 to 1.27.3 do not check, so a layout that
builds there stops building on a current Go. The error text is in [Errors](#errors).

### JavaScript and TypeScript

Package `lunecrypto` (`bindings/js`, `"private": true`, no runtime dependencies), built twice by
wasm-bindgen: a Node build behind an ES-module shim (`node.mjs`), and a web build for browsers.
`exports` picks the build (`node` condition, then `default`) and the types come from the committed
`bindings/js/types/lunecrypto.d.ts`, so the same code runs under Node, in a browser and under
`tsc`. Use it by path (the examples declare `"lunecrypto": "link:../bindings/js"`):

```ts
import init, * as lc from 'lunecrypto';

await init(); // loads the wasm module; a no-op under Node, so the code is the same everywhere
```

Node 22.18 or later runs TypeScript files directly (type stripping); `tsc --noEmit` checks them.
A browser serves `bindings/js/dist/web/` as ES modules; the tests load it in headless Chromium
(never a system browser).

#### A smaller build without sessions and groups

The wasm crate has two features, `session` and `mls`, both on by default. The package above, and
the committed `lunecrypto.d.ts`, have both. An application that needs neither can build without
them: the session and group classes and functions are then not exported, and the module is much
smaller. Everything else, pairing included, is the same. The first release tag that has these
features is v1.1.0; v1.0.0 does not have them.

Build from a pinned tag, with `wasm-bindgen-cli` 0.2.130 (it must match the `wasm-bindgen`
version in `Cargo.lock`):

```
cargo install --locked wasm-bindgen-cli@0.2.130
git clone --depth 1 --branch <tag> https://github.com/lune-rs/lunecrypto
cd lunecrypto
cargo build --locked -p lunecrypto-wasm --release --target wasm32-unknown-unknown --no-default-features
wasm-bindgen --target web --out-dir pkg --out-name lunecrypto_wasm \
  target/wasm32-unknown-unknown/release/lunecrypto_wasm.wasm
```

`--features session` or `--features mls` adds one of the two back. `pkg/` then holds the module
for a browser with its own `.d.ts`; `--target nodejs` makes the CommonJS build for Node.
`scripts/check-bindings.sh js-reduced` builds the reduced package and runs its test.

## Naming

| | C | Go | JavaScript / TypeScript |
|---|---|---|---|
| function | `lc_<rust path>`: `lc_aead_seal`, `lc_aead_aes256gcm_seal`, `lc_hash_sha3_256_digest`, `lc_kex_x25519_diffie_hellman` | PascalCase in a package per facade module: `aead.Seal`, `aes256gcm.Seal`, `sha3256.Digest`, `x25519.DiffieHellman` | camelCase of the Rust path: `aeadSeal`, `aeadAes256gcmSeal`, `hashSha3256Digest`, `kexX25519DiffieHellman` |
| key type | `lc_<rust path>_t`, a struct with `bytes[N]` (`lc_aead_xchacha20poly1305_key_t`); Rust aliases are `typedef`s (`lc_aead_key_t`) | the Rust name (`aead.Key`, `xwing.DecapsulationKey`); aliases are Go aliases | a class named by the core type (`XChaCha20Poly1305Key`, `XWingDecapsulationKey`) |
| derive the public key | a function: `lc_sign_verifying_key`, `lc_kex_public_key` | a method on the secret key: `key.VerifyingKey()`, `key.PublicKey()`, `key.EncapsulationKey()` | a function: `signVerifyingKey(key)` |
| constants | `LC_*` (`LC_AEAD_OVERHEAD`, `LC_OK`) | none; use `len` | none |

Go packages: `lunecrypto/go` (the error type and `Wipe`), `aead` and `aead/aes256gcm`, `hash`
and `hash/{sha256,sha512,sha3256,blake3}`, `mac` and
`mac/{hmacsha256,hmacsha512,legacyhmacsha1}`, `kdf` and `kdf/hkdfsha256`, `password` and
`password/argon2id`, `sign` and `sign/{mldsa44,mldsa65,mldsa87,ed25519,ecdsap256}`, `kem` and
`kem/{xwing,mlkem768,mlkem1024}`, `kex` and `kex/x25519`, `sealed`, `pairing`, `session`. The
package of a module is its default algorithm (`aead`, `sign`, `kem`); the explicit algorithm is a
package below it, as in Rust.

Typed keys are the binding's form of hard rule 7: in Go and TypeScript a 32-byte AEAD key and an
HMAC key are different types, so one cannot be passed for the other, and in C every fixed-size
key, digest, tag and shared secret is its own struct type. **The one exception is the C HMAC
keys**: their length is chosen by the caller (any length of at least one byte), so the
`lc_mac_*` functions (HMAC-SHA-256, `lc_mac_hmac_sha512_*` and `lc_mac_legacy_hmac_sha1_*`
included) take a key as a byte input `(key, key_len)` and the C compiler does not stop you from
passing an AEAD key's `bytes`, or a key of another HMAC, as a MAC key. Keep a MAC key apart from
every other key yourself (one buffer per purpose, named for it).
Every other key type is built from bytes (`<Type>FromBytes` in Go, `static fromBytes` in
TypeScript, a `memcpy` into the struct in C), and that only checks the length: the real check
happens in `verify`, `encapsulate`, `diffie_hellman` and the like, which fail with `Rejected`.
The ES256 key types are an exception (compatibility only: NIST deprecated P-256 on 2026-12-30):
not every byte string is a P-256 key, so Go and TypeScript check the bytes when the key is built
and refuse with `Rejected`, and in C you check a struct you filled yourself with
`lc_sign_ecdsa_p256_signing_key_check` or `lc_sign_ecdsa_p256_verifying_key_check`.

## C: the buffer protocol

Every function returns an `int32_t` status: exactly `LC_OK` (0) or an error code, never anything
else. The rules below hold for every `lc_*` function; the header documents each function's
`Safety` and `Errors` sections.

- **Byte inputs** are `(const uint8_t *ptr, size_t len)`. `ptr` may be NULL only when `len` is 0
  (an empty `aad` is `NULL, 0`). A non-zero length with a NULL pointer, or a length above
  `PTRDIFF_MAX`, is `LC_ERROR_INVALID_PARAMETER`.
- **Structs** (keys, digests, tags, shared secrets) are passed by pointer, which must not be NULL
  (`LC_ERROR_INVALID_PARAMETER`). A struct output is written only on success. The HMAC key is not a
  struct but a byte input `(key, key_len)`, because its length is the caller's.
- **Library-sized outputs** (a sealed box, a signature, a ciphertext, a PHC string) are
  `(uint8_t *out, size_t *out_len)`. On entry `*out_len` is the capacity of `out`. The exact
  length R the call will write is known from public lengths and constants before any
  cryptographic work, so: capacity below R is `LC_ERROR_INVALID_PARAMETER` with `*out_len = R` and
  `out` untouched (pass `out = NULL, *out_len = 0` to ask for R); an input too short to be valid
  (a box shorter than its overhead) is `LC_ERROR_REJECTED` with `*out_len = 0`; success writes
  exactly R bytes and sets `*out_len = R`; any other failure leaves `out` untouched and sets
  `*out_len = 0`. Reset `*out_len` before every call.
- **Caller-sized outputs** (`lc_kdf_derive`, `lc_kdf_hkdf_sha256_expand`) are `(uint8_t *out,
  size_t len)`; a `len` above `LC_KDF_MAX_OUTPUT_LEN` is `LC_ERROR_INVALID_PARAMETER`.
  Functions that only check something (`lc_*_verify`) have no output.
- **Overlap.** A byte output may overlap any byte input, exactly or partially, so a box can be
  opened in place: every input is read before the first byte of output is written. `out_len`,
  every struct output and every pair of distinct outputs of one call (the two outputs of
  `lc_kem_encapsulate` and `lc_kex_initiate`) must not overlap each other or any input; that is
  undefined behaviour, stated in each function's `Safety` section.
- **Lengths** are checked: arithmetic that would overflow (`plaintext_len + LC_AEAD_OVERHEAD`) is
  `LC_ERROR_INVALID_PARAMETER`. A peer's input of the wrong length or encoding (a signature, a
  ciphertext, a PHC string) is `LC_ERROR_REJECTED`, never `LC_ERROR_INVALID_PARAMETER`.
- **PHC strings** travel as bytes with a length and no NUL terminator (`LC_PASSWORD_HASH_LEN`
  bytes from `lc_password_hash`).
- **Threads.** There is no global mutable state: every function is reentrant and thread-safe, and
  none unwinds.
- **Extras.** `lc_error_message(code)` returns a static NUL-terminated message for a known
  code and NULL otherwise (0 is success and has none); never free it. `lc_wipe(p, n)` zeroes `n`
  bytes in a way the compiler does not remove; `p` NULL, `n` 0 or `n` above `PTRDIFF_MAX` is a
  no-op.

## Pairing: handles and secrets

`pairing` (task `pair-devices`) is for two devices that already share a 48-byte random secret.
It is not `kex`: `kex` has no shared secret and confirms nothing. Follow the pairing
[rules](rules.md#pairing) in every language; the bytes are in [formats](formats.md).

One exchange steps through four handles, one per state. Only the last one has keys.

| state | C | Go | TypeScript |
|---|---|---|---|
| responder, before the message | `lc_pairing_responder_t` | `*pairing.Responder` | `PairingResponder` |
| after the message | `lc_pairing_exchange_t` | `*pairing.Exchange` | `PairingExchange` |
| after the transcript hash | `lc_pairing_unconfirmed_t` | `*pairing.Unconfirmed` | `PairingUnconfirmed` |
| confirmed | `lc_pairing_confirmed_t` | `*pairing.Confirmed` | `PairingConfirmed` |

The initiator starts at the second state (`lc_pairing_initiate`, `pairing.Initiate`,
`pairingInitiate`), which also gives the 1572-byte message.

- **A consuming call empties the handle.** `respond`, `respond_reconnect`, `bind_transcript` and
  `confirm` consume their handle, also when they fail, so one exchange accepts one message and one
  tag. A later use is `InvalidParameter` (code 3) in all three languages, and you still free the
  handle once: `lc_pairing_*_free` (NULL is a no-op; freeing twice is undefined behaviour), Go
  `Close()` (safe to call twice and on nil), TypeScript `free()` (once, in a `finally`; a second
  call, or a method after `free()`, throws `Error: null pointer passed to rust`, which has no
  `code`).
- **A refused caller mistake is different in C and Go.** A NULL pointer in C, or a nil secret or
  saved key in Go, is refused before the handle is consumed. In TypeScript a value that is not a
  `Uint8Array` passed to `respond`, `respondReconnect`, `bindTranscript` or `confirm` consumes the
  object; only an argument object of the wrong class, or one already freed, is refused before the
  object is consumed and leaves it usable.
- **One handle, one thread.** In C never use one from two threads at once; Go serializes calls with
  a mutex per value, so at most one of two concurrent `Confirm` calls succeeds; in TypeScript one
  thread owns the module's memory.
- **What leaves the library.** The public key, the message and the confirmation tag are public.
  The one-time secret, the saved key, the comparison secret and the two direction keys are secret:
  in C they are plain structs you `lc_wipe`; in Go values you `Wipe()`; in TypeScript each is its
  own object that you `free()`. The responder's private key never leaves its handle unless you
  supplied it (`from_key`).
- **What `exposeSecret()` leaves in JavaScript memory.** The secret bytes of a `PairingOneTimeSecret`,
  `PairingSavedKey`, `PairingComparisonSecret` or of the `XChaCha20Poly1305Key` returned by
  `sendKey()` and `receiveKey()` reach the JavaScript heap only through `exposeSecret()`. That
  `Uint8Array` is a copy the engine may have copied again: `free()` wipes the object's copy in wasm
  memory, not this one, so overwrite it with `fill(0)`. The same holds for the bytes you pass to `fromBytes`.
- **Keys work inside wasm.** `aeadSeal` and `aeadOpen` take the direction key objects, so no key
  bytes have to enter JavaScript.

## Sessions: handles, lifetime and threads

`session` (tasks `publish-prekeys`, `start-session` and `store-sessions`) is the one part of the
surface that holds state between calls: an account (identity, prekeys, replay sets) and a session
(one Double Ratchet conversation). Each is a handle to memory the library owns, and each form of
the handle has its own lifetime rule.

| | form | free it | after the free | one handle from two threads |
|---|---|---|---|---|
| **C** | opaque `lc_session_account_t *` and `lc_session_t *` | `lc_session_account_free`, `lc_session_free` (NULL is a no-op) | a double free or a use after free is undefined behaviour | forbidden: never use one handle from two threads at once |
| **Go** | `*session.Account`, `*session.Session` | `Close()`, safe to call twice and on nil; a cleanup frees a forgotten value after it becomes unreachable, so close promptly | every method returns `lunecrypto.ErrInvalidParameter`, never a crash | allowed: each value has its own mutex and calls on it are serialized |
| **TypeScript** | classes `SessionAccount`, `Session`, `SessionIdentityKey`, `SessionBundle` | `free()` (in a `finally`) | wasm-bindgen throws `Error: null pointer passed to rust`, which is not a `LunecryptoError` and has no `code`; a second `free()` throws it too | one thread owns the module's memory; a re-entrant call on one object is refused by wasm-bindgen's borrow check |

Rules that hold in all three:

- **The handle protocol (C).** A constructor (`lc_session_account_generate`,
  `lc_session_account_import`, `lc_session_initiate`, `lc_session_account_accept`,
  `lc_session_import`) writes its `T **` out pointer only on success and leaves the caller's
  pointer untouched on failure, so initialise it to NULL and free it only if it is not. Functions
  that change a handle take `T *`; readers take `const T *`. Distinct handles are independent and
  there is no global state.
- **Bounded outputs (C).** A message or plaintext whose exact length depends on secret state is
  written under a bound known before any cryptographic work: `lc_session_initiate` and
  `lc_session_encrypt` need `plaintext_len + LC_SESSION_MESSAGE_MAX_OVERHEAD` bytes,
  `lc_session_decrypt` and `lc_session_account_accept` need as many bytes as the message. A smaller
  capacity is `LC_ERROR_INVALID_PARAMETER` with `*out_len` set to that bound, before the handle
  changes; success sets `*out_len` to the bytes written, which may be fewer. Bundles have exact
  lengths (`LC_SESSION_BUNDLE_LEN`, `LC_SESSION_LAST_RESORT_BUNDLE_LEN`). An export's length is
  known only once it is built: call it with `out = NULL, *out_len = 0` to learn the length, then
  again with a buffer of that size.
- **`accept` is all or nothing.** On any failure the account is unchanged and no session or peer
  is written. On success the one-time keys the message used are gone: store the account export
  before you act on the plaintext (see [rules](rules.md)).
- **The trusted identity is a promise.** In C `lc_session_trusted_identity_t` is the same 65-byte
  struct as an identity key, in Go it is a `TrustedIdentity` built by
  `TrustedIdentityFromVerified`, in TypeScript a `SessionIdentityKey` passed as `trusted`. Build it
  only from a fingerprint you compared out of band.
- **Storage keys.** An export takes the same 32-byte AEAD key type as `aead` (`lc_aead_key_t`,
  `*aead.Key`, `XChaCha20Poly1305Key`). The envelope is encrypted and authenticated under it; the
  key is yours to store, apart from the envelopes.
- **Randomness.** Every key and nonce lunecrypto draws comes from the operating system, as
  everywhere. vodozemac draws its later ratchet keys itself, from `rand::rng()` (a generator
  seeded by the operating system that no caller can replace), so a session's replies cannot be
  made reproducible in any language (see [security](security.md)).
- **Messages are not canonical.** Do not use a message's bytes as an identifier in any language.

## Groups (MLS): handles, the outbox and threads

`mls` (tasks `create-group`, `group-messages` and `store-groups`) has three kinds of handle: a
client (an identity, its signing key and its unused key packages), a group (one member's state of
one group) and a pending join (a processed Welcome that is not yet accepted). Lifetime and thread
rules are those of sessions above, with these forms:

| | form | free it | after the free | one handle from two threads |
|---|---|---|---|---|
| **C** | opaque `lc_mls_client_t *`, `lc_mls_group_t *`, `lc_mls_pending_join_t *` | `lc_mls_client_free`, `lc_mls_group_free`, `lc_mls_pending_join_free` (NULL is a no-op) | a double free or a use after free is undefined behaviour | forbidden: never use one handle from two threads at once |
| **Go** | `*mls.Client`, `*mls.Group`, `*mls.PendingJoin` | `Close()`, safe to call twice and on nil; a cleanup frees a forgotten value | every method returns `lunecrypto.ErrInvalidParameter`, never a crash | allowed: each value has its own mutex; `PendingJoin.Accept` takes the pending join's, then the client's |
| **TypeScript** | classes `MlsClient`, `MlsGroup`, `MlsPendingJoin` | `free()` (in a `finally`) | wasm-bindgen throws `Error: null pointer passed to rust`, which is not a `LunecryptoError` and has no `code` | one thread owns the module's memory; a re-entrant call on one object is refused by wasm-bindgen's borrow check |

- **The outbox (C and Go).** A C call that advances state and produces bytes (key packages, a
  commit and its Welcome, an application message, a decrypted plaintext) returns only a status and
  stores the bytes in the handle's outbox. Read them with `lc_mls_client_output_count` /
  `lc_mls_client_output` and `lc_mls_group_output_count` / `lc_mls_group_output`: item `i` is
  copied out under the buffer protocol (an exact length; a smaller capacity is
  `LC_ERROR_INVALID_PARAMETER` with `*out_len` set to the length and nothing written; a zero-length
  item, such as an empty plaintext, succeeds with `*out_len = 0`). Reading never runs
  cryptography, so a retry with a larger buffer returns the same bytes. A producing call that
  succeeds replaces the whole outbox; one that fails leaves the previous one in place, which after
  a `process` can be a plaintext. **Read the outbox only after a success status of the call that
  filled it.** The Go package does; in C, check the status first. The outbox is zeroized when
  replaced and when the handle is freed.
- **Views.** Members, the inviter, the sender of a processed message and the staged commit's three
  lists (`LC_MLS_STAGED_ADDED`, `LC_MLS_STAGED_CHANGED`, `LC_MLS_STAGED_REMOVED`) come through index
  getters into `lc_mls_member_t` (leaf index, fingerprint, signature key), each with a getter for
  the identity (buffer protocol). Go returns `mls.Member`, `mls.KeyPackageInfo` and
  `mls.CommitView` structs; TypeScript returns plain objects (`MlsMember`, `MlsKeyPackageInfo`,
  `MlsCommitView`, `MlsOutgoing`, `MlsProcessed`).
- **Fingerprints.** C passes a list as `const uint8_t (*)[32]` with a count (pre-C23 compilers
  need the array declared `const` or a cast). Go takes `[32]byte` values
  (`mls.VerifyKeyPackage`, `PendingJoin.Accept`, `Group.MergeStaged`). TypeScript takes
  `Uint8Array`s, and a fingerprint that is not exactly 32 bytes throws code 1. In every language
  the library compares them; the binding never decides.
- **What differs by language.** Asking for zero key packages (`lc_mls_client_key_packages(client, 0)`,
  `KeyPackages(0)`, `keyPackages(0)`) is `InvalidParameter` in C, Go and TypeScript. TypeScript `epoch()` is a `bigint`, `forgetKeyPackagesBefore`
  takes a `bigint` of Unix seconds, and a suite is the number `1` or `3`. Go `ForgetKeyPackagesBefore`
  takes a `uint64` of Unix seconds. Go and TypeScript copy plaintexts into their own heap: wipe
  them (`lunecrypto.Wipe`, `fill(0)`).
- **Export before you act.** `export` is allowed while this member's own commit is pending, and
  refused (`InvalidParameter`) while an incoming commit is staged. In all languages the order is:
  call, export, then send or use the output (see [rules](rules.md)).
- **Bytes are not comparable.** MLS output depends on the clock and thread scheduling; the vector
  file `mls_cross_language_v1.txt` pins fingerprints, parser refusals and recorded-once messages,
  and its round trip (`rt_mls`) asserts behaviour, never bytes.

## Errors

Every language has the same three failures, with the same numeric code:

| code | meaning | C | Go (`errors.Is`) | JavaScript |
|---|---|---|---|---|
| 1 | rejected: a failed decrypt or verify, or any malformed input from a peer; no cause is given | `LC_ERROR_REJECTED` | `lunecrypto.ErrRejected` | `error.code === lc.ErrorCode.Rejected` |
| 2 | the randomness source failed; nothing was produced | `LC_ERROR_RNG` | `lunecrypto.ErrRng` | `lc.ErrorCode.Rng` |
| 3 | a caller mistake: a NULL or nil key, an output buffer that is too small, a length out of range | `LC_ERROR_INVALID_PARAMETER` | `lunecrypto.ErrInvalidParameter` | `lc.ErrorCode.InvalidParameter` |

- **C:** compare the status with the constants, and print `lc_error_message(status)`.
- **Go:** every error the module returns is a `*lunecrypto.Error` with a `Code` field; match with
  `errors.Is(err, lunecrypto.ErrRejected)`, never with `==` on the message. A code the library does
  not define still gives an `*Error`.
- **JavaScript:** a failed call throws an `Error` with `name === 'LunecryptoError'`, a numeric `code`
  and the library's message. Check the `code` (`lc.ErrorCode` is an exported enum) or the name;
  `lc.errorMessage(code)` maps a code to its message and answers `undefined` for an unknown one.

- **Go build error, `disallowed LTO section __LLVM,__bitcode in #cgo LDFLAGS`** (macOS; on Linux
  Go names the ELF section: `disallowed LTO section ".llvmbc" in #cgo LDFLAGS`): not a library
  error. The checkout lies inside the directory you run `go build` in, or in Go's module cache or
  the temp directory, and `go` refuses the bitcode in `liblunecrypto_ffi.a` there (see [Go](#go)).
  Move the checkout beside your module (`work/lunecrypto`, `work/myapp`), point the `replace`
  directive at it (`../lunecrypto/bindings/go`) and run `go build` in `work/myapp`. Rebuilding the
  library does not help. Linux is named by the section Go checks; it was not built on Linux in
  this release.
- **Rust build error, ``error inheriting `edition` from workspace root manifest``** (with ``failed to load
  manifest for dependency `lunecrypto` ``): not a library error. The checkout lies inside a
  directory whose `Cargo.toml` has a `[workspace]` table. Move the checkout beside your project,
  remove the table, or add `exclude = ["lunecrypto"]` to it (see [Rust](#rust)).

As in Rust, treat `Rejected` as the only signal from an open or a verify. Do not branch on, log or
retry to tell the causes apart: a wrong key, a wrong `aad`, a damaged box and a truncated box give
the same code, and that is the point. Task `secrets-and-errors` shows it in each language.

## What is wiped

Rust zeroizes a secret when it is dropped. A binding hands bytes to a language with different
rules, and what you can promise differs.

| | what the library does | what you must do |
|---|---|---|
| **C** | Copies of secrets it makes internally are zeroized after use. Everything you pass in and out lives in your memory. | `lc_wipe` every key struct, shared secret, derived key and plaintext buffer when you are done, on every path (a `goto cleanup` block does this). The compiler may not remove `lc_wipe`; it can remove a plain `memset`. |
| **Go** | Copies made on the C side are zeroized after use. Key types print `[redacted]` and cannot be compared with `==`. | `Wipe()` on a key, shared secret or private value, and `lunecrypto.Wipe(b)` on a `[]byte` that holds a plaintext, a derived key or the copy returned by `Bytes()`. This is best effort: the Go runtime may have copied the memory (stack growth, escape to the heap) and the garbage collector does not erase what it frees, so a wipe reaches only the copy you hold. Compare secrets with `crypto/subtle.ConstantTimeCompare`. |
| **JavaScript** | A key class keeps its bytes in wasm memory and zeroizes them when you call `free()`. Every byte input is copied into a zeroizing buffer inside wasm, and the wasm-side copy is zeroized after the call. | Call `free()` on every key object (in a `finally`); do not rely on the garbage collector to do it. Every secret you receive as a `Uint8Array` (a plaintext, a shared secret, a derived key, the result of `exposeSecret()`) is a copy in the JavaScript heap: overwrite it with `fill(0)` when done. This is best effort: the engine may have moved the copy before you overwrite it, and the inputs you passed in (a plaintext or password `Uint8Array`) are yours to overwrite too. |

A pairing state (the four `lc_pairing_*_t` handles, their Go types and `Pairing*` classes) keeps
its secrets on the heap, so consuming or freeing it wipes them there, also in a release build. A
copy the compiler made on the stack while a call ran (a value passed by value, or one not yet moved
to the heap) is not wiped.

An ES256 signing key in Rust and in the JavaScript class `EcdsaP256SigningKey` is kept in one heap
block that is wiped on drop or `free()`, also in a release build. Copies on the stack, including
the ones the `p256` and `ecdsa` crates make while signing, are not wiped, and those crates leave
nonce material in memory after signing (see [Security](security.md)). The C struct is yours to
`lc_wipe` and the Go key is yours to `Wipe()`, with the limits of the table above.

None of the three can wipe what a language runtime has copied. If an attacker who can read process
memory is in your threat model, keep secrets out of the Go and JavaScript heaps as far as you can
(derive them in one call, use them at once, wipe) and prefer the C binding for the key-handling
core. [Security](security.md) lists what each binding adds to the trusted base.

Never print, log or serialize a secret in any language, and never compare secrets or tags with a
byte-equality operator (`memcmp`, `bytes.Equal`, `===` over bytes): use `*_verify`, or show two
secrets agree by using them. Comparing public values (a digest, a signature, a public key) is
fine.

## Determinism and tests

All three bindings run five vector files,
`crates/lunecrypto-testkit/goldens/cross_language_v1.txt` (the primitives),
`pairing_cross_language_v1.txt` (pairing), `sign_mac_cross_language_v1.txt` (ML-DSA-44, ES256,
HMAC-SHA-512 and legacy HMAC-SHA-1, from the Go standard library reference and the library),
`session_cross_language_v1.txt` (the sessions, whose lines over replies come from the recorded
fixture, see [formats](formats.md)) and `mls_cross_language_v1.txt` (the groups: fingerprints,
refused key packages and messages, and a three-member round trip that asserts behaviour), produced
by the library itself: the Rust, C, Go and JavaScript runners each check that they ran every line
of all five. (The browser test runs the primitives, pairing and signature and MAC files.)
`cargo xtask examples` builds and runs every task's example in all four languages.
