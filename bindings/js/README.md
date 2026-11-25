# lunecrypto for JavaScript and TypeScript

The lunecrypto Rust library compiled to WASM with wasm-bindgen: AEAD, hashing, MAC, KDF,
password hashing, signatures, KEMs, key exchange and sealed boxes, with post-quantum
defaults. The package is `lunecrypto` (1.0.0, `private`: not published to npm); it has no runtime
dependencies.

```js
import init, * as lc from 'lunecrypto';
await init(); // Node and browsers, same call

const key = lc.aeadGenerateKey();
const box = lc.aeadSeal(key, new TextEncoder().encode('attack at dawn'), new Uint8Array());
const plaintext = lc.aeadOpen(key, box, new Uint8Array()); // throws LunecryptoError on any failure
plaintext.fill(0); // secrets you receive are copies in JS memory: overwrite them
key.free(); // wipes the key in wasm memory
```

## Shape

- Functions are camelCase of the Rust path: `aeadSeal`, `aeadAes256gcmSeal`,
  `hashSha3256Digest`, `kexX25519DiffieHellman`, `kemMlkem768Decapsulate`.
- Keys are classes named by the core type (`XChaCha20Poly1305Key`, `XWingDecapsulationKey`,
  `MlDsa65SigningKey`, ...) with `static fromBytes(Uint8Array)`, `exposeSecret()` (secret keys)
  or `toBytes()` (public keys) and `free()`, which zeroizes the key. `kem`, `sealed` and
  `kex` share the X-Wing key classes, as the Rust types are aliases.
- Digests, tags, shared secrets, plaintexts and derived keys are `Uint8Array`. `kemEncapsulate`
  returns `{ ciphertext, sharedSecret }` and `kexInitiate` returns `{ message, sharedKey }`.
- Every failure is an `Error` with `name === 'LunecryptoError'` and a numeric `code`: 1
  rejected (every failure caused by bytes from a peer, with no cause), 2 randomness source
  failed, 3 invalid parameter (also: an argument that is not a `Uint8Array`). `ErrorCode` and
  `errorMessage(code)` are exported. Errors raised by wasm-bindgen itself (a freed key, a
  value that is not an instance of the expected class) are plain `Error`s.
- Randomness is always the platform's (`crypto.getRandomValues`); there is no way to inject
  one. The `_with_rng` functions of the Rust API are not exported.

## Memory

Every `Uint8Array` you pass is copied into a zeroizing buffer inside wasm memory, and every
secret you get back is a fresh copy in the JavaScript heap. The JavaScript runtime copies,
moves and keeps memory as it likes, so nothing here can wipe a `Uint8Array` after you hand it
over: overwrite your own buffers (`fill(0)`) and never log them. Only keys held in the
classes are wiped by `free()`.

## Build and test

`scripts/check-bindings.sh build js browser` from the repository root builds the wasm package
twice (`dist/node` for Node behind `node.mjs`, `dist/web` for browsers), checks that
`types/lunecrypto.d.ts` is what wasm-bindgen generated, runs the Node tests (including the
shared vector file) and runs the same vectors in headless Chromium.
