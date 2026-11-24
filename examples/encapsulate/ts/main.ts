// Task `encapsulate`: send a fresh shared secret to the holder of a public key (X-Wing) (TypeScript).
//
// The same scenario as examples/encapsulate/rust/main.rs.
//
// Secrets: the wasm key objects are freed (zeroized in wasm memory) and every Uint8Array copy
// of a secret (shared secrets, derived keys) is overwritten with fill(0) before the program
// ends; nothing secret is printed. Shared secrets are never compared byte by byte: agreement is
// shown by using them (a box sealed under a key derived from one opens under a key derived from
// the other).
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();
const secrets: Uint8Array[] = []; // copies in JS memory, overwritten at the end
const objects: { free(): void }[] = []; // wasm objects, freed at the end

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`encapsulate: ${what}`);
  }
}

/** Runs `f` and returns the code of the LunecryptoError it throws; fails if it does not throw. */
function codeOf(f: () => unknown): number {
  try {
    f();
  } catch (error) {
    const { name, code } = error as { name: string; code: number };
    check(name === 'LunecryptoError', `the error is named ${name}, expected LunecryptoError`);
    return code;
  }
  throw new Error('encapsulate: expected a LunecryptoError, but the call succeeded');
}

/** The secret is not a key for one use: derive one, then protect data with it. */
function aeadKey(secret: Uint8Array): lc.XChaCha20Poly1305Key {
  const derived = lc.kdfDerive(secret, encoder.encode('salt'), encoder.encode('example v1 aead'), 32);
  secrets.push(derived);
  const key = lc.XChaCha20Poly1305Key.fromBytes(derived);
  objects.push(key);
  return key;
}

try {
  // The receiver generates a key pair and publishes the encapsulation key (1216 bytes).
  const key = lc.kemGenerateKey();
  objects.push(key);
  const publicKey = lc.kemEncapsulationKey(key);
  objects.push(publicKey);
  const publicBytes = publicKey.toBytes();
  check(publicBytes.length === 1216, `the public key is ${publicBytes.length} bytes`);

  // The sender gets the public key as bytes, creates a secret and a ciphertext (1120 bytes)
  // for it, and sends the ciphertext.
  const received = lc.XWingEncapsulationKey.fromBytes(publicBytes);
  objects.push(received);
  const { ciphertext, sharedSecret: senderSecret } = lc.kemEncapsulate(received);
  secrets.push(senderSecret);
  check(ciphertext.length === 1120, `the ciphertext is ${ciphertext.length} bytes`);

  // The receiver recovers the same secret.
  const receiverSecret = lc.kemDecapsulate(key, ciphertext);
  secrets.push(receiverSecret);

  // The sender protects data with a key derived from its secret; the receiver opens it with a
  // key derived from the secret it recovered (a mismatch would throw).
  const none = new Uint8Array(0);
  const sealed = lc.aeadSeal(aeadKey(senderSecret), encoder.encode('hello'), none);
  secrets.push(lc.aeadOpen(aeadKey(receiverSecret), sealed, none));

  // A modified ciphertext is not an error here: it gives a different secret, and the mismatch
  // shows up where the secret is used (aeadOpen throws code 1, Rejected).
  const modified = ciphertext.slice();
  modified[0] ^= 1;
  const other = lc.kemDecapsulate(key, modified);
  secrets.push(other);
  check(
    codeOf(() => lc.aeadOpen(aeadKey(other), sealed, none)) === lc.ErrorCode.Rejected,
    'a modified ciphertext must make aeadOpen fail with Rejected',
  );

  // A ciphertext of the wrong length is refused.
  check(
    codeOf(() => lc.kemDecapsulate(key, new Uint8Array(5))) === lc.ErrorCode.Rejected,
    'a short ciphertext must be Rejected',
  );
  console.log('encapsulate: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
