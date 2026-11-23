// Task `derive-keys`: turn one secret into several independent keys (TypeScript).
//
// The same scenario as examples/derive-keys/rust/main.rs. Derived keys are never compared byte
// by byte. Whether two derivations gave the same key, or different ones, is shown by using them:
// a box sealed under one key opens under an equal key and is refused under another.
//
// Secrets: the wasm objects are freed (zeroized in wasm memory) and every Uint8Array copy of a
// secret is overwritten with fill(0) before the program ends; nothing secret is printed.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`derive-keys: ${what}`);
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
  throw new Error('derive-keys: expected a LunecryptoError, but the call succeeded');
}

const secrets: Uint8Array[] = []; // copies in JS memory, overwritten at the end
const objects: { free(): void }[] = []; // wasm objects, freed at the end
try {
  const secret = encoder.encode('a high-entropy input secret');
  secrets.push(secret);
  const salt = encoder.encode('salt');

  // One info string per purpose: equal info would give equal keys.
  const encryptionBytes = lc.kdfDerive(secret, salt, encoder.encode('example v1 encryption'), 32);
  secrets.push(encryptionBytes);
  const macBytes = lc.kdfDerive(secret, salt, encoder.encode('example v1 mac'), 32);
  secrets.push(macBytes);

  // Two steps, when one secret yields many outputs.
  const prk = lc.kdfHkdfSha256Extract(secret, salt);
  objects.push(prk);
  const firstBytes = lc.kdfHkdfSha256Expand(prk, encoder.encode('example v1 encryption'), 32);
  secrets.push(firstBytes);

  // Show the three keys by using them: seal under the encryption key; the two-step key opens
  // the box (it is the same key), the mac key does not (it is a different one).
  const encryptionKey = lc.XChaCha20Poly1305Key.fromBytes(encryptionBytes);
  objects.push(encryptionKey);
  const first = lc.XChaCha20Poly1305Key.fromBytes(firstBytes);
  objects.push(first);
  const macKey = lc.XChaCha20Poly1305Key.fromBytes(macBytes);
  objects.push(macKey);
  const none = new Uint8Array(0);
  const sealed = lc.aeadSeal(encryptionKey, encoder.encode('hello'), none);
  const opened = lc.aeadOpen(first, sealed, none); // throws if the keys differ
  secrets.push(opened);
  check(
    codeOf(() => lc.aeadOpen(macKey, sealed, none)) === lc.ErrorCode.Rejected,
    'the mac key must be Rejected',
  );

  // The output is at most 8160 bytes.
  check(
    codeOf(() => lc.kdfDerive(secret, salt, encoder.encode('info'), 8161)) ===
      lc.ErrorCode.InvalidParameter,
    '8161 bytes must be InvalidParameter',
  );
  console.log('derive-keys: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
