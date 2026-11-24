// Task `encapsulate-mlkem`: key encapsulation with plain ML-KEM, for a protocol that names it (TypeScript).
//
// The same scenario as examples/encapsulate-mlkem/rust/main.rs, with ML-KEM-768 and ML-KEM-1024.
//
// Secrets: the wasm key objects are freed (zeroized in wasm memory) and every Uint8Array copy
// of a secret (shared secrets, derived keys) is overwritten with fill(0) before the program
// ends; nothing secret is printed. Shared secrets are never compared byte by byte: agreement is
// shown by using them (agree seals under a key derived from one and opens under a key derived
// from the other).
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();
const secrets: Uint8Array[] = []; // copies in JS memory, overwritten at the end
const objects: { free(): void }[] = []; // wasm objects, freed at the end

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`encapsulate-mlkem: ${what}`);
  }
}

/** Runs `f` and returns the code of the LunecryptoError it throws; 0 if it does not throw. */
function codeOf(f: () => unknown): number {
  try {
    f();
  } catch (error) {
    const { name, code } = error as { name: string; code: number };
    check(name === 'LunecryptoError', `the error is named ${name}, expected LunecryptoError`);
    return code;
  }
  return 0;
}

/** The secret is not a key for one use: derive one, then protect data with it. */
function aeadKey(secret: Uint8Array): lc.XChaCha20Poly1305Key {
  const derived = lc.kdfDerive(secret, encoder.encode('salt'), encoder.encode('example v1 aead'), 32);
  secrets.push(derived);
  const key = lc.XChaCha20Poly1305Key.fromBytes(derived);
  objects.push(key);
  return key;
}

/** Seals under a key derived from `sender`, opens under one derived from `receiver`; throws on a mismatch. */
function agree(sender: Uint8Array, receiver: Uint8Array): void {
  const none = new Uint8Array(0);
  const sealed = lc.aeadSeal(aeadKey(sender), encoder.encode('hello'), none);
  secrets.push(lc.aeadOpen(aeadKey(receiver), sealed, none));
}

try {
  // ML-KEM-768: 1184-byte encapsulation key, 1088-byte ciphertext.
  const key768 = lc.kemMlkem768GenerateKey();
  objects.push(key768);
  const public768 = lc.kemMlkem768EncapsulationKey(key768);
  objects.push(public768);
  const encapsulated768 = lc.kemMlkem768Encapsulate(public768);
  secrets.push(encapsulated768.sharedSecret);
  check(public768.toBytes().length === 1184, 'the ML-KEM-768 key must be 1184 bytes');
  check(encapsulated768.ciphertext.length === 1088, 'the ML-KEM-768 ciphertext must be 1088 bytes');
  const receiver768 = lc.kemMlkem768Decapsulate(key768, encapsulated768.ciphertext);
  secrets.push(receiver768);
  agree(encapsulated768.sharedSecret, receiver768);

  // ML-KEM-1024: 1568-byte encapsulation key, 1568-byte ciphertext.
  const key1024 = lc.kemMlkem1024GenerateKey();
  objects.push(key1024);
  const public1024 = lc.kemMlkem1024EncapsulationKey(key1024);
  objects.push(public1024);
  const encapsulated1024 = lc.kemMlkem1024Encapsulate(public1024);
  secrets.push(encapsulated1024.sharedSecret);
  check(public1024.toBytes().length === 1568, 'the ML-KEM-1024 key must be 1568 bytes');
  check(encapsulated1024.ciphertext.length === 1568, 'the ML-KEM-1024 ciphertext must be 1568 bytes');
  const receiver1024 = lc.kemMlkem1024Decapsulate(key1024, encapsulated1024.ciphertext);
  secrets.push(receiver1024);
  agree(encapsulated1024.sharedSecret, receiver1024);

  // A key that is not valid is refused before anything is drawn.
  const bad = lc.MlKem1024EncapsulationKey.fromBytes(new Uint8Array(1568).fill(0xff));
  objects.push(bad);
  check(
    codeOf(() => lc.kemMlkem1024Encapsulate(bad)) === lc.ErrorCode.Rejected,
    'an invalid key must be Rejected',
  );

  // A modified ciphertext gives a different secret, not an error (implicit rejection).
  const modified = encapsulated1024.ciphertext.slice();
  modified[0] ^= 1;
  const other = lc.kemMlkem1024Decapsulate(key1024, modified);
  secrets.push(other);
  check(
    codeOf(() => agree(encapsulated1024.sharedSecret, other)) === lc.ErrorCode.Rejected,
    'a modified ciphertext must give a different secret',
  );
  console.log('encapsulate-mlkem: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
