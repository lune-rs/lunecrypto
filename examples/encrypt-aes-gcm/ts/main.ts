// Task `encrypt-aes-gcm`: AES-256-GCM, for protocols that name it (TypeScript).
//
// The same scenario as examples/encrypt-aes-gcm/rust/main.rs. One key must seal at most 2^32
// messages (random 96-bit nonces): retire it before then.
//
// Secrets: the wasm key objects are freed (zeroized in wasm memory) and every Uint8Array copy
// of a secret is overwritten with fill(0) before the program ends; nothing secret is printed.
// The plaintext is not compared byte by byte: a successful aeadAes256gcmOpen already proves the
// box is authentic, so only the (public) length is checked.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`encrypt-aes-gcm: ${what}`);
  }
}

const secrets: Uint8Array[] = []; // copies in JS memory, overwritten at the end
const objects: { free(): void }[] = []; // wasm objects, freed at the end
try {
  const key = lc.aeadAes256gcmGenerateKey();
  objects.push(key);
  const message = encoder.encode('attack at dawn');
  secrets.push(message);
  const aad = encoder.encode('example record 1');

  const sealed = lc.aeadAes256gcmSeal(key, message, aad);
  const opened = lc.aeadAes256gcmOpen(key, sealed, aad);
  secrets.push(opened);
  check(opened.length === message.length, 'the opened message has the wrong length');

  // A box sealed with the default suite is refused: the suite id is in the header.
  const defaultKey = lc.aeadGenerateKey();
  objects.push(defaultKey);
  const other = lc.aeadSeal(defaultKey, message, aad);
  let caught: unknown;
  try {
    lc.aeadAes256gcmOpen(key, other, aad);
  } catch (error) {
    caught = error;
  }
  check(caught instanceof Error, 'a box of the default suite must be refused');
  const { name, code } = caught as Error & { code: number };
  check(
    name === 'LunecryptoError' && code === lc.ErrorCode.Rejected,
    'a box of the default suite must be Rejected',
  );
  console.log('encrypt-aes-gcm: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
