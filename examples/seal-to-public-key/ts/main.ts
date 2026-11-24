// Task `seal-to-public-key`: encrypt one message to someone's public key (HPKE, X-Wing) (TypeScript).
//
// The same scenario as examples/seal-to-public-key/rust/main.rs. The recipient publishes the
// public key (1216 bytes); anyone can seal to it; only the holder of the secret key opens.
//
// Secrets: the wasm key objects are freed (zeroized in wasm memory) and every Uint8Array copy
// of a secret is overwritten with fill(0) before the program ends; nothing secret is printed.
// Plaintexts are never compared byte by byte: a successful sealedOpen already proves the box is
// authentic, so only the (public) length is checked.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`seal-to-public-key: ${what}`);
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
  throw new Error('seal-to-public-key: expected a LunecryptoError, but the call succeeded');
}

const secrets: Uint8Array[] = []; // copies in JS memory, overwritten at the end
const objects: { free(): void }[] = []; // wasm objects, freed at the end
try {
  // The recipient generates a key pair and publishes the public key (1216 bytes).
  const secret = lc.sealedGenerateKey();
  objects.push(secret);
  const publicKey = lc.sealedPublicKey(secret);
  objects.push(publicKey);
  const publicBytes = publicKey.toBytes();
  check(publicBytes.length === 1216, `the public key is ${publicBytes.length} bytes`);

  // The sender gets the public key as bytes and seals a message to it. aad is bound to the box
  // but not stored: the recipient must supply the same one.
  const received = lc.XWingEncapsulationKey.fromBytes(publicBytes);
  objects.push(received);
  const message = encoder.encode('attack at dawn');
  secrets.push(message);
  const boxed = lc.sealedSeal(received, message, encoder.encode('report v1'));
  // The box is 1139 bytes longer than the plaintext: the plaintext length is not hidden.
  check(boxed.length === message.length + 1139, `the box is ${boxed.length} bytes`);

  // The recipient opens it, offline, whenever it likes.
  const opened = lc.sealedOpen(secret, boxed, encoder.encode('report v1'));
  secrets.push(opened);
  check(opened.length === message.length, 'the opened message has the wrong length');

  // Anyone with the public key can seal, so a box does not say who made it.
  // A wrong key, a wrong aad or any modified byte throws code 1 (Rejected) and nothing more.
  const other = lc.sealedGenerateKey();
  objects.push(other);
  check(
    codeOf(() => lc.sealedOpen(other, boxed, encoder.encode('report v1'))) ===
      lc.ErrorCode.Rejected,
    'another key must be Rejected',
  );
  check(
    codeOf(() => lc.sealedOpen(secret, boxed, encoder.encode('report v2'))) ===
      lc.ErrorCode.Rejected,
    'another aad must be Rejected',
  );
  const modified = boxed.slice();
  modified[modified.length - 1] ^= 1;
  check(
    codeOf(() => lc.sealedOpen(secret, modified, encoder.encode('report v1'))) ===
      lc.ErrorCode.Rejected,
    'a modified box must be Rejected',
  );
  console.log('seal-to-public-key: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
