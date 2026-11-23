// Task `exchange-key`: two parties agree on a 32-byte key with one message (HPKE, X-Wing) (TypeScript).
//
// The same scenario as examples/exchange-key/rust/main.rs. Both roles run in one process here;
// in a real protocol the responder holds the secret key and only the message and the public
// key travel.
//
// Secrets: the wasm key objects are freed (zeroized in wasm memory) and every Uint8Array copy
// of a secret is overwritten with fill(0) before the program ends; nothing secret is printed.
// Keys are never compared byte by byte: agreement is shown by using the key (a box sealed by
// one side opens on the other), as a protocol would see it.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`exchange-key: ${what}`);
  }
}

/** Runs `f` and returns the error it throws; fails if it does not throw. */
function failureOf(f: () => unknown): { name: string; code: number } {
  try {
    f();
  } catch (error) {
    const { name, code } = error as { name: string; code: number };
    return { name, code };
  }
  throw new Error('exchange-key: expected a LunecryptoError, but the call succeeded');
}

const secret = lc.kexGenerateKey(); // the responder's secret key, in wasm memory
const secrets: Uint8Array[] = []; // copies in JS memory, overwritten at the end
const objects: { free(): void }[] = [secret]; // wasm objects, freed at the end
try {
  // The responder generates a key pair and publishes the public key.
  const publicKey = lc.kexPublicKey(secret);
  objects.push(publicKey);

  // The context names the protocol, its version and both parties; it is bound into the key.
  const context = encoder.encode('example protocol v1 | alice -> bob');

  // The initiator derives a key and a message (1120 bytes) and sends the message.
  const { message, sharedKey: initiatorKey } = lc.kexInitiate(publicKey, context);
  secrets.push(initiatorKey);
  check(message.length === 1120, `message is ${message.length} bytes, expected 1120`);

  // The responder derives the same key from the message and the same context.
  const responderKey = lc.kexRespond(secret, message, context);
  secrets.push(responderKey);

  // The key is for one use: protect data with it. Neither side is authenticated and nothing
  // confirms the key, so the first use is what proves both sides agree: what the initiator
  // seals, the responder opens (a failure would throw).
  const sealKey = lc.XChaCha20Poly1305Key.fromBytes(initiatorKey);
  objects.push(sealKey);
  const sealed = lc.aeadSeal(sealKey, encoder.encode('hello'), new Uint8Array(0));
  const openKey = lc.XChaCha20Poly1305Key.fromBytes(responderKey);
  objects.push(openKey);
  const opened = lc.aeadOpen(openKey, sealed, new Uint8Array(0));
  secrets.push(opened);
  check(opened.length === 5, 'the opened message has the wrong length');

  // A different context, or a modified message, is not an error here: it gives a different
  // key, and the mismatch shows up where the key is used (aeadOpen throws code 1, rejected).
  const otherKey = lc.kexRespond(secret, message, encoder.encode('example protocol v2'));
  secrets.push(otherKey);
  const otherAead = lc.XChaCha20Poly1305Key.fromBytes(otherKey);
  objects.push(otherAead);
  const mismatch = failureOf(() => lc.aeadOpen(otherAead, sealed, new Uint8Array(0)));
  check(
    mismatch.name === 'LunecryptoError' && mismatch.code === lc.ErrorCode.Rejected,
    'a different context must make aeadOpen fail with Rejected',
  );

  // A message of the wrong length is refused.
  const short = failureOf(() => lc.kexRespond(secret, message.subarray(0, 1119), context));
  check(short.code === lc.ErrorCode.Rejected, 'a short message must be Rejected');
  console.log('exchange-key: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
