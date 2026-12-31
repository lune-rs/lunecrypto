// Task `sign-ecdsa-p256`: sign with ES256 (ECDSA over P-256 with SHA-256), only for a protocol
// that requires it, such as a passkey (COSE algorithm -7) (TypeScript). NIST deprecated P-256 on
// 2026-12-30 and disallows new signatures with it after 2027: for anything new use ML-DSA (task
// `sign`).
//
// The same scenario as examples/sign-ecdsa-p256/rust/main.rs. signEcdsaP256Verify returns
// nothing and throws on a bad signature.
//
// Secrets: the wasm key objects are freed (zeroized in wasm memory) before the program ends and
// nothing secret is printed. Signatures and verifying keys are public; the comparisons below are
// of public values.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`sign-ecdsa-p256: ${what}`);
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
  throw new Error('sign-ecdsa-p256: expected a LunecryptoError, but the call succeeded');
}

/** True when two public byte strings are equal. */
function samePublic(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

const objects: { free(): void }[] = []; // wasm objects, freed at the end
try {
  const key = lc.signEcdsaP256GenerateKey();
  objects.push(key);
  const verifyingKey = lc.signEcdsaP256VerifyingKey(key);
  objects.push(verifyingKey);

  const message = encoder.encode('authenticator data and client data hash');
  const signature = lc.signEcdsaP256Sign(key, message);
  // A DER signature of at most 72 bytes; a public key is the point 04 || x || y.
  check(signature.length <= 72, `the signature is ${signature.length} bytes`);
  check(verifyingKey.toBytes().length === 65, 'the verifying key must be 65 bytes');
  lc.signEcdsaP256Verify(verifyingKey, message, signature);

  // A COSE EC2 key holds x and y; build the public key back from them.
  const rebuilt = lc.EcdsaP256VerifyingKey.fromCoordinates(verifyingKey.x(), verifyingKey.y());
  objects.push(rebuilt);
  check(samePublic(rebuilt.toBytes(), verifyingKey.toBytes()), 'the rebuilt key differs');

  // Signing is hedged: a second signature differs, and verifies too.
  const second = lc.signEcdsaP256Sign(key, message);
  check(!samePublic(signature, second), 'two signatures of one message are equal');
  lc.signEcdsaP256Verify(verifyingKey, message, second);

  // A changed message is refused, with no detail.
  check(
    codeOf(() => lc.signEcdsaP256Verify(verifyingKey, encoder.encode('another message'), signature)) ===
      lc.ErrorCode.Rejected,
    'a changed message must be Rejected',
  );
  console.log('sign-ecdsa-p256: ok');
} finally {
  for (const object of objects) {
    object.free();
  }
}
