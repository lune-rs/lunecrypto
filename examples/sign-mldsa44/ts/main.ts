// Task `sign-mldsa44`: sign a message with ML-DSA-44, for a protocol that names it, such as a
// passkey with COSE algorithm -48 (TypeScript). It is the smallest and weakest ML-DSA
// parameter set.
//
// The same scenario as examples/sign-mldsa44/rust/main.rs. signMldsa44Verify returns nothing
// and throws on a bad signature.
//
// Secrets: the wasm key objects are freed (zeroized in wasm memory) before the program ends and
// nothing secret is printed. Signatures and verifying keys are public; the one comparison of
// two signatures is of public values, to show that signing is hedged.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`sign-mldsa44: ${what}`);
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
  throw new Error('sign-mldsa44: expected a LunecryptoError, but the call succeeded');
}

/** True when two public signatures are equal byte for byte. */
function sameSignature(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

const objects: { free(): void }[] = []; // wasm objects, freed at the end
try {
  const key = lc.signMldsa44GenerateKey();
  objects.push(key);
  const verifyingKey = lc.signMldsa44VerifyingKey(key);
  objects.push(verifyingKey);

  const message = encoder.encode('release v1.2.3');
  const signature = lc.signMldsa44Sign(key, message);
  // An ML-DSA-44 signature is 2420 bytes and a verifying key 1312.
  check(signature.length === 2420, `the signature is ${signature.length} bytes`);
  check(verifyingKey.toBytes().length === 1312, 'the verifying key must be 1312 bytes');
  lc.signMldsa44Verify(verifyingKey, message, signature);

  // Signing is hedged: a second signature differs, and verifies too.
  const second = lc.signMldsa44Sign(key, message);
  check(!sameSignature(signature, second), 'two signatures of one message are equal');
  lc.signMldsa44Verify(verifyingKey, message, second);

  // A changed message is refused, with no detail.
  check(
    codeOf(() => lc.signMldsa44Verify(verifyingKey, encoder.encode('release v1.2.4'), signature)) ===
      lc.ErrorCode.Rejected,
    'a changed message must be Rejected',
  );
  console.log('sign-mldsa44: ok');
} finally {
  for (const object of objects) {
    object.free();
  }
}
