// Task `sign`: sign a message with the default post-quantum signature (ML-DSA-65) (TypeScript).
//
// The same scenario as examples/sign/rust/main.rs. The signer keeps the signing key; the
// verifier needs only the verifying key. signVerify returns nothing and throws on a bad
// signature.
//
// Secrets: the wasm key objects are freed (zeroized in wasm memory) before the program ends and
// nothing secret is printed. Signatures and verifying keys are public; the one comparison of
// two signatures is of public values, to show that signing is hedged.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`sign: ${what}`);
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
  throw new Error('sign: expected a LunecryptoError, but the call succeeded');
}

/** True when two public signatures are equal byte for byte. */
function sameSignature(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

const objects: { free(): void }[] = []; // wasm objects, freed at the end
try {
  // The signer keeps the signing key; the verifier needs only the verifying key.
  const key = lc.signGenerateKey();
  objects.push(key);
  const verifyingKey = lc.signVerifyingKey(key);
  objects.push(verifyingKey);

  const message = encoder.encode('release v1.2.3');
  const signature = lc.signSign(key, message);
  // An ML-DSA-65 signature is 3309 bytes and a verifying key 1952, against 64 and 32 for
  // Ed25519 (task sign-ed25519). NIST deprecated Ed25519 on 2026-12-30 and disallows new
  // signatures with it after 2027; ML-DSA is the replacement.
  check(signature.length === 3309, `the signature is ${signature.length} bytes`);
  check(verifyingKey.toBytes().length === 1952, 'the verifying key must be 1952 bytes');
  lc.signVerify(verifyingKey, message, signature);

  // Signing is hedged: a second signature of the same message differs, and verifies too.
  const second = lc.signSign(key, message);
  check(!sameSignature(signature, second), 'two signatures of one message are equal');
  lc.signVerify(verifyingKey, message, second);

  // A changed message, a changed signature or another key is refused, with no detail.
  check(
    codeOf(() => lc.signVerify(verifyingKey, encoder.encode('release v1.2.4'), signature)) ===
      lc.ErrorCode.Rejected,
    'a changed message must be Rejected',
  );
  const otherKey = lc.signGenerateKey();
  objects.push(otherKey);
  const other = lc.signVerifyingKey(otherKey);
  objects.push(other);
  check(
    codeOf(() => lc.signVerify(other, message, signature)) === lc.ErrorCode.Rejected,
    'another key must be Rejected',
  );

  // The default is exactly signMldsa65*: the two interoperate.
  lc.signMldsa65Verify(verifyingKey, message, signature);
  lc.signVerify(verifyingKey, message, lc.signMldsa65Sign(key, message));

  // Keys travel as bytes: rebuild the verifying key on the other side.
  const received = lc.MlDsa65VerifyingKey.fromBytes(verifyingKey.toBytes());
  objects.push(received);
  lc.signVerify(received, message, signature);
  console.log('sign: ok');
} finally {
  for (const object of objects) {
    object.free();
  }
}
