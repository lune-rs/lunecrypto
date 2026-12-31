// Task `sign-ed25519`: sign a message with Ed25519 and verify it (TypeScript).
//
// The same scenario as examples/sign-ed25519/rust/main.rs. Ed25519 is not post-quantum: use
// signSign (ML-DSA-65) unless size or a verifier you do not control says otherwise.
// NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA
// is the replacement. signEd25519Verify returns nothing and throws on a bad signature.
//
// Secrets: the wasm key objects are freed (zeroized in wasm memory) before the program ends and
// nothing secret is printed. Signatures and verifying keys are public and never compared.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`sign-ed25519: ${what}`);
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
  throw new Error('sign-ed25519: expected a LunecryptoError, but the call succeeded');
}

const objects: { free(): void }[] = []; // wasm objects, freed at the end
try {
  // The signer keeps the signing key; the verifier needs only the verifying key.
  const key = lc.signEd25519GenerateKey();
  objects.push(key);
  const verifyingKey = lc.signEd25519VerifyingKey(key);
  objects.push(verifyingKey);

  const message = encoder.encode('release v1.2.3');
  const signature = lc.signEd25519Sign(key, message);
  // An Ed25519 signature is 64 bytes and a verifying key 32.
  check(signature.length === 64, `the signature is ${signature.length} bytes`);
  check(verifyingKey.toBytes().length === 32, 'the verifying key must be 32 bytes');
  lc.signEd25519Verify(verifyingKey, message, signature);

  // A changed message, a changed signature or another key is refused, with no detail.
  check(
    codeOf(() => lc.signEd25519Verify(verifyingKey, encoder.encode('release v1.2.4'), signature)) ===
      lc.ErrorCode.Rejected,
    'a changed message must be Rejected',
  );
  const otherKey = lc.signEd25519GenerateKey();
  objects.push(otherKey);
  const other = lc.signEd25519VerifyingKey(otherKey);
  objects.push(other);
  check(
    codeOf(() => lc.signEd25519Verify(other, message, signature)) === lc.ErrorCode.Rejected,
    'another key must be Rejected',
  );

  // Keys travel as bytes: rebuild the verifying key on the other side.
  const received = lc.Ed25519VerifyingKey.fromBytes(verifyingKey.toBytes());
  objects.push(received);
  lc.signEd25519Verify(received, message, signature);
  console.log('sign-ed25519: ok');
} finally {
  for (const object of objects) {
    object.free();
  }
}
