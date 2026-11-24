// Task `secrets-and-errors`: handle secrets and the error type (TypeScript).
//
// The same scenario as examples/secrets-and-errors/rust/main.rs: errors have fixed numeric
// codes and messages, and the one error a caller gets from aeadOpen is code 1 (Rejected), which
// says nothing about why. Do not branch on causes: there is none to branch on.
//
// Secrets: the wasm key object is freed (zeroized in wasm memory) and every Uint8Array copy of
// a secret is overwritten with fill(0) before the program ends. JavaScript cannot promise more:
// the garbage collector may have moved a copy before you overwrite it. Nothing secret is printed:
// only the error code and message.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`secrets-and-errors: ${what}`);
  }
}

const key = lc.aeadGenerateKey(); // lives in wasm memory; free() zeroizes it
const secrets: Uint8Array[] = []; // copies in JS memory, overwritten at the end
try {
  const sealed = lc.aeadSeal(key, encoder.encode('hello'), new Uint8Array(0));

  // The opened plaintext is a Uint8Array copy in JS memory: overwrite it when done.
  const plaintext = lc.aeadOpen(key, sealed, new Uint8Array(0));
  secrets.push(plaintext);

  // A wrong aad, a wrong key and a damaged box all throw the same error: a LunecryptoError
  // with code 1 (Rejected). Check the code, never the cause, and never retry to find it out.
  let caught: unknown;
  try {
    lc.aeadOpen(key, sealed, encoder.encode('other aad'));
  } catch (error) {
    caught = error;
  }
  check(caught instanceof Error, 'a wrong aad must throw');
  const { name, code, message } = caught as Error & { code: number };
  check(name === 'LunecryptoError', `the error is named ${name}, expected LunecryptoError`);
  check(code === lc.ErrorCode.Rejected, `the code is ${code}, expected ${lc.ErrorCode.Rejected}`);
  check(message === 'rejected', `the message is "${message}", expected "rejected"`);

  // The codes and messages are fixed: errorMessage maps a code to its message, and answers
  // undefined for a code the library does not define (0 is success).
  check(lc.errorMessage(lc.ErrorCode.Rng) === 'randomness source failed', 'the message of code 2');
  check(lc.errorMessage(0) === undefined, 'code 0 has no message');
  console.log(`secrets-and-errors: ok (code ${code}: ${message})`);
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  key.free();
}
