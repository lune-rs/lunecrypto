// Task `encrypt`: encrypt and authenticate data with the default suite (TypeScript).
//
// The same scenario as examples/encrypt/rust/main.rs: generate a key, seal, open, and see that
// a changed aad is refused. A failed call throws a LunecryptoError; an uncaught throw ends the
// program with a non-zero exit code.
//
// Secrets: the wasm key object is freed (zeroized in wasm memory) and the opened plaintext, a
// Uint8Array copy in JS memory, is overwritten with fill(0) before the program ends; nothing
// secret is printed. The plaintext is not compared byte by byte: a successful aeadOpen already
// proves the box is authentic, so only the (public) length is checked.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`encrypt: ${what}`);
  }
}

// A fresh random key. Keep it somewhere protected; never log it.
const key = lc.aeadGenerateKey();
const secrets: Uint8Array[] = []; // copies in JS memory, overwritten at the end
try {
  // The aad is authenticated but not stored: aeadOpen needs the same value.
  const message = encoder.encode('attack at dawn');
  secrets.push(message);
  const sealed = lc.aeadSeal(key, message, encoder.encode('example record 1'));

  // aeadOpen returns the plaintext as a Uint8Array copy: overwrite it when done.
  const opened = lc.aeadOpen(key, sealed, encoder.encode('example record 1'));
  secrets.push(opened);
  check(opened.length === message.length, 'the opened message has the wrong length');

  // Any change (wrong key, wrong aad, damaged box) throws code 1 (Rejected) and nothing more.
  let caught: unknown;
  try {
    lc.aeadOpen(key, sealed, encoder.encode('example record 2'));
  } catch (error) {
    caught = error;
  }
  check(caught instanceof Error, 'a wrong aad must throw');
  const { name, code } = caught as Error & { code: number };
  check(name === 'LunecryptoError', `the error is named ${name}, expected LunecryptoError`);
  check(code === lc.ErrorCode.Rejected, `the code is ${code}, expected Rejected`);
  console.log(`encrypt: ok (${sealed.length} byte box)`);
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  key.free();
}
