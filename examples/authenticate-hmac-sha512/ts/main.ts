// Task `authenticate-hmac-sha512`: authenticate a message with HMAC-SHA-512 (TypeScript).
//
// The same scenario as examples/authenticate-hmac-sha512/rust/main.rs.
//
// Secrets: the wasm key object is freed (zeroized in wasm memory) before the program ends and
// nothing secret is printed. A tag is never compared byte by byte (not constant time): a
// received tag is checked with macHmacSha512Verify, which is, and which throws when the tag is wrong.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`authenticate-hmac-sha512: ${what}`);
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
  throw new Error('authenticate-hmac-sha512: expected a LunecryptoError, but the call succeeded');
}

const key = lc.macHmacSha512GenerateKey(); // lives in wasm memory; free() zeroizes it
try {
  const data = encoder.encode('message');
  const tag = lc.macHmacSha512Compute(key, data); // a tag travels as bytes next to the message

  // Check a received tag with macHmacSha512Verify: constant time, and a truncated tag is refused.
  lc.macHmacSha512Verify(key, data, tag);
  check(
    codeOf(() => lc.macHmacSha512Verify(key, encoder.encode('other'), tag)) === lc.ErrorCode.Rejected,
    'another message must be Rejected',
  );
  check(
    codeOf(() => lc.macHmacSha512Verify(key, data, tag.subarray(0, 16))) === lc.ErrorCode.Rejected,
    'a truncated tag must be Rejected',
  );
  console.log('authenticate-hmac-sha512: ok');
} finally {
  key.free();
}
