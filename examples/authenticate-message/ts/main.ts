// Task `authenticate-message`: prove a message came from a holder of a shared key (TypeScript).
//
// The same scenario as examples/authenticate-message/rust/main.rs.
//
// Secrets: the wasm key object is freed (zeroized in wasm memory) before the program ends and
// nothing secret is printed. A tag is never compared byte by byte (not constant time): a
// received tag is checked with macVerify, which is, and which throws when the tag is wrong.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`authenticate-message: ${what}`);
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
  throw new Error('authenticate-message: expected a LunecryptoError, but the call succeeded');
}

const key = lc.macGenerateKey(); // lives in wasm memory; free() zeroizes it
try {
  const data = encoder.encode('message');
  const tag = lc.macCompute(key, data); // a tag travels as bytes next to the message

  // Check a received tag with macVerify: constant time, and a truncated tag is refused.
  lc.macVerify(key, data, tag);
  check(
    codeOf(() => lc.macVerify(key, encoder.encode('other'), tag)) === lc.ErrorCode.Rejected,
    'another message must be Rejected',
  );
  check(
    codeOf(() => lc.macVerify(key, data, tag.subarray(0, 16))) === lc.ErrorCode.Rejected,
    'a truncated tag must be Rejected',
  );
  console.log('authenticate-message: ok');
} finally {
  key.free();
}
