// Task `legacy-hmac-sha1`: the HMAC-SHA-1 of a one-time code, RFC 4226 (TypeScript).
//
// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// The same scenario as examples/legacy-hmac-sha1/rust/main.rs. lunecrypto computes the HMAC only:
// the application truncates the tag to a code, compares codes in constant time, limits the
// attempts and refuses a used code.
//
// Secrets: the wasm key object is freed (zeroized in wasm memory) before the program ends and
// nothing secret is printed.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`legacy-hmac-sha1: ${what}`);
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
  throw new Error('legacy-hmac-sha1: expected a LunecryptoError, but the call succeeded');
}

// The secret of RFC 4226 appendix D, so that the result can be checked. A real secret comes from
// macLegacyHmacSha1GenerateKey or from the enrolment data.
const secret = encoder.encode('12345678901234567890');
const key = lc.LegacyHmacSha1Key.fromBytes(secret); // lives in wasm memory; free() zeroizes it
secret.fill(0);
try {
  // The message is the counter, 8 bytes, big-endian (for TOTP: the time step).
  const counter = new Uint8Array(8);
  const tag = lc.macLegacyHmacSha1Compute(key, counter);

  // The appendix's HMAC-SHA-1 value for counter 0, checked in constant time.
  const expected = new Uint8Array([
    0xcc, 0x93, 0xcf, 0x18, 0x50, 0x8d, 0x94, 0x93, 0x4c, 0x64,
    0xb6, 0x5d, 0x8b, 0xa7, 0x66, 0x7f, 0xb7, 0xcd, 0xe4, 0xb0,
  ]);
  lc.macLegacyHmacSha1Verify(key, counter, expected);
  lc.macLegacyHmacSha1Verify(key, counter, tag);

  // A truncated tag is refused: verify never checks a code.
  check(
    codeOf(() => lc.macLegacyHmacSha1Verify(key, counter, expected.subarray(0, 16))) ===
      lc.ErrorCode.Rejected,
    'a truncated tag must be Rejected',
  );
  console.log('legacy-hmac-sha1: ok');
} finally {
  key.free();
}
