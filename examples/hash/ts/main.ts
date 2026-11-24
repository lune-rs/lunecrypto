// Task `hash`: a fingerprint of data (TypeScript).
//
// The same scenario as examples/hash/rust/main.rs. A digest is public: nothing here is secret
// and nothing is compared byte by byte. Each digest is checked against the first four bytes of
// its published answer for "abc" (FIPS 180-4, FIPS 202, the BLAKE3 paper), which also shows that
// the four algorithms give different digests and that "abd" differs from "abc".
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

/** The first four bytes of a digest in hex, for display and for known answers. */
function prefix(digest: Uint8Array): string {
  return Array.from(digest.subarray(0, 4), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`hash: ${what}`);
  }
}

const data = encoder.encode('abc');
const digest = lc.hashDigest(data); // the default: SHA-256, 32 bytes
check(digest.length === 32, 'the default digest must be 32 bytes');
check(prefix(digest) === 'ba7816bf', `sha-256 starts with ${prefix(digest)}`);
check(prefix(lc.hashSha256Digest(data)) === 'ba7816bf', 'sha-256 (explicit) must equal the default');
check(prefix(lc.hashDigest(encoder.encode('abd'))) !== 'ba7816bf', '"abd" has the digest of "abc"');
const wide = lc.hashSha512Digest(data); // 64 bytes
check(wide.length === 64 && prefix(wide) === 'ddaf35a1', `sha-512 starts with ${prefix(wide)}`);
const sha3 = lc.hashSha3256Digest(data);
check(sha3.length === 32 && prefix(sha3) === '3a985da7', `sha3-256 starts with ${prefix(sha3)}`);
const blake3 = lc.hashBlake3Digest(data);
check(blake3.length === 32 && prefix(blake3) === '6437b3ac', `blake3 starts with ${prefix(blake3)}`);

// A prefix of a digest, for display: the first four bytes.
console.log(`hash: sha-256 starts with ${prefix(digest)}`);
console.log('hash: ok');
