// Task `publish-prekeys`: a responder creates an account and publishes prekey bundles, and an
// initiator checks one before trusting it (TypeScript).
//
// The same scenario as examples/publish-prekeys/rust/main.rs. An account and its keys live in
// wasm memory and are zeroized when freed; free every object when done. Bundles and
// fingerprints are public bytes.
import init, * as lc from 'lunecrypto';

await init();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`publish-prekeys: ${what}`);
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

const objects: { free(): void }[] = []; // wasm objects, freed at the end
try {
  // Bob creates his account once and keeps it (see task store-sessions).
  const bob = lc.SessionAccount.generate();
  objects.push(bob);

  // He publishes a batch of one-time bundles. A server stores them as opaque bytes and hands
  // out each one once; every bundle uses a fresh one-time key, spent when its message arrives.
  const oneTime = bob.bundles(10);
  check(oneTime.length === 10, `${oneTime.length} bundles, expected 10`);
  const [first, second] = oneTime;
  check(first !== undefined && second !== undefined, 'two bundles are needed');
  // And one last-resort bundle for when the one-time ones run out. It has no one-time key, so
  // messages to it are replay-checked by the account instead.
  const lastResort = bob.lastResortBundle();
  check(lastResort.length < first.length, 'the last-resort bundle must be shorter');

  // Bob's fingerprint travels out of band: read aloud, scanned from a screen, ...
  const bobKey = bob.identityKey();
  objects.push(bobKey);
  const fingerprint = lc.sessionIdentityFingerprint(bobKey);

  // Alice fetched a bundle from the server. Parsing checks its three signatures, not whose
  // they are.
  const bundle = lc.SessionBundle.parse(first);
  objects.push(bundle);
  const bundleKey = bundle.identityKey();
  objects.push(bundleKey);
  // She compares it with the one she got out of band. A fingerprint is public, so a plain
  // comparison is fine.
  check(sameBytes(lc.sessionIdentityFingerprint(bundleKey), fingerprint), "the bundle's fingerprint is not the one expected");
  // Only after that comparison does she treat the identity as verified: `bundleKey` is what
  // Session.initiate takes as `trusted`.

  // A modified bundle is refused, with no detail.
  const modified = Uint8Array.from(second);
  modified[10] ^= 1;
  let code = 0;
  try {
    lc.SessionBundle.parse(modified).free();
  } catch (error) {
    code = (error as { code: number }).code;
  }
  check(code === lc.ErrorCode.Rejected, 'a modified bundle must be Rejected');

  // Rotate the signed prekey now and then, and when needsRotation says so.
  check(!bob.needsRotation(), 'a fresh account asks for a rotation');
  bob.rotateSignedPrekeys();
  console.log('publish-prekeys: ok');
} finally {
  for (const object of objects) {
    object.free();
  }
}
