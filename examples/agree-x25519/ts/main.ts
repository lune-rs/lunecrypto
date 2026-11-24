// Task `agree-x25519`: two parties compute the same X25519 shared secret (TypeScript).
//
// The same scenario as examples/agree-x25519/rust/main.rs. X25519 authenticates nobody: use it
// only with public keys you have authenticated, and run the secret through a KDF before use.
//
// Secrets: the wasm key objects are freed (zeroized in wasm memory) and every Uint8Array copy
// of a secret (raw shared secrets, session keys) is overwritten with fill(0) before the program
// ends; nothing secret is printed. Shared secrets and session keys are never compared byte by
// byte: agreement is shown by using the keys (a box sealed under Alice's session key opens
// under Bob's).
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();
const secrets: Uint8Array[] = []; // copies in JS memory, overwritten at the end
const objects: { free(): void }[] = []; // wasm objects, freed at the end

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`agree-x25519: ${what}`);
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
  throw new Error('agree-x25519: expected a LunecryptoError, but the call succeeded');
}

/** The raw secret is not a key: derive one, binding both public keys. */
function sessionKey(shared: Uint8Array, info: Uint8Array): lc.XChaCha20Poly1305Key {
  const derived = lc.kdfDerive(shared, encoder.encode('salt'), info, 32);
  secrets.push(derived);
  const key = lc.XChaCha20Poly1305Key.fromBytes(derived);
  objects.push(key);
  return key;
}

try {
  // Each side keeps its secret key and sends its public key to the other.
  const alice = lc.kexX25519GenerateKey();
  objects.push(alice);
  const bob = lc.kexX25519GenerateKey();
  objects.push(bob);
  const alicePublic = lc.kexX25519PublicKey(alice);
  objects.push(alicePublic);
  const bobPublic = lc.kexX25519PublicKey(bob);
  objects.push(bobPublic);

  const aliceShared = lc.kexX25519DiffieHellman(alice, bobPublic);
  secrets.push(aliceShared);
  const bobShared = lc.kexX25519DiffieHellman(bob, alicePublic);
  secrets.push(bobShared);

  // Both sides derive the session key the same way, binding both public keys; a box sealed by
  // Alice opens for Bob only when the two shared secrets are equal (a mismatch would throw).
  const prefix = encoder.encode('example v1 session ');
  const info = new Uint8Array(prefix.length + 64);
  info.set(prefix, 0);
  info.set(alicePublic.toBytes(), prefix.length);
  info.set(bobPublic.toBytes(), prefix.length + 32);
  const none = new Uint8Array(0);
  const sealed = lc.aeadSeal(sessionKey(aliceShared, info), encoder.encode('hello'), none);
  secrets.push(lc.aeadOpen(sessionKey(bobShared, info), sealed, none));

  // A public key of small order is refused, with no detail.
  const weak = lc.X25519PublicKey.fromBytes(new Uint8Array(32));
  objects.push(weak);
  check(
    codeOf(() => lc.kexX25519DiffieHellman(alice, weak)) === lc.ErrorCode.Rejected,
    'a small-order key must be Rejected',
  );
  console.log('agree-x25519: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
