// Task `store-sessions`: persist an account and a session as encrypted envelopes (TypeScript).
//
// The same scenario as examples/store-sessions/rust/main.rs. The storage key is the
// application's: keep it apart from the envelopes. Accounts, sessions and keys live in wasm
// memory and are zeroized when freed; every Uint8Array copy of a plaintext is overwritten with
// fill(0) before the program ends; nothing secret is printed.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`store-sessions: ${what}`);
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/** Runs `f` and returns the code of the LunecryptoError it throws; fails if it does not throw. */
function codeOf(f: () => { free(): void }): number {
  try {
    f().free();
  } catch (error) {
    return (error as { code: number }).code;
  }
  throw new Error('store-sessions: expected a LunecryptoError, but the call succeeded');
}

const secrets: Uint8Array[] = []; // plaintext copies in JS memory, overwritten at the end
const objects: { free(): void }[] = []; // wasm objects, freed at the end

/** Decrypts `message` on `session` and returns the text; the copy is wiped at the end. */
function receive(session: lc.Session, message: Uint8Array): string {
  const plaintext = session.decrypt(message);
  secrets.push(plaintext);
  return decoder.decode(plaintext);
}

try {
  // The storage key is the application's. Keep it apart from the envelopes.
  const storageKey = lc.aeadGenerateKey();
  objects.push(storageKey);

  const alice = lc.SessionAccount.generate();
  const bob = lc.SessionAccount.generate();
  objects.push(alice, bob);
  const [published] = bob.bundles(1);
  check(published !== undefined, 'no bundle');

  // Alice compares the bundle's fingerprint with Bob's, which she got out of band, before
  // trusting it (see task publish-prekeys).
  const bobKey = bob.identityKey();
  const bundle = lc.SessionBundle.parse(published);
  const trusted = bundle.identityKey();
  objects.push(bobKey, bundle, trusted);
  check(
    sameBytes(lc.sessionIdentityFingerprint(trusted), lc.sessionIdentityFingerprint(bobKey)),
    "the bundle's fingerprint is not the one expected",
  );
  const started = lc.Session.initiate(alice, bundle, trusted, encoder.encode('hello'));
  const aliceSession = started.session;
  objects.push(aliceSession);

  // Bob's accept spends one-time keys in his account. Store the account (replacing the old
  // copy atomically) before acting on the plaintext: a crash in between would let the same
  // message be accepted again.
  const accepted = bob.accept(started.message);
  const bobSession = accepted.session;
  objects.push(bobSession, accepted.peer);
  secrets.push(accepted.plaintext);
  const accountEnvelope = bob.export(storageKey);
  // A session is stored after every encrypt and decrypt, so a restored copy never repeats
  // message keys.
  const reply = bobSession.encrypt(encoder.encode('hi'));
  const bobEnvelope = bobSession.export(storageKey);
  const aliceEnvelope = aliceSession.export(storageKey);

  // After a restart both come back from their envelopes and the conversation goes on.
  const restoredBob = lc.SessionAccount.import(storageKey, accountEnvelope);
  objects.push(restoredBob);
  const restoredKey = restoredBob.identityKey();
  objects.push(restoredKey);
  check(sameBytes(restoredKey.toBytes(), bobKey.toBytes()), 'the restored account has another identity');
  const restoredAlice = lc.Session.import(storageKey, aliceEnvelope);
  objects.push(restoredAlice);
  check(receive(restoredAlice, reply) === 'hi', 'the reply decrypted wrongly');
  const restoredBobSession = lc.Session.import(storageKey, bobEnvelope);
  objects.push(restoredBobSession);
  const next = restoredAlice.encrypt(encoder.encode('welcome back'));
  check(receive(restoredBobSession, next) === 'welcome back', 'the restored message decrypted wrongly');

  // A wrong key, a modified envelope, or an account envelope given to Session.import (and the
  // reverse) throws code 1 (rejected) and nothing more.
  const otherKey = lc.aeadGenerateKey();
  objects.push(otherKey);
  check(
    codeOf(() => lc.SessionAccount.import(otherKey, accountEnvelope)) === lc.ErrorCode.Rejected,
    'an account envelope under another key must be Rejected',
  );
  check(
    codeOf(() => lc.Session.import(storageKey, accountEnvelope)) === lc.ErrorCode.Rejected,
    'an account envelope given to Session.import must be Rejected',
  );
  console.log('store-sessions: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
