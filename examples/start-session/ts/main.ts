// Task `start-session`: PQXDH from a prekey bundle, then a Double Ratchet conversation (TypeScript).
//
// The same scenario as examples/start-session/rust/main.rs. Accounts, sessions and keys live in
// wasm memory and are zeroized when freed; every Uint8Array copy of a plaintext is overwritten
// with fill(0) before the program ends; nothing secret is printed.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`start-session: ${what}`);
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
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
  const alice = lc.SessionAccount.generate();
  const bob = lc.SessionAccount.generate();
  objects.push(alice, bob);
  const published = bob.bundles(3);
  const aliceKey = alice.identityKey();
  const bobKey = bob.identityKey();
  objects.push(aliceKey, bobKey);

  // Bob's fingerprint reached Alice out of band (see task publish-prekeys).
  const expected = lc.sessionIdentityFingerprint(bobKey);

  // Alice parses a bundle and compares its fingerprint with that one before trusting it.
  const [firstBundle] = published;
  check(firstBundle !== undefined, 'no bundle');
  const bundle = lc.SessionBundle.parse(firstBundle);
  const trusted = bundle.identityKey();
  objects.push(bundle, trusted);
  check(sameBytes(lc.sessionIdentityFingerprint(trusted), expected), "the bundle's fingerprint is not the one expected");

  // `trusted` is verified by us: Session.initiate takes it as such.
  const started = lc.Session.initiate(alice, bundle, trusted, encoder.encode('hello bob'));
  const aliceSession = started.session;
  const first = started.message;
  objects.push(aliceSession);

  // Until Alice has heard back, each message she sends is an initial message: it carries the
  // key-agreement header, so any of them can start the session at Bob's end, in any order.
  const second = aliceSession.encrypt(encoder.encode('are you there?'));
  check(sameBytes(lc.sessionMessageSessionId(first), aliceSession.id()), "the message's session id differs from the session's");

  // Bob accepts the second message first. Accepting spends the one-time keys.
  const accepted = bob.accept(second);
  const bobSession = accepted.session;
  objects.push(bobSession, accepted.peer);
  secrets.push(accepted.plaintext);
  check(decoder.decode(accepted.plaintext) === 'are you there?', 'accept gave the wrong plaintext');
  // He checks who wrote it before acting on it.
  check(sameBytes(accepted.peer.toBytes(), aliceKey.toBytes()), 'the first message is not from Alice');
  // The late first message still decrypts, on the session he just got.
  check(receive(bobSession, first) === 'hello bob', 'the first message decrypted wrongly');

  // Bob replies; from Alice's first decrypt on, both sides send normal messages.
  const reply = bobSession.encrypt(encoder.encode('yes'));
  check(receive(aliceSession, reply) === 'yes', 'the reply decrypted wrongly');
  const next = aliceSession.encrypt(encoder.encode('great'));
  check(receive(bobSession, next) === 'great', 'the next message decrypted wrongly');

  // A modified message, or a replay of one, throws code 1 (rejected) and nothing more.
  let code = 0;
  try {
    bobSession.decrypt(next);
  } catch (error) {
    code = (error as { code: number }).code;
  }
  check(code === lc.ErrorCode.Rejected, 'a replay must be Rejected');
  console.log('start-session: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
