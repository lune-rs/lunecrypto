// Task `store-groups`: persist a client and a group as encrypted envelopes, and recover from a
// crash that left a commit unresolved (TypeScript).
//
// The same scenario as examples/store-groups/rust/main.rs. Every export is an envelope encrypted
// under the application's own key; keep that key apart from the envelopes. Replace the stored
// copy atomically after every call that changes the object, before acting on its output. Clients,
// groups and keys live in wasm memory and are zeroized when freed.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`store-groups: ${what}`);
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/** The code of the LunecryptoError a call throws, or 0 when it does not throw. */
function codeOf(call: () => unknown): number {
  try {
    call();
  } catch (error) {
    return (error as { code: number }).code;
  }
  return 0;
}

const secrets: Uint8Array[] = []; // plaintext copies in JS memory, overwritten at the end
const objects: { free(): void }[] = []; // wasm objects, freed at the end

/** Frees a group (a restart) and returns nothing; the object is dropped from the end-of-run list. */
function drop(object: { free(): void }): void {
  object.free();
  objects.splice(objects.indexOf(object), 1);
}

function track<T extends { free(): void }>(object: T): T {
  objects.push(object);
  return object;
}

try {
  // The storage key is the application's. Keep it apart from the envelopes.
  const storageKey = track(lc.aeadGenerateKey());
  const otherKey = track(lc.aeadGenerateKey());

  const alice = track(lc.MlsClient.generate(encoder.encode('alice')));
  let bob = track(lc.MlsClient.generate(encoder.encode('bob')));
  // Fingerprints as each member got them from the directory (see task create-group).
  const [aliceFp, bobFp] = [alice.fingerprint(), bob.fingerprint()];

  // Bob stores his client after making key packages, so they survive a restart.
  const bobPackages = bob.keyPackages(1);
  let bobClientEnvelope = bob.export(storageKey);

  let aliceGroup = track(lc.MlsGroup.create(alice));
  const out = aliceGroup.add(bobPackages, [bobFp]);
  // Alice stores the group before she sends the commit and the Welcome. The commit is part of the
  // stored state while it is pending.
  let aliceEnvelope = aliceGroup.export(storageKey);
  // -- crash here: Alice's process dies after storing and before she heard from the server --
  drop(aliceGroup);
  aliceGroup = track(lc.MlsGroup.import(storageKey, aliceEnvelope));
  // On reload, a pending commit means "ask the delivery service which commit won this epoch".
  check(aliceGroup.hasPendingCommit(), 'the pending commit did not survive the export');
  // It accepted hers, so she confirms, and Bob (who got the Welcome) joins at the same epoch.
  aliceGroup.confirmCommit();
  drop(bob);
  bob = track(lc.MlsClient.import(storageKey, bobClientEnvelope));
  const pending = track(bob.join(out.welcome as Uint8Array));
  let bobGroup = track(pending.accept(bob, aliceFp));
  // Bob stores the client (the key package is spent) and the new group.
  bobClientEnvelope = bob.export(storageKey);
  let bobEnvelope = bobGroup.export(storageKey);
  check(sameBytes(bobGroup.epochAuthenticator(), aliceGroup.epochAuthenticator()), "Bob is not at Alice's epoch");

  // After a restart both come back and the group goes on.
  drop(bobGroup);
  bobGroup = track(lc.MlsGroup.import(storageKey, bobEnvelope));
  const message = aliceGroup.encrypt(encoder.encode('welcome back'));
  // Store after every encrypt and process, so a restored copy never repeats message keys.
  aliceEnvelope = aliceGroup.export(storageKey);
  const processed = bobGroup.process(message);
  check(processed.kind === 'application', 'not an application message');
  if (processed.kind === 'application') {
    secrets.push(processed.plaintext);
    check(decoder.decode(processed.plaintext) === 'welcome back', 'Bob read the wrong message');
  }
  bobEnvelope = bobGroup.export(storageKey);

  // A conflict and a crash: both commit from the same epoch, the delivery service accepts Alice's,
  // and Bob crashes with his own commit pending.
  drop(aliceGroup);
  aliceGroup = track(lc.MlsGroup.import(storageKey, aliceEnvelope));
  const aliceCommit = aliceGroup.selfUpdate();
  drop(bobGroup);
  bobGroup = track(lc.MlsGroup.import(storageKey, bobEnvelope));
  bobGroup.selfUpdate();
  bobEnvelope = bobGroup.export(storageKey);
  drop(bobGroup);
  bobGroup = track(lc.MlsGroup.import(storageKey, bobEnvelope));
  // Bob asks which commit won: not his. He discards it and processes the winner.
  check(bobGroup.hasPendingCommit(), "Bob's pending commit did not survive the export");
  bobGroup.discardCommit();
  check(bobGroup.process(aliceCommit.commit).kind === 'commit', 'the winning commit was not a commit');
  // A staged commit is not stored: export refuses until it is merged or discarded. After a crash
  // here, the previous export plus the same message from the delivery service is the recovery.
  check(codeOf(() => bobGroup.export(storageKey)) === lc.ErrorCode.InvalidParameter, 'a group with a staged commit was exported');
  bobGroup.mergeStaged([]);
  aliceGroup.confirmCommit();
  check(sameBytes(bobGroup.epochAuthenticator(), aliceGroup.epochAuthenticator()), "Bob is not at Alice's epoch after the conflict");
  bobEnvelope = bobGroup.export(storageKey);

  // A wrong key, a modified envelope, or a group envelope given to MlsClient.import (and the
  // reverse) throws code 1 (rejected) and nothing more.
  const damaged = bobEnvelope.slice();
  damaged[damaged.length - 1] = (damaged[damaged.length - 1] as number) ^ 1;
  check(codeOf(() => lc.MlsGroup.import(otherKey, bobEnvelope)) === lc.ErrorCode.Rejected, 'a wrong key was accepted');
  check(codeOf(() => lc.MlsClient.import(storageKey, bobEnvelope)) === lc.ErrorCode.Rejected, 'a group envelope was imported as a client');
  check(codeOf(() => lc.MlsGroup.import(storageKey, bobClientEnvelope)) === lc.ErrorCode.Rejected, 'a client envelope was imported as a group');
  check(codeOf(() => lc.MlsGroup.import(storageKey, damaged)) === lc.ErrorCode.Rejected, 'a modified envelope was accepted');
  console.log('store-groups: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
