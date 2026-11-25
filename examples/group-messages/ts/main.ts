// Task `group-messages`: send and receive in a group, add a member through the merge gate,
// rotate keys, remove a member and resolve a conflicting commit (TypeScript).
//
// The same scenario as examples/group-messages/rust/main.rs. Clients and groups live in wasm
// memory and are zeroized when freed. Export each group after every call that changes it (see
// task store-groups). Every Uint8Array copy of a plaintext is overwritten with fill(0) before the
// program ends; nothing secret is printed.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`group-messages: ${what}`);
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

/** Reads one application message on `group` and checks its text and its sender. */
function receiveText(group: lc.MlsGroup, message: Uint8Array, text: string, from: Uint8Array): void {
  const processed = group.process(message);
  check(processed.kind === 'application', 'not an application message');
  if (processed.kind === 'application') {
    secrets.push(processed.plaintext);
    check(decoder.decode(processed.plaintext) === text, 'the message is not the one expected');
    check(sameBytes(processed.sender.fingerprint, from), 'the message is not from the expected member');
  }
}

/** Processes a commit, which must be a commit, and returns what it does. */
function stage(group: lc.MlsGroup, commit: Uint8Array): lc.MlsCommitView {
  const processed = group.process(commit);
  check(processed.kind === 'commit', 'not a commit');
  return (processed as { kind: 'commit'; commit: lc.MlsCommitView }).commit;
}

/** Merges a commit that adds no member and changes no key: no fingerprint is needed. */
function mergePlain(group: lc.MlsGroup, commit: Uint8Array): void {
  stage(group, commit);
  group.mergeStaged([]);
}

/** Joins `client` through a Welcome, after checking the inviter against the directory. */
function joinThrough(client: lc.MlsClient, welcome: Uint8Array, inviter: Uint8Array): lc.MlsGroup {
  const pending = client.join(welcome);
  objects.push(pending);
  const group = pending.accept(client, inviter);
  objects.push(group);
  return group;
}

function atSameEpoch(a: lc.MlsGroup, b: lc.MlsGroup, what: string): void {
  check(sameBytes(a.epochAuthenticator(), b.epochAuthenticator()), what);
}

try {
  const alice = lc.MlsClient.generate(encoder.encode('alice'));
  const bob = lc.MlsClient.generate(encoder.encode('bob'));
  const carol = lc.MlsClient.generate(encoder.encode('carol'));
  objects.push(alice, bob, carol);
  // Fingerprints as each member got them from the directory (see task create-group).
  const [aliceFp, bobFp, carolFp] = [alice.fingerprint(), bob.fingerprint(), carol.fingerprint()];

  // Alice and Bob form a group.
  const aliceGroup = lc.MlsGroup.create(alice);
  objects.push(aliceGroup);
  const added = aliceGroup.add(bob.keyPackages(1), [bobFp]);
  aliceGroup.confirmCommit();
  const bobGroup = joinThrough(bob, added.welcome as Uint8Array, aliceFp);

  // Messages go both ways. Each member exports its state after every call that changes it.
  receiveText(bobGroup, aliceGroup.encrypt(encoder.encode('hello bob')), 'hello bob', aliceFp);
  receiveText(aliceGroup, bobGroup.encrypt(encoder.encode('hello alice')), 'hello alice', bobFp);

  // Bob adds Carol. Alice stages the commit, sees that it adds a member, and merges it only with
  // Carol's fingerprint from the directory. Without it, the commit stays staged.
  const add = bobGroup.add(carol.keyPackages(1), [carolFp]);
  check(stage(aliceGroup, add.commit).added.length === 1, 'the commit does not add exactly one member');
  check(codeOf(() => aliceGroup.mergeStaged([])) === lc.ErrorCode.Rejected, 'a commit that adds a member merged without a fingerprint');
  aliceGroup.mergeStaged([carolFp]);
  bobGroup.confirmCommit();
  const carolGroup = joinThrough(carol, add.welcome as Uint8Array, bobFp);
  atSameEpoch(carolGroup, aliceGroup, "Carol is not at Alice's epoch");

  // Alice rotates her keys. Bob and Carol merge the update; no list is needed for a plain key
  // update.
  const update = aliceGroup.selfUpdate();
  for (const group of [bobGroup, carolGroup]) {
    mergePlain(group, update.commit);
  }
  aliceGroup.confirmCommit();
  atSameEpoch(bobGroup, aliceGroup, "Bob is not at Alice's epoch");

  // Two members commit from the same epoch. The delivery service accepted Alice's; Bob's commit
  // lost, so he discards it and processes the winner.
  const winner = aliceGroup.selfUpdate();
  bobGroup.selfUpdate();
  bobGroup.discardCommit();
  for (const group of [bobGroup, carolGroup]) {
    mergePlain(group, winner.commit);
  }
  aliceGroup.confirmCommit();
  atSameEpoch(bobGroup, aliceGroup, "Bob is not at Alice's epoch after the race");

  // Alice removes Carol, whose leaf index her member list shows. Carol learns it from the commit
  // and is out; Bob merges it too.
  const carolMember = aliceGroup.members().find((member) => sameBytes(member.fingerprint, carolFp));
  check(carolMember !== undefined, "Carol is not in Alice's member list");
  const removal = aliceGroup.remove([(carolMember as lc.MlsMember).leafIndex]);
  check(stage(carolGroup, removal.commit).removesSelf, 'the commit does not remove Carol');
  carolGroup.mergeStaged([]);
  check(!carolGroup.isActive(), 'Carol is still in the group');
  mergePlain(bobGroup, removal.commit);
  aliceGroup.confirmCommit();
  check(aliceGroup.members().length === 2, 'Alice does not have two members left');
  atSameEpoch(bobGroup, aliceGroup, 'the group after the removal differs');
  console.log('group-messages: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
