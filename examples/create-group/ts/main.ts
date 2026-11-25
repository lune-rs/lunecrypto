// Task `create-group`: create an MLS group, add two members whose key packages were checked
// against a directory, and join through a Welcome after checking the inviter and the roster
// (TypeScript).
//
// The same scenario as examples/create-group/rust/main.rs. Clients, groups and pending joins live
// in wasm memory and are zeroized when freed.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`create-group: ${what}`);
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

// A stand-in for the directory the members trust: identity to fingerprint, filled when each
// person enrolls and read through a channel the delivery service cannot change (in person, a
// signed list, a verified profile). It is never filled from the key packages and Welcomes that
// arrive over the network.
const directory = new Map<string, Uint8Array>();

function lookup(identity: string): Uint8Array {
  const fingerprint = directory.get(identity);
  check(fingerprint !== undefined, `${identity} is not in the directory`);
  return fingerprint as Uint8Array;
}

/** Whether every member a Welcome lists is in the directory with that very fingerprint. */
function rosterMatches(members: lc.MlsMember[]): boolean {
  return members.every((member) => {
    const expected = directory.get(decoder.decode(member.identity));
    return expected !== undefined && sameBytes(expected, member.fingerprint);
  });
}

const objects: { free(): void }[] = []; // wasm objects, freed at the end

try {
  const clients = new Map<string, lc.MlsClient>();
  for (const name of ['alice', 'bob', 'carol']) {
    const client = lc.MlsClient.generate(encoder.encode(name));
    objects.push(client);
    clients.set(name, client);
    // Enrollment: each person's fingerprint goes into the directory (here, read off their own
    // client at the moment they sign up).
    directory.set(name, client.fingerprint());
  }
  const client = (name: string): lc.MlsClient => clients.get(name) as lc.MlsClient;

  // Bob and Carol publish key packages to a server, which hands each out once. Export each
  // client after making key packages (see task store-groups).
  const bobPackage = client('bob').keyPackages(1)[0] as Uint8Array;
  const carolPackage = client('carol').keyPackages(1)[0] as Uint8Array;

  // Alice creates the group. A key package is trusted only when its fingerprint matches the
  // directory's: `add` compares them, and a key package a server swapped in is refused.
  const group = lc.MlsGroup.create(client('alice'));
  objects.push(group);
  check(codeOf(() => group.add([bobPackage], [lookup('carol')])) === lc.ErrorCode.Rejected,
    "a key package with another member's fingerprint was not refused");

  // One commit adds both. It is pending: Alice stores her state, sends `commit` to the existing
  // members (none yet) and `welcome` to the new ones, and applies the commit once the delivery
  // service accepted it.
  const out = group.add([bobPackage, carolPackage], [lookup('bob'), lookup('carol')]);
  group.confirmCommit();
  const welcome = out.welcome as Uint8Array;

  // Each joiner processes the Welcome, compares the whole roster with the directory, and accepts
  // only the inviter it expects. A joiner that checked only the inviter would trust the other
  // member on Alice's word.
  for (const name of ['bob', 'carol']) {
    const pending = client(name).join(welcome);
    objects.push(pending);
    check(rosterMatches(pending.members()), "the Welcome's roster is not the directory's");
    // A fingerprint that is not the inviter's is refused, and the pending join stays usable.
    check(codeOf(() => pending.accept(client(name), lookup(name))) === lc.ErrorCode.Rejected,
      'a wrong inviter fingerprint was not refused');
    const joined = pending.accept(client(name), lookup('alice'));
    objects.push(joined);
    check(sameBytes(joined.epochAuthenticator(), group.epochAuthenticator()), "the joined group differs from Alice's");
    check(joined.members().length === 3, 'the joined group does not have three members');
    // The joiner exports its client (the key package is spent) and the new group now.
  }
  console.log('create-group: ok');
} finally {
  for (const object of objects) {
    object.free();
  }
}
