// The reduced wasm package: built without the `session` and `mls` features, so it has no
// session or MLS export, and everything else still works. Run by the `js-reduced` section of
// scripts/check-bindings.sh with the directory of that build:
//   node test/reduced.mjs <directory with lunecrypto_wasm.js>
// It is not a `*.test.mjs` file, so the run over the default build never picks it up. There is
// no skip: a missing path or a build with session or MLS exports fails.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

const directory = process.argv[2];
assert.ok(directory, 'usage: node test/reduced.mjs <directory of the reduced build>');
// `require`, not `import`: it gives every export of the CommonJS build, so the absence check
// below sees the whole list.
const lc = createRequire(import.meta.url)(resolve(directory, 'lunecrypto_wasm.js'));

const absent = Object.keys(lc).filter((name) => /^(session|mls)/i.test(name));
assert.deepEqual(absent, [], 'the reduced build has session or MLS exports');

const encoder = new TextEncoder();
const pskId = encoder.encode('reduced');
const context = encoder.encode('reduced build test v1');
const empty = new Uint8Array(0);

// A full pairing.
const secret = lc.pairingGenerateOneTimeSecret();
const responder = lc.PairingResponder.generate();
const publicKey = responder.publicKey();
const started = lc.pairingInitiate(publicKey, secret, pskId, context);
const initiatorExchange = started.exchange;
const responderExchange = responder.respond(started.message, secret, pskId, context);
const transcript = lc.hashSha512Digest(started.message);
const initiatorWaiting = initiatorExchange.bindTranscript(transcript);
const responderWaiting = responderExchange.bindTranscript(transcript);
const initiatorTag = initiatorWaiting.confirmationTag();
const responderTag = responderWaiting.confirmationTag();
const initiator = initiatorWaiting.confirm(responderTag);
const answerer = responderWaiting.confirm(initiatorTag);

// An AEAD round trip with the direction keys, both ways.
for (const [from, to] of [
  [initiator, answerer],
  [answerer, initiator],
]) {
  const sendKey = from.sendKey();
  const receiveKey = to.receiveKey();
  const sealed = lc.aeadSeal(sendKey, encoder.encode('hello'), empty);
  assert.deepEqual(lc.aeadOpen(receiveKey, sealed, empty), encoder.encode('hello'));
  sendKey.free();
  receiveKey.free();
}

// One KDF call and one MAC call.
const derived = lc.kdfDerive(encoder.encode('input'), empty, encoder.encode('info'), 42);
assert.equal(derived.length, 42);
const macKey = lc.macGenerateKey();
const tag = lc.macCompute(macKey, derived);
assert.equal(tag.length, 32);
lc.macVerify(macKey, derived, tag);

for (const object of [
  secret,
  responder,
  publicKey,
  initiatorExchange,
  responderExchange,
  initiatorWaiting,
  responderWaiting,
  initiator,
  answerer,
  macKey,
]) {
  object.free();
}
console.log('reduced: ok (pairing, AEAD, KDF, MAC; no session or MLS export)');
