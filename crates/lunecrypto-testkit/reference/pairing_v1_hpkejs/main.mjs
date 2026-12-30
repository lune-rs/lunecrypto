// An independent reference for lunecrypto's pairing message v1 (suite 0x0006), over
// hpke-js (@hpke/core and @hpke/ml-kem): HPKE, its PSK mode and ML-KEM-1024 are that
// project's, the tags are node:crypto's HMAC.
//
// It was written from the format text (docs/guide/formats.md, "Pairing message v1") and
// shares no code with the Rust crates.
//
//  1. For every golden of ../../goldens/pairing_v1.json: rebuilds the key from its 64-byte
//     seed, checks the public key and the message header, sets up the PSK recipient, takes
//     the six exports and the two tags and compares each with the golden. The values it
//     computed are written to "verified", and the Rust test compares that list with the
//     goldens.
//  2. Writes exchanges of its own, one per kind, as the initiator with its own randomness,
//     to "exchanges"; the Rust responder must accept them. This section differs on every
//     run.
//
// Run from this directory, after `pnpm install --frozen-lockfile --ignore-scripts`:
//
//   node main.mjs > ../pairing_v1_hpkejs.out.json.tmp \
//     && mv ../pairing_v1_hpkejs.out.json.tmp ../pairing_v1_hpkejs.out.json
//
// Any disagreement exits non-zero with a message and writes nothing.

import { Aes256Gcm, CipherSuite, HkdfSha384 } from '@hpke/core';
import { MlKem1024 } from '@hpke/ml-kem';
import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';

const GOLDENS = new URL('../../goldens/pairing_v1.json', import.meta.url);
const PREFIX = 'lunecrypto pairing v1';
const NOTE = 'test data, not a secret; gitleaks:allow';
const ENC_LEN = 1568;

const suite = new CipherSuite({ kem: new MlKem1024(), kdf: new HkdfSha384(), aead: new Aes256Gcm() });

function fail(message) {
  process.stderr.write(`pairing_v1_hpkejs: ${message}\n`);
  process.exit(1);
}

const text = (s) => Buffer.from(s, 'utf8');
const hex = (bytes) => Buffer.from(bytes).toString('hex');

function unhex(label, value) {
  if (!/^(?:[0-9a-f]{2})*$/.test(value)) fail(`${label}: not lowercase hex`);
  return new Uint8Array(Buffer.from(value, 'hex'));
}

const header = (kind) => Buffer.from([0x01, 0x00, 0x06, kind]);

const info = (kind, context) => new Uint8Array(Buffer.concat([text(PREFIX), header(kind), context]));

/** The key pair of a 64-byte ML-KEM-1024 seed. */
async function keyPair(label, seed) {
  if (seed.length !== 64) fail(`${label}: key seed of ${seed.length} bytes`);
  return suite.kem.deriveKeyPair(seed);
}

async function publicHex(pair) {
  return hex(await suite.kem.serializePublicKey(pair.publicKey));
}

/** The six derived values of `record` from an HPKE context. */
async function derive(record, context) {
  const hash = unhex(`${record.id} transcript_hash`, record.transcript_hash);
  if (hash.length !== 64) fail(`${record.id}: transcript hash of ${hash.length} bytes`);
  const x = async (label, length) =>
    Buffer.from(await context.export(new Uint8Array(Buffer.concat([text(`${PREFIX} ${label}`), hash])), length));
  const tag = (key) => createHmac('sha256', key).update(hash).digest('hex');
  return {
    initiator_key: hex(await x('initiator key', 32)),
    responder_key: hex(await x('responder key', 32)),
    initiator_tag: tag(await x('initiator confirmation', 32)),
    responder_tag: tag(await x('responder confirmation', 32)),
    comparison_secret: hex(await x('comparison secret', 32)),
    saved_key: hex(await x('saved key', 48)),
  };
}

/** The PSK and the parameters both setups take, checked against the format's lengths. */
function parameters(record) {
  if (record.kind !== 1 && record.kind !== 2) fail(`${record.id}: kind ${record.kind}`);
  const psk = unhex(`${record.id} psk`, record.psk);
  const id = unhex(`${record.id} psk_id`, record.psk_id);
  const context = unhex(`${record.id} context`, record.context);
  if (psk.length !== 48 || id.length < 1 || id.length > 255 || context.length > 65000) {
    fail(`${record.id}: an input has a length the format does not allow`);
  }
  return { info: info(record.kind, context), psk: { key: psk, id } };
}

/** Recomputes one golden as the responder and compares every output. */
async function verify(golden) {
  const pair = await keyPair(golden.id, unhex(`${golden.id} seed`, golden.responder_key_seed));
  const message = Buffer.from(unhex(`${golden.id} message`, golden.message));
  if (message.length !== 4 + ENC_LEN || !message.subarray(0, 4).equals(header(golden.kind))) {
    fail(`${golden.id}: the message length or header differs from the format`);
  }
  const context = await suite.createRecipientContext({
    recipientKey: pair.privateKey,
    enc: new Uint8Array(message.subarray(4)),
    ...parameters(golden),
  });
  const got = { public_key: await publicHex(pair), ...(await derive(golden, context)) };
  const record = { ...golden };
  delete record.note;
  for (const name of Object.keys(record).filter((n) => n.endsWith('_note'))) delete record[name];
  for (const [name, value] of Object.entries(got)) {
    if (record[name] !== value) fail(`${golden.id}: ${name} differs from the golden`);
  }
  return { ...record, ...got, note: NOTE };
}

/** An exchange of hpke-js's own: it initiates, with its own randomness. */
async function exchange(id, kind, seed, psk, pskId, context, transcript) {
  const pair = await keyPair(id, seed);
  const inputs = {
    id,
    kind,
    responder_key_seed: hex(seed),
    public_key: await publicHex(pair),
    psk: hex(psk),
    psk_id: hex(pskId),
    context: hex(context),
    message: '',
    transcript_hash: createHash('sha512').update(transcript).digest('hex'),
  };
  const sender = await suite.createSenderContext({
    recipientPublicKey: pair.publicKey,
    ...parameters(inputs),
  });
  inputs.message = hex(Buffer.concat([header(kind), Buffer.from(sender.enc)]));
  const record = { ...inputs, ...(await derive(inputs, sender)), note: NOTE };
  // hpke-js checks its own message as the responder before writing it.
  return verify(record);
}

function list(name, records, last) {
  const lines = records.map((r) => `    ${JSON.stringify(r)}`).join(',\n');
  return `  ${JSON.stringify(name)}: [\n${lines}\n  ]${last ? '' : ','}\n`;
}

const file = JSON.parse(readFileSync(GOLDENS, 'utf8'));
if (file.format !== 'pairing_v1' || !file.cases?.length) fail(`goldens: format ${file.format}`);
const verified = [];
for (const golden of file.cases) verified.push(await verify(golden));

const first = await exchange(
  'hpkejs-first', 1,
  new Uint8Array(64).fill(0x51), new Uint8Array(48).fill(0x61),
  text('hpkejs-device'), text('lunecrypto example v1 | hpke-js'), 'hpke-js first transcript',
);
const reconnect = await exchange(
  'hpkejs-reconnect', 2,
  new Uint8Array(64).fill(0x52), unhex('hpkejs-first saved_key', first.saved_key),
  new Uint8Array(255).fill(0x71), new Uint8Array(0), 'hpke-js reconnect transcript',
);

process.stdout.write(
  '{\n  "format": "pairing_v1",\n  "reference": "pairing_v1_hpkejs/main.mjs (@hpke/core 1.10.1, @hpke/ml-kem 0.3.1)",\n'
    + list('verified', verified, false)
    + list('exchanges', [first, reconnect], true)
    + '}\n',
);
