// Tests of the package itself rather than of the library: the Node and web entry points
// export the same names, errors have one shape, keys are copied in and out, and a freed key
// is refused without crashing the process.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

import init, * as lc from 'lunecrypto';

await init();

const packageDir = fileURLToPath(new URL('..', import.meta.url));
const enc = new TextEncoder();
const empty = new Uint8Array();

function isLunecryptoError(error, code) {
  assert.ok(error instanceof Error);
  assert.equal(error.name, 'LunecryptoError');
  assert.ok(Number.isInteger(error.code));
  assert.ok([1, 2, 3].includes(error.code), `code ${error.code}`);
  if (code !== undefined) assert.equal(error.code, code);
  return true;
}

// ---------------------------------------------------------------------------------------
// The surface
// ---------------------------------------------------------------------------------------

/** The value exports declared in a .d.ts: functions, classes, enums and consts. */
function declaredValues(dts) {
  const names = new Set();
  for (const m of dts.matchAll(/^export (?:declare )?(?:function|class|enum|const) ([A-Za-z0-9_]+)/gm)) names.add(m[1]);
  return names;
}

test('node.mjs exports exactly the names of the committed .d.ts (web build), plus the init shims', () => {
  const dts = readFileSync(join(packageDir, 'types/lunecrypto.d.ts'), 'utf8');
  const declared = declaredValues(dts);
  assert.ok(declared.size > 80, `only ${declared.size} declared exports`);
  const runtime = new Set(Object.keys(lc).filter((name) => name !== 'default' && name !== 'module.exports'));
  // `initSync` is a function in the web build and a no-op shim in the node build; both export it.
  assert.equal(typeof lc.default, 'function');
  assert.deepEqual([...declared].filter((n) => !runtime.has(n)).sort(), []);
  assert.deepEqual([...runtime].filter((n) => !declared.has(n)).sort(), []);
  assert.ok(declared.has('initSync'));
  assert.match(dts, /export default function __wbg_init|export default init/);
});

test('the web build declares the same value exports as the committed .d.ts', () => {
  const web = readFileSync(join(packageDir, 'dist/web/lunecrypto_wasm.d.ts'), 'utf8');
  const committed = readFileSync(join(packageDir, 'types/lunecrypto.d.ts'), 'utf8');
  assert.equal(web, committed);
});

test('no export takes &[u8] and no unsafe is allowed in the wasm crate', () => {
  const crate = fileURLToPath(new URL('../../../crates/lunecrypto-wasm/src', import.meta.url));
  const sources = readdirSync(crate).filter((f) => f.endsWith('.rs'));
  assert.ok(sources.length >= 12);
  for (const file of sources) {
    const source = readFileSync(join(crate, file), 'utf8');
    assert.ok(statSync(join(crate, file)).isFile());
    // An exported function or method with a `&[u8]` (or `Vec<u8>`) parameter would leave an
    // unzeroized copy in wasm memory (D62): every byte input is a `&Uint8Array`.
    for (const m of source.matchAll(/#\[wasm_bindgen[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*pub fn [^{]*\{/g)) {
      assert.ok(!/&\[u8\]|&mut \[u8\]|Vec<u8>\s*[,)]/.test(m[0].replace(/->.*$/s, '')), `${file}: ${m[0].slice(0, 80)}`);
    }
    assert.ok(!/allow\(\s*unsafe_code/.test(source), `${file} allows unsafe_code`);
    assert.ok(!/\bunsafe\b/.test(source.replace(/\/\/.*$/gm, '')) || /unsafe_code = "forbid"/.test(source) === false, file);
  }
});

test('the checker for &[u8] parameters sees a known bad signature', () => {
  const bad = '#[wasm_bindgen]\npub fn f(data: &[u8]) -> Uint8Array {';
  const [m] = bad.matchAll(/#\[wasm_bindgen[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*pub fn [^{]*\{/g);
  assert.ok(/&\[u8\]/.test(m[0]));
});

// ---------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------

test('error parity: errorMessage and ErrorCode over codes 0 to 255', () => {
  assert.equal(lc.ErrorCode.Rejected, 1);
  assert.equal(lc.ErrorCode.Rng, 2);
  assert.equal(lc.ErrorCode.InvalidParameter, 3);
  for (let code = 0; code <= 255; code++) {
    const message = lc.errorMessage(code);
    if (code >= 1 && code <= 3) assert.equal(typeof message, 'string', `code ${code}`);
    else assert.equal(message, undefined, `code ${code}`);
  }
  assert.equal(lc.errorMessage(-1), undefined);
  assert.equal(lc.errorMessage(2 ** 31 - 1), undefined);
});

test('every thrown error is a LunecryptoError with code 1, 2 or 3; peer input gives 1 only', () => {
  const key = lc.aeadGenerateKey();
  const box = lc.aeadSeal(key, enc.encode('hello'), enc.encode('aad'));
  const peerFailures = [
    () => lc.aeadOpen(key, box.slice(0, 10), enc.encode('aad')),
    () => lc.aeadOpen(key, empty, empty),
    () => lc.aeadOpen(key, box, enc.encode('other')),
    () => lc.aeadAes256gcmOpen(lc.Aes256GcmKey.fromBytes(new Uint8Array(32)), enc.encode('short'), empty),
    () => lc.XChaCha20Poly1305Key.fromBytes(new Uint8Array(31)),
    () => lc.XWingEncapsulationKey.fromBytes(new Uint8Array(1215)),
    () => lc.MlKem768DecapsulationKey.fromBytes(new Uint8Array(32)),
    () => lc.HmacSha256Key.fromBytes(empty),
    () => lc.kemDecapsulate(lc.kemGenerateKey(), enc.encode('short')),
    () => lc.kexRespond(lc.kexGenerateKey(), enc.encode('short'), empty),
    () => lc.sealedOpen(lc.sealedGenerateKey(), enc.encode('short'), empty),
    () => lc.signVerify(lc.signVerifyingKey(lc.signGenerateKey()), enc.encode('m'), enc.encode('short')),
    () => lc.signEd25519Verify(lc.signEd25519VerifyingKey(lc.signEd25519GenerateKey()), empty, empty),
    () => lc.passwordVerify(enc.encode('x'), 'not a PHC string'),
    () => lc.passwordVerify(enc.encode('x'), ''),
    () => lc.macVerify(lc.macGenerateKey(), enc.encode('d'), new Uint8Array(3)),
    () => lc.kexX25519DiffieHellman(lc.kexX25519GenerateKey(), lc.X25519PublicKey.fromBytes(new Uint8Array(32))),
  ];
  for (const f of peerFailures) assert.throws(f, (e) => isLunecryptoError(e, 1));
  const parameterFailures = [
    () => lc.kdfDerive(enc.encode('ikm'), empty, empty, 8161),
    () => lc.kdfDerive(enc.encode('ikm'), empty, empty, -1),
    () => lc.kdfDerive(enc.encode('ikm'), empty, empty, 1.5),
    () => lc.kdfDerive(enc.encode('ikm'), empty, empty, NaN),
    () => lc.kdfDerive(enc.encode('ikm'), empty, empty, Infinity),
    () => lc.kdfHkdfSha256Expand(lc.kdfHkdfSha256Extract(enc.encode('ikm'), empty), empty, 2 ** 40),
  ];
  for (const f of parameterFailures) assert.throws(f, (e) => isLunecryptoError(e, 3));
  assert.equal(lc.kdfDerive(enc.encode('ikm'), empty, empty, 8160).length, 8160);
  assert.equal(lc.kdfDerive(enc.encode('ikm'), empty, empty, 0).length, 0);
});

test('a byte argument that is not a Uint8Array is InvalidParameter (code 3); a Buffer is accepted', () => {
  const key = lc.aeadGenerateKey();
  for (const bad of ['text', [1, 2, 3], 5, null, undefined, {}, new ArrayBuffer(4), new Uint16Array(2)]) {
    assert.throws(() => lc.aeadSeal(key, bad, empty), (e) => isLunecryptoError(e, 3), String(bad));
    assert.throws(() => lc.aeadSeal(key, empty, bad), (e) => isLunecryptoError(e, 3), String(bad));
    assert.throws(() => lc.hashDigest(bad), (e) => isLunecryptoError(e, 3), String(bad));
    assert.throws(() => lc.XChaCha20Poly1305Key.fromBytes(bad), (e) => isLunecryptoError(e, 3), String(bad));
  }
  for (const bad of [5, null, undefined, {}, new Uint8Array(3)]) {
    assert.throws(() => lc.passwordVerify(empty, bad), (e) => isLunecryptoError(e, 3), String(bad));
  }
  assert.equal(lc.aeadSeal(key, Buffer.from('hi'), Buffer.alloc(0)).length, 2 + 43);
  key.free();
});

// ---------------------------------------------------------------------------------------
// Keys: copy semantics, wrong lengths, freeing
// ---------------------------------------------------------------------------------------

const keyClasses = [
  ['XChaCha20Poly1305Key', 32, true],
  ['Aes256GcmKey', 32, true],
  ['HkdfSha256Prk', 32, true],
  ['Ed25519SigningKey', 32, true],
  ['Ed25519VerifyingKey', 32, false],
  ['MlDsa65SigningKey', 32, true],
  ['MlDsa65VerifyingKey', 1952, false],
  ['MlDsa87SigningKey', 32, true],
  ['MlDsa87VerifyingKey', 2592, false],
  ['XWingDecapsulationKey', 32, true],
  ['XWingEncapsulationKey', 1216, false],
  ['MlKem768DecapsulationKey', 64, true],
  ['MlKem768EncapsulationKey', 1184, false],
  ['MlKem1024DecapsulationKey', 64, true],
  ['MlKem1024EncapsulationKey', 1568, false],
  ['X25519SecretKey', 32, true],
  ['X25519PublicKey', 32, false],
];

test('fromBytes: any other length throws code 1; the input is copied; the output is a copy', () => {
  for (const [name, length, secret] of keyClasses) {
    const Class = lc[name];
    for (const n of [0, 1, length - 1, length + 1]) {
      assert.throws(() => Class.fromBytes(new Uint8Array(n)), (e) => isLunecryptoError(e, 1), `${name} ${n}`);
    }
    const input = new Uint8Array(length).map((_, i) => (i * 7 + 1) & 0xff);
    const original = Uint8Array.from(input);
    const key = Class.fromBytes(input);
    input.fill(0xee); // the caller mutates its buffer after the call
    const out = secret ? key.exposeSecret() : key.toBytes();
    assert.deepEqual(out, original, `${name} kept a reference to its input`);
    out.fill(0xdd); // and mutates the copy it got back
    assert.deepEqual(secret ? key.exposeSecret() : key.toBytes(), original, `${name} returned its own memory`);
    assert.equal(typeof (secret ? key.toBytes : key.exposeSecret), 'undefined', `${name} has the wrong accessor`);
    key.free();
  }
  const hmac = lc.HmacSha256Key.fromBytes(new Uint8Array(100).fill(7));
  assert.equal(hmac.exposeSecret().length, 100);
  hmac.free();
});

test('inputs of a function are copied: mutating them after the call changes nothing', () => {
  const key = lc.aeadGenerateKey();
  const plaintext = enc.encode('attack at dawn');
  const aad = enc.encode('ctx');
  const box = lc.aeadSeal(key, plaintext, aad);
  plaintext.fill(0);
  aad.fill(0);
  assert.equal(new TextDecoder().decode(lc.aeadOpen(key, box, enc.encode('ctx'))), 'attack at dawn');
  const boxCopy = Uint8Array.from(box);
  lc.aeadOpen(key, box, enc.encode('ctx'));
  assert.deepEqual(box, boxCopy, 'open modified its input');
  key.free();
});

test('a freed key throws on use and does not crash the process', () => {
  const key = lc.aeadGenerateKey();
  key.free();
  assert.throws(() => lc.aeadSeal(key, enc.encode('x'), empty));
  assert.throws(() => key.exposeSecret());
  assert.throws(() => key.free()); // a second free is refused by wasm-bindgen, nothing worse
  const pk = lc.sealedPublicKey(lc.sealedGenerateKey());
  pk.free();
  assert.throws(() => lc.sealedSeal(pk, enc.encode('x'), empty));
  assert.throws(() => pk.toBytes());
  // The package still works afterwards.
  const again = lc.aeadGenerateKey();
  assert.equal(lc.aeadSeal(again, empty, empty).length, 43);
  again.free();
});

test('keys do not print their bytes', () => {
  const key = lc.XChaCha20Poly1305Key.fromBytes(new Uint8Array(32).fill(0x5a));
  // The object holds only a pointer into wasm memory; nothing of the key is visible from JS.
  assert.deepEqual(Object.keys(key), ['__wbg_ptr']);
  for (const text of [String(key), JSON.stringify(key), JSON.stringify({ key }), `${key}`]) {
    assert.ok(!text.includes('90') || !text.includes('5a'), text);
    assert.ok(!/(?:90,){4}|(?:5a){4}/i.test(text), text);
  }
  assert.ok(!Object.getOwnPropertyNames(key).some((n) => n !== '__wbg_ptr'));
  key.free();
});

test('the default and explicit AEAD functions agree', () => {
  const key = lc.aeadGenerateKey();
  const box = lc.aeadSeal(key, enc.encode('hi'), empty);
  assert.deepEqual(lc.aeadXchacha20poly1305Open(key, box, empty), enc.encode('hi'));
  assert.throws(() => lc.aeadAes256gcmOpen(lc.Aes256GcmKey.fromBytes(key.exposeSecret()), box, empty), (e) => isLunecryptoError(e, 1));
  key.free();
  const dk = lc.kemGenerateKey();
  const { ciphertext, sharedSecret } = lc.kemEncapsulate(lc.kemEncapsulationKey(dk));
  assert.equal(ciphertext.length, 1120);
  assert.deepEqual(lc.kemXwingDecapsulate(dk, ciphertext), sharedSecret);
  dk.free();
});

test('many calls in a row do not leak or fail (a thousand seals and opens)', () => {
  const key = lc.aeadGenerateKey();
  const message = new Uint8Array(1024).fill(1);
  for (let i = 0; i < 1000; i++) {
    assert.equal(lc.aeadOpen(key, lc.aeadSeal(key, message, empty), empty).length, 1024);
  }
  key.free();
});

// ---------------------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------------------

/** Alice's session after initiating with `hello`, Bob's after accepting it, and the pieces. */
function sessionPair() {
  const alice = lc.SessionAccount.generate();
  const bob = lc.SessionAccount.generate();
  const [raw] = bob.bundles(1);
  const bundle = lc.SessionBundle.parse(raw);
  const trusted = bundle.identityKey();
  const started = lc.Session.initiate(alice, bundle, trusted, enc.encode('hello'));
  const accepted = bob.accept(started.message);
  assert.deepEqual(accepted.plaintext, enc.encode('hello'));
  return { alice, bob, bundle, trusted, as: started.session, bs: accepted.session, first: started.message, peer: accepted.peer };
}

function freeAll(...objects) {
  for (const o of objects) o.free();
}

test('sessions: a conversation with out-of-order delivery, a reply and export/import', () => {
  const { alice, bob, bundle, trusted, as, bs, first, peer } = sessionPair();
  assert.deepEqual(peer.toBytes(), alice.identityKey().toBytes());
  assert.deepEqual(bundle.identityKey().toBytes(), bob.identityKey().toBytes());
  assert.equal(lc.sessionIdentityFingerprint(trusted).length, 32);
  assert.deepEqual(as.id(), bs.id());
  assert.deepEqual(lc.sessionMessageSessionId(first), as.id());
  assert.deepEqual(bs.peerIdentity().toBytes(), alice.identityKey().toBytes());
  assert.deepEqual(as.peerIdentity().toBytes(), bob.identityKey().toBytes());
  // Alice sends two more; they arrive in reverse order; a repeat is refused.
  const m2 = as.encrypt(enc.encode('two'));
  const m3 = as.encrypt(enc.encode('three'));
  assert.deepEqual(bs.decrypt(m3), enc.encode('three'));
  assert.deepEqual(bs.decrypt(m2), enc.encode('two'));
  assert.throws(() => bs.decrypt(m3), (e) => isLunecryptoError(e, 1));
  // The first message was already accepted: the account refuses it a second time.
  assert.throws(() => bob.accept(first), (e) => isLunecryptoError(e, 1));
  // A reply is a normal message and has no session id.
  const reply = bs.encrypt(enc.encode('hi alice'));
  assert.throws(() => lc.sessionMessageSessionId(reply), (e) => isLunecryptoError(e, 1));
  assert.deepEqual(as.decrypt(reply), enc.encode('hi alice'));
  // Export and import everything under a store key; the restored copies continue.
  const key = lc.aeadGenerateKey();
  const as2 = lc.Session.import(key, as.export(key));
  const bs2 = lc.Session.import(key, bs.export(key));
  const bob2 = lc.SessionAccount.import(key, bob.export(key));
  assert.deepEqual(bs2.decrypt(as2.encrypt(enc.encode('again'))), enc.encode('again'));
  assert.deepEqual(as2.decrypt(bs2.encrypt(enc.encode('and back'))), enc.encode('and back'));
  assert.throws(() => bob2.accept(first), (e) => isLunecryptoError(e, 1));
  // A wrong key, a modified envelope and an envelope of the other kind are refused.
  const envelope = as.export(key);
  assert.throws(() => lc.Session.import(lc.aeadGenerateKey(), envelope), (e) => isLunecryptoError(e, 1));
  const flipped = Uint8Array.from(envelope);
  flipped[flipped.length >> 1] ^= 1;
  assert.throws(() => lc.Session.import(key, flipped), (e) => isLunecryptoError(e, 1));
  assert.throws(() => lc.SessionAccount.import(key, envelope), (e) => isLunecryptoError(e, 1));
  freeAll(alice, bob, bundle, trusted, as, bs, peer, key, as2, bs2, bob2);
});

test('sessions: empty and large plaintexts; bundles, the last-resort bundle and rotation', () => {
  const { alice, bob, bundle, trusted, as, bs, peer } = sessionPair();
  for (const n of [0, 1, 1000, 1 << 20]) {
    const pt = new Uint8Array(n).fill(0x5a);
    const m = as.encrypt(pt);
    assert.ok(m.length <= n + 1871, `${n}: ${m.length}`);
    assert.deepEqual(bs.decrypt(m), pt);
  }
  assert.equal(bob.bundles(3).length, 3);
  for (const b of bob.bundles(2)) assert.equal(b.length, 1909);
  const last = bob.lastResortBundle();
  assert.equal(last.length, 1872);
  lc.SessionBundle.parse(last).free();
  bob.rotateSignedPrekeys();
  bob.forgetPreviousSignedPrekeys();
  assert.equal(bob.needsRotation(), false);
  for (const bad of [0, -1, 101, 1.5, NaN, Infinity]) {
    assert.throws(() => bob.bundles(bad), (e) => isLunecryptoError(e, 3), String(bad));
  }
  assert.equal(bob.bundles(100).length, 100);
  freeAll(alice, bob, bundle, trusted, as, bs, peer);
});

test('sessions: bytes from a peer give code 1, a wrong argument type gives code 3', () => {
  const { alice, bob, bundle, trusted, as, bs, peer } = sessionPair();
  const garbage = [empty, new Uint8Array(1), new Uint8Array(100), new Uint8Array(3000).fill(0xff)];
  const key = lc.aeadGenerateKey();
  for (const g of garbage) {
    assert.throws(() => as.decrypt(g), (e) => isLunecryptoError(e, 1));
    assert.throws(() => bs.decrypt(g), (e) => isLunecryptoError(e, 1));
    assert.throws(() => bob.accept(g), (e) => isLunecryptoError(e, 1));
    assert.throws(() => lc.sessionMessageSessionId(g), (e) => isLunecryptoError(e, 1));
    assert.throws(() => lc.SessionBundle.parse(g), (e) => isLunecryptoError(e, 1));
    assert.throws(() => lc.SessionIdentityKey.fromBytes(g), (e) => isLunecryptoError(e, 1));
    assert.throws(() => lc.Session.import(key, g), (e) => isLunecryptoError(e, 1));
    assert.throws(() => lc.SessionAccount.import(key, g), (e) => isLunecryptoError(e, 1));
  }
  // A bundle of an identity that is not the trusted one is refused.
  const other = lc.SessionAccount.generate().identityKey();
  assert.throws(() => lc.Session.initiate(alice, bundle, other, enc.encode('x')), (e) => isLunecryptoError(e, 1));
  // A failed accept leaves the account usable: a one-byte change anywhere is refused, then the
  // real message is accepted.
  const [raw] = bob.bundles(1);
  const parsed = lc.SessionBundle.parse(raw);
  const started = lc.Session.initiate(alice, parsed, parsed.identityKey(), enc.encode('x'));
  for (let i = 0; i < started.message.length; i += (started.message.length / 7) | 0 || 1) {
    const bad = Uint8Array.from(started.message);
    bad[i] ^= 1;
    assert.throws(() => bob.accept(bad), (e) => isLunecryptoError(e, 1), `byte ${i}`);
  }
  const ok = bob.accept(started.message);
  assert.deepEqual(ok.plaintext, enc.encode('x'));
  // Arguments that are not Uint8Arrays.
  for (const bad of ['text', [1, 2, 3], 5, null, undefined, {}, new ArrayBuffer(4)]) {
    assert.throws(() => as.encrypt(bad), (e) => isLunecryptoError(e, 3), String(bad));
    assert.throws(() => bs.decrypt(bad), (e) => isLunecryptoError(e, 3), String(bad));
    assert.throws(() => bob.accept(bad), (e) => isLunecryptoError(e, 3), String(bad));
    assert.throws(() => lc.SessionBundle.parse(bad), (e) => isLunecryptoError(e, 3), String(bad));
    assert.throws(() => lc.sessionMessageSessionId(bad), (e) => isLunecryptoError(e, 3), String(bad));
  }
  // A Buffer is a Uint8Array and is accepted.
  assert.equal(as.encrypt(Buffer.from('hi')).length > 2, true);
  freeAll(alice, bob, bundle, trusted, as, bs, peer, key, other, parsed, started.session, ok.session, ok.peer);
});

test('sessions: inputs are copied and outputs are copies', () => {
  const { alice, bob, bundle, trusted, as, bs, peer } = sessionPair();
  const plaintext = enc.encode('attack at dawn');
  const message = as.encrypt(plaintext);
  plaintext.fill(0); // the caller mutates its buffer after the call
  const copy = Uint8Array.from(message);
  assert.deepEqual(bs.decrypt(message), enc.encode('attack at dawn'));
  assert.deepEqual(message, copy, 'decrypt modified its input');
  const bytes = trusted.toBytes();
  bytes.fill(0xdd); // and mutates the copy it got back
  assert.notDeepEqual(trusted.toBytes(), bytes);
  const input = trusted.toBytes();
  const again = lc.SessionIdentityKey.fromBytes(input);
  input.fill(0xee);
  assert.deepEqual(again.toBytes(), trusted.toBytes(), 'fromBytes kept a reference to its input');
  freeAll(alice, bob, bundle, trusted, as, bs, peer, again);
});

test('sessions: a freed object throws on use and does not crash the process', () => {
  const { alice, bob, bundle, trusted, as, bs, peer } = sessionPair();
  const key = lc.aeadGenerateKey();
  const objects = [as, bob, bundle, trusted];
  for (const o of objects) o.free();
  // wasm-bindgen refuses a freed object with its own error (a null pointer), not a
  // LunecryptoError; what matters is that every use throws and the process goes on.
  assert.throws(() => as.encrypt(enc.encode('x')), (e) => e instanceof Error && e.name === 'Error' && /null pointer/.test(e.message));
  assert.throws(() => as.decrypt(enc.encode('x')));
  assert.throws(() => as.id());
  assert.throws(() => as.export(key));
  assert.throws(() => bob.bundles(1));
  assert.throws(() => bob.accept(enc.encode('x')));
  assert.throws(() => bob.identityKey());
  assert.throws(() => bundle.identityKey());
  assert.throws(() => lc.sessionIdentityFingerprint(trusted));
  assert.throws(() => lc.Session.initiate(alice, bundle, peer, enc.encode('x')));
  for (const o of objects) assert.throws(() => o.free()); // a second free is refused, nothing worse
  // The package still works afterwards.
  const fresh = sessionPair();
  assert.deepEqual(fresh.as.decrypt(fresh.bs.encrypt(enc.encode('still works'))), enc.encode('still works'));
  assert.equal(bs.encrypt(empty).length > 0, true);
  freeAll(alice, bs, peer, key, fresh.alice, fresh.bob, fresh.bundle, fresh.trusted, fresh.as, fresh.bs, fresh.peer);
});

test('sessions: objects do not print their contents', () => {
  const { alice, bob, bundle, trusted, as, bs, peer } = sessionPair();
  for (const o of [alice, bob, as, bs]) {
    assert.deepEqual(Object.keys(o), ['__wbg_ptr']);
    for (const text of [String(o), JSON.stringify(o), `${o}`]) assert.ok(!text.includes('hello'), text);
  }
  freeAll(alice, bob, bundle, trusted, as, bs, peer);
});
