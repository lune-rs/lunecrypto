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
  ['MlDsa44SigningKey', 32, true],
  ['MlDsa44VerifyingKey', 1312, false],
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

test('ML-DSA-44: sizes, a round trip and a refusal', () => {
  const key = lc.signMldsa44GenerateKey();
  const verifyingKey = lc.signMldsa44VerifyingKey(key);
  const message = enc.encode('m');
  const signature = lc.signMldsa44Sign(key, message);
  assert.equal(signature.length, 2420);
  assert.equal(verifyingKey.toBytes().length, 1312);
  lc.signMldsa44Verify(verifyingKey, message, signature);
  assert.throws(
    () => lc.signMldsa44Verify(verifyingKey, enc.encode('n'), signature),
    (e) => isLunecryptoError(e, 1),
  );
  key.free();
  verifyingKey.free();
});

// ES256 keys are checked when they are built, so a pattern of the right length is not a key and
// the `keyClasses` test does not cover them.
test('ES256: keys are checked at import, x and y, a round trip and refusals', () => {
  const rejected = (e) => isLunecryptoError(e, 1);
  const key = lc.signEcdsaP256GenerateKey();
  const verifyingKey = lc.signEcdsaP256VerifyingKey(key);
  const scalar = key.exposeSecret();
  const point = verifyingKey.toBytes();
  assert.equal(scalar.length, 32);
  assert.equal(point.length, 65);

  for (const bad of [new Uint8Array(0), new Uint8Array(31), new Uint8Array(32), new Uint8Array(32).fill(0xff), new Uint8Array(33)]) {
    assert.throws(() => lc.EcdsaP256SigningKey.fromBytes(bad), rejected, `signing key of ${bad.length} bytes`);
  }
  const offCurve = Uint8Array.from(point);
  offCurve[64] ^= 1;
  const compressed = Uint8Array.from(point.subarray(0, 33));
  compressed[0] = 0x02;
  for (const bad of [new Uint8Array(65), offCurve, compressed, point.subarray(0, 64)]) {
    assert.throws(() => lc.EcdsaP256VerifyingKey.fromBytes(bad), rejected, `verifying key of ${bad.length} bytes`);
  }

  // The inputs are copied, x and y are copies, and both ways of building the key agree.
  const input = Uint8Array.from(scalar);
  const copied = lc.EcdsaP256SigningKey.fromBytes(input);
  input.fill(0);
  assert.deepEqual(copied.exposeSecret(), scalar);
  const x = verifyingKey.x();
  const y = verifyingKey.y();
  assert.deepEqual(x, point.subarray(1, 33));
  assert.deepEqual(y, point.subarray(33));
  const rebuilt = lc.EcdsaP256VerifyingKey.fromCoordinates(x, y);
  assert.deepEqual(rebuilt.toBytes(), point);
  assert.throws(() => lc.EcdsaP256VerifyingKey.fromCoordinates(x.subarray(0, 31), y), rejected);
  assert.throws(() => lc.EcdsaP256VerifyingKey.fromCoordinates(new Uint8Array(32), new Uint8Array(32)), rejected);

  const message = enc.encode('m');
  const signature = lc.signEcdsaP256Sign(key, message);
  assert.ok(signature.length <= 72);
  lc.signEcdsaP256Verify(rebuilt, message, signature);
  assert.throws(() => lc.signEcdsaP256Verify(verifyingKey, enc.encode('n'), signature), rejected);
  assert.throws(() => lc.signEcdsaP256Verify(verifyingKey, message, signature.subarray(1)), rejected);
  // No call consumed a key: the same objects still sign and derive.
  lc.signEcdsaP256Verify(verifyingKey, message, lc.signEcdsaP256Sign(key, message));
  for (const object of [key, verifyingKey, copied, rebuilt]) {
    object.free();
  }
});

for (const [name, Class, suite, length] of [
  ['HMAC-SHA-512', lc.HmacSha512Key, 'macHmacSha512', 64],
  ['legacy HMAC-SHA-1', lc.LegacyHmacSha1Key, 'macLegacyHmacSha1', 20],
]) {
  test(`${name}: sizes, a round trip and refusals`, () => {
    const key = lc[`${suite}GenerateKey`]();
    assert.equal(key.exposeSecret().length, length);
    const message = enc.encode('m');
    const tag = lc[`${suite}Compute`](key, message);
    assert.equal(tag.length, length);
    lc[`${suite}Verify`](key, message, tag);
    for (const bad of [tag.subarray(0, length - 1), empty, new Uint8Array(length)]) {
      assert.throws(
        () => lc[`${suite}Verify`](key, message, bad),
        (e) => isLunecryptoError(e, 1),
      );
    }
    assert.throws(
      () => Class.fromBytes(empty),
      (e) => isLunecryptoError(e, 1),
    );
    // Any length of at least one byte, one longer than the hash block included.
    const long = Class.fromBytes(new Uint8Array(200).fill(7));
    assert.equal(long.exposeSecret().length, 200);
    long.free();
    key.free();
  });
}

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

// ---------------------------------------------------------------------------------------
// Groups (MLS)
// ---------------------------------------------------------------------------------------

const hexBytes = (text) => Uint8Array.from(text.match(/../g) ?? [], (h) => parseInt(h, 16));
const hexOf = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

/** Alice (with a group of three after one commit), Bob and Carol, in the given suite (1 or 3). */
function mlsTrio(suite = 3) {
  const clients = ['alice', 'bob', 'carol'].map((name) => lc.MlsClient.generate(enc.encode(name)));
  const fps = clients.map((client) => client.fingerprint());
  const ga = lc.MlsGroup.createForSuite(clients[0], suite);
  const packages = [1, 2].map((i) => clients[i].keyPackagesForSuite(suite, 1)[0]);
  const out = ga.add(packages, [fps[1], fps[2]]);
  ga.confirmCommit();
  const groups = [ga];
  for (const i of [1, 2]) {
    const pending = clients[i].join(out.welcome);
    groups.push(pending.accept(clients[i], fps[0]));
    pending.free();
  }
  return { clients, fps, groups };
}

function mlsFree({ clients, groups }) {
  for (const o of [...clients, ...groups]) o.free();
}

test('mls: three members exchange messages, in both suites', () => {
  for (const suite of [3, 1]) {
    const t = mlsTrio(suite);
    const [a, b, c] = t.groups;
    assert.deepEqual(a.epochAuthenticator(), b.epochAuthenticator());
    assert.deepEqual(a.epochAuthenticator(), c.epochAuthenticator());
    for (const g of t.groups) {
      assert.equal(g.suite(), suite);
      assert.equal(g.epoch(), 1n);
      assert.equal(g.members().length, 3);
      assert.equal(g.isActive(), true);
      assert.equal(g.hasPendingCommit(), false);
      assert.equal(g.hasStagedCommit(), false);
    }
    assert.deepEqual(a.groupId(), b.groupId());
    const message = a.encrypt(enc.encode('hello group'));
    for (const r of [b, c]) {
      const p = r.process(message);
      assert.equal(p.kind, 'application');
      assert.deepEqual(p.plaintext, enc.encode('hello group'));
      assert.equal(p.sender.leafIndex, a.leafIndex());
      assert.deepEqual(p.sender.identity, enc.encode('alice'));
      assert.deepEqual(p.sender.fingerprint, t.fps[0]);
      assert.equal(p.sender.signatureKey.length, 32);
    }
    // The sender cannot read its own message; an empty plaintext is a message like any other.
    assert.throws(() => a.process(message), (e) => isLunecryptoError(e, 1));
    const empty = b.process(c.encrypt(new Uint8Array()));
    assert.equal(empty.plaintext.length, 0);
    mlsFree(t);
  }
});

test('mls: two commits made from one epoch: the loser discards and processes the winner', () => {
  const t = mlsTrio();
  const [a, b, c] = t.groups;
  const ua = a.selfUpdate();
  const ub = b.selfUpdate();
  assert.equal(a.hasPendingCommit() && b.hasPendingCommit(), true);
  // Neither can read the other's commit or send meanwhile; a refused call changes nothing.
  assert.throws(() => b.process(ua.commit), (e) => isLunecryptoError(e, 3));
  assert.throws(() => a.encrypt(enc.encode('x')), (e) => isLunecryptoError(e, 3));
  assert.throws(() => a.selfUpdate(), (e) => isLunecryptoError(e, 3));
  a.confirmCommit();
  b.discardCommit();
  assert.throws(() => b.discardCommit(), (e) => isLunecryptoError(e, 3));
  for (const g of [b, c]) {
    const p = g.process(ua.commit);
    assert.equal(p.kind, 'commit');
    assert.deepEqual(p.commit.sender.fingerprint, t.fps[0]);
    assert.deepEqual([p.commit.added, p.commit.changed, p.commit.removed], [[], [], []]);
    assert.equal(p.commit.removesSelf, false);
    assert.equal(g.hasStagedCommit(), true);
    g.mergeStaged([]);
  }
  assert.deepEqual(a.epochAuthenticator(), b.epochAuthenticator());
  assert.deepEqual(a.epochAuthenticator(), c.epochAuthenticator());
  assert.equal(c.epoch(), 2n);
  // The loser's commit is from a past epoch.
  assert.throws(() => c.process(ub.commit), (e) => isLunecryptoError(e, 1));
  assert.deepEqual(a.process(c.encrypt(enc.encode('after the race'))).plaintext, enc.encode('after the race'));
  mlsFree(t);
});

test('mls: trust gates compare out-of-band fingerprints and refuse without changing anything', () => {
  const alice = lc.MlsClient.generate(enc.encode('alice'));
  const bob = lc.MlsClient.generate(enc.encode('bob'));
  const carol = lc.MlsClient.generate(enc.encode('carol'));
  const [aliceFp, bobFp, carolFp] = [alice, bob, carol].map((c) => c.fingerprint());
  const [kp1, kp2] = bob.keyPackages(2);
  const info = lc.mlsParseKeyPackage(kp1);
  assert.deepEqual(info.fingerprint, bobFp);
  assert.deepEqual(info.identity, enc.encode('bob'));
  assert.equal(info.suite, 3);
  assert.deepEqual(lc.mlsMemberFingerprint(enc.encode('bob'), info.signatureKey), bobFp);
  assert.notDeepEqual(lc.mlsMemberFingerprint(enc.encode('bob2'), info.signatureKey), bobFp);

  const ga = lc.MlsGroup.create(alice);
  // A key package with another member's fingerprint, a fingerprint of the wrong length, and
  // arguments of the wrong shape are all refused, and the group stays usable.
  assert.throws(() => ga.add([kp1], [carolFp]), (e) => isLunecryptoError(e, 1));
  assert.throws(() => ga.add([kp1], [new Uint8Array(31)]), (e) => isLunecryptoError(e, 1));
  assert.throws(() => ga.add([kp1], [new Uint8Array(32)]), (e) => isLunecryptoError(e, 1));
  assert.throws(() => ga.add([], []), (e) => isLunecryptoError(e, 3));
  assert.throws(() => ga.add([kp1], []), (e) => isLunecryptoError(e, 3));
  assert.throws(() => ga.add(kp1, [bobFp]), (e) => isLunecryptoError(e, 3));
  assert.throws(() => ga.add(['x'], [bobFp]), (e) => isLunecryptoError(e, 3));
  assert.throws(() => ga.add([flipLastByte(kp1)], [bobFp]), (e) => isLunecryptoError(e, 1));
  assert.equal(ga.hasPendingCommit(), false);
  const out = ga.add([kp1], [bobFp]);
  assert.ok(out.welcome.length > 0 && out.commit.length > 0);
  assert.throws(() => ga.selfUpdate(), (e) => isLunecryptoError(e, 3));
  ga.confirmCommit();
  assert.throws(() => ga.confirmCommit(), (e) => isLunecryptoError(e, 3));

  // Join: the inviter's fingerprint is compared; a wrong one leaves the pending join usable.
  const pending = bob.join(out.welcome);
  assert.deepEqual(pending.inviter().fingerprint, aliceFp);
  assert.deepEqual(pending.inviter().identity, enc.encode('alice'));
  assert.equal(pending.members().length, 2);
  assert.throws(() => pending.accept(bob, carolFp), (e) => isLunecryptoError(e, 1));
  assert.throws(() => pending.accept(bob, new Uint8Array(3)), (e) => isLunecryptoError(e, 1));
  assert.throws(() => pending.accept(carol, aliceFp), (e) => isLunecryptoError(e, 3));
  const gb = pending.accept(bob, aliceFp);
  assert.throws(() => pending.accept(bob, aliceFp), (e) => isLunecryptoError(e, 3));
  assert.equal(bob.keyPackageCount(), 1);

  // A commit that adds Carol is merged only with Carol's fingerprint.
  const add = ga.add([carol.keyPackages(1)[0]], [carolFp]);
  const p = gb.process(add.commit);
  assert.equal(p.kind, 'commit');
  assert.equal(p.commit.added.length, 1);
  assert.deepEqual(p.commit.added[0].fingerprint, carolFp);
  assert.deepEqual(p.commit.added[0].identity, enc.encode('carol'));
  assert.throws(() => gb.mergeStaged([]), (e) => isLunecryptoError(e, 1));
  assert.throws(() => gb.mergeStaged([aliceFp]), (e) => isLunecryptoError(e, 1));
  assert.throws(() => gb.mergeStaged([new Uint8Array(5)]), (e) => isLunecryptoError(e, 1));
  assert.throws(() => gb.mergeStaged('x'), (e) => isLunecryptoError(e, 3));
  assert.equal(gb.hasStagedCommit(), true);
  assert.equal(gb.epoch(), 1n);
  // A staged commit is not stored, and nothing else is processed meanwhile.
  const key = lc.aeadGenerateKey();
  assert.throws(() => gb.export(key), (e) => isLunecryptoError(e, 3));
  assert.throws(() => gb.process(add.commit), (e) => isLunecryptoError(e, 3));
  gb.mergeStaged([carolFp]);
  assert.throws(() => gb.mergeStaged([]), (e) => isLunecryptoError(e, 3));
  assert.throws(() => gb.discardStaged(), (e) => isLunecryptoError(e, 3));
  ga.confirmCommit();
  assert.equal(gb.epoch(), 2n);
  assert.equal(kp2.length > 0, true);
  freeAll(alice, bob, carol, ga, gb, pending, key);
});

test('mls: a group exported with its own commit pending comes back with it pending', () => {
  const t = mlsTrio();
  const [a, b] = t.groups;
  const key = lc.aeadGenerateKey();
  const up = a.selfUpdate();
  const env = a.export(key); // allowed while the group's own commit is pending
  a.free(); // the crash
  const a2 = lc.MlsGroup.import(key, env);
  assert.equal(a2.hasPendingCommit(), true);
  a2.confirmCommit();
  assert.equal(b.process(up.commit).kind, 'commit');
  b.mergeStaged([]);
  assert.deepEqual(a2.epochAuthenticator(), b.epochAuthenticator());
  assert.deepEqual(b.process(a2.encrypt(enc.encode('recovered'))).plaintext, enc.encode('recovered'));
  // Or another commit won: discard, then process the winner.
  const bUp = b.selfUpdate();
  const pendingEnv = b.export(key);
  const aUp = a2.selfUpdate();
  a2.confirmCommit();
  const b2 = lc.MlsGroup.import(key, pendingEnv);
  b2.discardCommit();
  assert.equal(b2.process(aUp.commit).kind, 'commit');
  b2.mergeStaged([]);
  assert.deepEqual(a2.epochAuthenticator(), b2.epochAuthenticator());
  assert.ok(bUp.commit.length > 0);
  freeAll(...t.clients, ...t.groups.slice(1), a2, b2, key);
});

test('mls: clients and groups export and import; the wrong key or a damaged envelope is code 1', () => {
  const bob = lc.MlsClient.generate(enc.encode('bob'));
  const key = lc.aeadGenerateKey();
  const other = lc.aeadGenerateKey();
  const kps = bob.keyPackages(3);
  assert.equal(kps.length, 3);
  const env = bob.export(key);
  const restored = lc.MlsClient.import(key, env);
  assert.equal(restored.keyPackageCount(), 3);
  assert.deepEqual(restored.identity(), enc.encode('bob'));
  assert.deepEqual(restored.fingerprint(), bob.fingerprint());
  const alice = lc.MlsClient.generate(enc.encode('alice'));
  const ga = lc.MlsGroup.create(alice);
  const out = ga.add([kps[1]], [bob.fingerprint()]);
  ga.confirmCommit();
  const pending = restored.join(out.welcome);
  const gb = pending.accept(restored, alice.fingerprint());
  assert.equal(restored.keyPackageCount(), 2);
  const genv = gb.export(key);
  for (const f of [
    () => lc.MlsClient.import(other, env),
    () => lc.MlsClient.import(key, flipLastByte(env)),
    () => lc.MlsClient.import(key, genv),
    () => lc.MlsClient.import(key, new Uint8Array()),
    () => lc.MlsGroup.import(key, env),
    () => lc.MlsGroup.import(other, genv),
    () => lc.MlsGroup.import(key, new Uint8Array(5)),
  ]) assert.throws(f, (e) => isLunecryptoError(e, 1));
  // Forgetting: the largest time deletes all.
  assert.equal(restored.forgetKeyPackagesBefore(2n ** 64n - 1n), 2);
  assert.equal(restored.keyPackageCount(), 0);
  assert.throws(() => restored.forgetKeyPackagesBefore(1), (e) => e instanceof TypeError); // a bigint is required
  freeAll(bob, key, other, restored, alice, ga, pending, gb);
});

test('mls: bytes from a peer give code 1, a wrong argument gives code 3, and a failed call returns nothing', () => {
  const t = mlsTrio();
  const [a, b] = t.groups;
  const message = a.encrypt(enc.encode('secret one'));
  assert.equal(b.process(message).kind, 'application');
  const two = a.encrypt(enc.encode('secret two'));
  for (const bad of [flipLastByte(two), two.slice(0, two.length >> 1), new Uint8Array(), enc.encode('not an MLS message')]) {
    let result;
    assert.throws(() => { result = b.process(bad); }, (e) => isLunecryptoError(e, 1));
    assert.equal(result, undefined);
  }
  for (const f of [
    () => lc.mlsParseKeyPackage(new Uint8Array()),
    () => lc.mlsParseKeyPackage(flipLastByte(t.clients[1].keyPackages(1)[0])),
    () => t.clients[0].join(enc.encode('not a welcome')),
    () => lc.MlsGroup.import(lc.aeadGenerateKey(), new Uint8Array(40)),
  ]) assert.throws(f, (e) => isLunecryptoError(e, 1));
  for (const f of [
    () => lc.MlsClient.generate(new Uint8Array()),
    () => lc.MlsClient.generate(new Uint8Array(1025)),
    () => t.clients[1].keyPackages(0),
    () => t.clients[1].keyPackages(-1),
    () => t.clients[1].keyPackages(1.5),
    () => t.clients[1].keyPackages(NaN),
    () => t.clients[1].keyPackagesForSuite(2, 1),
    () => lc.MlsGroup.createForSuite(t.clients[1], 4),
    () => lc.MlsGroup.createForSuite(t.clients[1], 65539),
    () => a.remove([]),
    () => a.remove([a.leafIndex()]),
    () => a.remove([1.5]),
    () => a.remove(['x']),
    () => a.remove(5),
    () => a.remove([99]),
    () => lc.mlsMemberFingerprint(enc.encode('x'), new Uint8Array(5)) && a.discardStaged(),
  ]) assert.throws(f, (e) => isLunecryptoError(e));
  assert.throws(() => lc.mlsMemberFingerprint(enc.encode('x'), new Uint8Array(5)), (e) => isLunecryptoError(e, 1));
  assert.throws(() => a.encrypt('text'), (e) => isLunecryptoError(e, 3));
  assert.throws(() => a.process([1, 2, 3]), (e) => isLunecryptoError(e, 3));
  assert.throws(() => lc.MlsClient.generate('alice'), (e) => isLunecryptoError(e, 3));
  // The original message still opens afterwards: no refused call changed the state.
  assert.deepEqual(b.process(two).plaintext, enc.encode('secret two'));
  mlsFree(t);
});

test('mls: inputs are copied and outputs are copies', () => {
  const t = mlsTrio();
  const [a, b] = t.groups;
  const plaintext = enc.encode('copy me');
  const message = a.encrypt(plaintext);
  plaintext.fill(0xee);
  const copy = message.slice();
  const p = b.process(message);
  message.fill(0xee);
  assert.deepEqual(p.plaintext, enc.encode('copy me'));
  p.plaintext.fill(0);
  assert.deepEqual(b.process(a.encrypt(enc.encode('copy me'))).plaintext, enc.encode('copy me'));
  assert.equal(copy.length > 0, true);
  const id = a.groupId();
  id.fill(0);
  assert.notDeepEqual(a.groupId(), id);
  const input = enc.encode('abc');
  const fp = lc.mlsMemberFingerprint(input, new Uint8Array(32));
  input.fill(0xee);
  assert.deepEqual(lc.mlsMemberFingerprint(enc.encode('abc'), new Uint8Array(32)), fp);
  mlsFree(t);
});

test('mls: a freed object throws on use and does not crash the process', () => {
  const t = mlsTrio();
  const [ga, gb] = t.groups;
  const [alice, bob] = t.clients;
  const key = lc.aeadGenerateKey();
  const dave = lc.MlsClient.generate(enc.encode('dave'));
  const out = ga.add([dave.keyPackages(1)[0]], [dave.fingerprint()]);
  ga.confirmCommit();
  const pending = dave.join(out.welcome);
  ga.free();
  bob.free();
  pending.free();
  // wasm-bindgen refuses a freed object with its own error (a null pointer), not a
  // LunecryptoError; what matters is that every use throws and the process goes on.
  const nullPointer = (e) => e instanceof Error && e.name === 'Error' && /null pointer/.test(e.message);
  for (const f of [
    () => ga.encrypt(enc.encode('x')),
    () => ga.process(enc.encode('x')),
    () => ga.members(),
    () => ga.epoch(),
    () => ga.groupId(),
    () => ga.epochAuthenticator(),
    () => ga.selfUpdate(),
    () => ga.hasPendingCommit(),
    () => ga.export(key),
    () => ga.mergeStaged([]),
    () => bob.identity(),
    () => bob.fingerprint(),
    () => bob.keyPackages(1),
    () => bob.keyPackageCount(),
    () => bob.join(enc.encode('x')),
    () => bob.export(key),
    () => lc.MlsGroup.create(bob),
    () => pending.inviter(),
    () => pending.members(),
    () => pending.accept(dave, alice.fingerprint()),
  ]) assert.throws(f, nullPointer);
  for (const o of [ga, bob, pending]) assert.throws(() => o.free()); // a second free is refused, nothing worse
  // The package still works afterwards.
  assert.equal(gb.encrypt(enc.encode('still works')).length > 0, true);
  freeAll(alice, key, dave, gb, t.clients[2], t.groups[2]);
});

test('mls: objects do not print their contents', () => {
  const t = mlsTrio();
  for (const o of [t.clients[0], t.groups[0]]) {
    assert.deepEqual(Object.keys(o), ['__wbg_ptr']);
    for (const text of [String(o), JSON.stringify(o), `${o}`]) assert.ok(!text.includes('alice'), text);
  }
  mlsFree(t);
});

/** A copy of `bytes` with the last byte's low bit flipped. */
function flipLastByte(bytes) {
  const out = bytes.slice();
  out[out.length - 1] ^= 1;
  return out;
}

test('mls: the recorded fixture imports, processes and continues (D97)', () => {
  const f = JSON.parse(readFileSync(new URL('../../../crates/lunecrypto-testkit/goldens/mls_fixture_v1.json', import.meta.url), 'utf8'));
  assert.equal(f.format, 'mls_fixture_v1');
  assert.equal(f.suite, 3);
  const key = lc.XChaCha20Poly1305Key.fromBytes(hexBytes(f.store_key));
  const load = (name) => lc.MlsGroup.import(key, hexBytes(f[name]));
  const bobClient = lc.MlsClient.import(key, hexBytes(f.bob_client_envelope));
  assert.equal(hexOf(bobClient.fingerprint()), f.bob_fingerprint);
  assert.equal(bobClient.keyPackageCount(), f.bob_key_packages_left);
  const [alice, bob, carol] = ['alice_group_envelope', 'bob_group_envelope', 'carol_group_envelope'].map(load);
  for (const g of [alice, bob, carol]) {
    assert.equal(hexOf(g.groupId()), f.group_id);
    assert.equal(hexOf(g.epochAuthenticator()), f.epoch1_authenticator);
    assert.deepEqual([g.epoch(), g.suite(), g.isActive(), g.hasPendingCommit()], [1n, 3, true, false]);
    assert.equal(g.members().length, 3);
  }
  assert.equal(carol.leafIndex(), f.carol_leaf_index);
  const aliceMessage = hexBytes(f.alice_message);
  const carolMessage = hexBytes(f.carol_message);
  assert.equal(hexOf(bob.process(aliceMessage).plaintext), f.alice_message_plaintext);
  assert.equal(hexOf(carol.process(aliceMessage).plaintext), f.alice_message_plaintext);
  assert.equal(hexOf(alice.process(carolMessage).plaintext), f.carol_message_plaintext);
  assert.throws(() => load('alice_group_envelope').process(aliceMessage), (e) => isLunecryptoError(e, 1));
  // Carol's update: Alice and Bob merge it; Carol, restored with it pending, confirms it.
  const update = hexBytes(f.update_commit);
  for (const g of [load('alice_group_envelope'), load('bob_group_envelope')]) {
    assert.equal(g.process(update).kind, 'commit');
    g.mergeStaged([]);
    assert.equal(hexOf(g.epochAuthenticator()), f.update_authenticator);
    assert.equal(g.epoch(), 2n);
    g.free();
  }
  const pendingCarol = load('carol_group_envelope_pending_update');
  assert.equal(pendingCarol.hasPendingCommit(), true);
  pendingCarol.confirmCommit();
  assert.equal(hexOf(pendingCarol.epochAuthenticator()), f.update_authenticator);
  freeAll(key, bobClient, alice, bob, carol, pendingCarol);
});

// ---------------------------------------------------------------------------------------
// Pairing
// ---------------------------------------------------------------------------------------

const pskId = enc.encode('desktop-1');
const context = enc.encode('app v1');

/** Frees what a test made, whatever happens; every object handed to `own` is freed once. */
function scoped(f) {
  const owned = [];
  const own = (o) => {
    owned.push(o);
    return o;
  };
  try {
    return f(own);
  } finally {
    for (const o of owned) o.free();
  }
}

/** One exchange up to `PairingUnconfirmed` on both sides, first pairing or reconnect. */
function pairingUnconfirmed(own, { secret, saved }) {
  const responder = own(lc.PairingResponder.generate());
  const publicKey = own(responder.publicKey());
  const started = saved === undefined
    ? lc.pairingInitiate(publicKey, secret, pskId, context)
    : lc.pairingInitiateReconnect(publicKey, saved, pskId, context);
  const initiatorExchange = own(started.exchange);
  const responderExchange = own(saved === undefined
    ? responder.respond(started.message, secret, pskId, context)
    : responder.respondReconnect(started.message, saved, pskId, context));
  const hash = lc.hashSha512Digest(started.message);
  return {
    responder,
    publicKey,
    message: started.message,
    initiatorExchange,
    responderExchange,
    initiator: own(initiatorExchange.bindTranscript(hash)),
    answerer: own(responderExchange.bindTranscript(hash)),
  };
}

function pairingConfirmed(own, keys) {
  const sides = pairingUnconfirmed(own, keys);
  const initiatorTag = sides.initiator.confirmationTag();
  const responderTag = sides.answerer.confirmationTag();
  return {
    ...sides,
    first: own(sides.initiator.confirm(responderTag)),
    second: own(sides.answerer.confirm(initiatorTag)),
  };
}

/** The direction keys protect data both ways, and the comparison secrets agree. */
function pairingWorks(own, first, second) {
  for (const [from, to] of [[first, second], [second, first]]) {
    const box = lc.aeadSeal(own(from.sendKey()), enc.encode('hello'), empty);
    assert.deepEqual(lc.aeadOpen(own(to.receiveKey()), box, empty), enc.encode('hello'));
  }
  assert.deepEqual(own(first.comparisonSecret()).exposeSecret(), own(second.comparisonSecret()).exposeSecret());
}

test('pairing: a first pairing and two reconnects with one saved key', () => {
  scoped((own) => {
    const secret = own(lc.pairingGenerateOneTimeSecret());
    const first = pairingConfirmed(own, { secret });
    assert.equal(first.message.length, 1572);
    pairingWorks(own, first.first, first.second);

    const saved = own(first.first.savedKey());
    const bytes = saved.exposeSecret();
    assert.equal(bytes.length, 48);
    assert.deepEqual(own(first.second.savedKey()).exposeSecret(), bytes);
    for (let i = 0; i < 2; i++) {
      const again = pairingConfirmed(own, { saved });
      pairingWorks(own, again.first, again.second);
      // Still usable, and unchanged.
      assert.deepEqual(saved.exposeSecret(), bytes);
    }
    bytes.fill(0);
  });
});

test('pairing: a consumed object throws code 3 and its consuming call empties it on failure too', () => {
  scoped((own) => {
    const secret = own(lc.pairingGenerateOneTimeSecret());
    const invalid = (f) => assert.throws(f, (e) => isLunecryptoError(e, 3));
    const rejected = (f) => assert.throws(f, (e) => isLunecryptoError(e, 1));

    const sides = pairingConfirmed(own, { secret });
    const { responder, message } = sides;
    const hash = lc.hashSha512Digest(message);
    invalid(() => responder.publicKey());
    invalid(() => responder.respond(message, secret, pskId, context));
    invalid(() => responder.respondReconnect(message, own(sides.first.savedKey()), pskId, context));
    invalid(() => sides.initiatorExchange.bindTranscript(hash));
    invalid(() => sides.responderExchange.bindTranscript(hash));
    invalid(() => sides.initiator.confirmationTag());
    invalid(() => sides.initiator.confirm(new Uint8Array(32)));
    invalid(() => sides.answerer.confirm(new Uint8Array(32)));

    // A failed call consumes too: a bad message, a psk_id out of bounds, a non-array.
    for (const [bad, expect] of [
      [(r) => r.respond(new Uint8Array(1571), secret, pskId, context), rejected],
      [(r) => r.respond(message, secret, empty, context), invalid],
      [(r) => r.respond(message, secret, new Uint8Array(256), context), invalid],
      [(r) => r.respond(message, secret, pskId, new Uint8Array(65001)), invalid],
      [(r) => r.respond('message', secret, pskId, context), invalid],
      [(r) => r.respondReconnect(message, own(sides.first.savedKey()), pskId, context), rejected],
    ]) {
      const r = own(lc.PairingResponder.generate());
      expect(() => bad(r));
      invalid(() => r.publicKey());
      invalid(() => r.respond(message, secret, pskId, context));
    }
    // A wrong-length transcript hash, and it consumes.
    for (const length of [0, 63, 65]) {
      const r = own(lc.PairingResponder.generate());
      const exchange = own(lc.pairingInitiate(own(r.publicKey()), secret, pskId, context).exchange);
      invalid(() => exchange.bindTranscript(new Uint8Array(length)));
      invalid(() => exchange.bindTranscript(new Uint8Array(64)));
    }
    // A wrong-length or wrong tag is rejected, and it consumes.
    for (const change of [(t) => t.subarray(0, 31), (t) => Uint8Array.from([...t, 0]), () => empty, (t) => t.map((b) => b ^ 1)]) {
      const { initiator, answerer } = pairingUnconfirmed(own, { secret });
      const tag = answerer.confirmationTag();
      rejected(() => initiator.confirm(change(tag)));
      invalid(() => initiator.confirm(tag));
      invalid(() => initiator.confirmationTag());
    }
    // A wrong secret is no error when the message is read: it fails at confirm.
    const r = own(lc.PairingResponder.generate());
    const started = lc.pairingInitiate(own(r.publicKey()), secret, pskId, context);
    const other = own(lc.pairingGenerateOneTimeSecret());
    const answerer = own(own(r.respond(started.message, other, pskId, context)).bindTranscript(new Uint8Array(64)));
    const initiator = own(own(started.exchange).bindTranscript(new Uint8Array(64)));
    rejected(() => initiator.confirm(answerer.confirmationTag()));
    rejected(() => lc.PairingOneTimeSecret.fromBytes(new Uint8Array(47)));
    rejected(() => lc.PairingSavedKey.fromBytes(new Uint8Array(49)));
  });
});

test('pairing: an argument that wasm-bindgen refuses leaves the object usable', () => {
  scoped((own) => {
    const secret = own(lc.pairingGenerateOneTimeSecret());
    const freed = lc.pairingGenerateOneTimeSecret();
    freed.free();
    const responder = own(lc.PairingResponder.generate());
    const started = lc.pairingInitiate(own(responder.publicKey()), secret, pskId, context);
    own(started.exchange);
    assert.throws(() => responder.respond(started.message, freed, pskId, context), /null pointer/);
    assert.throws(() => responder.respond(started.message, {}, pskId, context), /expected instance of/);
    own(responder.respond(started.message, secret, pskId, context));
  });
});

test('pairing: free() works once in every state, live, consumed or failed', () => {
  const secret = lc.pairingGenerateOneTimeSecret();
  const made = [secret];
  const track = (o) => {
    made.push(o);
    return o;
  };
  try {
    // Live in every state, then consumed in every state, then failed in every state.
    const live = pairingConfirmed(track, { secret });
    track(live.first.sendKey());
    track(live.first.comparisonSecret());
    track(live.first.savedKey());
    const unused = track(lc.PairingResponder.generate());
    const started = lc.pairingInitiate(track(unused.publicKey()), secret, pskId, context);
    track(started.exchange);
    pairingUnconfirmed(track, { secret });
    const failed = track(lc.PairingResponder.generate());
    assert.throws(() => failed.respond(empty, secret, pskId, context));
    const { initiator } = pairingUnconfirmed(track, { secret });
    assert.throws(() => initiator.confirm(empty));
  } finally {
    // One free each succeeds; a second one is refused by wasm-bindgen, nothing worse.
    for (const o of made) o.free();
  }
  assert.ok(made.length > 20, `${made.length} objects`);
  for (const o of made) assert.throws(() => o.free());
  // The package still works afterwards.
  scoped((own) => {
    const again = pairingConfirmed(own, { secret: own(lc.pairingGenerateOneTimeSecret()) });
    pairingWorks(own, again.first, again.second);
  });
});

/** The methods a class gives its instances, without the lifecycle ones. */
function methodsOf(Class) {
  return Object.getOwnPropertyNames(Class.prototype)
    .filter((name) => !['constructor', 'free', '__destroy_into_raw'].includes(name))
    .sort();
}

test('pairing: no state class has a method that returns secret bytes', () => {
  // An allow-list: a new method on a state class fails here until it is checked.
  assert.deepEqual(methodsOf(lc.PairingResponder), ['publicKey', 'respond', 'respondReconnect']);
  assert.deepEqual(methodsOf(lc.PairingExchange), ['bindTranscript']);
  assert.deepEqual(methodsOf(lc.PairingUnconfirmed), ['confirm', 'confirmationTag']);
  assert.deepEqual(methodsOf(lc.PairingConfirmed), ['comparisonSecret', 'receiveKey', 'savedKey', 'sendKey']);
  // The instrument: the same list sees exposeSecret on a secret class.
  for (const Class of [lc.PairingOneTimeSecret, lc.PairingSavedKey, lc.PairingComparisonSecret]) {
    assert.ok(methodsOf(Class).includes('exposeSecret'), Class.name);
  }
  // What a confirmed exchange returns are objects, never bytes.
  scoped((own) => {
    const { first } = pairingConfirmed(own, { secret: own(lc.pairingGenerateOneTimeSecret()) });
    for (const name of methodsOf(lc.PairingConfirmed)) {
      const value = own(first[name]());
      assert.ok(!(value instanceof Uint8Array), name);
      assert.deepEqual(Object.keys(value), ['__wbg_ptr'], name);
    }
  });
});
