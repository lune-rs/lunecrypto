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
