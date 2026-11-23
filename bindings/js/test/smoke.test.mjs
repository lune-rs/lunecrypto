// Step 0 premise smoke (Node): AEAD and X-Wing sealed round trips through lunecrypto-wasm
// with the live OS generator, and the error object. The shared vector file runs in step 6.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import init, * as lc from 'lunecrypto';

await init();

const enc = new TextEncoder();
const dec = new TextDecoder();

test('aead round trip', () => {
  const key = lc.aeadGenerateKey();
  const box = lc.aeadSeal(key, enc.encode('hello'), enc.encode('ctx'));
  assert.equal(box.length, 5 + 43);
  assert.equal(dec.decode(lc.aeadOpen(key, box, enc.encode('ctx'))), 'hello');
  key.free();
});

test('aead flipped tag throws LunecryptoError code 1', () => {
  const key = lc.aeadGenerateKey();
  const box = lc.aeadSeal(key, enc.encode('hello'), new Uint8Array());
  box[box.length - 1] ^= 1;
  assert.throws(
    () => lc.aeadOpen(key, box, new Uint8Array()),
    (error) => {
      assert.ok(error instanceof Error);
      assert.equal(error.name, 'LunecryptoError');
      assert.equal(error.code, 1);
      assert.equal(error.message, 'rejected');
      return true;
    },
  );
  key.free();
});

test('sealed round trip', () => {
  const secret = lc.sealedGenerateKey();
  const pub = lc.sealedPublicKey(secret);
  assert.equal(pub.toBytes().length, 1216);
  const box = lc.sealedSeal(pub, enc.encode('to you'), enc.encode('ctx'));
  assert.equal(dec.decode(lc.sealedOpen(secret, box, enc.encode('ctx'))), 'to you');
  box[box.length - 1] ^= 1;
  assert.throws(() => lc.sealedOpen(secret, box, enc.encode('ctx')), (e) => e.code === 1);
  secret.free();
  pub.free();
});

test('keys round trip through bytes and error codes', () => {
  const key = lc.aeadGenerateKey();
  const again = lc.XChaCha20Poly1305Key.fromBytes(key.exposeSecret());
  const box = lc.aeadSeal(key, enc.encode('x'), new Uint8Array());
  assert.equal(dec.decode(lc.aeadOpen(again, box, new Uint8Array())), 'x');
  assert.throws(() => lc.XChaCha20Poly1305Key.fromBytes(new Uint8Array(31)), (e) => e.code === 1);
  assert.equal(lc.errorMessage(1), 'rejected');
  assert.equal(lc.errorMessage(0), undefined);
  assert.equal(lc.errorMessage(4), undefined);
  assert.equal(lc.ErrorCode.Rejected, 1);
});
