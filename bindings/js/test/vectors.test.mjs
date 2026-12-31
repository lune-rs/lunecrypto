// Runs every case of the cross-language vector file (D63) through the wasm package, with the
// case count asserted, and checks that the runner refuses what it must (so a green run means
// something). The same dispatcher (runner.mjs) runs in the browser (browser.mjs).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import init, * as lc from 'lunecrypto';

import { caseLines, isMlsOp, isPairingOp, isSessionOp, isSignMacOp, operations, parseLine, runLine, runVectors } from './runner.mjs';

await init();

const file = new URL('../../../crates/lunecrypto-testkit/goldens/cross_language_v1.txt', import.meta.url);
const text = readFileSync(file, 'utf8');
const lines = caseLines(text);

test('the vector file has cases', () => {
  assert.ok(lines.length > 0);
});

test('every case of the vector file passes, and every case ran', () => {
  const { ran, total, failures } = runVectors(lc, text);
  assert.deepEqual(failures, []);
  assert.equal(total, lines.length);
  assert.equal(ran, lines.length);
  console.log(`cases: ${ran}`);
});

test('every op of the file has a handler and every handler has a case', () => {
  const ops = Object.keys(operations(lc)).filter((op) => !isSessionOp(op) && !isMlsOp(op) && !isPairingOp(op) && !isSignMacOp(op));
  const seen = new Set(lines.map((line) => line.split(' ', 1)[0]));
  assert.deepEqual([...seen].filter((op) => !ops.includes(op)), []);
  assert.deepEqual(ops.filter((op) => !seen.has(op)), []);
});

test('the runner refuses an unknown op, a wrong expectation and a malformed line', () => {
  const ops = operations(lc);
  const good = lines.find((line) => line.startsWith('hash_sha256_digest '));
  assert.ok(good);
  runLine(ops, good);
  const tokens = good.split(' ');
  const bad = {
    'unknown op': good.replace('hash_sha256_digest', 'hash_sha257_digest'),
    'wrong expectation': [...tokens.slice(0, -1), '00'].join(' '),
    'short line': 'hash_sha256_digest',
    'extra argument': [...tokens.slice(0, -1), '00', tokens.at(-1)].join(' '),
    'no expectation': tokens.slice(0, -1).join(' '),
    'wrong error code': [...tokens.slice(0, -1), 'ERR:1'].join(' '),
    'double space': good.replace(' ', '  '),
  };
  for (const [name, line] of Object.entries(bad)) {
    assert.throws(() => runLine(ops, line), undefined, `the runner accepted a line with ${name}`);
  }
  assert.throws(() => parseLine('a b'));
});

test('the runner refuses a corrupted expectation of each kind of op', () => {
  const ops = operations(lc);
  // Corrupt the last token of the first line of a byte op, a status op and an error op.
  for (const prefix of ['aead_open ', 'sign_verify ', 'kdf_derive ']) {
    const line = lines.find((l) => l.startsWith(prefix) && !l.endsWith(' OK') && !/ ERR:\d+$/.test(l)) ??
      lines.find((l) => l.startsWith(prefix) && l.endsWith(' OK'));
    assert.ok(line, prefix);
    const tokens = line.split(' ');
    const last = tokens.at(-1);
    tokens[tokens.length - 1] = last === 'OK' ? 'ERR:1' : last.startsWith('ERR:') ? 'OK' : 'aa';
    assert.throws(() => runLine(ops, tokens.join(' ')), undefined, prefix);
  }
});

// ---------------------------------------------------------------------------------------
// The session vector file (D78)
// ---------------------------------------------------------------------------------------

const sessionFile = new URL('../../../crates/lunecrypto-testkit/goldens/session_cross_language_v1.txt', import.meta.url);
const sessionText = readFileSync(sessionFile, 'utf8');
const sessionLines = caseLines(sessionText);

test('every case of the session vector file passes, and every case ran', () => {
  assert.ok(sessionLines.length > 0);
  const { ran, total, failures } = runVectors(lc, sessionText);
  assert.deepEqual(failures, []);
  assert.equal(total, sessionLines.length);
  assert.equal(ran, sessionLines.length);
  console.log(`session cases: ${ran}`);
});

test('every op of the session file has a handler and every session handler has a case', () => {
  const ops = Object.keys(operations(lc)).filter(isSessionOp);
  const seen = new Set(sessionLines.map((line) => line.split(' ', 1)[0]));
  assert.deepEqual([...seen].filter((op) => !ops.includes(op)), []);
  assert.deepEqual(ops.filter((op) => !seen.has(op)), []);
  assert.ok(ops.length >= 6);
  // The primitives file has no session op and the session file has no primitive op.
  assert.deepEqual(lines.filter((line) => isSessionOp(line.split(' ', 1)[0])), []);
  assert.deepEqual(sessionLines.filter((line) => !isSessionOp(line.split(' ', 1)[0])), []);
  assert.deepEqual(lines.filter((line) => isMlsOp(line.split(' ', 1)[0])), []);
  assert.deepEqual(sessionLines.filter((line) => isMlsOp(line.split(' ', 1)[0])), []);
});

test('the runner refuses a corrupted expectation of each kind of session op', () => {
  const ops = operations(lc);
  for (const prefix of ['session_message_session_id ', 'session_account_accept ', 'session_decrypt ', 'session_bundle_identity ', 'session_identity_fingerprint ']) {
    const good = sessionLines.find((l) => l.startsWith(prefix) && !/ ERR:\d+$/.test(l));
    assert.ok(good, prefix);
    runLine(ops, good);
    const tokens = good.split(' ');
    const wrong = [...tokens.slice(0, -1), 'aa'].join(' ');
    assert.throws(() => runLine(ops, wrong), undefined, `${prefix}: a wrong expectation was accepted`);
    const error = [...tokens.slice(0, -1), 'ERR:1'].join(' ');
    assert.throws(() => runLine(ops, error), undefined, `${prefix}: a success was accepted as an error`);
    assert.throws(() => runLine(ops, good.replace(prefix.trim(), `${prefix.trim()}x`)), undefined, `${prefix}: an unknown op was accepted`);
    assert.throws(() => runLine(ops, prefix.trim()), undefined, `${prefix}: a short line was accepted`);
    assert.throws(() => runLine(ops, [...tokens.slice(0, -1), '00', tokens.at(-1)].join(' ')), undefined, `${prefix}: an extra argument was accepted`);
  }
  const refused = sessionLines.find((l) => l.startsWith('session_decrypt ') && l.endsWith(' ERR:1'));
  assert.ok(refused);
  const tokens = refused.split(' ');
  tokens[tokens.length - 1] = '00';
  assert.throws(() => runLine(ops, tokens.join(' ')), undefined, 'a refused message was accepted as a success');
});

// ---------------------------------------------------------------------------------------
// The MLS vector file (D97)
// ---------------------------------------------------------------------------------------

const mlsFile = new URL('../../../crates/lunecrypto-testkit/goldens/mls_cross_language_v1.txt', import.meta.url);
const mlsText = readFileSync(mlsFile, 'utf8');
const mlsLines = caseLines(mlsText);

test('every case of the MLS vector file passes, and every case ran', () => {
  assert.ok(mlsLines.length > 0);
  const { ran, total, failures } = runVectors(lc, mlsText);
  assert.deepEqual(failures, []);
  assert.equal(total, mlsLines.length);
  assert.equal(ran, mlsLines.length);
  console.log(`mls cases: ${ran}`);
});

test('every op of the MLS file has a handler and every MLS handler has a case', () => {
  const ops = Object.keys(operations(lc)).filter(isMlsOp);
  const seen = new Set(mlsLines.map((line) => line.split(' ', 1)[0]));
  assert.deepEqual([...seen].filter((op) => !ops.includes(op)), []);
  assert.deepEqual(ops.filter((op) => !seen.has(op)), []);
  assert.equal(ops.length, 4);
  assert.deepEqual(mlsLines.filter((line) => !isMlsOp(line.split(' ', 1)[0])), []);
});

test('the runner refuses a corrupted expectation of each kind of MLS op', () => {
  const ops = operations(lc);
  // The key package lines of the file are refused mutations (the fixture's own key package
  // expires 84 days after it was recorded), so a refusal is the good case there.
  const refusing = new Set(['mls_key_package_info ']);
  for (const prefix of ['mls_member_fingerprint ', 'mls_key_package_info ', 'mls_group_process ', 'rt_mls ']) {
    const good = mlsLines.find((l) => l.startsWith(prefix) && / ERR:\d+$/.test(l) === refusing.has(prefix));
    assert.ok(good, prefix);
    runLine(ops, good);
    const tokens = good.split(' ');
    const withLast = (last) => [...tokens.slice(0, -1), last].join(' ');
    assert.throws(() => runLine(ops, good.replace(prefix.trim(), `${prefix.trim()}x`)), undefined, `${prefix}: an unknown op was accepted`);
    assert.throws(() => runLine(ops, prefix.trim()), undefined, `${prefix}: a short line was accepted`);
    assert.throws(() => runLine(ops, [...tokens.slice(0, -1), '00', tokens.at(-1)].join(' ')), undefined, `${prefix}: an extra argument was accepted`);
    if (refusing.has(prefix)) {
      assert.throws(() => runLine(ops, withLast('aa'.repeat(32))), undefined, `${prefix}: a refusal was accepted as a success`);
    } else if (prefix === 'rt_mls ') {
      assert.throws(() => runLine(ops, withLast('ERR:1')), undefined, `${prefix}: a round trip was accepted as an error`);
    } else {
      assert.throws(() => runLine(ops, withLast('aa')), undefined, `${prefix}: a wrong expectation was accepted`);
      assert.throws(() => runLine(ops, withLast('ERR:1')), undefined, `${prefix}: a success was accepted as an error`);
    }
  }
  const refused = mlsLines.find((l) => l.startsWith('mls_group_process ') && l.endsWith(' ERR:1'));
  assert.ok(refused);
  const tokens = refused.split(' ');
  tokens[tokens.length - 1] = '00';
  assert.throws(() => runLine(ops, tokens.join(' ')), undefined, 'a refused message was accepted as a success');
});

// ---------------------------------------------------------------------------------------
// The pairing vector file
// ---------------------------------------------------------------------------------------

const pairingFile = new URL('../../../crates/lunecrypto-testkit/goldens/pairing_cross_language_v1.txt', import.meta.url);
const pairingText = readFileSync(pairingFile, 'utf8');
const pairingLines = caseLines(pairingText);

test('every case of the pairing vector file passes, and every case ran', () => {
  assert.ok(pairingLines.length > 0);
  const { ran, total, failures } = runVectors(lc, pairingText);
  assert.deepEqual(failures, []);
  assert.equal(total, pairingLines.length);
  assert.equal(ran, pairingLines.length);
  console.log(`pairing cases: ${ran}`);
});

test('every op of the pairing file has a handler and every pairing handler has a case', () => {
  const ops = Object.keys(operations(lc)).filter(isPairingOp);
  const seen = new Set(pairingLines.map((line) => line.split(' ', 1)[0]));
  assert.deepEqual([...seen].filter((op) => !ops.includes(op)), []);
  assert.deepEqual(ops.filter((op) => !seen.has(op)), []);
  assert.equal(ops.length, 2);
  // No other file has a pairing op and the pairing file has no other op.
  for (const other of [lines, sessionLines, mlsLines]) {
    assert.deepEqual(other.filter((line) => isPairingOp(line.split(' ', 1)[0])), []);
  }
  assert.deepEqual(pairingLines.filter((line) => !isPairingOp(line.split(' ', 1)[0])), []);
});

test('the runner refuses a corrupted expectation of each kind of pairing op', () => {
  const ops = operations(lc);
  for (const prefix of ['pairing_respond ', 'rt_pairing ']) {
    const good = pairingLines.find((l) => l.startsWith(prefix) && !/ ERR:\d+$/.test(l));
    assert.ok(good, prefix);
    runLine(ops, good);
    const tokens = good.split(' ');
    const withLast = (last) => [...tokens.slice(0, -1), last].join(' ');
    if (prefix === 'rt_pairing ') {
      assert.throws(() => runLine(ops, withLast('ERR:1')), undefined, `${prefix}: a round trip was accepted as an error`);
    } else {
      assert.throws(() => runLine(ops, withLast('aa')), undefined, `${prefix}: a wrong expectation was accepted`);
      assert.throws(() => runLine(ops, withLast('ERR:1')), undefined, `${prefix}: a success was accepted as an error`);
    }
    assert.throws(() => runLine(ops, good.replace(prefix.trim(), `${prefix.trim()}x`)), undefined, `${prefix}: an unknown op was accepted`);
    assert.throws(() => runLine(ops, prefix.trim()), undefined, `${prefix}: a short line was accepted`);
    assert.throws(() => runLine(ops, [...tokens.slice(0, -1), '00', tokens.at(-1)].join(' ')), undefined, `${prefix}: an extra argument was accepted`);
  }
  for (const code of ['ERR:1', 'ERR:3']) {
    const refused = pairingLines.find((l) => l.startsWith('pairing_respond ') && l.endsWith(` ${code}`));
    assert.ok(refused, code);
    const tokens = refused.split(' ');
    const other = code === 'ERR:1' ? 'ERR:3' : 'ERR:1';
    for (const last of ['aa', other]) {
      tokens[tokens.length - 1] = last;
      assert.throws(() => runLine(ops, tokens.join(' ')), undefined, `a ${code} line was accepted as ${last}`);
    }
  }
});

// ---------------------------------------------------------------------------------------
// The signature and MAC vector file
// ---------------------------------------------------------------------------------------

const signMacFile = new URL('../../../crates/lunecrypto-testkit/goldens/sign_mac_cross_language_v1.txt', import.meta.url);
const signMacText = readFileSync(signMacFile, 'utf8');
const signMacLines = caseLines(signMacText);

test('every case of the signature and MAC file passes, and every case ran', () => {
  assert.ok(signMacLines.length > 0);
  const { ran, total, failures } = runVectors(lc, signMacText);
  assert.deepEqual(failures, []);
  assert.equal(total, signMacLines.length);
  assert.equal(ran, signMacLines.length);
  console.log(`signature and MAC cases: ${ran}`);
});

test('every op of the signature and MAC file has a handler and every handler has a case', () => {
  const ops = Object.keys(operations(lc)).filter(isSignMacOp);
  const seen = new Set(signMacLines.map((line) => line.split(' ', 1)[0]));
  assert.deepEqual([...seen].filter((op) => !ops.includes(op)), []);
  assert.deepEqual(ops.filter((op) => !seen.has(op)), []);
  assert.equal(ops.length, 12);
  // No other file has one of its ops.
  for (const other of [lines, sessionLines, mlsLines, pairingLines]) {
    assert.deepEqual(other.filter((line) => isSignMacOp(line.split(' ', 1)[0])), []);
  }
});

test('the runner refuses a corrupted signature and MAC line', () => {
  const ops = operations(lc);
  const good = signMacLines.find((l) => l.startsWith('sign_ecdsa_p256_verify ') && l.endsWith(' OK'));
  assert.ok(good);
  runLine(ops, good);
  const tokens = good.split(' ');
  const withLast = (last) => [...tokens.slice(0, -1), last].join(' ');
  assert.throws(() => runLine(ops, withLast('ERR:1')), undefined, 'a success was accepted as an error');
  assert.throws(() => runLine(ops, withLast('00')), undefined, 'a wrong expectation was accepted');
  assert.throws(() => runLine(ops, good.replace('sign_ecdsa_p256_verify', 'sign_ecdsa_p256_verif')), undefined, 'an unknown op was accepted');
  assert.throws(() => runLine(ops, 'sign_ecdsa_p256_verify'), undefined, 'a short line was accepted');
  assert.throws(() => runLine(ops, [...tokens.slice(0, -1), '00', tokens.at(-1)].join(' ')), undefined, 'an extra argument was accepted');
  assert.throws(() => runLine(ops, 'rt_sign_mldsa44 id - ERR:1'), undefined, 'a round trip was accepted as an error');
});
