// Runs every case of the cross-language vector file (D63) through the wasm package, with the
// case count asserted, and checks that the runner refuses what it must (so a green run means
// something). The same dispatcher (runner.mjs) runs in the browser (browser.mjs).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import init, * as lc from 'lunecrypto';

import { caseLines, operations, parseLine, runLine, runVectors } from './runner.mjs';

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
  const ops = Object.keys(operations(lc));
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
