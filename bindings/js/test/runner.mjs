// The cross-language vector runner (D63) for the JS package. It is plain ES module code with
// no Node-only import, so the Node tests and the browser page run the same dispatcher over the
// same file. Every non-comment line is one case: `<op> <case-id> <arg>... <expect>`. The
// runner fails on an unknown op, a wrong token count, a mismatch, and (in `runVectors`) when
// the number of cases it ran differs from the number of non-comment lines. Round trips
// (`rt_*`) draw their keys and randomness from the library through the wasm package.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

class CaseFailure extends Error {}

function fail(c, message) {
  return new CaseFailure(`${c.op} ${c.id}: ${message}`);
}

function unhex(token) {
  if (token === '-') return new Uint8Array();
  if (token === '' || token.length % 2 !== 0 || !/^[0-9a-f]+$/.test(token)) {
    throw new CaseFailure(`bad hex token ${JSON.stringify(token)}`);
  }
  const out = new Uint8Array(token.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(token.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function hex(bytes) {
  return bytes.length === 0 ? '-' : Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function equal(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function flipLast(bytes) {
  const out = Uint8Array.from(bytes);
  out[out.length - 1] ^= 1;
  return out;
}

function append(bytes, byte) {
  const out = new Uint8Array(bytes.length + 1);
  out.set(bytes);
  out[bytes.length] = byte;
  return out;
}

/** The library error of a thrown value, or a failure when it is not one. */
function libraryCode(c, error) {
  if (!(error instanceof Error) || error.name !== 'LunecryptoError') {
    throw fail(c, `thrown value is not a LunecryptoError: ${error}`);
  }
  if (![1, 2, 3].includes(error.code)) throw fail(c, `error code ${error.code} is outside {1, 2, 3}`);
  return error.code;
}

/** Runs `f`; returns `{ value }` or `{ code }` for a thrown library error. */
function attempt(c, f) {
  try {
    return { value: f() };
  } catch (error) {
    return { code: libraryCode(c, error) };
  }
}

function expectedCode(c) {
  const m = /^ERR:(\d+)$/.exec(c.expect);
  return m ? Number(m[1]) : null;
}

/** A byte result against the expectation (hex, `-`, or ERR:<code>). */
function expectBytes(c, result) {
  const want = expectedCode(c);
  if (want !== null) {
    if (result.code === undefined) throw fail(c, `expected ERR:${want}, got success`);
    if (result.code !== want) throw fail(c, `expected ERR:${want}, got status ${result.code}`);
    return;
  }
  if (result.code !== undefined) throw fail(c, `expected bytes, got status ${result.code}`);
  if (!(result.value instanceof Uint8Array)) throw fail(c, 'the result is not a Uint8Array');
  if (!equal(result.value, unhex(c.expect))) throw fail(c, `output differs (${result.value.length} bytes)`);
}

/** A status-only result against OK or ERR:<code>. */
function expectStatus(c, result) {
  const want = expectedCode(c);
  if (want !== null) {
    if (result.code === undefined) throw fail(c, `expected ERR:${want}, got success`);
    if (result.code !== want) throw fail(c, `expected ERR:${want}, got status ${result.code}`);
    return;
  }
  if (c.expect !== 'OK') throw fail(c, `a status op expects OK or ERR:n, not ${c.expect}`);
  if (result.code !== undefined) throw fail(c, `expected OK, got status ${result.code}`);
}

function want(c, n) {
  if (c.args.length !== n) throw fail(c, `${c.args.length} arguments, want ${n}`);
}

function bytesArg(c, i) {
  if (i >= c.args.length) throw fail(c, `missing argument ${i}`);
  return unhex(c.args[i]);
}

function sizeArg(c, i) {
  if (i >= c.args.length || !/^\d+$/.test(c.args[i])) throw fail(c, `argument ${i} is not a decimal`);
  return Number(c.args[i]);
}

/** Keys are freed when the case ends, whatever happens. */
function withKeys(f) {
  const keys = [];
  const own = (key) => {
    keys.push(key);
    return key;
  };
  try {
    return f(own);
  } finally {
    for (const key of keys) key.free();
  }
}

/** A key built from an argument: the vector file's key arguments have exactly the key's length. */
function fixedKey(c, own, Class, i) {
  const bytes = bytesArg(c, i);
  try {
    return own(Class.fromBytes(bytes));
  } catch (error) {
    throw fail(c, `key of ${bytes.length} bytes refused: ${error}`);
  }
}

// ---------------------------------------------------------------------------------------
// Deterministic ops
// ---------------------------------------------------------------------------------------

function aeadOpen(lc, openName, keyName) {
  return (c) => {
    want(c, 3);
    const box = bytesArg(c, 1);
    const aad = bytesArg(c, 2);
    withKeys((own) => {
      const key = fixedKey(c, own, lc[keyName], 0);
      expectBytes(c, attempt(c, () => lc[openName](key, box, aad)));
    });
  };
}

function hashOp(lc, name) {
  return (c) => {
    want(c, 1);
    expectBytes(c, attempt(c, () => lc[name](bytesArg(c, 0))));
  };
}

function macOps(lc, computeName, verifyName, keyClass = 'HmacSha256Key') {
  return {
    compute: (c) => {
      want(c, 2);
      const data = bytesArg(c, 1);
      withKeys((own) => {
        const made = attempt(c, () => own(lc[keyClass].fromBytes(bytesArg(c, 0))));
        if (made.code !== undefined) return expectBytes(c, made);
        expectBytes(c, attempt(c, () => lc[computeName](made.value, data)));
      });
    },
    verify: (c) => {
      want(c, 3);
      const data = bytesArg(c, 1);
      const tag = bytesArg(c, 2);
      withKeys((own) => {
        const made = attempt(c, () => own(lc[keyClass].fromBytes(bytesArg(c, 0))));
        if (made.code !== undefined) return expectStatus(c, made);
        expectStatus(c, attempt(c, () => lc[verifyName](made.value, data, tag)));
      });
    },
  };
}

function kdfDerive(lc, name) {
  return (c) => {
    want(c, 4);
    expectBytes(c, attempt(c, () => lc[name](bytesArg(c, 0), bytesArg(c, 1), bytesArg(c, 2), sizeArg(c, 3))));
  };
}

function passwordVerify(lc, name) {
  return (c) => {
    want(c, 2);
    // The PHC string travels as bytes in the file; bytes that are not UTF-8 become U+FFFD
    // here, which is no PHC string either (ERR:1).
    const phc = decoder.decode(bytesArg(c, 1));
    expectStatus(c, attempt(c, () => lc[name](bytesArg(c, 0), phc)));
  };
}

function signVerifyingKey(lc, skClass, fn) {
  return (c) => {
    want(c, 1);
    withKeys((own) => {
      const sk = fixedKey(c, own, lc[skClass], 0);
      expectBytes(c, attempt(c, () => {
        const vk = own(lc[fn](sk));
        return vk.toBytes();
      }));
    });
  };
}

function signVerify(lc, vkClass, fn) {
  return (c) => {
    want(c, 3);
    const msg = bytesArg(c, 1);
    const sig = bytesArg(c, 2);
    withKeys((own) => {
      const vk = fixedKey(c, own, lc[vkClass], 0);
      expectStatus(c, attempt(c, () => lc[fn](vk, msg, sig)));
    });
  };
}

function kemEncapsulationKey(lc, dkClass, fn) {
  return (c) => {
    want(c, 1);
    withKeys((own) => {
      const dk = fixedKey(c, own, lc[dkClass], 0);
      expectBytes(c, attempt(c, () => own(lc[fn](dk)).toBytes()));
    });
  };
}

function kemDecapsulate(lc, dkClass, fn) {
  return (c) => {
    want(c, 2);
    const ct = bytesArg(c, 1);
    withKeys((own) => {
      const dk = fixedKey(c, own, lc[dkClass], 0);
      expectBytes(c, attempt(c, () => lc[fn](dk, ct)));
    });
  };
}

function publicKeyOf(lc, skClass, fn) {
  return (c) => {
    want(c, 1);
    withKeys((own) => {
      const sk = fixedKey(c, own, lc[skClass], 0);
      expectBytes(c, attempt(c, () => own(lc[fn](sk)).toBytes()));
    });
  };
}

// ---------------------------------------------------------------------------------------
// Round trips: keys and randomness come from the library through the wasm package
// ---------------------------------------------------------------------------------------

function needOk(c, what, f) {
  const result = attempt(c, f);
  if (result.code !== undefined) throw fail(c, `${what} failed with status ${result.code}`);
  return result.value;
}

function needRejected(c, what, f) {
  const result = attempt(c, f);
  if (result.code === undefined) throw fail(c, `${what} succeeded, want ERR:1`);
  if (result.code !== 1) throw fail(c, `${what}: status ${result.code}, want 1`);
}

function rtAead(lc, { gen, seal, open, overhead }) {
  return (c) => {
    want(c, 2);
    const pt = bytesArg(c, 0);
    const aad = bytesArg(c, 1);
    withKeys((own) => {
      const key = own(needOk(c, 'generate_key', () => lc[gen]()));
      const box = needOk(c, 'seal', () => lc[seal](key, pt, aad));
      if (box.length !== pt.length + overhead) throw fail(c, `box is ${box.length} bytes`);
      const opened = needOk(c, 'open', () => lc[open](key, box, aad));
      if (!equal(opened, pt)) throw fail(c, 'the opened plaintext differs');
      needRejected(c, 'open of a flipped tag', () => lc[open](key, flipLast(box), aad));
    });
  };
}

function rtMac(lc, { gen, compute, verify }) {
  return (c) => {
    want(c, 1);
    const data = bytesArg(c, 0);
    withKeys((own) => {
      const key = own(needOk(c, 'generate_key', () => lc[gen]()));
      const raw = key.exposeSecret();
      if (raw.length !== 32) throw fail(c, `generated key is ${raw.length} bytes`);
      const tag = needOk(c, 'compute', () => lc[compute](key, data));
      if (tag.length !== 32) throw fail(c, `tag is ${tag.length} bytes`);
      needOk(c, 'verify', () => lc[verify](key, data, tag));
      needRejected(c, 'verify of a flipped tag', () => lc[verify](key, data, flipLast(tag)));
    });
  };
}

function rtPassword(lc, { hash, verify }) {
  return (c) => {
    want(c, 1);
    const pw = bytesArg(c, 0);
    const phc = needOk(c, 'hash', () => lc[hash](pw));
    if (phc.length !== 97) throw fail(c, `PHC is ${phc.length} characters`);
    needOk(c, 'verify', () => lc[verify](pw, phc));
    needRejected(c, 'verify of another password', () => lc[verify](append(pw, 0x78), phc));
  };
}

function rtSealed(lc) {
  return (c) => {
    want(c, 2);
    const pt = bytesArg(c, 0);
    const aad = bytesArg(c, 1);
    withKeys((own) => {
      const sk = own(needOk(c, 'generate_key', () => lc.sealedGenerateKey()));
      const pk = own(needOk(c, 'public_key', () => lc.sealedPublicKey(sk)));
      const box = needOk(c, 'seal', () => lc.sealedSeal(pk, pt, aad));
      if (box.length !== pt.length + 1139) throw fail(c, `box is ${box.length} bytes`);
      const opened = needOk(c, 'open', () => lc.sealedOpen(sk, box, aad));
      if (!equal(opened, pt)) throw fail(c, 'the opened plaintext differs');
      needRejected(c, 'open of a flipped box', () => lc.sealedOpen(sk, flipLast(box), aad));
    });
  };
}

function rtSign(lc, { gen, verifying, sign, verify, sigLen, maxSigLen = sigLen }) {
  return (c) => {
    if (c.expect !== 'OK') throw fail(c, `a round trip expects OK, not ${c.expect}`);
    want(c, 1);
    const msg = bytesArg(c, 0);
    withKeys((own) => {
      const sk = own(needOk(c, 'generate_key', () => lc[gen]()));
      const vk = own(needOk(c, 'verifying_key', () => lc[verifying](sk)));
      const sig = needOk(c, 'sign', () => lc[sign](sk, msg));
      if (sigLen === undefined ? sig.length === 0 || sig.length > maxSigLen : sig.length !== sigLen) {
        throw fail(c, `signature is ${sig.length} bytes`);
      }
      needOk(c, 'verify', () => lc[verify](vk, msg, sig));
      needRejected(c, 'verify of another message', () => lc[verify](vk, append(msg, 0), sig));
      needRejected(c, 'verify of a flipped signature', () => lc[verify](vk, msg, flipLast(sig)));
    });
  };
}

/** A one-bit change of a KEM ciphertext gives another secret (implicit rejection); a truncated one is rejected. */
function rtKem(lc, { gen, ek, encapsulate, decapsulate, ctLen }) {
  return (c) => {
    want(c, 0);
    withKeys((own) => {
      const dk = own(needOk(c, 'generate_key', () => lc[gen]()));
      const pk = own(needOk(c, 'encapsulation_key', () => lc[ek](dk)));
      const { ciphertext, sharedSecret } = needOk(c, 'encapsulate', () => lc[encapsulate](pk));
      if (ciphertext.length !== ctLen) throw fail(c, `ciphertext is ${ciphertext.length} bytes`);
      if (sharedSecret.length !== 32) throw fail(c, `secret is ${sharedSecret.length} bytes`);
      const back = needOk(c, 'decapsulate', () => lc[decapsulate](dk, ciphertext));
      if (!equal(back, sharedSecret)) throw fail(c, 'the decapsulated secret differs');
      const other = needOk(c, 'decapsulate of an altered ciphertext', () => {
        const altered = Uint8Array.from(ciphertext);
        altered[0] ^= 1;
        return lc[decapsulate](dk, altered);
      });
      if (equal(other, sharedSecret)) throw fail(c, 'an altered ciphertext gave the same secret');
      needRejected(c, 'decapsulate of a truncated ciphertext', () =>
        lc[decapsulate](dk, ciphertext.slice(0, ciphertext.length - 1)),
      );
    });
  };
}

function rtKex(lc) {
  return (c) => {
    want(c, 1);
    const context = bytesArg(c, 0);
    withKeys((own) => {
      const sk = own(needOk(c, 'generate_key', () => lc.kexGenerateKey()));
      const pk = own(needOk(c, 'public_key', () => lc.kexPublicKey(sk)));
      const { message, sharedKey } = needOk(c, 'initiate', () => lc.kexInitiate(pk, context));
      if (message.length !== 1120) throw fail(c, `message is ${message.length} bytes`);
      const responder = needOk(c, 'respond', () => lc.kexRespond(sk, message, context));
      if (!equal(responder, sharedKey)) throw fail(c, 'the two sides derived different keys');
      const different = needOk(c, 'respond with another context', () => lc.kexRespond(sk, message, append(context, 0)));
      if (equal(different, sharedKey)) throw fail(c, 'another context gave the same key');
    });
  };
}

function rtKexX25519(lc) {
  return (c) => {
    want(c, 0);
    withKeys((own) => {
      const a = own(needOk(c, 'generate_key', () => lc.kexX25519GenerateKey()));
      const b = own(needOk(c, 'generate_key', () => lc.kexX25519GenerateKey()));
      const pa = own(needOk(c, 'public_key', () => lc.kexX25519PublicKey(a)));
      const pb = own(needOk(c, 'public_key', () => lc.kexX25519PublicKey(b)));
      const ab = needOk(c, 'diffie_hellman', () => lc.kexX25519DiffieHellman(a, pb));
      const ba = needOk(c, 'diffie_hellman', () => lc.kexX25519DiffieHellman(b, pa));
      if (!equal(ab, ba)) throw fail(c, 'the two sides derived different secrets');
    });
  };
}

// ---------------------------------------------------------------------------------------
// Sessions (the session vector file, D78)
// ---------------------------------------------------------------------------------------

/** The ops of the session vector file; everything else belongs to the primitives file. */
export const isSessionOp = (op) => op === 'rt_session' || op.startsWith('session_');

function sessionBundleIdentity(lc) {
  return (c) => {
    want(c, 1);
    const bundle = bytesArg(c, 0);
    withKeys((own) => {
      expectBytes(c, attempt(c, () => own(own(lc.SessionBundle.parse(bundle)).identityKey()).toBytes()));
    });
  };
}

function sessionIdentityFingerprint(lc) {
  return (c) => {
    want(c, 1);
    const bytes = bytesArg(c, 0);
    withKeys((own) => {
      expectBytes(c, attempt(c, () => lc.sessionIdentityFingerprint(own(lc.SessionIdentityKey.fromBytes(bytes)))));
    });
  };
}

function sessionMessageSessionId(lc) {
  return (c) => {
    want(c, 1);
    expectBytes(c, attempt(c, () => lc.sessionMessageSessionId(bytesArg(c, 0))));
  };
}

function sessionAccountAccept(lc) {
  return (c) => {
    want(c, 3);
    const envelope = bytesArg(c, 0);
    const message = bytesArg(c, 2);
    withKeys((own) => {
      const key = fixedKey(c, own, lc.XChaCha20Poly1305Key, 1);
      expectBytes(c, attempt(c, () => {
        const account = own(lc.SessionAccount.import(key, envelope));
        const accepted = account.accept(message);
        own(accepted.session);
        own(accepted.peer);
        return accepted.plaintext;
      }));
    });
  };
}

function sessionDecrypt(lc) {
  return (c) => {
    want(c, 3);
    const envelope = bytesArg(c, 0);
    const message = bytesArg(c, 2);
    withKeys((own) => {
      const key = fixedKey(c, own, lc.XChaCha20Poly1305Key, 1);
      expectBytes(c, attempt(c, () => own(lc.Session.import(key, envelope)).decrypt(message)));
    });
  };
}

function expectPlain(c, what, got, want) {
  if (!equal(got, want)) throw fail(c, `${what}: the plaintext differs`);
}

/** The round trip the vector file describes: the line names only the plaintext. */
function rtSession(lc) {
  return (c) => {
    want(c, 1);
    const pt = bytesArg(c, 0);
    if (c.expect !== 'OK') throw fail(c, `a round trip expects OK, not ${c.expect}`);
    withKeys((own) => {
      const alice = own(needOk(c, 'generate alice', () => lc.SessionAccount.generate()));
      const bob = own(needOk(c, 'generate bob', () => lc.SessionAccount.generate()));
      const bundles = needOk(c, 'bundles', () => bob.bundles(2));
      if (bundles.length !== 2 || bundles.some((b) => b.length !== 1909)) throw fail(c, 'two bundles of 1909 bytes expected');
      const bundle = own(needOk(c, 'parse bundle', () => lc.SessionBundle.parse(bundles[0])));
      // The runner plays the out-of-band check: Alice trusts the bundle's identity.
      const trusted = own(bundle.identityKey());
      const started = needOk(c, 'initiate', () => lc.Session.initiate(alice, bundle, trusted, pt));
      const as = own(started.session);
      const first = started.message;
      const second = needOk(c, 'encrypt second', () => as.encrypt(encoder.encode('second')));
      const third = needOk(c, 'encrypt third', () => as.encrypt(encoder.encode('third')));
      // Bob accepts the last, then decrypts the other two in reverse order.
      const accepted = needOk(c, 'accept', () => bob.accept(third));
      const bs = own(accepted.session);
      const peer = own(accepted.peer);
      const aliceKey = own(alice.identityKey());
      if (!equal(accepted.plaintext, encoder.encode('third'))) throw fail(c, 'accept gave the wrong plaintext');
      if (!equal(peer.toBytes(), aliceKey.toBytes())) throw fail(c, 'accept gave the wrong peer');
      expectPlain(c, 'decrypt second', needOk(c, 'decrypt second', () => bs.decrypt(second)), encoder.encode('second'));
      expectPlain(c, 'decrypt first', needOk(c, 'decrypt first', () => bs.decrypt(first)), pt);
      const ida = as.id();
      const idb = bs.id();
      if (!equal(ida, idb)) throw fail(c, 'the session ids differ');
      if (!equal(needOk(c, 'message session id', () => lc.sessionMessageSessionId(first)), ida)) {
        throw fail(c, 'the message session id differs from the session id');
      }
      needRejected(c, 'a second accept', () => bob.accept(third));
      // Bob replies; a one-bit change of the reply is refused.
      const reply = needOk(c, 'encrypt reply', () => bs.encrypt(encoder.encode('reply')));
      needRejected(c, 'decrypt of a flipped reply', () => as.decrypt(flipLast(reply)));
      expectPlain(c, 'decrypt reply', needOk(c, 'decrypt reply', () => as.decrypt(reply)), encoder.encode('reply'));
      // Export and import everything under a fresh key; the restored copies continue.
      const key = own(needOk(c, 'store key', () => lc.aeadGenerateKey()));
      const as2 = own(needOk(c, 'import alice', () => lc.Session.import(key, needOk(c, 'export alice', () => as.export(key)))));
      const bs2 = own(needOk(c, 'import bob', () => lc.Session.import(key, needOk(c, 'export bob', () => bs.export(key)))));
      const bob2 = own(needOk(c, 'import bob account', () => lc.SessionAccount.import(key, needOk(c, 'export bob account', () => bob.export(key)))));
      const ping = needOk(c, 'encrypt ping', () => as2.encrypt(encoder.encode('ping')));
      expectPlain(c, 'decrypt ping', needOk(c, 'decrypt ping', () => bs2.decrypt(ping)), encoder.encode('ping'));
      const pong = needOk(c, 'encrypt pong', () => bs2.encrypt(encoder.encode('pong')));
      expectPlain(c, 'decrypt pong', needOk(c, 'decrypt pong', () => as2.decrypt(pong)), encoder.encode('pong'));
      needRejected(c, 'the restored account accepting the first message', () => bob2.accept(first));
    });
  };
}

// ---------------------------------------------------------------------------------------
// Groups (the MLS vector file, D97)
// ---------------------------------------------------------------------------------------

/** The ops of the MLS vector file; everything else belongs to the other two files. */
export const isMlsOp = (op) => op === 'rt_mls' || op.startsWith('mls_');

function mlsMemberFingerprint(lc) {
  return (c) => {
    want(c, 2);
    const identity = bytesArg(c, 0);
    const key = bytesArg(c, 1);
    expectBytes(c, attempt(c, () => lc.mlsMemberFingerprint(identity, key)));
  };
}

function mlsKeyPackageInfo(lc) {
  return (c) => {
    want(c, 1);
    const keyPackage = bytesArg(c, 0);
    expectBytes(c, attempt(c, () => lc.mlsParseKeyPackage(keyPackage).fingerprint));
  };
}

const PROPOSAL = Symbol('proposal');

/**
 * Group import, then process: an application message gives its plaintext, a commit is merged
 * with no verified fingerprints and gives the new epoch's authenticator, a proposal is a
 * refusal.
 */
function mlsGroupProcess(lc) {
  return (c) => {
    want(c, 3);
    const envelope = bytesArg(c, 0);
    const message = bytesArg(c, 2);
    withKeys((own) => {
      const result = attempt(c, () => {
        const key = fixedKey(c, own, lc.XChaCha20Poly1305Key, 1);
        const group = own(lc.MlsGroup.import(key, envelope));
        const processed = group.process(message);
        if (processed.kind === 'application') return processed.plaintext;
        if (processed.kind === 'commit') {
          group.mergeStaged([]);
          return group.epochAuthenticator();
        }
        return PROPOSAL;
      });
      expectBytes(c, result.value === PROPOSAL ? { code: 1 } : result);
    });
  };
}

/** A member with a group, a client and a fingerprint, for the round trip. */
function mlsSide(c, own, lc, name) {
  const client = own(needOk(c, `generate ${name}`, () => lc.MlsClient.generate(encoder.encode(name))));
  const fingerprint = needOk(c, `fingerprint ${name}`, () => client.fingerprint());
  return { client, fingerprint, group: null };
}

/** `sender` encrypts `text`; each receiver refuses a one-bit change first, then reads it. */
function mlsSend(c, sender, receivers, text) {
  const message = needOk(c, 'encrypt', () => sender.encrypt(text));
  for (const receiver of receivers) {
    needRejected(c, 'a one-bit change', () => receiver.process(flipLast(message)));
    const processed = needOk(c, 'process', () => receiver.process(message));
    if (processed.kind !== 'application' || !equal(processed.plaintext, text)) throw fail(c, 'a plaintext differs');
  }
}

/** `receiver` processes the commit and merges it with no fingerprints. */
function mlsCommit(c, receiver, commit) {
  const processed = needOk(c, 'process a commit', () => receiver.process(commit));
  if (processed.kind !== 'commit') throw fail(c, `a commit was processed as ${processed.kind}`);
  needOk(c, 'merge', () => receiver.mergeStaged([]));
  return processed.commit.removesSelf;
}

function mlsSameAuthenticator(c, a, b) {
  if (!equal(a.epochAuthenticator(), b.epochAuthenticator())) throw fail(c, 'the epoch authenticators differ');
}

/** The round trip the vector file describes: the line names only the plaintext. */
function rtMls(lc) {
  return (c) => {
    want(c, 1);
    const pt = bytesArg(c, 0);
    if (c.expect !== 'OK') throw fail(c, `a round trip expects OK, not ${c.expect}`);
    withKeys((own) => {
      const alice = mlsSide(c, own, lc, 'alice');
      const bob = mlsSide(c, own, lc, 'bob');
      const carol = mlsSide(c, own, lc, 'carol');
      // The runner plays the out-of-band check: each key package is trusted by its member's own
      // fingerprint, which `add` compares.
      const packages = [bob, carol].map((side) => needOk(c, 'key package', () => side.client.keyPackages(1))[0]);
      packages.forEach((kp, i) => {
        const info = needOk(c, 'parse', () => lc.mlsParseKeyPackage(kp));
        if (!equal(info.fingerprint, [bob, carol][i].fingerprint)) throw fail(c, "a key package's fingerprint differs");
      });
      const ga = own(needOk(c, 'create', () => lc.MlsGroup.create(alice.client)));
      const out = needOk(c, 'add', () => ga.add(packages, [bob.fingerprint, carol.fingerprint]));
      if (out.welcome === undefined) throw fail(c, 'the commit has no Welcome');
      needOk(c, 'confirm', () => ga.confirmCommit());
      for (const side of [bob, carol]) {
        const pending = own(needOk(c, 'join', () => side.client.join(out.welcome)));
        side.group = own(needOk(c, 'accept', () => pending.accept(side.client, alice.fingerprint)));
      }
      const [gb, gc] = [bob.group, carol.group];
      mlsSameAuthenticator(c, ga, gb);
      mlsSameAuthenticator(c, ga, gc);
      // Three messages each way, built from the plaintext and a counter.
      for (let i = 0; i < 3; i++) {
        const text = Uint8Array.from([...pt, i]);
        mlsSend(c, ga, [gb, gc], text);
        mlsSend(c, gb, [ga, gc], text);
        mlsSend(c, gc, [ga, gb], text);
      }
      // Alice removes Carol; Bob merges it and Carol learns she is out.
      const removal = needOk(c, 'remove', () => ga.remove([gc.leafIndex()]));
      if (mlsCommit(c, gb, removal.commit)) throw fail(c, 'Bob was told he is removed');
      if (!mlsCommit(c, gc, removal.commit) || gc.isActive()) throw fail(c, 'Carol did not learn she is out');
      needOk(c, 'confirm', () => ga.confirmCommit());
      if (needOk(c, 'members', () => ga.members()).length !== 2) throw fail(c, 'Alice does not have two members');
      if (attempt(c, () => gc.encrypt(encoder.encode('late'))).code === undefined) throw fail(c, 'Carol could still send');
      // Bob updates his key; Alice merges it.
      const update = needOk(c, 'self update', () => gb.selfUpdate());
      if (mlsCommit(c, ga, update.commit)) throw fail(c, 'Alice was told she is removed');
      needOk(c, 'confirm', () => gb.confirmCommit());
      mlsSameAuthenticator(c, ga, gb);
      if (!needOk(c, 'members', () => gb.members()).some((m) => equal(m.fingerprint, bob.fingerprint))) {
        throw fail(c, "Bob's fingerprint is not among the members");
      }
      // Export and import everything under a fresh key; the restored groups continue.
      const key = own(needOk(c, 'store key', () => lc.aeadGenerateKey()));
      const alice2 = own(needOk(c, 'import client', () => lc.MlsClient.import(key, needOk(c, 'export client', () => alice.client.export(key)))));
      if (!equal(alice2.fingerprint(), alice.fingerprint)) throw fail(c, 'the restored client has another fingerprint');
      const ga2 = own(needOk(c, 'import alice group', () => lc.MlsGroup.import(key, needOk(c, 'export alice group', () => ga.export(key)))));
      const gb2 = own(needOk(c, 'import bob group', () => lc.MlsGroup.import(key, needOk(c, 'export bob group', () => gb.export(key)))));
      for (const [from, to, text] of [[ga2, gb2, 'ping'], [gb2, ga2, 'pong']]) {
        const message = needOk(c, text, () => from.encrypt(encoder.encode(text)));
        const processed = needOk(c, `read ${text}`, () => to.process(message));
        if (processed.kind !== 'application' || decoder.decode(processed.plaintext) !== text) {
          throw fail(c, 'the restored groups did not continue');
        }
      }
    });
  };
}

// ---------------------------------------------------------------------------------------
// Pairing (the pairing vector file)
// ---------------------------------------------------------------------------------------

/** The ops of the pairing vector file. */
export const isPairingOp = (op) => op === 'rt_pairing' || op.startsWith('pairing_');

/** The ops of the signature and MAC file (ML-DSA-44, ES256, HMAC-SHA-512 and HMAC-SHA-1). */
const signMacOpNames = new Set([
  'mac_hmac_sha512_compute',
  'mac_hmac_sha512_verify',
  'mac_legacy_hmac_sha1_compute',
  'mac_legacy_hmac_sha1_verify',
  'sign_mldsa44_verifying_key', // gitleaks:allow (an op name, not a key)
  'sign_mldsa44_verify',
  'sign_ecdsa_p256_signing_key_import',
  'sign_ecdsa_p256_verifying_key_import',
  'sign_ecdsa_p256_verifying_key',
  'sign_ecdsa_p256_verify',
  'rt_sign_mldsa44',
  'rt_sign_ecdsa_p256',
]);
export const isSignMacOp = (op) => signMacOpNames.has(op);

/** Key import: the key is checked then, so a bad one is refused (ERR:1) and nothing else runs. */
function keyImport(lc, keyClass) {
  return (c) => {
    want(c, 1);
    const key = bytesArg(c, 0);
    withKeys((own) => {
      expectStatus(c, attempt(c, () => {
        own(lc[keyClass].fromBytes(key));
      }));
    });
  };
}

function es256VerifyingKey(lc) {
  return (c) => {
    want(c, 1);
    const bytes = bytesArg(c, 0);
    withKeys((own) => {
      expectBytes(c, attempt(c, () => {
        const sk = own(lc.EcdsaP256SigningKey.fromBytes(bytes));
        return own(lc.signEcdsaP256VerifyingKey(sk)).toBytes();
      }));
    });
  };
}

function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** The four values of a confirmed exchange as bytes, each from an object of its own. */
function pairingValues(own, confirmed) {
  return {
    send: own(confirmed.sendKey()).exposeSecret(),
    receive: own(confirmed.receiveKey()).exposeSecret(),
    comparison: own(confirmed.comparisonSecret()).exposeSecret(),
    saved: own(confirmed.savedKey()).exposeSecret(),
  };
}

function pairingRespond(lc) {
  return (c) => {
    want(c, 8);
    const kind = sizeArg(c, 1);
    if (kind !== 1 && kind !== 2) throw fail(c, `kind ${kind}`);
    const message = bytesArg(c, 2);
    const pskId = bytesArg(c, 4);
    const context = bytesArg(c, 5);
    const hash = bytesArg(c, 6);
    const peerTag = bytesArg(c, 7);
    withKeys((own) => {
      const key = fixedKey(c, own, lc.MlKem1024DecapsulationKey, 0);
      const psk = fixedKey(c, own, kind === 1 ? lc.PairingOneTimeSecret : lc.PairingSavedKey, 3);
      expectBytes(c, attempt(c, () => {
        const responder = own(lc.PairingResponder.fromKey(key));
        const exchange = own(kind === 1
          ? responder.respond(message, psk, pskId, context)
          : responder.respondReconnect(message, psk, pskId, context));
        const unconfirmed = own(exchange.bindTranscript(hash));
        const tag = unconfirmed.confirmationTag();
        const confirmed = own(unconfirmed.confirm(peerTag));
        const values = pairingValues(own, confirmed);
        return concat([tag, values.send, values.receive, values.comparison, values.saved]);
      }));
    });
  };
}

/**
 * One exchange with a fresh responder: a first pairing with `secret`, or a reconnect with the
 * two saved keys when `secret` is null. Both sides bind the SHA-512 of the message sent.
 * `flip` is null, or 'message' or 'tag' to change one bit of the message the responder reads or
 * of the responder's tag: the initiator's `confirm` must then refuse, and null is returned.
 */
function pairingExchange(c, lc, own, { secret, mine, theirs, pskId, context, flip }) {
  const responder = own(needOk(c, 'generate', () => lc.PairingResponder.generate()));
  const publicKey = own(needOk(c, 'public_key', () => responder.publicKey()));
  const started = needOk(c, 'initiate', () => secret !== null
    ? lc.pairingInitiate(publicKey, secret, pskId, context)
    : lc.pairingInitiateReconnect(publicKey, mine, pskId, context));
  const initiatorExchange = own(started.exchange);
  if (started.message.length !== 1572) throw fail(c, `message is ${started.message.length} bytes`);
  const received = flip === 'message' ? flipLast(started.message) : started.message;
  const responderExchange = own(needOk(c, 'respond', () => secret !== null
    ? responder.respond(received, secret, pskId, context)
    : responder.respondReconnect(received, theirs, pskId, context)));
  const hash = needOk(c, 'hash', () => lc.hashSha512Digest(started.message));
  const initiator = own(needOk(c, 'bind (initiator)', () => initiatorExchange.bindTranscript(hash)));
  const answerer = own(needOk(c, 'bind (responder)', () => responderExchange.bindTranscript(hash)));
  const initiatorTag = needOk(c, 'tag (initiator)', () => initiator.confirmationTag());
  const responderTag = needOk(c, 'tag (responder)', () => answerer.confirmationTag());
  if (flip !== null) {
    const tag = flip === 'tag' ? flipLast(responderTag) : responderTag;
    needRejected(c, `confirm after a changed ${flip}`, () => initiator.confirm(tag));
    return null;
  }
  return [
    own(needOk(c, 'confirm (initiator)', () => initiator.confirm(responderTag))),
    own(needOk(c, 'confirm (responder)', () => answerer.confirm(initiatorTag))),
  ];
}

/** Checks that the two confirmed sides agree: each one's send key is the other's receive key. */
function pairingAgreement(c, own, [initiator, responder]) {
  const a = pairingValues(own, initiator);
  const b = pairingValues(own, responder);
  if (!equal(a.send, b.receive) || !equal(a.receive, b.send)) throw fail(c, 'the direction keys differ');
  if (equal(a.send, a.receive)) throw fail(c, 'both directions have one key');
  if (!equal(a.comparison, b.comparison)) throw fail(c, 'the comparison secrets differ');
  if (!equal(a.saved, b.saved)) throw fail(c, 'the saved keys differ');
}

/** The round trip the vector file describes: the line names only `psk_id` and the context. */
function rtPairing(lc) {
  return (c) => {
    want(c, 2);
    const pskId = bytesArg(c, 0);
    const context = bytesArg(c, 1);
    if (c.expect !== 'OK') throw fail(c, `a round trip expects OK, not ${c.expect}`);
    withKeys((own) => {
      const secret = own(needOk(c, 'secret', () => lc.pairingGenerateOneTimeSecret()));
      const first = { secret, mine: null, theirs: null, pskId, context };
      const sides = pairingExchange(c, lc, own, { ...first, flip: null });
      pairingAgreement(c, own, sides);
      const [mine, theirs] = sides.map((side) => own(side.savedKey()));
      pairingAgreement(c, own, pairingExchange(c, lc, own, { secret: null, mine, theirs, pskId, context, flip: null }));
      pairingExchange(c, lc, own, { ...first, flip: 'message' });
      pairingExchange(c, lc, own, { ...first, flip: 'tag' });
    });
  };
}

// ---------------------------------------------------------------------------------------
// The table and the driver
// ---------------------------------------------------------------------------------------

/** The dispatcher: every op of the vector file, over the package namespace `lc`. */
export function operations(lc) {
  const mac = macOps(lc, 'macCompute', 'macVerify');
  const hmac = macOps(lc, 'macHmacSha256Compute', 'macHmacSha256Verify');
  const sha512 = macOps(lc, 'macHmacSha512Compute', 'macHmacSha512Verify', 'HmacSha512Key');
  const sha1 = macOps(lc, 'macLegacyHmacSha1Compute', 'macLegacyHmacSha1Verify', 'LegacyHmacSha1Key');
  const signSuites = [
    ['', 'MlDsa65', 'sign', 3309],
    ['_mldsa65', 'MlDsa65', 'signMldsa65', 3309],
    ['_mldsa87', 'MlDsa87', 'signMldsa87', 4627],
    ['_mldsa44', 'MlDsa44', 'signMldsa44', 2420],
    ['_ed25519', 'Ed25519', 'signEd25519', 64],
  ];
  const kemSuites = [
    ['', 'XWing', 'kem', 1120],
    ['_xwing', 'XWing', 'kemXwing', 1120],
    ['_mlkem768', 'MlKem768', 'kemMlkem768', 1088],
    ['_mlkem1024', 'MlKem1024', 'kemMlkem1024', 1568],
  ];
  const ops = {
    aead_open: aeadOpen(lc, 'aeadOpen', 'XChaCha20Poly1305Key'),
    aead_xchacha20poly1305_open: aeadOpen(lc, 'aeadXchacha20poly1305Open', 'XChaCha20Poly1305Key'),
    aead_aes256gcm_open: aeadOpen(lc, 'aeadAes256gcmOpen', 'Aes256GcmKey'),
    hash_digest: hashOp(lc, 'hashDigest'),
    hash_sha256_digest: hashOp(lc, 'hashSha256Digest'),
    hash_sha512_digest: hashOp(lc, 'hashSha512Digest'),
    hash_sha3_256_digest: hashOp(lc, 'hashSha3256Digest'),
    hash_blake3_digest: hashOp(lc, 'hashBlake3Digest'),
    mac_compute: mac.compute,
    mac_verify: mac.verify,
    mac_hmac_sha256_compute: hmac.compute,
    mac_hmac_sha256_verify: hmac.verify,
    kdf_derive: kdfDerive(lc, 'kdfDerive'),
    kdf_hkdf_sha256_derive: kdfDerive(lc, 'kdfHkdfSha256Derive'),
    kdf_hkdf_sha256_extract: (c) => {
      want(c, 2);
      withKeys((own) => {
        expectBytes(c, attempt(c, () => own(lc.kdfHkdfSha256Extract(bytesArg(c, 0), bytesArg(c, 1))).exposeSecret()));
      });
    },
    kdf_hkdf_sha256_expand: (c) => {
      want(c, 3);
      withKeys((own) => {
        const prk = fixedKey(c, own, lc.HkdfSha256Prk, 0);
        expectBytes(c, attempt(c, () => lc.kdfHkdfSha256Expand(prk, bytesArg(c, 1), sizeArg(c, 2))));
      });
    },
    password_verify: passwordVerify(lc, 'passwordVerify'),
    password_argon2id_verify: passwordVerify(lc, 'passwordArgon2idVerify'),
    sign_ed25519_sign: (c) => {
      want(c, 2);
      const msg = bytesArg(c, 1);
      withKeys((own) => {
        const sk = fixedKey(c, own, lc.Ed25519SigningKey, 0);
        expectBytes(c, attempt(c, () => lc.signEd25519Sign(sk, msg)));
      });
    },
    kex_public_key: publicKeyOf(lc, 'XWingDecapsulationKey', 'kexPublicKey'),
    kex_respond: (c) => {
      want(c, 3);
      const message = bytesArg(c, 1);
      const context = bytesArg(c, 2);
      withKeys((own) => {
        const sk = fixedKey(c, own, lc.XWingDecapsulationKey, 0);
        expectBytes(c, attempt(c, () => lc.kexRespond(sk, message, context)));
      });
    },
    kex_x25519_public_key: publicKeyOf(lc, 'X25519SecretKey', 'kexX25519PublicKey'),
    kex_x25519_diffie_hellman: (c) => {
      want(c, 2);
      withKeys((own) => {
        const sk = fixedKey(c, own, lc.X25519SecretKey, 0);
        const peer = fixedKey(c, own, lc.X25519PublicKey, 1);
        expectBytes(c, attempt(c, () => lc.kexX25519DiffieHellman(sk, peer)));
      });
    },
    sealed_public_key: publicKeyOf(lc, 'XWingDecapsulationKey', 'sealedPublicKey'),
    sealed_open: (c) => {
      want(c, 3);
      const box = bytesArg(c, 1);
      const aad = bytesArg(c, 2);
      withKeys((own) => {
        const sk = fixedKey(c, own, lc.XWingDecapsulationKey, 0);
        expectBytes(c, attempt(c, () => lc.sealedOpen(sk, box, aad)));
      });
    },
    error_message: (c) => {
      want(c, 1);
      const code = sizeArg(c, 0);
      const text = lc.errorMessage(code);
      const got = text === undefined ? '-' : hex(encoder.encode(text));
      if (got !== c.expect) throw fail(c, `message hex ${got}, expected ${c.expect}`);
    },
    rt_aead: rtAead(lc, { gen: 'aeadGenerateKey', seal: 'aeadSeal', open: 'aeadOpen', overhead: 43 }),
    rt_aead_xchacha20poly1305: rtAead(lc, {
      gen: 'aeadXchacha20poly1305GenerateKey',
      seal: 'aeadXchacha20poly1305Seal',
      open: 'aeadXchacha20poly1305Open',
      overhead: 43,
    }),
    rt_aead_aes256gcm: rtAead(lc, {
      gen: 'aeadAes256gcmGenerateKey',
      seal: 'aeadAes256gcmSeal',
      open: 'aeadAes256gcmOpen',
      overhead: 31,
    }),
    rt_mac: rtMac(lc, { gen: 'macGenerateKey', compute: 'macCompute', verify: 'macVerify' }),
    rt_mac_hmac_sha256: rtMac(lc, {
      gen: 'macHmacSha256GenerateKey',
      compute: 'macHmacSha256Compute',
      verify: 'macHmacSha256Verify',
    }),
    rt_password: rtPassword(lc, { hash: 'passwordHash', verify: 'passwordVerify' }),
    rt_password_argon2id: rtPassword(lc, { hash: 'passwordArgon2idHash', verify: 'passwordArgon2idVerify' }),
    rt_sealed: rtSealed(lc),
    rt_kex: rtKex(lc),
    rt_kex_x25519: rtKexX25519(lc),
    session_bundle_identity: sessionBundleIdentity(lc),
    session_identity_fingerprint: sessionIdentityFingerprint(lc),
    session_message_session_id: sessionMessageSessionId(lc),
    session_account_accept: sessionAccountAccept(lc),
    session_decrypt: sessionDecrypt(lc),
    rt_session: rtSession(lc),
    mls_member_fingerprint: mlsMemberFingerprint(lc),
    mls_key_package_info: mlsKeyPackageInfo(lc),
    mls_group_process: mlsGroupProcess(lc),
    rt_mls: rtMls(lc),
    pairing_respond: pairingRespond(lc),
    rt_pairing: rtPairing(lc),
    mac_hmac_sha512_compute: sha512.compute,
    mac_hmac_sha512_verify: sha512.verify,
    mac_legacy_hmac_sha1_compute: sha1.compute,
    mac_legacy_hmac_sha1_verify: sha1.verify,
    sign_ecdsa_p256_signing_key_import: keyImport(lc, 'EcdsaP256SigningKey'),
    sign_ecdsa_p256_verifying_key_import: keyImport(lc, 'EcdsaP256VerifyingKey'),
    sign_ecdsa_p256_verifying_key: es256VerifyingKey(lc),
    sign_ecdsa_p256_verify: signVerify(lc, 'EcdsaP256VerifyingKey', 'signEcdsaP256Verify'),
    rt_sign_ecdsa_p256: rtSign(lc, {
      gen: 'signEcdsaP256GenerateKey',
      verifying: 'signEcdsaP256VerifyingKey',
      sign: 'signEcdsaP256Sign',
      verify: 'signEcdsaP256Verify',
      maxSigLen: 72,
    }),
  };
  for (const [suffix, cls, fn, sigLen] of signSuites) {
    ops[`sign${suffix}_verifying_key`] = signVerifyingKey(lc, `${cls}SigningKey`, `${fn}VerifyingKey`);
    ops[`sign${suffix}_verify`] = signVerify(lc, `${cls}VerifyingKey`, `${fn}Verify`);
    ops[`rt_sign${suffix}`] = rtSign(lc, {
      gen: `${fn}GenerateKey`,
      verifying: `${fn}VerifyingKey`,
      sign: `${fn}Sign`,
      verify: `${fn}Verify`,
      sigLen,
    });
  }
  for (const [suffix, cls, fn, ctLen] of kemSuites) {
    ops[`kem${suffix}_encapsulation_key`] = kemEncapsulationKey(lc, `${cls}DecapsulationKey`, `${fn}EncapsulationKey`);
    ops[`kem${suffix}_decapsulate`] = kemDecapsulate(lc, `${cls}DecapsulationKey`, `${fn}Decapsulate`);
    ops[`rt_kem${suffix}`] = rtKem(lc, {
      gen: `${fn}GenerateKey`,
      ek: `${fn}EncapsulationKey`,
      encapsulate: `${fn}Encapsulate`,
      decapsulate: `${fn}Decapsulate`,
      ctLen,
    });
  }
  return ops;
}

/** Splits a non-comment line into its tokens: at least `<op> <case-id> <expect>`. */
export function parseLine(line) {
  const tokens = line.split(' ');
  if (tokens.length < 3 || tokens.some((t) => t === '')) {
    throw new CaseFailure(`fewer than three tokens, or an empty token, in ${JSON.stringify(line)}`);
  }
  return { op: tokens[0], id: tokens[1], args: tokens.slice(2, -1), expect: tokens[tokens.length - 1] };
}

/** Runs one line; throws on any failure, an unknown op included. */
export function runLine(ops, line) {
  const c = parseLine(line);
  const run = Object.hasOwn(ops, c.op) ? ops[c.op] : undefined;
  if (run === undefined) throw fail(c, 'unknown op');
  run(c);
}

/** The non-comment lines of the vector file's text. */
export function caseLines(text) {
  return text.split('\n').filter((line) => line !== '' && !line.startsWith('#'));
}

/**
 * Runs every non-comment line selected by `include(op)` (all by default). Returns
 * `{ ran, total, failures }`; a caller asserts `ran === total`, `failures.length === 0` and
 * that `total` is the number of lines it expected.
 */
export function runVectors(lc, text, include = () => true) {
  const ops = operations(lc);
  const lines = caseLines(text).filter((line) => include(line.split(' ', 1)[0]));
  const failures = [];
  let ran = 0;
  for (const line of lines) {
    try {
      runLine(ops, line);
      ran++;
    } catch (error) {
      failures.push(String(error?.message ?? error));
    }
  }
  return { ran, total: lines.length, failures, ops: Object.keys(ops) };
}
