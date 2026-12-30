// Task `pair-devices`: two devices that share a 48-byte secret agree on keys, confirm each
// other and reconnect later (HPKE PSK mode, ML-KEM-1024) (TypeScript).
//
// The same scenario as examples/pair-devices/rust/main.rs. Both roles run in one process here;
// in a real application the responder shows its public key and the one-time secret over a
// channel an attacker cannot read (a QR code), and only public data travels after that.
//
// Secrets: every wasm object is freed (zeroized in wasm memory) and every Uint8Array copy of a
// secret is overwritten with fill(0) before the program ends; nothing secret is printed. A
// consumed object is freed too.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();
const pskId = encoder.encode('desktop-1'); // the pre-shared key's public name
const context = encoder.encode('example protocol v1'); // the protocol and its version

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`pair-devices: ${what}`);
  }
}

/** Runs `f` and returns the error it throws; fails if it does not throw. */
function failureOf(f: () => unknown): { name: string; code: number } {
  try {
    f();
  } catch (error) {
    const { name, code } = error as { name: string; code: number };
    return { name, code };
  }
  throw new Error('pair-devices: expected a LunecryptoError, but the call succeeded');
}

const secrets: Uint8Array[] = []; // copies in JS memory, overwritten at the end
const objects: { free(): void }[] = []; // wasm objects, freed at the end

function own<T extends { free(): void }>(object: T): T {
  objects.push(object);
  return object;
}

/** The application's transcript: the public key, the message, the names of the initiating
 * and the responding device (in that order), both sides' nonces and `psk_id`, each with its
 * length. Its SHA-512 is what both sides bind. Without the names, a device that can take both
 * roles can be relayed into pairing with itself. */
function transcriptHash(
  publicKey: Uint8Array,
  message: Uint8Array,
  initiatorDevice: string,
  responderDevice: string,
): Uint8Array {
  const parts = [
    publicKey,
    message,
    encoder.encode(initiatorDevice),
    encoder.encode(responderDevice),
    encoder.encode('initiator nonce'),
    encoder.encode('responder nonce'),
    pskId,
  ];
  const label = encoder.encode('example pairing v1');
  const bytes = new Uint8Array(parts.reduce((n, part) => n + 8 + part.length, label.length));
  bytes.set(label);
  let at = label.length;
  for (const part of parts) {
    new DataView(bytes.buffer).setBigUint64(at, BigInt(part.length));
    bytes.set(part, at + 8);
    at += 8 + part.length;
  }
  return lc.hashSha512Digest(bytes);
}

/** A first pairing (`secret`) or a reconnect (`saved`, one copy per side) with a new
 * responder. `responderSecret` is what the responder believes the one-time secret is. */
function pairUp(
  keys:
    | { secret: lc.PairingOneTimeSecret; responderSecret: lc.PairingOneTimeSecret }
    | { saved: lc.PairingSavedKey; responderSaved: lc.PairingSavedKey },
): { initiator: lc.PairingConfirmed; responder: lc.PairingConfirmed } {
  // The responder makes a key pair for this one exchange and shows the public key.
  const responder = own(lc.PairingResponder.generate());
  const publicKey = own(responder.publicKey());

  // The initiator sends one message of 1572 bytes; the responder reads it once.
  const started = 'secret' in keys
    ? lc.pairingInitiate(publicKey, keys.secret, pskId, context)
    : lc.pairingInitiateReconnect(publicKey, keys.saved, pskId, context);
  const initiatorExchange = own(started.exchange);
  check(started.message.length === 1572, `message is ${started.message.length} bytes`);
  const responderExchange = own(
    'secret' in keys
      ? responder.respond(started.message, keys.responderSecret, pskId, context)
      : responder.respondReconnect(started.message, keys.responderSaved, pskId, context),
  );

  // Both sides bind the transcript hash, send each other their tag and check it.
  // The names are the initiating and the responding device: each side fills in its own role
  // from its own identity, and the other from the device it expects.
  const hash = transcriptHash(publicKey.toBytes(), started.message, 'phone-7', 'desktop-1');
  const initiator = own(initiatorExchange.bindTranscript(hash));
  const answerer = own(responderExchange.bindTranscript(hash));
  const initiatorTag = initiator.confirmationTag();
  const responderTag = answerer.confirmationTag();
  return {
    initiator: own(initiator.confirm(responderTag)),
    responder: own(answerer.confirm(initiatorTag)),
  };
}

/** Seals with one side's send key and opens with the other side's receive key. */
function useKeys(initiator: lc.PairingConfirmed, responder: lc.PairingConfirmed): void {
  const sendKey = own(initiator.sendKey());
  const receiveKey = own(responder.receiveKey());
  const sealed = lc.aeadSeal(sendKey, encoder.encode('hello'), new Uint8Array(0));
  const opened = lc.aeadOpen(receiveKey, sealed, new Uint8Array(0));
  secrets.push(opened);
  check(opened.length === 5, 'the opened message has the wrong length');
}

/** The application's comparison code, made from the comparison secret. The format is the
 * application's; this one shows 80 bits of the secret as five groups of four hex digits. A
 * short code can be ground by an attacker who knows the one-time secret. */
function comparisonCode(confirmed: lc.PairingConfirmed): string {
  const comparison = own(confirmed.comparisonSecret()).exposeSecret();
  secrets.push(comparison);
  const view = new DataView(comparison.buffer, comparison.byteOffset);
  return [0, 2, 4, 6, 8].map((at) => view.getUint16(at).toString(16).padStart(4, '0')).join(' ');
}

try {
  // The one-time secret, shown with the public key (a QR code).
  const secret = own(lc.pairingGenerateOneTimeSecret());
  const first = pairUp({ secret, responderSecret: secret });

  // In a first pairing, both sides show a long code made from the comparison secret, and
  // neither uses nor stores a key until the user accepted it.
  check(comparisonCode(first.initiator) === comparisonCode(first.responder), 'the codes differ');

  // The user accepted the code: now the direction keys protect data, and each side stores its
  // saved key somewhere protected.
  useKeys(first.initiator, first.responder);
  const saved = own(first.initiator.savedKey());
  const responderSaved = own(first.responder.savedKey());

  // Later: a reconnect, with a new responder and the saved key both kept.
  const again = pairUp({ saved, responderSaved });
  useKeys(again.initiator, again.responder);

  // A wrong secret is no error when the message is read: it fails at `confirm`.
  const wrong = own(lc.pairingGenerateOneTimeSecret());
  const refused = failureOf(() => pairUp({ secret, responderSecret: wrong }));
  check(
    refused.name === 'LunecryptoError' && refused.code === lc.ErrorCode.Rejected,
    'a wrong secret must be Rejected',
  );
  console.log('pair-devices: ok');
} finally {
  for (const copy of secrets) {
    copy.fill(0);
  }
  for (const object of objects) {
    object.free();
  }
}
