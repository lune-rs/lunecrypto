# Rules for code that uses lunecrypto

Short do and never lists for an agent (or a person) writing code against the library. Every
rule has a reason, and the [which-function page](choose.md) and the [error page](errors.md)
cover the rest.

## Do

- **Import only from `lunecrypto`.** The facade is the whole public API. `lunecrypto-core` and
  `lunecrypto-backend-rustcrypto` are implementation crates; do not name them, and never name a
  cryptography crate such as `sha2` or `chacha20poly1305`.
- **Start from the default function.** `aead::seal` and `aead::open` (XChaCha20-Poly1305),
  `hash::digest` (SHA-256), `mac::compute` and `mac::verify` (HMAC-SHA-256), `kdf::derive`
  (HKDF-SHA-256), `password::hash` and `password::verify` (Argon2id), `kem::encapsulate` and
  `kem::decapsulate` (X-Wing, a hybrid of X25519 and ML-KEM-768), `sign::sign` and
  `sign::verify` (ML-DSA-65), `sealed::seal` and `sealed::open` (a message to a public key),
  `kex::initiate` and `kex::respond` (a key between two parties). They are the recommended
  algorithms, and the explicit submodules exist only for protocols that name an algorithm
  (`kex::x25519` is the raw X25519 function).
- **To encrypt a message to someone's public key, use `sealed::seal`, not `kem` plus your own
  glue.** `sealed` is HPKE (RFC 9180) in a versioned box; `kem` leaves the key derivation and the
  encryption to you. Keep the box whole. A sealed box is not a signature and does not say who sent
  it.
- **Put the protocol name, its version and both parties' identities in the `context` of
  `kex::initiate` and `kex::respond`.** The context is bound into the key. Both sides must pass the
  same bytes, or they derive different keys without an error.
- **Use `pairing`, not `kex`, when both devices already share a random secret and each must know
  the other got the same keys.** `kex` has no shared secret and confirms nothing; `pairing` takes a
  48-byte secret and gives no key until a confirmation tag is accepted.
- **Generate keys with `generate_key()`.** It draws from the operating system. A key built with
  `from_bytes` or `try_from_slice` must itself come from a secure source.
- **Bind context with the `aad` argument.** `seal` and `open` take additional authenticated
  data. Put the header, the record id or the protocol version there; `open` fails if it differs.
- **Treat `Error::Rejected` as the only signal from `open` and `verify`.** It covers a wrong key,
  a wrong `aad`, a damaged or truncated box, a box from the other suite and a bad tag, and it does
  not say which. Do not try to tell the causes apart, and do not retry with other inputs to find
  out.
- **Keep secrets in `Secret` and `SecretVec`.** `open` and `kdf::derive` return `SecretVec`, which
  is zeroized on drop. Read it with `expose_secret()` as late as possible and do not copy it into
  a buffer that is not zeroized.
- **Pick AES-256-GCM only when a protocol, standard or compliance rule names it.** Use
  `aead::aes256gcm`, and retire a key before it seals 2^32 messages (random 96-bit nonces).
- **Give each use of one secret its own HKDF `info`.** Two derivations with the same `info` give
  the same key. Use a distinct, versioned string such as `"myapp v1 session key"`.
- **Inject randomness only in tests.** `*_with_rng(rng, ..)` takes a deterministic or failing
  `Rng` for reproducible output and for the `Error::Rng` path. Production code calls the plain
  function, which uses `OsRng`.
- **Store the box as it is.** The output of `seal` is self-describing (version, suite, nonce,
  ciphertext, tag). Keep and transmit it whole; see [formats](formats.md).
- **Store a password with `password::hash`, and keep the string it returns as it is.** It is a
  standard Argon2id PHC string that holds the salt and the costs. Check a login attempt with
  `password::verify`, which refuses any stored string outside its bounds (see
  [formats](formats.md)). Do not edit the string or build one by hand.
- **Use a KEM's shared secret only through a KDF or an AEAD.** `kem::encapsulate` and
  `kem::decapsulate` give 32 bytes of key material, not a ready key for a protocol. Derive keys
  with `kdf::derive`, and put your protocol context (for example the ciphertext and both public
  keys) and one purpose per key in `info`. A modified ciphertext
  does not make `decapsulate` fail: it gives a different secret (implicit rejection), so the
  mismatch must show up in the next authenticated step, as `Rejected` from `open`.
- **Check where a `VerifyingKey` came from before you trust a signature.** `verify` proves that
  the holder of the matching signing key made the message, not who that holder is. Take the
  verifying key from a channel you already trust (a pinned key, a certificate chain you check,
  your own database), never from the message that it verifies. The same goes for an
  `EncapsulationKey` and an X25519 `PublicKey`.
- **Choose the signature on purpose.** `sign::sign` is ML-DSA-65 (FIPS 204, post-quantum): its
  signatures are 3309 bytes and its verifying keys 1952 bytes, and its implementation, the
  `ml-dsa` crate, has never been independently audited (see [security](security.md)). Prefer
  ML-DSA wherever the other side accepts it. NIST deprecated Ed25519 and P-256 on 2026-12-30
  and disallows new signatures with them after 2027; ML-DSA is the replacement. Pick `sign::ed25519` (64-byte signatures, 32-byte keys) only where ML-DSA cannot go: size
  matters (tokens, QR codes, constrained links), a verifier you do not control accepts only
  Ed25519, or an audited classical implementation is required; it is not post-quantum. Use
  `sign::mldsa44` when a protocol names ML-DSA-44 and `sign::mldsa87` when a protocol names
  security category 5. There is no hybrid signature in this release.
- **Use ES256 (`sign::ecdsa_p256`) only when the other side does not accept ML-DSA.** It is there
  for compatibility: its crates are not audited, nonce material stays in memory after signing and
  constant-time behaviour is not proven (see [security](security.md)).
- **Use `mac::legacy_hmac_sha1` only for one-time codes** (HOTP, TOTP). Everything else starts from
  `mac::compute`. The application truncates the tag to a code, compares codes in constant time,
  limits attempts and refuses a code that was already used.
- **Know what sessions and groups rest on.** Session identities are Ed25519, and MLS groups use
  X25519 and Ed25519 and have no post-quantum protection at all. NIST's deprecation of
  2026-12-30 covers both curves (Ed25519 by name, X25519 as a curve smaller than 384 bits) and
  disallows new Ed25519 signatures after 2027. ML-DSA is the replacement, but neither offers an
  ML-DSA identity. Store with each peer fingerprint which algorithm it belongs to, never accept a
  changed one silently, and once a peer has a post-quantum fingerprint on file, refuse its
  classical one. See [Moving sessions and groups off
  Ed25519](security.md#moving-sessions-and-groups-off-ed25519).
- **Treat `kex::x25519::diffie_hellman` as one step, not as a key exchange.** It authenticates
  nobody: an attacker who swaps the public keys sits in the middle. Authenticate the public keys
  (a signature, a pinned key), then run the shared secret through `kdf::derive` before use.
  `diffie_hellman` returns `Rejected` when the peer key is of small order (an all-zero secret);
  do not retry with another key to get past it.

- **Verify the peer's fingerprint before `Session::initiate`.** Compare
  `session::identity_fingerprint` of the bundle's identity key with the fingerprint you got over a
  channel the server does not control (read aloud, scanned, a pinned value), and only then build
  `TrustedIdentity::from_verified`. A parsed bundle proves it is well formed and signed by the key
  inside it, not whose key that is.
- **Persist the account before you act on the plaintext of an `accept`, and a session after every
  `encrypt` and `decrypt`.** Replace the stored envelope atomically (write a new file, then rename).
  `accept` spends one-time keys in memory; a crash before the account is stored lets the same
  message be accepted again, and a session restored from an older copy repeats message keys.
- **Keep one `Account` per device and never run two copies of it.** Each copy would spend the
  same one-time keys and the same replay set. Publish each one-time bundle once, and keep
  one-time bundles in stock so that last-resort messages stay rare.
- **Check the sender after `accept`.** `Accepted::peer` is the identity key the initial message
  carried; compare its fingerprint with the identity you expect before you act on the plaintext.

- **Never add, join or merge without fingerprints from your directory.** In `mls`, every trust
  decision takes the out-of-band member fingerprint and the library compares it:
  `TrustedKeyPackage::verify` (before `Group::add`), `PendingJoin::accept` (the inviter) and
  `Group::merge_staged` (every member a commit adds or whose key it changes). Take the
  fingerprints from a directory the delivery service cannot change, never from the key package,
  Welcome or commit in front of you. A key package that parsed proves only that it is well
  formed and signed by the key inside it.
- **A joiner verifies the inviter, not the roster: check `members()` against your directory if
  your app needs the whole roster verified.** `PendingJoin::members` lists every member before
  `accept` and `Group::members` after it. The other members are on the inviter's word (the inviter
  added them through its own `verify`); compare the fingerprints with your directory before
  `accept` when that is not enough. The `create-group` examples do it in all four languages.
- **Persist the Client after a join and the Group after every state change (a pending commit
  included), before sending or using output.** That is every `add`, `remove`, `self_update`,
  `confirm_commit`, `discard_commit`, `encrypt`, `process` and `merge_staged`, and a Client after
  `key_packages` and after the join that spent a key package. Replace the stored envelope
  atomically. An older export repeats message keys and brings back spent key packages.
- **After a restart with a pending commit, ask your delivery service, then confirm or discard.**
  `Group::has_pending_commit` says the commit made before the crash is unresolved. If the
  delivery service accepted it for that epoch, `confirm_commit`; if another commit won, or nothing
  was sent, `discard_commit` and process the winner. A staged incoming commit is not stored
  (`export` refuses): process the same message again from the previous export.
- **Have the delivery service order commits, and send a commit and its Welcome together.** Two
  commits from one epoch conflict: the loser discards its own and processes the winner. If a
  Welcome is lost, remove and re-add that member; the commit alone does not let anyone join.
- **Keep one `Client` per device.** Each device has its own signing key and key packages; copying
  one Client's export to a second device makes two members that spend the same key packages.

- **Use each binding's own form of every rule, and read [bindings](bindings.md) first.** C, Go and
  TypeScript expose the same functions as Rust under their own names (`lc_aead_seal`, `aead.Seal`,
  `aeadSeal`); the do and never lists here hold in all of them. Import the header
  `lunecrypto.h`, the module `lunecrypto/go` or the package `lunecrypto`, and nothing else.
- **In C, check every status and leave through one cleanup block.** Every `lc_*` call returns
  `LC_OK` or an error code. Pass a library-sized output `(out, &out_len)` with `out_len` set to the
  capacity before each call, check the status before you read the output, and `lc_wipe` every key
  struct, shared secret and plaintext buffer on every path.
- **In Go, wipe and match errors with `errors.Is`.** Call `Wipe()` on keys and shared secrets and
  `lunecrypto.Wipe` on plaintexts, derived keys and `Bytes()` copies; compare errors with
  `errors.Is(err, lunecrypto.ErrRejected)`. Wiping is best effort in Go: the runtime may have
  copied the memory.
- **In TypeScript, `await init()` once, `free()` every key object and `fill(0)` every secret
  copy.** Do it in a `finally`, so a thrown `LunecryptoError` does not skip it. A key class keeps its
  key in wasm memory until `free()`; a `Uint8Array` you receive is a copy in the JavaScript heap.

## Passkeys

What goes with each COSE algorithm number, for a `WebAuthn` passkey (authenticator or relying
party):

| COSE | Algorithm | Module | Public key | Signature |
|---|---|---|---|---|
| -7 | ES256, only when ML-DSA is not offered | `sign::ecdsa_p256` | `x` and `y` of the verifying key, 32 bytes each, curve P-256 (`crv` 1), never compressed | ASN.1 DER (at most 72 bytes) |
| -48 | ML-DSA-44 | `sign::mldsa44` | 1312 raw bytes | 2420 raw bytes |
| -49 | ML-DSA-65 | `sign` (`sign::mldsa65`) | 1952 raw bytes | 3309 raw bytes |

- **Refuse an algorithm number you did not offer or do not know.** Never guess an algorithm from
  the key or signature length.
- **Sign and verify the bytes the protocol defines** (for an assertion, `authData` followed by the
  SHA-256 of `clientDataJSON`). Pass the bytes themselves: ES256 hashes them itself, and ML-DSA
  signs them with the empty context.
- **The encodings differ.** A `WebAuthn` ES256 signature is DER, and lunecrypto offers no raw
  `r || s` form; ML-DSA signatures and keys are the raw FIPS 204 byte strings.
- **The protocol's checks are the application's.** lunecrypto checks a signature and nothing else:
  the challenge, the origin, the relying-party id hash, user presence and user verification, and
  the signature counter are yours.

## Pairing

Rules for `pairing` (task `pair-devices`). The library gives no pairing protocol, so these are
the application's job; [security](security.md) says why.

- **Confirm first.** Use no key and trust no peer before `confirm` succeeds. A wrong secret, `psk_id`,
  context, transcript or message is no error before that step.
- **One pairing per one-time secret.** Generate a fresh one for every pairing
  (`generate_one_time_secret`), 48 random bytes, never a password or a short code.
- **One message per one-time secret.** The responder accepts one message per one-time secret, and
  does so before it reveals its nonce. The library enforces one message per `Responder`; not making
  a second `Responder` for the same secret, and the order of the nonce, are the application's job.
- **No key before the code is accepted.** In a first pairing, a responder that reaches the confirmed
  state may be talking to someone who saw the QR code. Until the user accepts the comparison code,
  use only the comparison secret, and neither use nor store the send, receive or saved key. The
  types cannot enforce this. The format of the comparison code belongs to the application.
- **Choose what to do with the saved key.** A saved key may be used for many reconnects. The
  application either keeps one and ignores the new ones, or rotates to the new one after each
  reconnect. Both ways use fresh ML-KEM keys each time (a new `Responder` per reconnect), so a
  saved key stolen later does not open recorded earlier connections. Keeping one is simple and the
  two sides cannot get out of step, but a stolen key lets the thief pose as either device until the
  devices pair again. Rotating makes an old copy useless once both sides have moved on, but if a
  connection drops at the end one side may hold the new key and the other the old one, so the
  application must keep the old key until a reconnect with the new one is confirmed. A one-time
  secret stays limited to one pairing.
- **Never reuse a responder key for raw `kem`.** `Responder::from_key` takes a caller's ML-KEM-1024
  key; use it for one pairing only and never also with `kem::mlkem1024::decapsulate`.
- **Hash the full transcript.** The 64-byte hash (for example SHA-512) must cover the public key, the
  message, both sides' nonces and `psk_id`, each with its length. What it leaves out, an attacker
  can change.
- **Name the two roles.** The transcript or the `context` must also name which device is the
  initiator and which the responder, each side filling in its own role from its own identity, or
  one device always initiates for a given key. Otherwise a device that can take both roles can be
  relayed into pairing with itself, and `confirm` succeeds.
- **Tie the public key to the secret.** Show the public key, or its SHA-512 hash, together with
  the one-time secret and have the initiator check it, so that someone who saw only the QR code
  cannot answer in the responder's place with a key of their own. They can still initiate, so
  keep the comparison code rule above, with a long code or a commitment to nonces.

## Never

- **Never choose, store or reuse a nonce.** No function in the facade takes one. Random nonces are
  drawn for you.
- **Never log, print, serialize or compare a key.** `Debug` prints `[redacted]`. `expose_secret()`
  exports raw bytes: use it only where bytes must leave the type.
- **Never compare tags or secrets with `==` on raw bytes.** Use `mac::verify`, `Tag`'s own equality,
  or the equality of `Secret` and `SecretVec`, which is constant-time.
- **Never treat `kex` as authenticated or as key-confirming.** It authenticates neither side
  (anyone with the responder's public key can `initiate`) and it confirms nothing: a modified
  message, a different `context`, the wrong secret key or a peer on another kex variant gives
  `respond` a different key and **no error**, because the message carries no version or check.
  The first authenticated use of the key (an AEAD `open`) is what shows a mismatch. Authenticate
  the public keys yourself (a signature, a pinned key) and do not read a successful `respond` as
  proof of anything. For one message to a public key use `sealed`; `pairing` confirms keys between
  two devices that share a secret; `session` (PQXDH and the Double Ratchet) gives an authenticated
  conversation, and `mls` (RFC 9420) runs groups.
- **Never reuse a `kex` context for unrelated purposes.** One `context` per purpose, with the
  protocol name and version in it; the same context for two uses gives the same key derivation
  inputs.
- **Never use a sealed box as a signature or as proof of the sender.** Anyone with the public
  key can seal. Sign with `sign` where the receiver must know who wrote the message.
- **Never share a key between raw `kem` and `sealed` or `kex`.** `kem::decapsulate` returns the
  very secret HPKE derives every `sealed` and `kex` key from for the same ciphertext, so a raw
  `kem` secret that is misused or disclosed exposes them too. Generate a separate key pair for raw
  `kem`. One key may serve both `sealed` and `kex`.
- **Never use a KEM's shared secret, or the output of `diffie_hellman`, directly as a key.** Both
  are raw secrets, not keys for a particular use. Pass them through `kdf::derive` with an `info`
  that names the purpose.
- **Never assume a signature or a key from the wire is valid because it parsed.** Key types check
  only length when built; the real check happens in `verify`, `encapsulate` and `diffie_hellman`
  and fails with `Rejected`. Never skip those calls. (The ES256 key types check the bytes when
  built, which still says nothing about who holds the key.)
- **Never use a signature as an identifier, a key, a nonce or a replay marker.** ML-DSA signs with
  fresh randomness and ES256 accepts both forms of `s`, so one message has many valid
  signatures.
- **Never use the box as a key commitment.** A box is not key-committing: one box can be crafted to
  open under two keys. Where the key itself must be bound to the data, add a separate commitment.
- **Never use a hash or a MAC to protect a password, and never derive a key from a password with
  HKDF.** None of them is a password hash: use `password::hash`. It returns a string to store,
  not a key; this release has no function that derives an encryption key from a password.
- **Never use an injected `Rng` outside tests.** A predictable source makes every key and nonce
  drawn from it predictable.
- **Never use the SPI traits as application API.** The SPI traits in `lunecrypto-core`
  (`Aead::encrypt` takes a caller-chosen nonce) are for backend authors.
- **Never add a dependency on a cryptography crate to application code to "fill a gap".** If a
  primitive is missing, it is a library gap: say so, do not hand-roll it.
- **Never reuse a C output length without resetting it.** `out_len` is the capacity on entry and the bytes written on return, and it is `0` after a
  refusal. Never let two outputs of one call, or `out_len`, overlap each
  other or an input (undefined behaviour); an output may overlap a byte input.
- **Never reuse an export after a later `accept`, `encrypt` or `decrypt`.** An older account
  export brings back spent one-time keys and forgotten replay entries; an older session export
  repeats message keys. Keep the newest envelope only, and never restore two copies of one
  session or account to run side by side.
- **Never trust a bundle because it parsed or because a server handed it out.** The signatures
  inside a bundle are made by the identity key inside the same bundle; without the out-of-band
  fingerprint check a server can substitute its own keys (PQXDH §4.1).
- **Never use a session message's bytes as an identifier or a deduplication key.** The ratchet
  crate checks its MAC over the fields it re-encodes, so two different byte strings can carry the
  same message. Use your own message ids, and `message_session_id` only to route an initial
  message to its session.
- **Never reuse an export after a later change to a group or client.** An older group export
  repeats message keys and an older client export resurrects spent key packages; keep the newest
  envelope only, and never run two copies of one member's group side by side.
- **Never compare MLS bytes, and never read an MLS message as an identifier.** Key packages,
  commits, Welcomes, messages and envelopes depend on the clock and, on native targets, on thread
  scheduling, so two runs never produce equal bytes; test behaviour (plaintexts, epochs, member
  fingerprints), not bytes. MLS here is X25519 and Ed25519, deprecated by NIST since 2026-12-30
  (no new Ed25519 signatures after 2027; ML-DSA is the replacement, which MLS here does not
  offer), and has no post-quantum protection (see [Moving sessions and groups off
  Ed25519](security.md#moving-sessions-and-groups-off-ed25519)).
- **Never discard a staged commit the delivery service ordered.** A member that discards a commit
  the others merged falls out of step and can rejoin only through a new Welcome. A removed member
  keeps everything it already had: removal protects later epochs only.
- **Never branch on, print or retry on the cause of a `Rejected`, in any language.** A C status, a
  Go `*lunecrypto.Error` and a JavaScript `LunecryptoError` with `code` 1 carry no cause; do not
  look for one in the message or in timing, and do not retry with other inputs.
- **Never compare secrets with `memcmp`, `bytes.Equal`, `==` or `===` over bytes.** Use the
  `verify` functions, `crypto/subtle.ConstantTimeCompare` in Go, or show that two secrets agree by
  using them (derive a key from each, seal on one side, open on the other). Comparing public values
  (a digest, a signature, a public key) is fine.
- **Never rely on the garbage collector to wipe a secret.** In Go and JavaScript a secret is wiped
  by you (`Wipe`, `fill(0)`, `free()`), and only the copy you hold; keep secrets short-lived.
