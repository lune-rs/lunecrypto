/* tslint:disable */
/* eslint-disable */

/**
 * The result of `SessionAccount.accept`: the new session, the sender's identity key and the
 * first plaintext. Check `peer` against the identity you expect before acting on the
 * plaintext. The plaintext is a copy in JS memory: overwrite it (`fill(0)`) when done.
 */
export interface SessionAccepted {
    /** The new session. Free it when done. */
    session: Session;
    /** The sender's identity key. It is signed by itself: it proves nothing until compared. */
    peer: SessionIdentityKey;
    /** The first message's content (secret). */
    plaintext: Uint8Array;
}

/**
 * The result of `Session.initiate`: the new session and the first message to send to the
 * peer.
 */
export interface SessionInitiation {
    /** The new session. Free it when done. */
    session: Session;
    /** The first message, an initial message carrying the plaintext. */
    message: Uint8Array;
}



/**
 * The result of `kexInitiate`: the message to send to the responder and the shared key. The
 * shared key is a copy in JS memory: derive keys from it (`kdfDerive`) and overwrite it
 * (`fill(0)`) when done.
 */
export interface KexInitiation {
    /** The message for the responder (1120 bytes). */
    message: Uint8Array;
    /** The 32-byte shared key. */
    sharedKey: Uint8Array;
}



/**
 * The result of a KEM `encapsulate`: the ciphertext to send to the holder of the
 * decapsulation key and the shared secret it carries. The shared secret is a copy in JS
 * memory: use it through an AEAD or a KDF, never directly, and overwrite it
 * (`fill(0)`) when done.
 */
export interface KemEncapsulation {
    /** The ciphertext (1120 bytes for X-Wing, 1088 for ML-KEM-768, 1568 for ML-KEM-1024). */
    ciphertext: Uint8Array;
    /** The 32-byte shared secret. */
    sharedSecret: Uint8Array;
}



/**
 * An AES-256-GCM key (32 bytes). Zeroized in wasm memory when freed.
 */
export class Aes256GcmKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): Aes256GcmKey;
}

/**
 * An Ed25519 signing key (32 bytes, the seed). Zeroized in wasm memory when freed.
 */
export class Ed25519SigningKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): Ed25519SigningKey;
}

/**
 * An Ed25519 verifying key (32 bytes). Public data.
 */
export class Ed25519VerifyingKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The key with these bytes (copied). Throws `LunecryptoError` with code 1 when
     * the length is not exactly the key's; a key of the right length that is not a
     * valid key is refused by the operation that uses it.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): Ed25519VerifyingKey;
    /**
     * A copy of the key bytes. Public data.
     */
    toBytes(): Uint8Array;
}

/**
 * The numeric status codes of a `LunecryptoError`, equal to the C ABI's (`LC_ERROR_*`).
 * A failure caused by bytes from a peer is always `Rejected`, whatever the cause.
 */
export enum ErrorCode {
    /**
     * Input from outside was refused (a failed decrypt or verify, a malformed key or box).
     */
    Rejected = 1,
    /**
     * The randomness source failed.
     */
    Rng = 2,
    /**
     * A caller-chosen parameter is out of range.
     */
    InvalidParameter = 3,
}

/**
 * An HKDF-SHA-256 pseudorandom key (32 bytes), the output of `kdfHkdfSha256Extract`. Zeroized in wasm memory when freed.
 */
export class HkdfSha256Prk {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): HkdfSha256Prk;
}

/**
 * An HMAC-SHA-256 key: a byte string of at least one byte (`generateKey` makes 32). Zeroized in wasm memory when freed. `fromBytes` of an empty array throws code 1.
 */
export class HmacSha256Key {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): HmacSha256Key;
}

/**
 * An ML-DSA-65 signing key (32 bytes, the seed): the key of the default signature scheme (`sign::SigningKey`). Zeroized in wasm memory when freed.
 */
export class MlDsa65SigningKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): MlDsa65SigningKey;
}

/**
 * An ML-DSA-65 verifying key (1952 bytes). Public data.
 */
export class MlDsa65VerifyingKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The key with these bytes (copied). Throws `LunecryptoError` with code 1 when
     * the length is not exactly the key's; a key of the right length that is not a
     * valid key is refused by the operation that uses it.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): MlDsa65VerifyingKey;
    /**
     * A copy of the key bytes. Public data.
     */
    toBytes(): Uint8Array;
}

/**
 * An ML-DSA-87 signing key (32 bytes, the seed). Zeroized in wasm memory when freed.
 */
export class MlDsa87SigningKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): MlDsa87SigningKey;
}

/**
 * An ML-DSA-87 verifying key (2592 bytes). Public data.
 */
export class MlDsa87VerifyingKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The key with these bytes (copied). Throws `LunecryptoError` with code 1 when
     * the length is not exactly the key's; a key of the right length that is not a
     * valid key is refused by the operation that uses it.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): MlDsa87VerifyingKey;
    /**
     * A copy of the key bytes. Public data.
     */
    toBytes(): Uint8Array;
}

/**
 * An ML-KEM-1024 decapsulation key (64 bytes, the seed `d || z`). Zeroized in wasm memory when freed.
 */
export class MlKem1024DecapsulationKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): MlKem1024DecapsulationKey;
}

/**
 * An ML-KEM-1024 encapsulation key (1568 bytes). Public data.
 */
export class MlKem1024EncapsulationKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The key with these bytes (copied). Throws `LunecryptoError` with code 1 when
     * the length is not exactly the key's; a key of the right length that is not a
     * valid key is refused by the operation that uses it.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): MlKem1024EncapsulationKey;
    /**
     * A copy of the key bytes. Public data.
     */
    toBytes(): Uint8Array;
}

/**
 * An ML-KEM-768 decapsulation key (64 bytes, the seed `d || z`). Zeroized in wasm memory when freed.
 */
export class MlKem768DecapsulationKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): MlKem768DecapsulationKey;
}

/**
 * An ML-KEM-768 encapsulation key (1184 bytes). Public data.
 */
export class MlKem768EncapsulationKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The key with these bytes (copied). Throws `LunecryptoError` with code 1 when
     * the length is not exactly the key's; a key of the right length that is not a
     * valid key is refused by the operation that uses it.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): MlKem768EncapsulationKey;
    /**
     * A copy of the key bytes. Public data.
     */
    toBytes(): Uint8Array;
}

/**
 * One Double Ratchet conversation. It holds message keys in wasm memory, zeroized on
 * `free()`. Persist it with `export`; never keep two live copies of one session. Using it
 * after `free()` throws wasm-bindgen's `Error: null pointer passed to rust`, not a
 * `LunecryptoError`.
 */
export class Session {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Decrypts a message from the peer and returns the plaintext (secret: overwrite it with
     * `fill(0)` when done). Messages may arrive in any order and a gap is tolerated up to a
     * bound. Persist the session (`export`) afterwards. Message bytes are not canonical:
     * never use them as an identifier or a deduplication key.
     *
     * # Errors
     *
     * `Rejected` (code 1) for any message that is malformed, altered, a repeat, too old or
     * not for this session; the error never says which.
     */
    decrypt(message: Uint8Array): Uint8Array;
    /**
     * Encrypts `plaintext` for the peer and returns the message (at most 1871 bytes longer
     * than the plaintext). Until the session has decrypted its first message, the message is
     * a full initial message (a session started by `initiate`); afterwards it is a normal
     * ratchet message. Persist the session (`export`) before sending.
     *
     * # Errors
     *
     * `Rng` (code 2) if the randomness source failed.
     */
    encrypt(plaintext: Uint8Array): Uint8Array;
    /**
     * The session as a session envelope v1 encrypted under `key`. Store it somewhere
     * durable and replace the old copy atomically.
     *
     * # Errors
     *
     * `Rng` (code 2) if the randomness source failed.
     */
    export(key: XChaCha20Poly1305Key): Uint8Array;
    /**
     * The session id (32 bytes): equal on both sides, and equal to `sessionMessageSessionId`
     * of the initial messages.
     */
    id(): Uint8Array;
    /**
     * Restores a session from an envelope made by `export` under the same key.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong key, a modified or truncated envelope and anything
     * that is not a session envelope; the error never says which.
     */
    static import(key: XChaCha20Poly1305Key, envelope: Uint8Array): Session;
    /**
     * Starts a session with the owner of `bundle` and returns it with the first message,
     * which carries `plaintext`. Send that message to the peer; until the first reply is
     * decrypted, every message of this session is a full initial message, so a lost or late
     * first message does not break the session.
     *
     * `trusted` must be the identity key you verified out of band (compare its
     * `sessionIdentityFingerprint` with the peer's over a channel the server does not
     * control); without that check a server can substitute its own keys.
     *
     * # Errors
     *
     * `Rejected` (code 1) if the bundle's identity key is not `trusted` or a key in the
     * bundle is unusable; `Rng` (code 2) if the randomness source failed.
     */
    static initiate(account: SessionAccount, bundle: SessionBundle, trusted: SessionIdentityKey, plaintext: Uint8Array): SessionInitiation;
    /**
     * The peer's identity key, as it was trusted (initiator) or as the initial message
     * carried it (responder).
     */
    peerIdentity(): SessionIdentityKey;
}

/**
 * A party's long-term state: its identity, signed prekeys, one-time prekeys and replay sets.
 * Bob accepts sessions with it; Alice initiates with its identity. It holds private keys in
 * wasm memory, zeroized on `free()`. Persist it with `export` and restore it with `import`;
 * never keep two live copies. Using it after `free()` throws wasm-bindgen's `Error: null
 * pointer passed to rust`, not a `LunecryptoError`.
 */
export class SessionAccount {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Accepts an initial message sent to one of this account's bundles. Check `peer`
     * against the identity you expect before acting on the plaintext.
     *
     * All-or-nothing: on any failure the account is unchanged. On success the one-time keys
     * the message used are deleted (or, for a last-resort message, its ephemeral key is
     * recorded), so the same message is refused next time: replace the stored account export
     * atomically before acting on the plaintext.
     *
     * # Errors
     *
     * `Rejected` (code 1) if the message is malformed, not for this account, altered, a
     * replay or otherwise refused; the error never says which.
     */
    accept(message: Uint8Array): SessionAccepted;
    /**
     * Makes `n` one-time prekey bundles (a whole number from 1 to 100), each 1909 bytes.
     * Each carries the current signed prekey, a fresh one-time key and a fresh one-time PQ
     * prekey; publish them and hand each out once. Export the account afterwards, or the
     * published bundles cannot be accepted after a restart.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) for `n` outside 1 to 100 or one that is not a whole
     * number, or when the account would hold more than 2048 one-time keys of a kind; `Rng`
     * (code 2) if the randomness source failed.
     */
    bundles(n: number): Uint8Array[];
    /**
     * The account as an account envelope v1 encrypted under `key`. Store it somewhere
     * durable and replace the old copy atomically.
     *
     * # Errors
     *
     * `Rng` (code 2) if the randomness source failed.
     */
    export(key: XChaCha20Poly1305Key): Uint8Array;
    /**
     * Deletes every signed prekey generation but the current one (forward secrecy for the
     * old ones), and the unused one-time keys of the bundles made under them. Messages to
     * bundles of the old generations are refused from then on; one-time bundles made under
     * the current generation stay usable.
     */
    forgetPreviousSignedPrekeys(): void;
    /**
     * Creates an account (an Ed25519 + X25519 identity, one signed prekey and one
     * last-resort PQ prekey) from the platform's randomness.
     *
     * # Errors
     *
     * `Rng` (code 2) if the randomness source failed.
     */
    static generate(): SessionAccount;
    /**
     * The account's identity key. Publish it, or its fingerprint, for peers to verify out of
     * band.
     */
    identityKey(): SessionIdentityKey;
    /**
     * Restores an account from an envelope made by `export` under the same key.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong key, a modified or truncated envelope and anything
     * that is not an account envelope; the error never says which.
     */
    static import(key: XChaCha20Poly1305Key, envelope: Uint8Array): SessionAccount;
    /**
     * The last-resort bundle (1872 bytes): the current signed prekey and the last-resort PQ
     * prekey, no one-time key. Serve it when no one-time bundle is left; messages to it are
     * replay-checked.
     */
    lastResortBundle(): Uint8Array;
    /**
     * Whether a replay set of the current signed prekey is full: last-resort messages are
     * then refused until `rotateSignedPrekeys` runs.
     */
    needsRotation(): boolean;
    /**
     * Makes a new signed prekey and a new last-resort PQ prekey. The previous ones are kept
     * (up to four generations) so messages to bundles already handed out still arrive;
     * publish fresh bundles afterwards. When the oldest generation is dropped, the unused
     * one-time keys of the bundles made under it go with it (those bundles can no longer
     * start a session), which frees room for new bundles.
     *
     * # Errors
     *
     * `Rng` (code 2) if the randomness source failed; the account is unchanged.
     */
    rotateSignedPrekeys(): void;
}

/**
 * A peer's prekey bundle whose three signatures have been verified. Parsing proves only
 * that the bundle is well formed and signed by the identity key inside it: compare
 * `identityKey()`'s fingerprint with the peer's out of band before trusting it.
 */
export class SessionBundle {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The identity key inside the bundle (not yet trusted).
     */
    identityKey(): SessionIdentityKey;
    /**
     * Parses and verifies bundle bytes received from a server (1909 bytes with a one-time
     * key, 1872 without).
     *
     * # Errors
     *
     * `Rejected` (code 1) for any malformed bundle or bad signature; the error never says
     * which.
     */
    static parse(bytes: Uint8Array): SessionBundle;
}

/**
 * A party's public identity: an Ed25519 signing key and an X25519 key (65 bytes, the first
 * one `0x03`). Public data.
 */
export class SessionIdentityKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The identity key with these bytes (copied). Throws `LunecryptoError` with code 1 when
     * `bytes` is not exactly 65 bytes starting with `0x03`.
     *
     * # Errors
     *
     * `Rejected` (code 1) for anything but a well-formed identity key.
     */
    static fromBytes(bytes: Uint8Array): SessionIdentityKey;
    /**
     * A copy of the 65 bytes. Public data.
     */
    toBytes(): Uint8Array;
}

/**
 * An X25519 public key (32 bytes). Public data.
 */
export class X25519PublicKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The key with these bytes (copied). Throws `LunecryptoError` with code 1 when
     * the length is not exactly the key's; a key of the right length that is not a
     * valid key is refused by the operation that uses it.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): X25519PublicKey;
    /**
     * A copy of the key bytes. Public data.
     */
    toBytes(): Uint8Array;
}

/**
 * An X25519 secret key (32 bytes). Zeroized in wasm memory when freed.
 */
export class X25519SecretKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): X25519SecretKey;
}

/**
 * An XChaCha20-Poly1305 key (32 bytes), the key of the default AEAD (`aead::Key`). Zeroized in wasm memory when freed.
 */
export class XChaCha20Poly1305Key {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): XChaCha20Poly1305Key;
}

/**
 * An X-Wing decapsulation key (32 bytes, the seed): the secret key of `kem`, `sealed` and `kex`. Zeroized in wasm memory when freed.
 */
export class XWingDecapsulationKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy when it is secret).
     * Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): XWingDecapsulationKey;
}

/**
 * An X-Wing encapsulation key (1216 bytes): the public key of `kem`, `sealed` and `kex`. Public data.
 */
export class XWingEncapsulationKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The key with these bytes (copied). Throws `LunecryptoError` with code 1 when
     * the length is not exactly the key's; a key of the right length that is not a
     * valid key is refused by the operation that uses it.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong length.
     */
    static fromBytes(bytes: Uint8Array): XWingEncapsulationKey;
    /**
     * A copy of the key bytes. Public data.
     */
    toBytes(): Uint8Array;
}

/**
 * Generates a fresh key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function aeadAes256gcmGenerateKey(): Aes256GcmKey;

/**
 * Decrypts and authenticates a box made by the matching seal function. The
 * plaintext is secret: overwrite it (`fill(0)`) when done.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a wrong key, a wrong `aad`, a modified or truncated box
 * and anything else that is not a valid box; the error never says which.
 */
export function aeadAes256gcmOpen(key: Aes256GcmKey, sealed: Uint8Array, aad: Uint8Array): Uint8Array;

/**
 * Encrypts `plaintext` under `key` with a fresh random nonce and authenticates
 * `aad` (not stored: the opener supplies the same one). Returns the AEAD box v1
 * (the plaintext length plus the suite's overhead). The caller never chooses a
 * nonce.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function aeadAes256gcmSeal(key: Aes256GcmKey, plaintext: Uint8Array, aad: Uint8Array): Uint8Array;

/**
 * Generates a fresh key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function aeadGenerateKey(): XChaCha20Poly1305Key;

/**
 * Decrypts and authenticates a box made by the matching seal function. The
 * plaintext is secret: overwrite it (`fill(0)`) when done.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a wrong key, a wrong `aad`, a modified or truncated box
 * and anything else that is not a valid box; the error never says which.
 */
export function aeadOpen(key: XChaCha20Poly1305Key, sealed: Uint8Array, aad: Uint8Array): Uint8Array;

/**
 * Encrypts `plaintext` under `key` with a fresh random nonce and authenticates
 * `aad` (not stored: the opener supplies the same one). Returns the AEAD box v1
 * (the plaintext length plus the suite's overhead). The caller never chooses a
 * nonce.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function aeadSeal(key: XChaCha20Poly1305Key, plaintext: Uint8Array, aad: Uint8Array): Uint8Array;

/**
 * Generates a fresh key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function aeadXchacha20poly1305GenerateKey(): XChaCha20Poly1305Key;

/**
 * Decrypts and authenticates a box made by the matching seal function. The
 * plaintext is secret: overwrite it (`fill(0)`) when done.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a wrong key, a wrong `aad`, a modified or truncated box
 * and anything else that is not a valid box; the error never says which.
 */
export function aeadXchacha20poly1305Open(key: XChaCha20Poly1305Key, sealed: Uint8Array, aad: Uint8Array): Uint8Array;

/**
 * Encrypts `plaintext` under `key` with a fresh random nonce and authenticates
 * `aad` (not stored: the opener supplies the same one). Returns the AEAD box v1
 * (the plaintext length plus the suite's overhead). The caller never chooses a
 * nonce.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function aeadXchacha20poly1305Seal(key: XChaCha20Poly1305Key, plaintext: Uint8Array, aad: Uint8Array): Uint8Array;

/**
 * The message of an error `code`, or `undefined` if no error has that code (0 means
 * success and has none).
 */
export function errorMessage(code: number): string | undefined;

/**
 * The digest of `data`; it cannot fail. A digest is a fingerprint, not a MAC (use
 * the `mac` functions to authenticate with a key) and not a password hash.
 *
 * # Errors
 *
 * `InvalidParameter` (code 3) if `data` is not a `Uint8Array`.
 */
export function hashBlake3Digest(data: Uint8Array): Uint8Array;

/**
 * The digest of `data`; it cannot fail. A digest is a fingerprint, not a MAC (use
 * the `mac` functions to authenticate with a key) and not a password hash.
 *
 * # Errors
 *
 * `InvalidParameter` (code 3) if `data` is not a `Uint8Array`.
 */
export function hashDigest(data: Uint8Array): Uint8Array;

/**
 * The digest of `data`; it cannot fail. A digest is a fingerprint, not a MAC (use
 * the `mac` functions to authenticate with a key) and not a password hash.
 *
 * # Errors
 *
 * `InvalidParameter` (code 3) if `data` is not a `Uint8Array`.
 */
export function hashSha256Digest(data: Uint8Array): Uint8Array;

/**
 * The digest of `data`; it cannot fail. A digest is a fingerprint, not a MAC (use
 * the `mac` functions to authenticate with a key) and not a password hash.
 *
 * # Errors
 *
 * `InvalidParameter` (code 3) if `data` is not a `Uint8Array`.
 */
export function hashSha3256Digest(data: Uint8Array): Uint8Array;

/**
 * The digest of `data`; it cannot fail. A digest is a fingerprint, not a MAC (use
 * the `mac` functions to authenticate with a key) and not a password hash.
 *
 * # Errors
 *
 * `InvalidParameter` (code 3) if `data` is not a `Uint8Array`.
 */
export function hashSha512Digest(data: Uint8Array): Uint8Array;

/**
 * Derives `length` bytes from `ikm`, `salt` and `info` with HKDF-SHA256. Put the purpose of
 * the key in `info`. `length` is a whole number from 0 to 8160. The output is secret:
 * overwrite it (`fill(0)`) when done. For high-entropy input only, not for passwords.
 *
 * # Errors
 *
 * `InvalidParameter` (code 3) for a length above 8160 or one that is not a whole number
 * from 0 up.
 */
export function kdfDerive(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length_bytes: number): Uint8Array;

/**
 * The same function as `kdfDerive`, named for protocols that name HKDF-SHA256.
 *
 * # Errors
 *
 * `InvalidParameter` (code 3) for a length above 8160 or one that is not a whole number
 * from 0 up.
 */
export function kdfHkdfSha256Derive(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length_bytes: number): Uint8Array;

/**
 * HKDF-Expand: `length` bytes (0 to 8160) from `prk` and `info`. The output is secret:
 * overwrite it (`fill(0)`) when done.
 *
 * # Errors
 *
 * `InvalidParameter` (code 3) for a length above 8160 or one that is not a whole number
 * from 0 up.
 */
export function kdfHkdfSha256Expand(prk: HkdfSha256Prk, info: Uint8Array, length_bytes: number): Uint8Array;

/**
 * HKDF-Extract: the pseudorandom key of `ikm` under `salt` (an empty salt is the
 * specification's default).
 *
 * # Errors
 *
 * `InvalidParameter` (code 3) if an argument is not a `Uint8Array`.
 */
export function kdfHkdfSha256Extract(ikm: Uint8Array, salt: Uint8Array): HkdfSha256Prk;

/**
 * The shared secret a ciphertext carries, using the decapsulation key. A modified
 * ciphertext of the right length gives a different secret, not an error (implicit
 * rejection); use the secret through an AEAD or a KDF. The secret is a copy in JS
 * memory: overwrite it (`fill(0)`) when done.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a ciphertext of the wrong length.
 */
export function kemDecapsulate(key: XWingDecapsulationKey, ciphertext: Uint8Array): Uint8Array;

/**
 * Encapsulates a fresh shared secret to `key`: returns the ciphertext to send and
 * the 32-byte secret it carries.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kemEncapsulate(key: XWingEncapsulationKey): KemEncapsulation;

/**
 * The encapsulation key that matches a decapsulation key; it cannot fail.
 */
export function kemEncapsulationKey(key: XWingDecapsulationKey): XWingEncapsulationKey;

/**
 * Generates a fresh decapsulation key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kemGenerateKey(): XWingDecapsulationKey;

/**
 * The shared secret a ciphertext carries, using the decapsulation key. A modified
 * ciphertext of the right length gives a different secret, not an error (implicit
 * rejection); use the secret through an AEAD or a KDF. The secret is a copy in JS
 * memory: overwrite it (`fill(0)`) when done.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a ciphertext of the wrong length.
 */
export function kemMlkem1024Decapsulate(key: MlKem1024DecapsulationKey, ciphertext: Uint8Array): Uint8Array;

/**
 * Encapsulates a fresh shared secret to `key`: returns the ciphertext to send and
 * the 32-byte secret it carries.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kemMlkem1024Encapsulate(key: MlKem1024EncapsulationKey): KemEncapsulation;

/**
 * The encapsulation key that matches a decapsulation key; it cannot fail.
 */
export function kemMlkem1024EncapsulationKey(key: MlKem1024DecapsulationKey): MlKem1024EncapsulationKey;

/**
 * Generates a fresh decapsulation key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kemMlkem1024GenerateKey(): MlKem1024DecapsulationKey;

/**
 * The shared secret a ciphertext carries, using the decapsulation key. A modified
 * ciphertext of the right length gives a different secret, not an error (implicit
 * rejection); use the secret through an AEAD or a KDF. The secret is a copy in JS
 * memory: overwrite it (`fill(0)`) when done.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a ciphertext of the wrong length.
 */
export function kemMlkem768Decapsulate(key: MlKem768DecapsulationKey, ciphertext: Uint8Array): Uint8Array;

/**
 * Encapsulates a fresh shared secret to `key`: returns the ciphertext to send and
 * the 32-byte secret it carries.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kemMlkem768Encapsulate(key: MlKem768EncapsulationKey): KemEncapsulation;

/**
 * The encapsulation key that matches a decapsulation key; it cannot fail.
 */
export function kemMlkem768EncapsulationKey(key: MlKem768DecapsulationKey): MlKem768EncapsulationKey;

/**
 * Generates a fresh decapsulation key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kemMlkem768GenerateKey(): MlKem768DecapsulationKey;

/**
 * The shared secret a ciphertext carries, using the decapsulation key. A modified
 * ciphertext of the right length gives a different secret, not an error (implicit
 * rejection); use the secret through an AEAD or a KDF. The secret is a copy in JS
 * memory: overwrite it (`fill(0)`) when done.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a ciphertext of the wrong length.
 */
export function kemXwingDecapsulate(key: XWingDecapsulationKey, ciphertext: Uint8Array): Uint8Array;

/**
 * Encapsulates a fresh shared secret to `key`: returns the ciphertext to send and
 * the 32-byte secret it carries.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kemXwingEncapsulate(key: XWingEncapsulationKey): KemEncapsulation;

/**
 * The encapsulation key that matches a decapsulation key; it cannot fail.
 */
export function kemXwingEncapsulationKey(key: XWingDecapsulationKey): XWingEncapsulationKey;

/**
 * Generates a fresh decapsulation key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kemXwingGenerateKey(): XWingDecapsulationKey;

/**
 * Generates a fresh key-exchange secret key (an `XWingDecapsulationKey`) from the
 * platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kexGenerateKey(): XWingDecapsulationKey;

/**
 * The initiator's step: for the responder's public key and a `context` (protocol name,
 * version and both identities: it is bound into the key), returns the message to send
 * (1120 bytes) and the 32-byte shared key. It authenticates neither side and gives no key
 * confirmation.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kexInitiate(peer: XWingEncapsulationKey, context: Uint8Array): KexInitiation;

/**
 * The public key that matches a key-exchange secret key; it cannot fail. Publish it.
 */
export function kexPublicKey(key: XWingDecapsulationKey): XWingEncapsulationKey;

/**
 * The responder's step: the shared key for a `message` from `kexInitiate` and the same
 * `context`. A modified message of the right length, another context or another key gives
 * a different key, not an error; the mismatch shows when the key is first used.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a message of the wrong length.
 */
export function kexRespond(key: XWingDecapsulationKey, message: Uint8Array, context: Uint8Array): Uint8Array;

/**
 * The raw X25519 function: the 32-byte shared secret of a secret key and the peer's public
 * key. Do not use it directly as a key: derive keys from it with `kdfDerive`. The secret is
 * a copy in JS memory: overwrite it (`fill(0)`) when done.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a low-order peer key.
 */
export function kexX25519DiffieHellman(key: X25519SecretKey, peer: X25519PublicKey): Uint8Array;

/**
 * Generates a fresh X25519 secret key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function kexX25519GenerateKey(): X25519SecretKey;

/**
 * The X25519 public key that matches a secret key; it cannot fail.
 */
export function kexX25519PublicKey(key: X25519SecretKey): X25519PublicKey;

/**
 * The HMAC-SHA-256 tag (32 bytes) of `data` under `key`. To check a received tag
 * use the verify function, never a byte comparison.
 *
 * # Errors
 *
 * `Rejected` (code 1) if the key is empty (not reachable through `fromBytes`).
 */
export function macCompute(key: HmacSha256Key, data: Uint8Array): Uint8Array;

/**
 * Generates a fresh random 32-byte key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function macGenerateKey(): HmacSha256Key;

/**
 * The HMAC-SHA-256 tag (32 bytes) of `data` under `key`. To check a received tag
 * use the verify function, never a byte comparison.
 *
 * # Errors
 *
 * `Rejected` (code 1) if the key is empty (not reachable through `fromBytes`).
 */
export function macHmacSha256Compute(key: HmacSha256Key, data: Uint8Array): Uint8Array;

/**
 * Generates a fresh random 32-byte key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function macHmacSha256GenerateKey(): HmacSha256Key;

/**
 * Checks `tag` against the tag of `data` under `key`, in constant time. A tag of
 * any length other than 32 bytes is refused. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) when the tag does not match, whatever the reason.
 */
export function macHmacSha256Verify(key: HmacSha256Key, data: Uint8Array, tag: Uint8Array): void;

/**
 * Checks `tag` against the tag of `data` under `key`, in constant time. A tag of
 * any length other than 32 bytes is refused. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) when the tag does not match, whatever the reason.
 */
export function macVerify(key: HmacSha256Key, data: Uint8Array, tag: Uint8Array): void;

/**
 * Hashes `password` with Argon2id (m = 19456 KiB, t = 2, p = 1, a fresh random
 * 16-byte salt) and returns the standard PHC string to store as is. It is slow and
 * memory-hungry on purpose.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function passwordArgon2idHash(password: Uint8Array): string;

/**
 * Checks an attempt against a stored PHC string. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a wrong password and for a string that is not an Argon2id
 * PHC string the library accepts, without saying which. `InvalidParameter`
 * (code 3) if `phc` is not a string or `password` is not a `Uint8Array`.
 */
export function passwordArgon2idVerify(password: Uint8Array, phc: string): void;

/**
 * Hashes `password` with Argon2id (m = 19456 KiB, t = 2, p = 1, a fresh random
 * 16-byte salt) and returns the standard PHC string to store as is. It is slow and
 * memory-hungry on purpose.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function passwordHash(password: Uint8Array): string;

/**
 * Checks an attempt against a stored PHC string. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) for a wrong password and for a string that is not an Argon2id
 * PHC string the library accepts, without saying which. `InvalidParameter`
 * (code 3) if `phc` is not a string or `password` is not a `Uint8Array`.
 */
export function passwordVerify(password: Uint8Array, phc: string): void;

/**
 * Generates a fresh sealed-box secret key (an `XWingDecapsulationKey`) from the platform's
 * randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function sealedGenerateKey(): XWingDecapsulationKey;

/**
 * Decrypts a sealed box with the secret key and the same `aad`. The plaintext is secret:
 * overwrite it (`fill(0)`) when done.
 *
 * # Errors
 *
 * `Rejected` (code 1) for another key, another `aad`, a modified or truncated box and
 * anything else that is not a sealed box; the error never says which.
 */
export function sealedOpen(key: XWingDecapsulationKey, sealed_box: Uint8Array, aad: Uint8Array): Uint8Array;

/**
 * The public key that matches a sealed-box secret key; it cannot fail. Publish it so that
 * others can seal to you.
 */
export function sealedPublicKey(key: XWingDecapsulationKey): XWingEncapsulationKey;

/**
 * Encrypts `plaintext` to the holder of the secret key behind `key` and authenticates
 * `aad` (not stored: the opener supplies the same one). Returns the sealed box v1, 1139
 * bytes longer than the plaintext. A sealed box does not authenticate the sender and hides
 * the content but not its length.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function sealedSeal(key: XWingEncapsulationKey, plaintext: Uint8Array, aad: Uint8Array): Uint8Array;

/**
 * The fingerprint of an identity key: 32 bytes, SHA-256 over a label and the key. It covers
 * the keys only, so a re-signed bundle keeps it. Show it to the peer, or have them show
 * theirs, over a channel the server does not control.
 */
export function sessionIdentityFingerprint(key: SessionIdentityKey): Uint8Array;

/**
 * The id of the session an initial message belongs to, for routing it to an existing
 * `Session`; it equals `Session.id()` on both sides. A normal message carries no session id.
 *
 * # Errors
 *
 * `Rejected` (code 1) for anything but a well-formed initial message.
 */
export function sessionMessageSessionId(message: Uint8Array): Uint8Array;

/**
 * Generates a fresh signing key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signEd25519GenerateKey(): Ed25519SigningKey;

/**
 * Signs `msg` and returns the signature. The message may be empty.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signEd25519Sign(key: Ed25519SigningKey, msg: Uint8Array): Uint8Array;

/**
 * Checks `sig` as a signature of `msg` under `key`. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) for any signature that does not match (wrong key, wrong
 * message, modified or truncated signature), without saying which.
 */
export function signEd25519Verify(key: Ed25519VerifyingKey, msg: Uint8Array, sig: Uint8Array): void;

/**
 * The verifying key that matches a signing key; it cannot fail.
 */
export function signEd25519VerifyingKey(key: Ed25519SigningKey): Ed25519VerifyingKey;

/**
 * Generates a fresh signing key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signGenerateKey(): MlDsa65SigningKey;

/**
 * Generates a fresh signing key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signMldsa65GenerateKey(): MlDsa65SigningKey;

/**
 * Signs `msg` and returns the signature. The message may be empty.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signMldsa65Sign(key: MlDsa65SigningKey, msg: Uint8Array): Uint8Array;

/**
 * Checks `sig` as a signature of `msg` under `key`. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) for any signature that does not match (wrong key, wrong
 * message, modified or truncated signature), without saying which.
 */
export function signMldsa65Verify(key: MlDsa65VerifyingKey, msg: Uint8Array, sig: Uint8Array): void;

/**
 * The verifying key that matches a signing key; it cannot fail.
 */
export function signMldsa65VerifyingKey(key: MlDsa65SigningKey): MlDsa65VerifyingKey;

/**
 * Generates a fresh signing key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signMldsa87GenerateKey(): MlDsa87SigningKey;

/**
 * Signs `msg` and returns the signature. The message may be empty.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signMldsa87Sign(key: MlDsa87SigningKey, msg: Uint8Array): Uint8Array;

/**
 * Checks `sig` as a signature of `msg` under `key`. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) for any signature that does not match (wrong key, wrong
 * message, modified or truncated signature), without saying which.
 */
export function signMldsa87Verify(key: MlDsa87VerifyingKey, msg: Uint8Array, sig: Uint8Array): void;

/**
 * The verifying key that matches a signing key; it cannot fail.
 */
export function signMldsa87VerifyingKey(key: MlDsa87SigningKey): MlDsa87VerifyingKey;

/**
 * Signs `msg` and returns the signature. The message may be empty.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signSign(key: MlDsa65SigningKey, msg: Uint8Array): Uint8Array;

/**
 * Checks `sig` as a signature of `msg` under `key`. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) for any signature that does not match (wrong key, wrong
 * message, modified or truncated signature), without saying which.
 */
export function signVerify(key: MlDsa65VerifyingKey, msg: Uint8Array, sig: Uint8Array): void;

/**
 * The verifying key that matches a signing key; it cannot fail.
 */
export function signVerifyingKey(key: MlDsa65SigningKey): MlDsa65VerifyingKey;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_aes256gcmkey_free: (a: number, b: number) => void;
    readonly __wbg_ed25519signingkey_free: (a: number, b: number) => void;
    readonly __wbg_ed25519verifyingkey_free: (a: number, b: number) => void;
    readonly __wbg_hkdfsha256prk_free: (a: number, b: number) => void;
    readonly __wbg_hmacsha256key_free: (a: number, b: number) => void;
    readonly __wbg_mldsa65signingkey_free: (a: number, b: number) => void;
    readonly __wbg_mldsa65verifyingkey_free: (a: number, b: number) => void;
    readonly __wbg_mldsa87signingkey_free: (a: number, b: number) => void;
    readonly __wbg_mldsa87verifyingkey_free: (a: number, b: number) => void;
    readonly __wbg_mlkem1024decapsulationkey_free: (a: number, b: number) => void;
    readonly __wbg_mlkem1024encapsulationkey_free: (a: number, b: number) => void;
    readonly __wbg_mlkem768decapsulationkey_free: (a: number, b: number) => void;
    readonly __wbg_mlkem768encapsulationkey_free: (a: number, b: number) => void;
    readonly __wbg_session_free: (a: number, b: number) => void;
    readonly __wbg_sessionaccount_free: (a: number, b: number) => void;
    readonly __wbg_sessionbundle_free: (a: number, b: number) => void;
    readonly __wbg_sessionidentitykey_free: (a: number, b: number) => void;
    readonly __wbg_x25519publickey_free: (a: number, b: number) => void;
    readonly __wbg_x25519secretkey_free: (a: number, b: number) => void;
    readonly __wbg_xchacha20poly1305key_free: (a: number, b: number) => void;
    readonly __wbg_xwingdecapsulationkey_free: (a: number, b: number) => void;
    readonly __wbg_xwingencapsulationkey_free: (a: number, b: number) => void;
    readonly aeadAes256gcmGenerateKey: () => [number, number, number];
    readonly aeadAes256gcmOpen: (a: number, b: any, c: any) => [number, number, number];
    readonly aeadAes256gcmSeal: (a: number, b: any, c: any) => [number, number, number];
    readonly aeadGenerateKey: () => [number, number, number];
    readonly aeadOpen: (a: number, b: any, c: any) => [number, number, number];
    readonly aeadSeal: (a: number, b: any, c: any) => [number, number, number];
    readonly aeadXchacha20poly1305GenerateKey: () => [number, number, number];
    readonly aeadXchacha20poly1305Open: (a: number, b: any, c: any) => [number, number, number];
    readonly aeadXchacha20poly1305Seal: (a: number, b: any, c: any) => [number, number, number];
    readonly aes256gcmkey_exposeSecret: (a: number) => any;
    readonly aes256gcmkey_fromBytes: (a: any) => [number, number, number];
    readonly ed25519signingkey_exposeSecret: (a: number) => any;
    readonly ed25519signingkey_fromBytes: (a: any) => [number, number, number];
    readonly ed25519verifyingkey_fromBytes: (a: any) => [number, number, number];
    readonly ed25519verifyingkey_toBytes: (a: number) => any;
    readonly errorMessage: (a: number) => [number, number];
    readonly hashBlake3Digest: (a: any) => [number, number, number];
    readonly hashDigest: (a: any) => [number, number, number];
    readonly hashSha256Digest: (a: any) => [number, number, number];
    readonly hashSha3256Digest: (a: any) => [number, number, number];
    readonly hashSha512Digest: (a: any) => [number, number, number];
    readonly hkdfsha256prk_exposeSecret: (a: number) => any;
    readonly hkdfsha256prk_fromBytes: (a: any) => [number, number, number];
    readonly hmacsha256key_exposeSecret: (a: number) => any;
    readonly hmacsha256key_fromBytes: (a: any) => [number, number, number];
    readonly kdfDerive: (a: any, b: any, c: any, d: number) => [number, number, number];
    readonly kdfHkdfSha256Derive: (a: any, b: any, c: any, d: number) => [number, number, number];
    readonly kdfHkdfSha256Expand: (a: number, b: any, c: number) => [number, number, number];
    readonly kdfHkdfSha256Extract: (a: any, b: any) => [number, number, number];
    readonly kemDecapsulate: (a: number, b: any) => [number, number, number];
    readonly kemEncapsulate: (a: number) => [number, number, number];
    readonly kemEncapsulationKey: (a: number) => number;
    readonly kemGenerateKey: () => [number, number, number];
    readonly kemMlkem1024Decapsulate: (a: number, b: any) => [number, number, number];
    readonly kemMlkem1024Encapsulate: (a: number) => [number, number, number];
    readonly kemMlkem1024EncapsulationKey: (a: number) => number;
    readonly kemMlkem1024GenerateKey: () => [number, number, number];
    readonly kemMlkem768Decapsulate: (a: number, b: any) => [number, number, number];
    readonly kemMlkem768Encapsulate: (a: number) => [number, number, number];
    readonly kemMlkem768EncapsulationKey: (a: number) => number;
    readonly kemMlkem768GenerateKey: () => [number, number, number];
    readonly kemXwingDecapsulate: (a: number, b: any) => [number, number, number];
    readonly kemXwingEncapsulate: (a: number) => [number, number, number];
    readonly kemXwingEncapsulationKey: (a: number) => number;
    readonly kemXwingGenerateKey: () => [number, number, number];
    readonly kexGenerateKey: () => [number, number, number];
    readonly kexInitiate: (a: number, b: any) => [number, number, number];
    readonly kexPublicKey: (a: number) => number;
    readonly kexRespond: (a: number, b: any, c: any) => [number, number, number];
    readonly kexX25519DiffieHellman: (a: number, b: number) => [number, number, number];
    readonly kexX25519GenerateKey: () => [number, number, number];
    readonly kexX25519PublicKey: (a: number) => number;
    readonly macCompute: (a: number, b: any) => [number, number, number];
    readonly macGenerateKey: () => [number, number, number];
    readonly macHmacSha256Compute: (a: number, b: any) => [number, number, number];
    readonly macHmacSha256GenerateKey: () => [number, number, number];
    readonly macHmacSha256Verify: (a: number, b: any, c: any) => [number, number];
    readonly macVerify: (a: number, b: any, c: any) => [number, number];
    readonly mldsa65signingkey_exposeSecret: (a: number) => any;
    readonly mldsa65signingkey_fromBytes: (a: any) => [number, number, number];
    readonly mldsa65verifyingkey_fromBytes: (a: any) => [number, number, number];
    readonly mldsa65verifyingkey_toBytes: (a: number) => any;
    readonly mldsa87signingkey_exposeSecret: (a: number) => any;
    readonly mldsa87signingkey_fromBytes: (a: any) => [number, number, number];
    readonly mldsa87verifyingkey_fromBytes: (a: any) => [number, number, number];
    readonly mldsa87verifyingkey_toBytes: (a: number) => any;
    readonly mlkem1024decapsulationkey_exposeSecret: (a: number) => any;
    readonly mlkem1024decapsulationkey_fromBytes: (a: any) => [number, number, number];
    readonly mlkem1024encapsulationkey_fromBytes: (a: any) => [number, number, number];
    readonly mlkem1024encapsulationkey_toBytes: (a: number) => any;
    readonly mlkem768decapsulationkey_exposeSecret: (a: number) => any;
    readonly mlkem768decapsulationkey_fromBytes: (a: any) => [number, number, number];
    readonly mlkem768encapsulationkey_fromBytes: (a: any) => [number, number, number];
    readonly mlkem768encapsulationkey_toBytes: (a: number) => any;
    readonly passwordArgon2idHash: (a: any) => [number, number, number, number];
    readonly passwordArgon2idVerify: (a: any, b: any) => [number, number];
    readonly passwordHash: (a: any) => [number, number, number, number];
    readonly passwordVerify: (a: any, b: any) => [number, number];
    readonly sealedGenerateKey: () => [number, number, number];
    readonly sealedOpen: (a: number, b: any, c: any) => [number, number, number];
    readonly sealedPublicKey: (a: number) => number;
    readonly sealedSeal: (a: number, b: any, c: any) => [number, number, number];
    readonly sessionIdentityFingerprint: (a: number) => any;
    readonly sessionMessageSessionId: (a: any) => [number, number, number];
    readonly session_decrypt: (a: number, b: any) => [number, number, number];
    readonly session_encrypt: (a: number, b: any) => [number, number, number];
    readonly session_export: (a: number, b: number) => [number, number, number];
    readonly session_id: (a: number) => any;
    readonly session_import: (a: number, b: any) => [number, number, number];
    readonly session_initiate: (a: number, b: number, c: number, d: any) => [number, number, number];
    readonly session_peerIdentity: (a: number) => number;
    readonly sessionaccount_accept: (a: number, b: any) => [number, number, number];
    readonly sessionaccount_bundles: (a: number, b: number) => [number, number, number];
    readonly sessionaccount_export: (a: number, b: number) => [number, number, number];
    readonly sessionaccount_forgetPreviousSignedPrekeys: (a: number) => void;
    readonly sessionaccount_generate: () => [number, number, number];
    readonly sessionaccount_identityKey: (a: number) => number;
    readonly sessionaccount_import: (a: number, b: any) => [number, number, number];
    readonly sessionaccount_lastResortBundle: (a: number) => any;
    readonly sessionaccount_needsRotation: (a: number) => number;
    readonly sessionaccount_rotateSignedPrekeys: (a: number) => [number, number];
    readonly sessionbundle_identityKey: (a: number) => number;
    readonly sessionbundle_parse: (a: any) => [number, number, number];
    readonly sessionidentitykey_fromBytes: (a: any) => [number, number, number];
    readonly sessionidentitykey_toBytes: (a: number) => any;
    readonly signEd25519GenerateKey: () => [number, number, number];
    readonly signEd25519Sign: (a: number, b: any) => [number, number, number];
    readonly signEd25519Verify: (a: number, b: any, c: any) => [number, number];
    readonly signEd25519VerifyingKey: (a: number) => number;
    readonly signGenerateKey: () => [number, number, number];
    readonly signMldsa65GenerateKey: () => [number, number, number];
    readonly signMldsa65Sign: (a: number, b: any) => [number, number, number];
    readonly signMldsa65Verify: (a: number, b: any, c: any) => [number, number];
    readonly signMldsa65VerifyingKey: (a: number) => number;
    readonly signMldsa87GenerateKey: () => [number, number, number];
    readonly signMldsa87Sign: (a: number, b: any) => [number, number, number];
    readonly signMldsa87Verify: (a: number, b: any, c: any) => [number, number];
    readonly signMldsa87VerifyingKey: (a: number) => number;
    readonly signSign: (a: number, b: any) => [number, number, number];
    readonly signVerify: (a: number, b: any, c: any) => [number, number];
    readonly signVerifyingKey: (a: number) => number;
    readonly x25519publickey_fromBytes: (a: any) => [number, number, number];
    readonly x25519publickey_toBytes: (a: number) => any;
    readonly x25519secretkey_exposeSecret: (a: number) => any;
    readonly x25519secretkey_fromBytes: (a: any) => [number, number, number];
    readonly xchacha20poly1305key_exposeSecret: (a: number) => any;
    readonly xchacha20poly1305key_fromBytes: (a: any) => [number, number, number];
    readonly xwingdecapsulationkey_exposeSecret: (a: number) => any;
    readonly xwingdecapsulationkey_fromBytes: (a: any) => [number, number, number];
    readonly xwingencapsulationkey_fromBytes: (a: any) => [number, number, number];
    readonly xwingencapsulationkey_toBytes: (a: number) => any;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
