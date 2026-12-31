/* tslint:disable */
/* eslint-disable */

/**
 * A group member, or a would-be member: leaf index, application identity (the Basic
 * credential's bytes), Ed25519 signature key and member fingerprint. Public data.
 */
export interface MlsMember {
    /** The member's leaf in the group (what `MlsGroup.remove` takes). */
    leafIndex: number;
    /** The application identity the member's credential carries. */
    identity: Uint8Array;
    /** The member's Ed25519 key (32 bytes). */
    signatureKey: Uint8Array;
    /** The member fingerprint (32 bytes): compare it with one learned out of band. */
    fingerprint: Uint8Array;
}

/**
 * A parsed and validated key package: who it claims to be and in which suite. It is not
 * trusted: compare `fingerprint` with one learned out of band, which `MlsGroup.add` does with
 * the fingerprint you pass it. Public data.
 */
export interface MlsKeyPackageInfo {
    /** The application identity in the key package's Basic credential. */
    identity: Uint8Array;
    /** The key package's Ed25519 key (32 bytes). */
    signatureKey: Uint8Array;
    /** The member fingerprint of `identity` and `signatureKey` (32 bytes). */
    fingerprint: Uint8Array;
    /** The suite's RFC 9420 code point: 3 (the default) or 1. */
    suite: number;
}

/**
 * What an add, remove or self-update produces: the commit for every current member and, when
 * the commit adds members, the Welcome for the new ones. The commit is pending until
 * `MlsGroup.confirmCommit` or `MlsGroup.discardCommit`. Export the group before sending either.
 */
export interface MlsOutgoing {
    /** The commit, an RFC 9420 MLSMessage. */
    commit: Uint8Array;
    /** The Welcome for the added members; absent when the commit adds nobody. */
    welcome?: Uint8Array;
}

/**
 * A staged incoming commit. Inspect it, then `MlsGroup.mergeStaged` (with the fingerprints of
 * every member it adds or changes, learned out of band) or `MlsGroup.discardStaged`.
 */
export interface MlsCommitView {
    /** The committer. */
    sender: MlsMember;
    /** The members the commit adds, at the leaves they will take. */
    added: MlsMember[];
    /** The members whose credential or signature key the commit changes, with the new values. */
    changed: MlsMember[];
    /** The members the commit removes. */
    removed: MlsMember[];
    /** Whether the commit removes this member; after the merge the group is inactive. */
    removesSelf: boolean;
}

/**
 * What `MlsGroup.process` found in a message: an application message (its plaintext is a copy
 * in JS memory: overwrite it with `fill(0)` when done), a proposal of another member kept for
 * a later commit, or a commit staged until `mergeStaged` or `discardStaged`.
 */
export type MlsProcessed =
| { kind: "application"; sender: MlsMember; plaintext: Uint8Array }
| { kind: "proposal"; sender: MlsMember }
| { kind: "commit"; commit: MlsCommitView };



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
 * The result of `pairingInitiate` and `pairingInitiateReconnect`: the initiator's state and
 * the message to send to the responder. Call `exchange.free()` when done with the state. The
 * message is public data.
 */
export interface PairingInitiation {
    /** The initiator's state. It has no keys until `bindTranscript` and `confirm`. */
    exchange: PairingExchange;
    /** The message (1572 bytes). */
    message: Uint8Array;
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
 * An ES256 (ECDSA over P-256 with SHA-256) signing key, the 32-byte big-endian scalar. NIST
 * deprecated P-256 on 2026-12-30 and disallows new signatures with it after 2027: use ES256
 * only for a protocol that requires it (such as a `WebAuthn` passkey, COSE algorithm -7), and
 * ML-DSA (`signSign`) for anything new. The library underneath has never been independently
 * audited. Zeroized in wasm memory when freed; copies the compiler or that library leave on
 * the stack are not.
 */
export class EcdsaP256SigningKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm memory but
     * not this copy: overwrite it (`fill(0)`) when done, and never log it.
     */
    exposeSecret(): Uint8Array;
    /**
     * The key with these bytes (copied; overwrite your copy, it is secret). The key is
     * checked here: throws `LunecryptoError` with code 1 when it is not exactly 32 bytes,
     * or is zero or not below the group order.
     *
     * # Errors
     *
     * `Rejected` (code 1) for bytes that are not a key.
     */
    static fromBytes(bytes: Uint8Array): EcdsaP256SigningKey;
}

/**
 * An ES256 verifying key, the uncompressed point `04 || x || y` (65 bytes). NIST deprecated
 * P-256 on 2026-12-30: use ES256 only for a protocol that requires it, and ML-DSA for
 * anything new. Public data.
 */
export class EcdsaP256VerifyingKey {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The key with these bytes (copied). The key is checked here: throws `LunecryptoError`
     * with code 1 when it is not exactly 65 bytes starting with `0x04` (compressed and
     * hybrid points are not accepted), or is not a point on the curve.
     *
     * # Errors
     *
     * `Rejected` (code 1) for bytes that are not a key.
     */
    static fromBytes(bytes: Uint8Array): EcdsaP256VerifyingKey;
    /**
     * The key with the coordinates `x` and `y`, each 32 bytes big-endian (the COSE labels -2
     * and -3 of an EC2 key). Throws `LunecryptoError` with code 1 for another length or a
     * point that is not on the curve.
     *
     * # Errors
     *
     * `Rejected` (code 1) for coordinates that are not a point.
     */
    static fromCoordinates(x: Uint8Array, y: Uint8Array): EcdsaP256VerifyingKey;
    /**
     * A copy of the key bytes, `04 || x || y`. Public data.
     */
    toBytes(): Uint8Array;
    /**
     * A copy of the x coordinate, 32 bytes big-endian. Public data.
     */
    x(): Uint8Array;
    /**
     * A copy of the y coordinate, 32 bytes big-endian. Public data.
     */
    y(): Uint8Array;
}

/**
 * An Ed25519 signing key (32 bytes, the seed). Zeroized in wasm memory when freed. NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement. Session and group identities are Ed25519 too and cannot use it yet (`docs/guide/security.md`, "Moving sessions and groups off Ed25519").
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
 * An Ed25519 verifying key (32 bytes). Public data. NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement.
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
 * An HMAC-SHA-512 key: a byte string of at least one byte (`generateKey` makes 64). Zeroized in
 * wasm memory when freed. `fromBytes` of an empty array throws code 1.
 */
export class HmacSha512Key {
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
     * The key with these bytes (copied; overwrite your copy when it is secret). Any length
     * of at least one byte.
     *
     * # Errors
     *
     * `Rejected` (code 1) for an empty array.
     */
    static fromBytes(bytes: Uint8Array): HmacSha512Key;
}

/**
 * Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
 *
 * An HMAC-SHA-1 key: a byte string of at least one byte (`generateKey` makes 20). Zeroized in
 * wasm memory when freed. `fromBytes` of an empty array throws code 1.
 */
export class LegacyHmacSha1Key {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
     *
     * A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
     * memory but not this copy: overwrite it (`fill(0)`) when done, and never log
     * it.
     */
    exposeSecret(): Uint8Array;
    /**
     * Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
     *
     * The key with these bytes (copied; overwrite your copy when it is secret). Any length
     * of at least one byte.
     *
     * # Errors
     *
     * `Rejected` (code 1) for an empty array.
     */
    static fromBytes(bytes: Uint8Array): LegacyHmacSha1Key;
}

/**
 * An ML-DSA-44 signing key (32 bytes, the seed). Zeroized in wasm memory when freed.
 */
export class MlDsa44SigningKey {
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
    static fromBytes(bytes: Uint8Array): MlDsa44SigningKey;
}

/**
 * An ML-DSA-44 verifying key (1312 bytes). Public data.
 */
export class MlDsa44VerifyingKey {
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
    static fromBytes(bytes: Uint8Array): MlDsa44VerifyingKey;
    /**
     * A copy of the key bytes. Public data.
     */
    toBytes(): Uint8Array;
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
 * One member's identity: an Ed25519 signing key, a Basic credential and the unused key
 * packages it has published. It holds private keys in wasm memory, zeroized on `free()`.
 * Persist it with `export` and restore it with `import`; never keep two live copies. Using it
 * after `free()` throws wasm-bindgen's `Error: null pointer passed to rust`, not a
 * `LunecryptoError`.
 */
export class MlsClient {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The client as an MLS client envelope v1 encrypted under `key`. Store it somewhere
     * durable and replace the old copy atomically after every `keyPackages` and every
     * `MlsPendingJoin.accept`.
     *
     * # Errors
     *
     * `Rng` (code 2) if the randomness source failed.
     */
    export(key: XChaCha20Poly1305Key): Uint8Array;
    /**
     * The client's member fingerprint (32 bytes): what the other members compare before adding
     * it or accepting a Welcome it sent. Share it out of band.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if the identity is longer than the fingerprint can cover.
     */
    fingerprint(): Uint8Array;
    /**
     * Deletes every unused key package whose validity starts before `before` (seconds
     * since the Unix epoch, a `bigint`) and returns how many. A key package made at time `t` is
     * valid from `t - 3600`; `2n ** 64n - 1n` deletes all. A Welcome that uses a deleted key
     * package can no longer be joined. Export the client afterwards.
     *
     * # Errors
     *
     * `Rejected` (code 1) if a stored key package does not deserialize; nothing is deleted.
     */
    forgetKeyPackagesBefore(before: bigint): number;
    /**
     * Creates a client for an application identity (1 to 1024 bytes) with a fresh Ed25519
     * signing key from the platform's randomness. NIST deprecated Ed25519 on 2026-12-30 and
     * disallows new signatures with it after 2027; ML-DSA is the replacement, which MLS here
     * does not offer (`docs/guide/security.md`, "Moving sessions and groups off Ed25519").
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) for an empty or longer identity; `Rng` (code 2) if the
     * randomness source failed.
     */
    static generate(identity: Uint8Array): MlsClient;
    /**
     * The client's application identity.
     */
    identity(): Uint8Array;
    /**
     * Restores a client from an envelope made by `export` under the same key.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong key, a modified or truncated envelope and anything that
     * is not a client envelope; the error never says which.
     */
    static import(key: XChaCha20Poly1305Key, envelope: Uint8Array): MlsClient;
    /**
     * Processes a Welcome that adds this client through one of its key packages. The client is
     * not changed: inspect the pending join, then `MlsPendingJoin.accept` with the inviter's
     * fingerprint learned out of band.
     *
     * A hostile Welcome costs memory and time before it is refused: about 57 MB and 35 ms
     * from anyone, about 176 MB and 0.1 to 0.24 s from someone who holds one of this client's
     * key packages (measured with the native build on a Mac mini, not in WebAssembly;
     * `docs/guide/security.md`, "Groups hold up to 1000 members").
     *
     * # Errors
     *
     * `Rejected` (code 1) if the Welcome is over 2 MiB or its group information is over
     * 512 KiB, does not parse, names none of this client's key packages, does not decrypt or
     * verify, is in an unsupported suite or carries a member without a Basic credential; the
     * error never says which. A larger group made by another implementation cannot be joined.
     */
    join(welcome: Uint8Array): MlsPendingJoin;
    /**
     * The number of unused key packages the client holds.
     */
    keyPackageCount(): number;
    /**
     * `keyPackages` in a suite (`1` or `3`): only to join a group that uses suite 1.
     *
     * # Errors
     *
     * As `keyPackages`, and `InvalidParameter` (code 3) for any other suite.
     */
    keyPackagesForSuite(suite: number, n: number): Uint8Array[];
    /**
     * Makes `n` (a whole number of at least 1) one-time key packages in the default suite, as
     * RFC 9420 `MLSMessage` bytes to publish. Each stays in the client until a Welcome uses it
     * or `forgetKeyPackagesBefore` deletes it; it is valid from one hour before it is made for
     * about 84 days. Export the client afterwards, or the published key packages cannot be
     * joined after a restart.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) for `n` below 1 or not a whole number, or when the client
     * would hold more than 2048 unused key packages; `Rng` (code 2) if the randomness source
     * failed. Nothing is made then.
     */
    keyPackages(n: number): Uint8Array[];
}

/**
 * One member's state of one MLS group: its secrets, a copy of the member's signing key and its
 * credential, in wasm memory, zeroized on `free()`. Every call that changes state either
 * completes or leaves the group as it was. Persist it with `export` and restore it with
 * `import`; never keep two live copies. Using it after `free()` throws wasm-bindgen's `Error:
 * null pointer passed to rust`, not a `LunecryptoError`.
 */
export class MlsGroup {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Commits adding the members of `packages`. Key package `i` is trusted only if its
     * member fingerprint equals `fingerprints[i]`, learned out of band (32 bytes each,
     * compared in constant time). The result holds the commit and the Welcome; the commit is
     * pending. Export the group, send the commit to the group and the Welcome to the new
     * members, then `confirmCommit` (the delivery service accepted it) or `discardCommit`
     * (another commit won the epoch). The group is unchanged on every error.
     *
     * # Errors
     *
     * `Rejected` (code 1) if a key package does not parse or validate or its fingerprint is
     * not the one given; `InvalidParameter` (code 3) if the two arrays differ in length or are
     * empty, an element is not a `Uint8Array`, a key package is in another suite, has expired
     * or is already a member's, a commit is pending or staged, the group is inactive, the
     * group's members plus the new ones would be more than 1000, or the group information in
     * the Welcome would be over 512 KiB (1000 members fit with identities of up to 356 bytes
     * when one member adds everyone, fewer for longer identities); `Rng` (code 2) if the
     * randomness source failed.
     */
    add(packages: Uint8Array[], fingerprints: Uint8Array[]): MlsOutgoing;
    /**
     * Applies this member's pending commit: the delivery service accepted it. Export the group
     * afterwards.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if no commit is pending.
     */
    confirmCommit(): void;
    /**
     * `create` in a suite (`1` or `3`): only to create a group that others require in suite 1.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) for any other suite; `Rng` (code 2) if the randomness
     * source failed.
     */
    static createForSuite(client: MlsClient, suite: number): MlsGroup;
    /**
     * Creates a group in the default suite whose only member is `client`. Export the group
     * before acting on it.
     *
     * # Errors
     *
     * `Rng` (code 2) if the randomness source failed.
     */
    static create(client: MlsClient): MlsGroup;
    /**
     * Drops this member's pending commit: another commit won the epoch, or it was never sent.
     * Process the winning commit afterwards, and export the group.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if no commit is pending.
     */
    discardCommit(): void;
    /**
     * Drops the staged commit. The epoch does not advance, and the commit cannot be processed
     * again: a member that discards a commit the rest of the group merged falls out of step
     * with them. Discard only commits the delivery service did not order.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if no commit is staged.
     */
    discardStaged(): void;
    /**
     * Encrypts an application message to the group and returns it (an RFC 9420 `MLSMessage`).
     * Each call advances the sender's ratchet: export the group afterwards.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if a commit is pending or staged, the group is inactive or
     * the plaintext is over 15 MiB; `Rng` (code 2) if the randomness source failed. The group
     * is unchanged then.
     */
    encrypt(plaintext: Uint8Array): Uint8Array;
    /**
     * The epoch authenticator (RFC 9420 section 8.7, 32 bytes): equal for every member in the
     * same epoch of the same group, for an out-of-band comparison over a channel the delivery
     * service does not control.
     */
    epochAuthenticator(): Uint8Array;
    /**
     * The current epoch: 0 at creation, plus one per merged commit (a `bigint`).
     */
    epoch(): bigint;
    /**
     * The group as an MLS group envelope v1 encrypted under `key`. Allowed while this member's
     * own commit is pending (it is part of the state: after `import`, `hasPendingCommit()`
     * says so), refused while an incoming commit is staged. Replace the stored copy atomically
     * after every call that changes the group, before acting on its output; after `add`,
     * `remove` and `selfUpdate` store it before sending the commit.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) while an incoming commit is staged; `Rng` (code 2) if the
     * randomness source failed.
     */
    export(key: XChaCha20Poly1305Key): Uint8Array;
    /**
     * The group id: equal for every member; what a delivery service routes by.
     */
    groupId(): Uint8Array;
    /**
     * Whether this member holds a commit it made and has neither confirmed nor discarded.
     * After `import` it says a commit is unresolved: ask the delivery service which commit won
     * that epoch, then `confirmCommit` or `discardCommit`.
     */
    hasPendingCommit(): boolean;
    /**
     * Whether an incoming commit is staged.
     */
    hasStagedCommit(): boolean;
    /**
     * Restores a group from an envelope made by `export` under the same key. If
     * `hasPendingCommit()` then says true, resolve the commit first: ask the delivery service
     * which commit won the epoch, then `confirmCommit` or `discardCommit`.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong key, a modified or truncated envelope, anything that is
     * not a group envelope and a state that does not load; the error never says which.
     */
    static import(key: XChaCha20Poly1305Key, envelope: Uint8Array): MlsGroup;
    /**
     * Whether this member is still in the group (false after a merged commit removed it).
     */
    isActive(): boolean;
    /**
     * This member's leaf index: what another member passes to `remove`.
     */
    leafIndex(): number;
    /**
     * The current members, with the fingerprints you compare with your directory.
     *
     * # Errors
     *
     * `Rejected` (code 1) if a member has no Basic credential (lunecrypto never admits one).
     */
    members(): MlsMember[];
    /**
     * Applies the staged commit if every member it adds, and every member whose credential or
     * signature key it changes (the committer's own path update included), has its fingerprint
     * among `verified` (32 bytes each), learned out of band and never copied from the
     * commit's own view. Removals and plain key updates need nothing in the list. Export the
     * group after a successful merge.
     *
     * # Errors
     *
     * `Rejected` (code 1) if a required fingerprint is missing (the commit stays staged, the
     * epoch and the export are unchanged), a fingerprint is not 32 bytes, or the merge fails
     * (the commit is dropped); `InvalidParameter` (code 3) if no commit is staged or an
     * element is not a `Uint8Array`.
     */
    mergeStaged(verified: Uint8Array[]): void;
    /**
     * Processes a message from another member: an application message gives its plaintext
     * (secret: overwrite it with `fill(0)` when done), a proposal is kept, and a commit is
     * staged, not applied: inspect it, then `mergeStaged` or `discardStaged`. Export the group
     * after an application message, before acting on the plaintext.
     *
     * While a commit is staged this throws `InvalidParameter`; while this member's own commit
     * is pending, an incoming commit is `InvalidParameter` and left unprocessed
     * (`discardCommit`, then process it). The group is unchanged on every error, and nothing
     * is returned.
     *
     * # Errors
     *
     * `Rejected` (code 1) if the message is over 16 MiB, does not parse, decrypt or verify, is
     * from outside the group, is this member's own message or carries a member without a
     * Basic credential; the error never says which. `InvalidParameter` (code 3) for a staged
     * commit, an incoming commit while one's own is pending, or an inactive group.
     */
    process(message: Uint8Array): MlsProcessed;
    /**
     * Commits removing the members at the leaf indices `leaves` (`MlsMember.leafIndex`).
     * The result holds the commit, pending as for `add`. A member cannot remove itself. The
     * group is unchanged on every error.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if `leaves` is empty or holds a value that is not a
     * whole number, an index names this member, a leaf twice or no member, a commit is pending
     * or staged, or the group is inactive; `Rng` (code 2) if the randomness source failed.
     */
    remove(leaves: number[]): MlsOutgoing;
    /**
     * Commits a fresh leaf key for this member (post-compromise security). The result holds
     * the commit, pending as for `add`. The group is unchanged on every error.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if a commit is pending or staged or the group is inactive;
     * `Rng` (code 2) if the randomness source failed.
     */
    selfUpdate(): MlsOutgoing;
    /**
     * The group's suite code point: 3 (the default) or 1.
     */
    suite(): number;
}

/**
 * A Welcome a client processed and has not accepted. It holds the group's secrets in wasm
 * memory, zeroized on `free()`. Using it after `free()` throws wasm-bindgen's `Error: null
 * pointer passed to rust`, not a `LunecryptoError`.
 */
export class MlsPendingJoin {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Joins the group if the inviter's fingerprint equals `inviter` (32 bytes, learned
     * out of band, never from the Welcome; compared in constant time) and returns the new
     * group. Only after the group is built is the key package deleted from `client`: export
     * the client and the group before using the group.
     *
     * On a wrong fingerprint the pending join stays usable; on every failure `client` is
     * unchanged.
     *
     * # Errors
     *
     * `Rejected` (code 1) for a wrong fingerprint (or one that is not 32 bytes) or a group
     * that cannot be built; `InvalidParameter` (code 3) if `client` is not the client that
     * processed the Welcome, or the join was already accepted.
     */
    accept(client: MlsClient, inviter: Uint8Array): MlsGroup;
    /**
     * The member who sent the Welcome (signed its group information). What the Welcome says
     * about its sender is its own claim: `accept` compares the fingerprint with the one you
     * learned out of band.
     *
     * # Errors
     *
     * None in practice: the only failure is the JS engine refusing to build the result object.
     */
    inviter(): MlsMember;
    /**
     * Every member of the group, the joining client included, as the inviter's group
     * information lists them. They are not verified beyond the inviter's signature: to check
     * the roster, compare each fingerprint with your directory before `accept`.
     *
     * # Errors
     *
     * None in practice: the only failure is the JS engine refusing to build the result array.
     */
    members(): MlsMember[];
}

/**
 * The 32-byte input for the application's comparison code: both sides derive the same one.
 * Secret: show only a code made from it. A short code can be ground by an attacker who knows
 * the one-time secret, so use a long code or a commitment to nonces.
 *
 * Call `free()` when the code has been compared: it wipes the object's copy of the secret. The
 * bytes returned by `exposeSecret()` stay in JS memory until you overwrite them (`fill(0)`).
 */
export class PairingComparisonSecret {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A copy of the secret in JS memory. `free()` wipes the object's secret but
     * not this copy: overwrite it (`fill(0)`) when done, and never log it.
     */
    exposeSecret(): Uint8Array;
}

/**
 * A confirmed exchange: the key of each direction, the comparison secret and the saved key.
 * Each method returns a new object that you own and `free()`.
 *
 * **No key before the code is accepted.** In a first pairing, a responder that reaches this
 * state may be talking to someone who saw the QR code. Until the user accepts the comparison
 * code, use only the comparison secret, and neither use nor store the send, receive or saved
 * key.
 *
 * Call `free()` when you have taken what you need: it wipes the keys the object holds. Secret
 * bytes reach JS memory only through `exposeSecret()` of the returned objects; overwrite those
 * copies (`fill(0)`).
 */
export class PairingConfirmed {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The input for the application's comparison code, equal on both sides.
     *
     * # Errors
     *
     * `Rejected` (code 1) cannot happen: the secret has the right length.
     */
    comparisonSecret(): PairingComparisonSecret;
    /**
     * The key for data this side receives: the peer's send key.
     *
     * # Errors
     *
     * `Rejected` (code 1) cannot happen: the key has the right length.
     */
    receiveKey(): XChaCha20Poly1305Key;
    /**
     * The key to keep for a later reconnect, equal on both sides. Read the warning on the
     * class before storing it.
     *
     * # Errors
     *
     * `Rejected` (code 1) cannot happen: the key has the right length.
     */
    savedKey(): PairingSavedKey;
    /**
     * The key for data this side sends: the peer's receive key.
     *
     * # Errors
     *
     * `Rejected` (code 1) cannot happen: the key has the right length.
     */
    sendKey(): XChaCha20Poly1305Key;
}

/**
 * One side of an exchange before the transcript step: it has no keys. `bindTranscript`
 * consumes it.
 *
 * Call `free()` once, also after it was consumed or a call failed. The secrets the object
 * holds are wiped when it is consumed or freed. None of them enters JS memory.
 */
export class PairingExchange {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Binds the hash of the transcript (64 bytes, SHA-512 of the public key, the message,
     * both sides' nonces and `psk_id`) and consumes the exchange, on failure too. Both sides
     * must use the same bytes, or `confirm` fails.
     *
     * The transcript or the `context` must also name which device is the initiator and which
     * the responder, each side filling in its own role from its own identity, or one device
     * always initiates for a given key. Otherwise a device that can take both roles can be
     * relayed into pairing with itself, and `confirm` succeeds.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if the exchange was consumed or `transcript_hash` is not
     * 64 bytes.
     */
    bindTranscript(transcript_hash: Uint8Array): PairingUnconfirmed;
}

/**
 * The secret of a first pairing: 48 random bytes both devices learn over a channel an attacker cannot read, such as a QR code one shows and the other scans. Use it for one pairing only; the responder accepts one message per one-time secret, and does so before it reveals its nonce.
 *
 * Call `free()` when the pairing is done or has failed: it wipes the object's copy of the secret. The bytes you pass to `fromBytes` and get from `exposeSecret()` stay in JS memory until you overwrite them (`fill(0)`).
 */
export class PairingOneTimeSecret {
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
    static fromBytes(bytes: Uint8Array): PairingOneTimeSecret;
}

/**
 * The responder of one exchange: an ML-KEM-1024 key pair whose public key the initiator
 * encapsulates to. `respond` and `respondReconnect` consume it, so one object reads one
 * message. Make a new one for every pairing and every reconnect.
 *
 * Call `free()` once, also after it was consumed or a call failed. The secret key the object
 * holds is wiped when the object is consumed or freed. It never enters JS memory, unless you
 * made the object with `fromKey` from a key whose bytes you hold.
 */
export class PairingResponder {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * A responder with a key you hold, for an application that must survive a restart
     * between showing the public key and reading the message. Use the key for one pairing
     * only, and never also for the raw `kem`. The key object is copied and stays yours to
     * `free()`.
     *
     * # Errors
     *
     * `Rejected` (code 1) cannot happen for a key object made by this package.
     */
    static fromKey(key: MlKem1024DecapsulationKey): PairingResponder;
    /**
     * A responder with a fresh key pair from the platform's randomness.
     *
     * # Errors
     *
     * `Rng` (code 2) if the randomness source failed.
     */
    static generate(): PairingResponder;
    /**
     * The public key to give the initiator (public data).
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if the responder was consumed.
     */
    publicKey(): MlKem1024EncapsulationKey;
    /**
     * Reads the initiator's reconnect message, with the saved key of an earlier confirmed
     * exchange (which stays usable), and consumes the responder, on failure too. A wrong
     * `saved` key, `psk_id` or `context` fails at `confirm`, not here.
     *
     * # Errors
     *
     * As `respond`; `Rejected` (code 1) if `message` is not a reconnect message of 1572 bytes.
     */
    respondReconnect(message: Uint8Array, saved: PairingSavedKey, psk_id: Uint8Array, context: Uint8Array): PairingExchange;
    /**
     * Reads the initiator's first-pairing message and consumes the responder, on failure too.
     * A wrong `secret`, `psk_id` or `context`, or a modified message of the right shape, gives
     * no error here: it fails at `confirm`.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if the responder was consumed, if `psk_id` is not 1 to 255
     * bytes or `context` is over 65,000 bytes; `Rejected` (code 1) if `message` is not a
     * first-pairing message of 1572 bytes.
     */
    respond(message: Uint8Array, secret: PairingOneTimeSecret, psk_id: Uint8Array, context: Uint8Array): PairingExchange;
}

/**
 * The 48-byte key both sides keep after a confirmed exchange, the pre-shared key of a later reconnect. Store it somewhere protected.
 *
 * It may be used for many reconnects: the application either keeps one and ignores the new ones, or rotates to the new one after each reconnect. Both ways use fresh ML-KEM keys each time (a new `PairingResponder` per reconnect), so a saved key stolen later does not open recorded earlier connections. Keeping one is simple and the two sides cannot get out of step, but a stolen key lets the thief pose as either device until the devices pair again. Rotating makes an old copy useless once both sides have moved on, but if a connection drops at the end one side may hold the new key and the other the old one, so the application must keep the old key until a reconnect with the new one is confirmed. A one-time secret stays limited to one pairing.
 *
 * Call `free()` when you no longer need the object: it wipes the object's copy of the key. The bytes you pass to `fromBytes` and get from `exposeSecret()` stay in JS memory until you overwrite them (`fill(0)`).
 */
export class PairingSavedKey {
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
    static fromBytes(bytes: Uint8Array): PairingSavedKey;
}

/**
 * One side of an exchange that has bound the transcript and waits for the peer's
 * confirmation tag. It has no keys. `confirm` consumes it.
 *
 * Call `free()` once, also after it was consumed or a call failed. The secrets the object
 * holds are wiped when it is freed or `confirm` refuses; a successful `confirm` hands the keys
 * to the `PairingConfirmed`, which wipes them on its `free()`. Only the tag, which is sent to
 * the peer, enters JS memory.
 */
export class PairingUnconfirmed {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Checks the peer's tag and consumes the object, on failure too. A wrong secret, `psk_id`,
     * context or transcript, a modified message and a wrong tag all fail here.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if the object was consumed; `Rejected` (code 1) for a tag
     * that does not match, of any length.
     */
    confirm(peer_tag: Uint8Array): PairingConfirmed;
    /**
     * This side's confirmation tag (32 bytes), to send to the peer.
     *
     * # Errors
     *
     * `InvalidParameter` (code 3) if the object was consumed.
     */
    confirmationTag(): Uint8Array;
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
     * last-resort PQ prekey) from the platform's randomness. NIST deprecated Ed25519 on
     * 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement,
     * which session identities do not offer (`docs/guide/security.md`, "Moving sessions and
     * groups off Ed25519").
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
 * one `0x03`). Public data. NIST deprecated Ed25519 on 2026-12-30 and disallows new
 * signatures with it after 2027; ML-DSA is the replacement, which session identities do not
 * offer (`docs/guide/security.md`, "Moving sessions and groups off Ed25519").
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
 * The HMAC-SHA-512 tag (64 bytes) of `data` under `key`. To check a received tag use
 * the verify function, never a byte comparison.
 *
 * # Errors
 *
 * `Rejected` (code 1) if the key is empty (not reachable through `fromBytes`).
 */
export function macHmacSha512Compute(key: HmacSha512Key, data: Uint8Array): Uint8Array;

/**
 * Generates a fresh random 64-byte key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function macHmacSha512GenerateKey(): HmacSha512Key;

/**
 * Checks `tag` against the tag of `data` under `key`, in constant time. A tag of any
 * length other than 64 bytes is refused. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) when the tag does not match, whatever the reason.
 */
export function macHmacSha512Verify(key: HmacSha512Key, data: Uint8Array, tag: Uint8Array): void;

/**
 * Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
 *
 * The HMAC-SHA-1 tag (20 bytes) of `data` under `key`. To check a received tag use
 * the verify function, never a byte comparison.
 *
 * # Errors
 *
 * `Rejected` (code 1) if the key is empty (not reachable through `fromBytes`).
 */
export function macLegacyHmacSha1Compute(key: LegacyHmacSha1Key, data: Uint8Array): Uint8Array;

/**
 * Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
 *
 * Generates a fresh random 20-byte key from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function macLegacyHmacSha1GenerateKey(): LegacyHmacSha1Key;

/**
 * Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
 *
 * Checks `tag` against the tag of `data` under `key`, in constant time. A tag of any
 * length other than 20 bytes is refused. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) when the tag does not match, whatever the reason.
 */
export function macLegacyHmacSha1Verify(key: LegacyHmacSha1Key, data: Uint8Array, tag: Uint8Array): void;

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
 * The member fingerprint of an identity and an Ed25519 public key (32 bytes): SHA-256 over a
 * label, the identity and the key. Show it to the other members, or publish it in a directory
 * they trust, so they can pass it to `MlsGroup.add`, `MlsPendingJoin.accept` or
 * `MlsGroup.mergeStaged`.
 *
 * # Errors
 *
 * `Rejected` (code 1) if `signatureKey` is not exactly 32 bytes.
 */
export function mlsMemberFingerprint(identity: Uint8Array, signature_key: Uint8Array): Uint8Array;

/**
 * Parses and validates a key package received from a delivery service (an RFC 9420
 * `MLSMessage` of at most 1 MiB: wire format, self-signature, leaf signature, lifetime against
 * the clock, version, supported suite, Basic credential with an Ed25519 key). The result is not
 * yet trusted: compare its `fingerprint` with one learned out of band, which `MlsGroup.add`
 * does with the fingerprint you pass it.
 *
 * # Errors
 *
 * `Rejected` (code 1) for any failure; the error never says which.
 */
export function mlsParseKeyPackage(key_package: Uint8Array): MlsKeyPackageInfo;

/**
 * A fresh one-time secret from the platform's randomness.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function pairingGenerateOneTimeSecret(): PairingOneTimeSecret;

/**
 * Starts a first pairing with the owner of `peer`: returns the initiator's state and the
 * message to send. `secret` is the one-time secret both sides know, `psk_id` (1 to 255 bytes)
 * its public name and `context` (up to 65,000 bytes) the protocol.
 *
 * # Errors
 *
 * `InvalidParameter` (code 3) if `psk_id` or `context` is out of bounds; `Rejected` (code 1)
 * if `peer` is not a valid public key; `Rng` (code 2) if the randomness source failed.
 */
export function pairingInitiate(peer: MlKem1024EncapsulationKey, secret: PairingOneTimeSecret, psk_id: Uint8Array, context: Uint8Array): PairingInitiation;

/**
 * Starts a reconnect with the saved key of an earlier confirmed exchange (which stays
 * usable), as `pairingInitiate`. The responder needs a new `PairingResponder`.
 *
 * # Errors
 *
 * As `pairingInitiate`.
 */
export function pairingInitiateReconnect(peer: MlKem1024EncapsulationKey, saved: PairingSavedKey, psk_id: Uint8Array, context: Uint8Array): PairingInitiation;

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
 * Generates a fresh ES256 signing key from the platform's randomness. NIST deprecated P-256
 * on 2026-12-30 and disallows new signatures with it after 2027: use ES256 only for a
 * protocol that requires it, and ML-DSA (`signGenerateKey`) for anything new.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signEcdsaP256GenerateKey(): EcdsaP256SigningKey;

/**
 * Signs `msg` with ES256 and returns the signature: DER, at most 72 bytes, with a low `s`,
 * its length varying. The message may be empty. NIST disallows new P-256 signatures after
 * 2027.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signEcdsaP256Sign(key: EcdsaP256SigningKey, msg: Uint8Array): Uint8Array;

/**
 * Checks `sig` (strict DER, a high or a low `s`) as an ES256 signature of `msg` under `key`.
 * Returns nothing on success. A signature is not a unique identifier.
 *
 * # Errors
 *
 * `Rejected` (code 1) for any signature that does not match (wrong key, wrong message,
 * modified or truncated signature), without saying which.
 */
export function signEcdsaP256Verify(key: EcdsaP256VerifyingKey, msg: Uint8Array, sig: Uint8Array): void;

/**
 * The verifying key that matches a signing key.
 *
 * # Errors
 *
 * `Rejected` (code 1) is declared but cannot happen: a signing key is checked when it is
 * built.
 */
export function signEcdsaP256VerifyingKey(key: EcdsaP256SigningKey): EcdsaP256VerifyingKey;

/**
 * Generates a fresh signing key from the platform's randomness.
 *
 * NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signEd25519GenerateKey(): Ed25519SigningKey;

/**
 * Signs `msg` and returns the signature. The message may be empty.
 *
 * NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signEd25519Sign(key: Ed25519SigningKey, msg: Uint8Array): Uint8Array;

/**
 * Checks `sig` as a signature of `msg` under `key`. Returns nothing on success.
 *
 * NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement.
 *
 * # Errors
 *
 * `Rejected` (code 1) for any signature that does not match (wrong key, wrong
 * message, modified or truncated signature), without saying which.
 */
export function signEd25519Verify(key: Ed25519VerifyingKey, msg: Uint8Array, sig: Uint8Array): void;

/**
 * The verifying key that matches a signing key; it cannot fail.
 *
 * NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement.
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
export function signMldsa44GenerateKey(): MlDsa44SigningKey;

/**
 * Signs `msg` and returns the signature. The message may be empty.
 *
 * # Errors
 *
 * `Rng` (code 2) if the randomness source failed.
 */
export function signMldsa44Sign(key: MlDsa44SigningKey, msg: Uint8Array): Uint8Array;

/**
 * Checks `sig` as a signature of `msg` under `key`. Returns nothing on success.
 *
 * # Errors
 *
 * `Rejected` (code 1) for any signature that does not match (wrong key, wrong
 * message, modified or truncated signature), without saying which.
 */
export function signMldsa44Verify(key: MlDsa44VerifyingKey, msg: Uint8Array, sig: Uint8Array): void;

/**
 * The verifying key that matches a signing key; it cannot fail.
 */
export function signMldsa44VerifyingKey(key: MlDsa44SigningKey): MlDsa44VerifyingKey;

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
    readonly __wbg_ecdsap256signingkey_free: (a: number, b: number) => void;
    readonly __wbg_ecdsap256verifyingkey_free: (a: number, b: number) => void;
    readonly __wbg_ed25519signingkey_free: (a: number, b: number) => void;
    readonly __wbg_ed25519verifyingkey_free: (a: number, b: number) => void;
    readonly __wbg_hkdfsha256prk_free: (a: number, b: number) => void;
    readonly __wbg_hmacsha256key_free: (a: number, b: number) => void;
    readonly __wbg_hmacsha512key_free: (a: number, b: number) => void;
    readonly __wbg_legacyhmacsha1key_free: (a: number, b: number) => void;
    readonly __wbg_mldsa44signingkey_free: (a: number, b: number) => void;
    readonly __wbg_mldsa44verifyingkey_free: (a: number, b: number) => void;
    readonly __wbg_mldsa65signingkey_free: (a: number, b: number) => void;
    readonly __wbg_mldsa65verifyingkey_free: (a: number, b: number) => void;
    readonly __wbg_mldsa87signingkey_free: (a: number, b: number) => void;
    readonly __wbg_mldsa87verifyingkey_free: (a: number, b: number) => void;
    readonly __wbg_mlkem1024decapsulationkey_free: (a: number, b: number) => void;
    readonly __wbg_mlkem1024encapsulationkey_free: (a: number, b: number) => void;
    readonly __wbg_mlkem768decapsulationkey_free: (a: number, b: number) => void;
    readonly __wbg_mlkem768encapsulationkey_free: (a: number, b: number) => void;
    readonly __wbg_mlsclient_free: (a: number, b: number) => void;
    readonly __wbg_mlsgroup_free: (a: number, b: number) => void;
    readonly __wbg_mlspendingjoin_free: (a: number, b: number) => void;
    readonly __wbg_pairingcomparisonsecret_free: (a: number, b: number) => void;
    readonly __wbg_pairingconfirmed_free: (a: number, b: number) => void;
    readonly __wbg_pairingexchange_free: (a: number, b: number) => void;
    readonly __wbg_pairingonetimesecret_free: (a: number, b: number) => void;
    readonly __wbg_pairingresponder_free: (a: number, b: number) => void;
    readonly __wbg_pairingsavedkey_free: (a: number, b: number) => void;
    readonly __wbg_pairingunconfirmed_free: (a: number, b: number) => void;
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
    readonly ecdsap256signingkey_exposeSecret: (a: number) => any;
    readonly ecdsap256signingkey_fromBytes: (a: any) => [number, number, number];
    readonly ecdsap256verifyingkey_fromBytes: (a: any) => [number, number, number];
    readonly ecdsap256verifyingkey_fromCoordinates: (a: any, b: any) => [number, number, number];
    readonly ecdsap256verifyingkey_toBytes: (a: number) => any;
    readonly ecdsap256verifyingkey_x: (a: number) => any;
    readonly ecdsap256verifyingkey_y: (a: number) => any;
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
    readonly hmacsha512key_exposeSecret: (a: number) => any;
    readonly hmacsha512key_fromBytes: (a: any) => [number, number, number];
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
    readonly legacyhmacsha1key_exposeSecret: (a: number) => any;
    readonly legacyhmacsha1key_fromBytes: (a: any) => [number, number, number];
    readonly macCompute: (a: number, b: any) => [number, number, number];
    readonly macGenerateKey: () => [number, number, number];
    readonly macHmacSha256Compute: (a: number, b: any) => [number, number, number];
    readonly macHmacSha256GenerateKey: () => [number, number, number];
    readonly macHmacSha256Verify: (a: number, b: any, c: any) => [number, number];
    readonly macHmacSha512Compute: (a: number, b: any) => [number, number, number];
    readonly macHmacSha512GenerateKey: () => [number, number, number];
    readonly macHmacSha512Verify: (a: number, b: any, c: any) => [number, number];
    readonly macLegacyHmacSha1Compute: (a: number, b: any) => [number, number, number];
    readonly macLegacyHmacSha1GenerateKey: () => [number, number, number];
    readonly macLegacyHmacSha1Verify: (a: number, b: any, c: any) => [number, number];
    readonly macVerify: (a: number, b: any, c: any) => [number, number];
    readonly mldsa44signingkey_exposeSecret: (a: number) => any;
    readonly mldsa44signingkey_fromBytes: (a: any) => [number, number, number];
    readonly mldsa44verifyingkey_fromBytes: (a: any) => [number, number, number];
    readonly mldsa44verifyingkey_toBytes: (a: number) => any;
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
    readonly mlsMemberFingerprint: (a: any, b: any) => [number, number, number];
    readonly mlsParseKeyPackage: (a: any) => [number, number, number];
    readonly mlsclient_export: (a: number, b: number) => [number, number, number];
    readonly mlsclient_fingerprint: (a: number) => [number, number, number];
    readonly mlsclient_forgetKeyPackagesBefore: (a: number, b: bigint) => [number, number, number];
    readonly mlsclient_generate: (a: any) => [number, number, number];
    readonly mlsclient_identity: (a: number) => any;
    readonly mlsclient_import: (a: number, b: any) => [number, number, number];
    readonly mlsclient_join: (a: number, b: any) => [number, number, number];
    readonly mlsclient_keyPackageCount: (a: number) => number;
    readonly mlsclient_keyPackages: (a: number, b: number) => [number, number, number];
    readonly mlsclient_keyPackagesForSuite: (a: number, b: number, c: number) => [number, number, number];
    readonly mlsgroup_add: (a: number, b: any, c: any) => [number, number, number];
    readonly mlsgroup_confirmCommit: (a: number) => [number, number];
    readonly mlsgroup_create: (a: number) => [number, number, number];
    readonly mlsgroup_createForSuite: (a: number, b: number) => [number, number, number];
    readonly mlsgroup_discardCommit: (a: number) => [number, number];
    readonly mlsgroup_discardStaged: (a: number) => [number, number];
    readonly mlsgroup_encrypt: (a: number, b: any) => [number, number, number];
    readonly mlsgroup_epoch: (a: number) => bigint;
    readonly mlsgroup_epochAuthenticator: (a: number) => any;
    readonly mlsgroup_export: (a: number, b: number) => [number, number, number];
    readonly mlsgroup_groupId: (a: number) => any;
    readonly mlsgroup_hasPendingCommit: (a: number) => number;
    readonly mlsgroup_hasStagedCommit: (a: number) => number;
    readonly mlsgroup_import: (a: number, b: any) => [number, number, number];
    readonly mlsgroup_isActive: (a: number) => number;
    readonly mlsgroup_leafIndex: (a: number) => number;
    readonly mlsgroup_members: (a: number) => [number, number, number];
    readonly mlsgroup_mergeStaged: (a: number, b: any) => [number, number];
    readonly mlsgroup_process: (a: number, b: any) => [number, number, number];
    readonly mlsgroup_remove: (a: number, b: any) => [number, number, number];
    readonly mlsgroup_selfUpdate: (a: number) => [number, number, number];
    readonly mlsgroup_suite: (a: number) => number;
    readonly mlspendingjoin_accept: (a: number, b: number, c: any) => [number, number, number];
    readonly mlspendingjoin_inviter: (a: number) => [number, number, number];
    readonly mlspendingjoin_members: (a: number) => [number, number, number];
    readonly pairingGenerateOneTimeSecret: () => [number, number, number];
    readonly pairingInitiate: (a: number, b: number, c: any, d: any) => [number, number, number];
    readonly pairingInitiateReconnect: (a: number, b: number, c: any, d: any) => [number, number, number];
    readonly pairingcomparisonsecret_exposeSecret: (a: number) => any;
    readonly pairingconfirmed_comparisonSecret: (a: number) => [number, number, number];
    readonly pairingconfirmed_receiveKey: (a: number) => [number, number, number];
    readonly pairingconfirmed_savedKey: (a: number) => [number, number, number];
    readonly pairingconfirmed_sendKey: (a: number) => [number, number, number];
    readonly pairingexchange_bindTranscript: (a: number, b: any) => [number, number, number];
    readonly pairingonetimesecret_exposeSecret: (a: number) => any;
    readonly pairingonetimesecret_fromBytes: (a: any) => [number, number, number];
    readonly pairingresponder_fromKey: (a: number) => [number, number, number];
    readonly pairingresponder_generate: () => [number, number, number];
    readonly pairingresponder_publicKey: (a: number) => [number, number, number];
    readonly pairingresponder_respond: (a: number, b: any, c: number, d: any, e: any) => [number, number, number];
    readonly pairingresponder_respondReconnect: (a: number, b: any, c: number, d: any, e: any) => [number, number, number];
    readonly pairingsavedkey_exposeSecret: (a: number) => any;
    readonly pairingsavedkey_fromBytes: (a: any) => [number, number, number];
    readonly pairingunconfirmed_confirm: (a: number, b: any) => [number, number, number];
    readonly pairingunconfirmed_confirmationTag: (a: number) => [number, number, number];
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
    readonly signEcdsaP256GenerateKey: () => [number, number, number];
    readonly signEcdsaP256Sign: (a: number, b: any) => [number, number, number];
    readonly signEcdsaP256Verify: (a: number, b: any, c: any) => [number, number];
    readonly signEcdsaP256VerifyingKey: (a: number) => [number, number, number];
    readonly signEd25519GenerateKey: () => [number, number, number];
    readonly signEd25519Sign: (a: number, b: any) => [number, number, number];
    readonly signEd25519Verify: (a: number, b: any, c: any) => [number, number];
    readonly signEd25519VerifyingKey: (a: number) => number;
    readonly signGenerateKey: () => [number, number, number];
    readonly signMldsa44GenerateKey: () => [number, number, number];
    readonly signMldsa44Sign: (a: number, b: any) => [number, number, number];
    readonly signMldsa44Verify: (a: number, b: any, c: any) => [number, number];
    readonly signMldsa44VerifyingKey: (a: number) => number;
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
