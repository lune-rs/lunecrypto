//! End-to-end encrypted groups (M6): MLS (RFC 9420) over openmls with lunecrypto's own primitives
//! under it. The classes own their state in wasm memory and zeroize it on `free()`:
//! `MlsClient` (one identity, its signing key and its unused key packages), `MlsPendingJoin` (a
//! Welcome a client processed and has not accepted) and `MlsGroup` (one member's state of one
//! group). Views (members, key package info, what a commit does) are plain objects. Nothing here
//! decides anything cryptographic: it marshals bytes to `lunecrypto::mls`.
//!
//! Every trust decision takes a fingerprint learned out of band, and the library compares it:
//! `MlsGroup.add` takes the key packages with their expected fingerprints, `MlsPendingJoin.accept`
//! the inviter's, `MlsGroup.mergeStaged` those of every member a commit adds or changes. A
//! fingerprint that is not exactly 32 bytes is `Rejected` (code 1), like any key of the wrong
//! length.
//!
//! Using an object after `free()` throws wasm-bindgen's own `Error: null pointer passed to
//! rust` (it is not a `LunecryptoError` and has no `code`); a second `free()` throws it too.
//! A call made while another call on the same object is still running (re-entrant use) is
//! refused by wasm-bindgen's borrow check with an `Error` as well.

use js_sys::{Array, Object, Reflect, Uint8Array};
use lunecrypto::Error;
use lunecrypto::mls as facade;
use wasm_bindgen::prelude::*;

use crate::aead::XChaCha20Poly1305Key;
use crate::bytes::{input, output};
use crate::error::{js_error, length};

#[wasm_bindgen(typescript_custom_section)]
const MLS_RESULTS: &str = r#"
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
"#;

/// Sets `object[key] = value`; setting a plain property on a fresh object cannot fail.
fn set(object: &Object, key: &str, value: &JsValue) -> Result<(), JsValue> {
    Reflect::set(object, &JsValue::from_str(key), value).map(|_| ())
}

fn member_object(member: &facade::Member) -> Result<JsValue, JsValue> {
    let object = Object::new();
    set(
        &object,
        "leafIndex",
        &JsValue::from_f64(f64::from(member.leaf_index())),
    )?;
    set(&object, "identity", &output(member.identity()))?;
    set(&object, "signatureKey", &output(member.signature_key()))?;
    set(&object, "fingerprint", &output(&member.fingerprint()))?;
    Ok(object.into())
}

fn members_array(members: &[facade::Member]) -> Result<Array, JsValue> {
    let array = Array::new_with_length(u32::try_from(members.len()).unwrap_or(0));
    for (i, member) in (0u32..).zip(members) {
        array.set(i, member_object(member)?);
    }
    Ok(array)
}

fn outgoing_object(out: &facade::Outgoing) -> Result<JsValue, JsValue> {
    let object = Object::new();
    set(&object, "commit", &output(out.commit()))?;
    if let Some(welcome) = out.welcome() {
        set(&object, "welcome", &output(welcome))?;
    }
    Ok(object.into())
}

/// A fingerprint argument: exactly 32 bytes, else `Rejected` (a value that cannot match).
fn fingerprint_of(bytes: &Uint8Array) -> Result<[u8; 32], JsValue> {
    let bytes = input(bytes)?;
    <[u8; 32]>::try_from(bytes.expose_secret()).map_err(|_| js_error(Error::Rejected))
}

/// The `Uint8Array`s of a JS array; anything that is not an array of `Uint8Array`s is
/// `InvalidParameter`.
fn byte_arrays(array: &Array) -> Result<Vec<Uint8Array>, JsValue> {
    if !Array::is_array(array) {
        return Err(js_error(Error::InvalidParameter));
    }
    let mut out = Vec::with_capacity(array.length() as usize);
    for item in array.iter() {
        let bytes = item
            .dyn_into::<Uint8Array>()
            .map_err(|_| js_error(Error::InvalidParameter))?;
        out.push(bytes);
    }
    Ok(out)
}

fn fingerprints_of(array: &Array) -> Result<Vec<[u8; 32]>, JsValue> {
    byte_arrays(array)?.iter().map(fingerprint_of).collect()
}

/// A suite code point from JS: 1 or 3, else `InvalidParameter`.
fn suite_of(value: f64) -> Result<facade::Suite, JsValue> {
    match length(value)? {
        3 => Ok(facade::Suite::X25519ChaCha20Poly1305Sha256Ed25519),
        1 => Ok(facade::Suite::X25519Aes128GcmSha256Ed25519),
        _ => Err(js_error(Error::InvalidParameter)),
    }
}

/// The member fingerprint of an identity and an Ed25519 public key (32 bytes): SHA-256 over a
/// label, the identity and the key. Show it to the other members, or publish it in a directory
/// they trust, so they can pass it to `MlsGroup.add`, `MlsPendingJoin.accept` or
/// `MlsGroup.mergeStaged`.
///
/// # Errors
///
/// `Rejected` (code 1) if `signatureKey` is not exactly 32 bytes.
#[wasm_bindgen(js_name = mlsMemberFingerprint)]
pub fn mls_member_fingerprint(
    identity: &Uint8Array,
    signature_key: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let identity = input(identity)?;
    let key = fingerprint_of(signature_key)?;
    facade::member_fingerprint(identity.expose_secret(), &key)
        .map(|fingerprint| output(&fingerprint))
        .map_err(js_error)
}

/// Parses and validates a key package received from a delivery service (an RFC 9420
/// `MLSMessage` of at most 1 MiB: wire format, self-signature, leaf signature, lifetime against
/// the clock, version, supported suite, Basic credential with an Ed25519 key). The result is not
/// yet trusted: compare its `fingerprint` with one learned out of band, which `MlsGroup.add`
/// does with the fingerprint you pass it.
///
/// # Errors
///
/// `Rejected` (code 1) for any failure; the error never says which.
#[wasm_bindgen(js_name = mlsParseKeyPackage, unchecked_return_type = "MlsKeyPackageInfo")]
pub fn mls_parse_key_package(key_package: &Uint8Array) -> Result<JsValue, JsValue> {
    let key_package = input(key_package)?;
    let info = facade::parse_key_package(key_package.expose_secret()).map_err(js_error)?;
    let object = Object::new();
    set(&object, "identity", &output(info.identity()))?;
    set(&object, "signatureKey", &output(info.signature_key()))?;
    set(&object, "fingerprint", &output(&info.fingerprint()))?;
    set(
        &object,
        "suite",
        &JsValue::from_f64(f64::from(info.suite().id())),
    )?;
    Ok(object.into())
}

/// One member's identity: an Ed25519 signing key, a Basic credential and the unused key
/// packages it has published. It holds private keys in wasm memory, zeroized on `free()`.
/// Persist it with `export` and restore it with `import`; never keep two live copies. Using it
/// after `free()` throws wasm-bindgen's `Error: null pointer passed to rust`, not a
/// `LunecryptoError`.
#[wasm_bindgen(js_name = MlsClient)]
#[derive(Debug)]
pub struct MlsClient {
    inner: facade::Client,
}

#[wasm_bindgen(js_class = MlsClient)]
impl MlsClient {
    /// Creates a client for an application identity (1 to 1024 bytes) with a fresh Ed25519
    /// signing key from the platform's randomness. NIST deprecated Ed25519 on 2026-12-30 and
    /// disallows new signatures with it after 2027; ML-DSA is the replacement, which MLS here
    /// does not offer (`docs/guide/security.md`, "Moving sessions and groups off Ed25519").
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) for an empty or longer identity; `Rng` (code 2) if the
    /// randomness source failed.
    pub fn generate(identity: &Uint8Array) -> Result<MlsClient, JsValue> {
        let identity = input(identity)?;
        facade::Client::generate(identity.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// Restores a client from an envelope made by `export` under the same key.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for a wrong key, a modified or truncated envelope and anything that
    /// is not a client envelope; the error never says which.
    #[wasm_bindgen(js_name = import)]
    pub fn import_envelope(
        key: &XChaCha20Poly1305Key,
        envelope: &Uint8Array,
    ) -> Result<MlsClient, JsValue> {
        let envelope = input(envelope)?;
        facade::Client::import(&key.inner, envelope.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// The client's application identity.
    #[must_use]
    pub fn identity(&self) -> Uint8Array {
        output(self.inner.identity())
    }

    /// The client's member fingerprint (32 bytes): what the other members compare before adding
    /// it or accepting a Welcome it sent. Share it out of band.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if the identity is longer than the fingerprint can cover.
    pub fn fingerprint(&self) -> Result<Uint8Array, JsValue> {
        self.inner
            .fingerprint()
            .map(|fingerprint| output(&fingerprint))
            .map_err(js_error)
    }

    /// Makes `n` (a whole number of at least 1) one-time key packages in the default suite, as
    /// RFC 9420 `MLSMessage` bytes to publish. Each stays in the client until a Welcome uses it
    /// or `forgetKeyPackagesBefore` deletes it; it is valid from one hour before it is made for
    /// about 84 days. Export the client afterwards, or the published key packages cannot be
    /// joined after a restart.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) for `n` below 1 or not a whole number, or when the client
    /// would hold more than 2048 unused key packages; `Rng` (code 2) if the randomness source
    /// failed. Nothing is made then.
    #[wasm_bindgen(js_name = keyPackages, unchecked_return_type = "Uint8Array[]")]
    pub fn key_packages(&mut self, n: f64) -> Result<Array, JsValue> {
        let n = count_of(n)?;
        let packages = self.inner.key_packages(n).map_err(js_error)?;
        Ok(packages_array(&packages))
    }

    /// `keyPackages` in a suite (`1` or `3`): only to join a group that uses suite 1.
    ///
    /// # Errors
    ///
    /// As `keyPackages`, and `InvalidParameter` (code 3) for any other suite.
    #[wasm_bindgen(js_name = keyPackagesForSuite, unchecked_return_type = "Uint8Array[]")]
    pub fn key_packages_for_suite(&mut self, suite: f64, n: f64) -> Result<Array, JsValue> {
        let suite = suite_of(suite)?;
        let n = count_of(n)?;
        let packages = self
            .inner
            .key_packages_for_suite(suite, n)
            .map_err(js_error)?;
        Ok(packages_array(&packages))
    }

    /// The number of unused key packages the client holds.
    #[wasm_bindgen(js_name = keyPackageCount)]
    #[must_use]
    pub fn key_package_count(&self) -> usize {
        self.inner.key_package_count()
    }

    /// Deletes every unused key package whose validity starts before `before` (seconds
    /// since the Unix epoch, a `bigint`) and returns how many. A key package made at time `t` is
    /// valid from `t - 3600`; `2n ** 64n - 1n` deletes all. A Welcome that uses a deleted key
    /// package can no longer be joined. Export the client afterwards.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) if a stored key package does not deserialize; nothing is deleted.
    #[wasm_bindgen(js_name = forgetKeyPackagesBefore)]
    pub fn forget_key_packages_before(&mut self, before: u64) -> Result<usize, JsValue> {
        self.inner
            .forget_key_packages_before(before)
            .map_err(js_error)
    }

    /// Processes a Welcome that adds this client through one of its key packages. The client is
    /// not changed: inspect the pending join, then `MlsPendingJoin.accept` with the inviter's
    /// fingerprint learned out of band.
    ///
    /// A hostile Welcome costs memory and time before it is refused: about 57 MB and 35 ms
    /// from anyone, about 176 MB and 0.1 to 0.24 s from someone who holds one of this client's
    /// key packages (measured with the native build on a Mac mini, not in WebAssembly;
    /// `docs/guide/security.md`, "Groups hold up to 1000 members").
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) if the Welcome is over 2 MiB or its group information is over
    /// 512 KiB, does not parse, names none of this client's key packages, does not decrypt or
    /// verify, is in an unsupported suite or carries a member without a Basic credential; the
    /// error never says which. A larger group made by another implementation cannot be joined.
    pub fn join(&self, welcome: &Uint8Array) -> Result<MlsPendingJoin, JsValue> {
        let welcome = input(welcome)?;
        self.inner
            .join(welcome.expose_secret())
            .map(|inner| MlsPendingJoin { inner })
            .map_err(js_error)
    }

    /// The client as an MLS client envelope v1 encrypted under `key`. Store it somewhere
    /// durable and replace the old copy atomically after every `keyPackages` and every
    /// `MlsPendingJoin.accept`.
    ///
    /// # Errors
    ///
    /// `Rng` (code 2) if the randomness source failed.
    pub fn export(&self, key: &XChaCha20Poly1305Key) -> Result<Uint8Array, JsValue> {
        self.inner
            .export(&key.inner)
            .map(|envelope| output(&envelope))
            .map_err(js_error)
    }
}

/// The number of key packages to make: a whole number of at least 1 (the C ABI refuses 0 too).
fn count_of(value: f64) -> Result<usize, JsValue> {
    match length(value)? {
        0 => Err(js_error(Error::InvalidParameter)),
        n => Ok(n),
    }
}

fn packages_array(packages: &[Vec<u8>]) -> Array {
    let array = Array::new_with_length(u32::try_from(packages.len()).unwrap_or(0));
    for (i, package) in (0u32..).zip(packages) {
        array.set(i, output(package).into());
    }
    array
}

/// A Welcome a client processed and has not accepted. It holds the group's secrets in wasm
/// memory, zeroized on `free()`. Using it after `free()` throws wasm-bindgen's `Error: null
/// pointer passed to rust`, not a `LunecryptoError`.
#[wasm_bindgen(js_name = MlsPendingJoin)]
#[derive(Debug)]
pub struct MlsPendingJoin {
    inner: facade::PendingJoin,
}

#[wasm_bindgen(js_class = MlsPendingJoin)]
impl MlsPendingJoin {
    /// The member who sent the Welcome (signed its group information). What the Welcome says
    /// about its sender is its own claim: `accept` compares the fingerprint with the one you
    /// learned out of band.
    ///
    /// # Errors
    ///
    /// None in practice: the only failure is the JS engine refusing to build the result object.
    #[wasm_bindgen(unchecked_return_type = "MlsMember")]
    pub fn inviter(&self) -> Result<JsValue, JsValue> {
        member_object(self.inner.inviter())
    }

    /// Every member of the group, the joining client included, as the inviter's group
    /// information lists them. They are not verified beyond the inviter's signature: to check
    /// the roster, compare each fingerprint with your directory before `accept`.
    ///
    /// # Errors
    ///
    /// None in practice: the only failure is the JS engine refusing to build the result array.
    #[wasm_bindgen(unchecked_return_type = "MlsMember[]")]
    pub fn members(&self) -> Result<Array, JsValue> {
        members_array(self.inner.members())
    }

    /// Joins the group if the inviter's fingerprint equals `inviter` (32 bytes, learned
    /// out of band, never from the Welcome; compared in constant time) and returns the new
    /// group. Only after the group is built is the key package deleted from `client`: export
    /// the client and the group before using the group.
    ///
    /// On a wrong fingerprint the pending join stays usable; on every failure `client` is
    /// unchanged.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for a wrong fingerprint (or one that is not 32 bytes) or a group
    /// that cannot be built; `InvalidParameter` (code 3) if `client` is not the client that
    /// processed the Welcome, or the join was already accepted.
    pub fn accept(
        &mut self,
        client: &mut MlsClient,
        inviter: &Uint8Array,
    ) -> Result<MlsGroup, JsValue> {
        let expected = fingerprint_of(inviter)?;
        self.inner
            .accept(&mut client.inner, &expected)
            .map(|inner| MlsGroup { inner })
            .map_err(js_error)
    }
}

/// One member's state of one MLS group: its secrets, a copy of the member's signing key and its
/// credential, in wasm memory, zeroized on `free()`. Every call that changes state either
/// completes or leaves the group as it was. Persist it with `export` and restore it with
/// `import`; never keep two live copies. Using it after `free()` throws wasm-bindgen's `Error:
/// null pointer passed to rust`, not a `LunecryptoError`.
#[wasm_bindgen(js_name = MlsGroup)]
#[derive(Debug)]
pub struct MlsGroup {
    inner: facade::Group,
}

#[wasm_bindgen(js_class = MlsGroup)]
impl MlsGroup {
    /// Creates a group in the default suite whose only member is `client`. Export the group
    /// before acting on it.
    ///
    /// # Errors
    ///
    /// `Rng` (code 2) if the randomness source failed.
    pub fn create(client: &MlsClient) -> Result<MlsGroup, JsValue> {
        facade::Group::create(&client.inner)
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// `create` in a suite (`1` or `3`): only to create a group that others require in suite 1.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) for any other suite; `Rng` (code 2) if the randomness
    /// source failed.
    #[wasm_bindgen(js_name = createForSuite)]
    pub fn create_for_suite(client: &MlsClient, suite: f64) -> Result<MlsGroup, JsValue> {
        let suite = suite_of(suite)?;
        facade::Group::create_for_suite(&client.inner, suite)
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// Restores a group from an envelope made by `export` under the same key. If
    /// `hasPendingCommit()` then says true, resolve the commit first: ask the delivery service
    /// which commit won the epoch, then `confirmCommit` or `discardCommit`.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for a wrong key, a modified or truncated envelope, anything that is
    /// not a group envelope and a state that does not load; the error never says which.
    #[wasm_bindgen(js_name = import)]
    pub fn import_envelope(
        key: &XChaCha20Poly1305Key,
        envelope: &Uint8Array,
    ) -> Result<MlsGroup, JsValue> {
        let envelope = input(envelope)?;
        facade::Group::import(&key.inner, envelope.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// Commits adding the members of `packages`. Key package `i` is trusted only if its
    /// member fingerprint equals `fingerprints[i]`, learned out of band (32 bytes each,
    /// compared in constant time). The result holds the commit and the Welcome; the commit is
    /// pending. Export the group, send the commit to the group and the Welcome to the new
    /// members, then `confirmCommit` (the delivery service accepted it) or `discardCommit`
    /// (another commit won the epoch). The group is unchanged on every error.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) if a key package does not parse or validate or its fingerprint is
    /// not the one given; `InvalidParameter` (code 3) if the two arrays differ in length or are
    /// empty, an element is not a `Uint8Array`, a key package is in another suite, has expired
    /// or is already a member's, a commit is pending or staged, the group is inactive, the
    /// group's members plus the new ones would be more than 1000, or the group information in
    /// the Welcome would be over 512 KiB (1000 members fit with identities of up to 356 bytes
    /// when one member adds everyone, fewer for longer identities); `Rng` (code 2) if the
    /// randomness source failed.
    #[wasm_bindgen(unchecked_return_type = "MlsOutgoing")]
    pub fn add(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array[]")] packages: &Array,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array[]")] fingerprints: &Array,
    ) -> Result<JsValue, JsValue> {
        let key_packages = byte_arrays(packages)?;
        let fingerprints = fingerprints_of(fingerprints)?;
        if key_packages.len() != fingerprints.len() || key_packages.is_empty() {
            return Err(js_error(Error::InvalidParameter));
        }
        let mut trusted = Vec::with_capacity(key_packages.len());
        for (key_package, fingerprint) in key_packages.iter().zip(&fingerprints) {
            let key_package = input(key_package)?;
            let info = facade::parse_key_package(key_package.expose_secret()).map_err(js_error)?;
            trusted.push(facade::TrustedKeyPackage::verify(info, fingerprint).map_err(js_error)?);
        }
        let outgoing = self.inner.add(&trusted).map_err(js_error)?;
        outgoing_object(&outgoing)
    }

    /// Commits removing the members at the leaf indices `leaves` (`MlsMember.leafIndex`).
    /// The result holds the commit, pending as for `add`. A member cannot remove itself. The
    /// group is unchanged on every error.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if `leaves` is empty or holds a value that is not a
    /// whole number, an index names this member, a leaf twice or no member, a commit is pending
    /// or staged, or the group is inactive; `Rng` (code 2) if the randomness source failed.
    #[wasm_bindgen(unchecked_return_type = "MlsOutgoing")]
    pub fn remove(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "number[]")] leaves: &Array,
    ) -> Result<JsValue, JsValue> {
        if !Array::is_array(leaves) {
            return Err(js_error(Error::InvalidParameter));
        }
        let mut indices = Vec::with_capacity(leaves.length() as usize);
        for item in leaves.iter() {
            let value = item
                .as_f64()
                .ok_or_else(|| js_error(Error::InvalidParameter))?;
            let index =
                u32::try_from(length(value)?).map_err(|_| js_error(Error::InvalidParameter))?;
            indices.push(index);
        }
        let outgoing = self.inner.remove(&indices).map_err(js_error)?;
        outgoing_object(&outgoing)
    }

    /// Commits a fresh leaf key for this member (post-compromise security). The result holds
    /// the commit, pending as for `add`. The group is unchanged on every error.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if a commit is pending or staged or the group is inactive;
    /// `Rng` (code 2) if the randomness source failed.
    #[wasm_bindgen(js_name = selfUpdate, unchecked_return_type = "MlsOutgoing")]
    pub fn self_update(&mut self) -> Result<JsValue, JsValue> {
        let outgoing = self.inner.self_update().map_err(js_error)?;
        outgoing_object(&outgoing)
    }

    /// Whether this member holds a commit it made and has neither confirmed nor discarded.
    /// After `import` it says a commit is unresolved: ask the delivery service which commit won
    /// that epoch, then `confirmCommit` or `discardCommit`.
    #[wasm_bindgen(js_name = hasPendingCommit)]
    #[must_use]
    pub fn has_pending_commit(&self) -> bool {
        self.inner.has_pending_commit()
    }

    /// Applies this member's pending commit: the delivery service accepted it. Export the group
    /// afterwards.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if no commit is pending.
    #[wasm_bindgen(js_name = confirmCommit)]
    pub fn confirm_commit(&mut self) -> Result<(), JsValue> {
        self.inner.confirm_commit().map_err(js_error)
    }

    /// Drops this member's pending commit: another commit won the epoch, or it was never sent.
    /// Process the winning commit afterwards, and export the group.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if no commit is pending.
    #[wasm_bindgen(js_name = discardCommit)]
    pub fn discard_commit(&mut self) -> Result<(), JsValue> {
        self.inner.discard_commit().map_err(js_error)
    }

    /// Encrypts an application message to the group and returns it (an RFC 9420 `MLSMessage`).
    /// Each call advances the sender's ratchet: export the group afterwards.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if a commit is pending or staged, the group is inactive or
    /// the plaintext is over 15 MiB; `Rng` (code 2) if the randomness source failed. The group
    /// is unchanged then.
    pub fn encrypt(&mut self, plaintext: &Uint8Array) -> Result<Uint8Array, JsValue> {
        let plaintext = input(plaintext)?;
        self.inner
            .encrypt(plaintext.expose_secret())
            .map(|message| output(&message))
            .map_err(js_error)
    }

    /// Processes a message from another member: an application message gives its plaintext
    /// (secret: overwrite it with `fill(0)` when done), a proposal is kept, and a commit is
    /// staged, not applied: inspect it, then `mergeStaged` or `discardStaged`. Export the group
    /// after an application message, before acting on the plaintext.
    ///
    /// While a commit is staged this throws `InvalidParameter`; while this member's own commit
    /// is pending, an incoming commit is `InvalidParameter` and left unprocessed
    /// (`discardCommit`, then process it). The group is unchanged on every error, and nothing
    /// is returned.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) if the message is over 16 MiB, does not parse, decrypt or verify, is
    /// from outside the group, is this member's own message or carries a member without a
    /// Basic credential; the error never says which. `InvalidParameter` (code 3) for a staged
    /// commit, an incoming commit while one's own is pending, or an inactive group.
    #[wasm_bindgen(unchecked_return_type = "MlsProcessed")]
    pub fn process(&mut self, message: &Uint8Array) -> Result<JsValue, JsValue> {
        let message = input(message)?;
        let processed = self
            .inner
            .process(message.expose_secret())
            .map_err(js_error)?;
        let object = Object::new();
        match processed {
            facade::Processed::Application { sender, plaintext } => {
                set(&object, "kind", &JsValue::from_str("application"))?;
                set(&object, "sender", &member_object(&sender)?)?;
                set(&object, "plaintext", &output(plaintext.expose_secret()))?;
            }
            facade::Processed::Proposal { sender } => {
                set(&object, "kind", &JsValue::from_str("proposal"))?;
                set(&object, "sender", &member_object(&sender)?)?;
            }
            facade::Processed::Commit(view) => {
                set(&object, "kind", &JsValue::from_str("commit"))?;
                let commit = Object::new();
                set(&commit, "sender", &member_object(view.sender())?)?;
                set(&commit, "added", &members_array(view.added())?.into())?;
                set(&commit, "changed", &members_array(view.changed())?.into())?;
                set(&commit, "removed", &members_array(view.removed())?.into())?;
                set(
                    &commit,
                    "removesSelf",
                    &JsValue::from_bool(view.removes_self()),
                )?;
                set(&object, "commit", &commit)?;
            }
        }
        Ok(object.into())
    }

    /// Applies the staged commit if every member it adds, and every member whose credential or
    /// signature key it changes (the committer's own path update included), has its fingerprint
    /// among `verified` (32 bytes each), learned out of band and never copied from the
    /// commit's own view. Removals and plain key updates need nothing in the list. Export the
    /// group after a successful merge.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) if a required fingerprint is missing (the commit stays staged, the
    /// epoch and the export are unchanged), a fingerprint is not 32 bytes, or the merge fails
    /// (the commit is dropped); `InvalidParameter` (code 3) if no commit is staged or an
    /// element is not a `Uint8Array`.
    #[wasm_bindgen(js_name = mergeStaged)]
    pub fn merge_staged(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array[]")] verified: &Array,
    ) -> Result<(), JsValue> {
        let verified = fingerprints_of(verified)?;
        self.inner.merge_staged(&verified).map_err(js_error)
    }

    /// Drops the staged commit. The epoch does not advance, and the commit cannot be processed
    /// again: a member that discards a commit the rest of the group merged falls out of step
    /// with them. Discard only commits the delivery service did not order.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if no commit is staged.
    #[wasm_bindgen(js_name = discardStaged)]
    pub fn discard_staged(&mut self) -> Result<(), JsValue> {
        self.inner.discard_staged().map_err(js_error)
    }

    /// Whether an incoming commit is staged.
    #[wasm_bindgen(js_name = hasStagedCommit)]
    #[must_use]
    pub fn has_staged_commit(&self) -> bool {
        self.inner.has_staged_commit()
    }

    /// The current members, with the fingerprints you compare with your directory.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) if a member has no Basic credential (lunecrypto never admits one).
    #[wasm_bindgen(unchecked_return_type = "MlsMember[]")]
    pub fn members(&self) -> Result<Array, JsValue> {
        let members = self.inner.members().map_err(js_error)?;
        members_array(&members)
    }

    /// This member's leaf index: what another member passes to `remove`.
    #[wasm_bindgen(js_name = leafIndex)]
    #[must_use]
    pub fn leaf_index(&self) -> u32 {
        self.inner.leaf_index()
    }

    /// The current epoch: 0 at creation, plus one per merged commit (a `bigint`).
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.inner.epoch()
    }

    /// The group id: equal for every member; what a delivery service routes by.
    #[wasm_bindgen(js_name = groupId)]
    #[must_use]
    pub fn group_id(&self) -> Uint8Array {
        output(self.inner.group_id())
    }

    /// The epoch authenticator (RFC 9420 section 8.7, 32 bytes): equal for every member in the
    /// same epoch of the same group, for an out-of-band comparison over a channel the delivery
    /// service does not control.
    #[wasm_bindgen(js_name = epochAuthenticator)]
    #[must_use]
    pub fn epoch_authenticator(&self) -> Uint8Array {
        output(&self.inner.epoch_authenticator())
    }

    /// The group's suite code point: 3 (the default) or 1.
    #[must_use]
    pub fn suite(&self) -> u16 {
        self.inner.suite().id()
    }

    /// Whether this member is still in the group (false after a merged commit removed it).
    #[wasm_bindgen(js_name = isActive)]
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.inner.is_active()
    }

    /// The group as an MLS group envelope v1 encrypted under `key`. Allowed while this member's
    /// own commit is pending (it is part of the state: after `import`, `hasPendingCommit()`
    /// says so), refused while an incoming commit is staged. Replace the stored copy atomically
    /// after every call that changes the group, before acting on its output; after `add`,
    /// `remove` and `selfUpdate` store it before sending the commit.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) while an incoming commit is staged; `Rng` (code 2) if the
    /// randomness source failed.
    pub fn export(&self, key: &XChaCha20Poly1305Key) -> Result<Uint8Array, JsValue> {
        self.inner
            .export(&key.inner)
            .map(|envelope| output(&envelope))
            .map_err(js_error)
    }
}
