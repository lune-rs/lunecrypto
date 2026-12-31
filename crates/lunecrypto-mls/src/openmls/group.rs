//! The group adapter (D87–D91): every openmls call the `Client`, `PendingJoin` and `Group`
//! handles make, over the D85 provider, the D86 store and a signer over the core Ed25519
//! key. No openmls type leaves this module: the public handles hold the cores below as
//! private fields and see only lunecrypto types.
//!
//! Failure atomicity: every call that changes state runs on a deep copy of the store and a
//! group loaded from that copy, and replaces the handle's state only when the whole call
//! succeeded. A refused or failed call leaves the handle as it was, including openmls's
//! secret-tree ratchet, which `process_message` advances even for a message the caller
//! later discards.
//!
//! Errors: input that does not parse, verify or decrypt is the one [`Error::Rejected`]
//! (hard rule 6); a call that the handle's state or the caller's arguments do not allow is
//! [`Error::InvalidParameter`]; a failed draw is [`Error::Rng`].

use core::marker::PhantomData;
use std::collections::BTreeSet;

use lunecrypto_core::hash::Hash;
use lunecrypto_core::hpke_suite::MAX_MLS_INFO_LEN;
use lunecrypto_core::sign::{Ed25519SigningKey, SignatureScheme as _};
use lunecrypto_core::{Error, MlsPrimitives, Rng, SecretVec};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, Ciphersuite, CommitBuilder, Credential, CredentialType, CredentialWithKey,
    GroupId, Initial, KeyPackage, KeyPackageBundle, KeyPackageRef, LeafNode, LeafNodeIndex,
    MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    MlsMessageOut, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent, ProtocolVersion,
    Sender, StagedCommit, StagedWelcome, WireFormat,
};
use openmls_traits::OpenMlsProvider;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider as _};
use openmls_traits::types::SignatureScheme as MlsSignatureScheme;
use subtle::{Choice, ConstantTimeEq as _};

use super::provider::{BorrowedRng, Crypto, SUPPORTED};
use super::storage::{MlsStore, Table};
use crate::envelope::{MAX_IDENTITY_LEN, MAX_KEY_PACKAGES};
use crate::trust::{Member, Suite};

/// The most members a group `add` makes (D142): a number that is tested to export and
/// import again. Only `add` enforces it: refusing a larger group for its member count on the
/// receiving side would split the group. What `add` and `join` both bound is the group
/// information of a Welcome (`MAX_MLS_INFO_LEN`), which the provider refuses to seal or
/// open past that length.
const MAX_GROUP_MEMBERS: usize = 1000;
/// The largest key package `parse_key_package` reads (D89), checked before parsing.
pub(crate) const MAX_KEY_PACKAGE_LEN: usize = 1 << 20;
/// The largest Welcome `join` reads (D142), checked before parsing. A Welcome is its group
/// information (at most `MAX_MLS_INFO_LEN`) and one entry per new member, so none that can
/// be joined comes near this; a longer one is padding, and padding costs a joiner about 25
/// times its length in memory.
pub(crate) const MAX_WELCOME_LEN: usize = 2 << 20;
/// More than one new member adds to a Welcome: 118 bytes, or 152 with a path secret.
const MAX_WELCOME_ENTRY_LEN: usize = 256;
// `add` never makes a Welcome that `join` refuses for its length. The group information
// bound includes the framing around it; the 64 bytes are for the header and the two lengths.
const _: () =
    assert!(MAX_MLS_INFO_LEN + MAX_GROUP_MEMBERS * MAX_WELCOME_ENTRY_LEN + 64 <= MAX_WELCOME_LEN);
/// The largest message `process` reads (D89): commits and application messages, checked
/// before parsing.
pub(crate) const MAX_MESSAGE_LEN: usize = 16 << 20;
/// The largest plaintext `encrypt` takes: what leaves room within [`MAX_MESSAGE_LEN`] for
/// the message around it (D89's 1 MiB).
pub(crate) const MAX_PLAINTEXT_LEN: usize = MAX_MESSAGE_LEN - (1 << 20);

/// The label of the member fingerprint (D91).
const FINGERPRINT_LABEL: &[u8] = b"lunecrypto-mls-member-v1";
/// RFC 9420's `SignatureScheme` code point of Ed25519, inside the fingerprint (D91).
const ED25519_CODE_POINT: u16 = 0x0807;

/// The member fingerprint of D91: `SHA-256("lunecrypto-mls-member-v1" ‖ u32be(len identity)
/// ‖ identity ‖ u16be(0x0807) ‖ ed25519 public key)`.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `identity` is longer than `u32::MAX` bytes.
pub(crate) fn fingerprint<P: MlsPrimitives>(
    identity: &[u8],
    public_key: &[u8; 32],
) -> Result<[u8; 32], Error> {
    let len = u32::try_from(identity.len()).map_err(|_| Error::InvalidParameter)?;
    let mut input = Vec::with_capacity(FINGERPRINT_LABEL.len() + 4 + identity.len() + 2 + 32);
    input.extend_from_slice(FINGERPRINT_LABEL);
    input.extend_from_slice(&len.to_be_bytes());
    input.extend_from_slice(identity);
    input.extend_from_slice(&ED25519_CODE_POINT.to_be_bytes());
    input.extend_from_slice(public_key);
    Ok(P::Sha256::digest(&input))
}

/// Constant-time membership of `fingerprint` in `verified` (every element is compared).
fn verified_contains(verified: &[[u8; 32]], fingerprint: &[u8; 32]) -> bool {
    let mut found = Choice::from(0);
    for candidate in verified {
        found |= candidate.ct_eq(fingerprint);
    }
    found.into()
}

/// Constant-time equality of two fingerprints.
pub(crate) fn fingerprints_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

const fn to_ciphersuite(suite: Suite) -> Ciphersuite {
    match suite {
        Suite::X25519ChaCha20Poly1305Sha256Ed25519 => {
            Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
        }
        Suite::X25519Aes128GcmSha256Ed25519 => {
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
        }
    }
}

fn from_ciphersuite(suite: Ciphersuite) -> Result<Suite, Error> {
    match suite {
        Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 => {
            Ok(Suite::X25519ChaCha20Poly1305Sha256Ed25519)
        }
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 => {
            Ok(Suite::X25519Aes128GcmSha256Ed25519)
        }
        _ => Err(Error::Rejected),
    }
}

// The suites the provider supports are exactly the two `Suite` names.
const _: () = assert!(SUPPORTED.len() == 2);

/// The D90 group configuration: handshakes encrypted too, the ratchet tree inside the
/// Welcome, no past epochs kept. Sender-ratchet settings are openmls's defaults (out-of-order
/// tolerance 5, maximum forward distance 1000).
fn create_config(suite: Suite) -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(to_ciphersuite(suite))
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(0)
        .build()
}

/// The D90 configuration of a group joined from a Welcome.
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(0)
        .build()
}

// ---- Randomness and the provider ---------------------------------------------------------

/// The caller's Rng for one call, or none for a call that must not draw. Records whether a
/// draw failed, so the call reports [`Error::Rng`] whatever openmls made of the failure.
struct CallRng<'r> {
    rng: Option<&'r mut (dyn Rng + Send)>,
    failed: bool,
}

impl Rng for CallRng<'_> {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let result = match self.rng.as_mut() {
            Some(rng) => rng.try_fill_bytes(dest),
            None => Err(Error::Rng),
        };
        if result.is_err() {
            self.failed = true;
        }
        result.map_err(|_| Error::Rng)
    }
}

/// openmls's provider for one call: the D85 crypto over the caller's Rng and a store.
pub(crate) struct Provider<'s, P> {
    crypto: Crypto<P, BorrowedRng<'s>>,
    store: &'s MlsStore,
}

impl<'s, P: MlsPrimitives> OpenMlsProvider for Provider<'s, P> {
    type CryptoProvider = Crypto<P, BorrowedRng<'s>>;
    type RandProvider = Crypto<P, BorrowedRng<'s>>;
    type StorageProvider = MlsStore;

    fn storage(&self) -> &MlsStore {
        self.store
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

/// Runs `f` with a provider over `store` and `rng` (none: any draw fails). A failed draw
/// makes the call [`Error::Rng`] even if `f` succeeded.
fn run<P: MlsPrimitives, T>(
    rng: Option<&mut (dyn Rng + Send)>,
    store: &MlsStore,
    f: impl FnOnce(&Provider<'_, P>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut call = CallRng { rng, failed: false };
    let result = {
        let provider = Provider {
            crypto: Crypto::new(BorrowedRng::new(&mut call)),
            store,
        };
        f(&provider)
    };
    if call.failed {
        return Err(Error::Rng);
    }
    result
}

/// A core Rng that never yields a byte: Ed25519 signing draws nothing.
struct NoRng;

impl Rng for NoRng {
    fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), Error> {
        Err(Error::Rng)
    }
}

/// openmls's `Signer` over the core Ed25519 key (deterministic: it draws nothing).
pub(crate) struct KeySigner<'k, P> {
    key: &'k Ed25519SigningKey,
    primitives: PhantomData<fn() -> P>,
}

impl<'k, P: MlsPrimitives> KeySigner<'k, P> {
    pub(crate) const fn new(key: &'k Ed25519SigningKey) -> Self {
        Self {
            key,
            primitives: PhantomData,
        }
    }
}

impl<P: MlsPrimitives> Signer for KeySigner<'_, P> {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        P::Ed25519::sign(self.key, payload, b"", &mut NoRng).map_err(|_| SignerError::SigningError)
    }

    fn signature_scheme(&self) -> MlsSignatureScheme {
        MlsSignatureScheme::ED25519
    }
}

// ---- Credentials and member views ----------------------------------------------------------

/// A signing key, its public key and the application identity: what a Client and each of
/// its Groups hold (D87).
pub(crate) struct Credentials {
    key: Ed25519SigningKey,
    public: [u8; 32],
    identity: Vec<u8>,
}

impl Credentials {
    /// Checks `identity` (1 to 1024 bytes, D87) and derives the public key.
    pub(crate) fn new<P: MlsPrimitives>(
        key: Ed25519SigningKey,
        identity: &[u8],
    ) -> Result<Self, Error> {
        if !(1..=MAX_IDENTITY_LEN).contains(&identity.len()) {
            return Err(Error::InvalidParameter);
        }
        let public = *P::Ed25519::verifying_key(&key).as_bytes();
        Ok(Self {
            key,
            public,
            identity: identity.to_vec(),
        })
    }

    /// A copy (the key is copied into a new zeroizing key).
    fn duplicate(&self) -> Self {
        Self {
            key: Ed25519SigningKey::from_bytes(*self.key.expose_secret()),
            public: self.public,
            identity: self.identity.clone(),
        }
    }

    pub(crate) const fn key(&self) -> &Ed25519SigningKey {
        &self.key
    }

    pub(crate) fn identity(&self) -> &[u8] {
        &self.identity
    }

    pub(crate) fn fingerprint<P: MlsPrimitives>(&self) -> Result<[u8; 32], Error> {
        fingerprint::<P>(&self.identity, &self.public)
    }

    fn with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.identity.clone()).into(),
            signature_key: self.public.to_vec().into(),
        }
    }
}

/// The member view of a leaf: Basic credentials and Ed25519 keys only (D90), anything else
/// is [`Error::Rejected`].
fn member<P: MlsPrimitives>(
    index: u32,
    credential: &Credential,
    signature_key: &[u8],
) -> Result<Member, Error> {
    if credential.credential_type() != CredentialType::Basic {
        return Err(Error::Rejected);
    }
    let identity = credential.serialized_content();
    let key: [u8; 32] = signature_key.try_into().map_err(|_| Error::Rejected)?;
    let fingerprint = fingerprint::<P>(identity, &key).map_err(|_| Error::Rejected)?;
    Ok(Member::new(index, identity.to_vec(), key, fingerprint))
}

fn leaf_member<P: MlsPrimitives>(index: u32, leaf: &LeafNode) -> Result<Member, Error> {
    member::<P>(index, leaf.credential(), leaf.signature_key().as_slice())
}

fn group_member<P: MlsPrimitives>(mls: &MlsGroup, index: LeafNodeIndex) -> Result<Member, Error> {
    let found = mls.member_at(index).ok_or(Error::Rejected)?;
    member::<P>(index.u32(), &found.credential, &found.signature_key)
}

fn serialize(message: &MlsMessageOut) -> Result<Vec<u8>, Error> {
    message
        .tls_serialize_detached()
        .map_err(|_| Error::InvalidParameter)
}

/// Parses an `MLSMessage` of at most `max` bytes, nothing after it, whose body is an
/// `expected`.
///
/// The length and the 4-byte header (`version ‖ wire_format`, RFC 9420 §6) are checked
/// before anything is decoded. openmls decodes a list element by element with no limit on
/// their number, and an element of 3 bytes can take 72 in memory, so a type the caller would
/// refuse afterwards must not be decoded at all (D142).
fn parse_message(
    bytes: &[u8],
    max: usize,
    expected: WireFormat,
) -> Result<MlsMessageBodyIn, Error> {
    let [v0, v1, w0, w1] = *bytes.first_chunk::<4>().ok_or(Error::Rejected)?;
    if bytes.len() > max
        || ProtocolVersion::from(u16::from_be_bytes([v0, v1])) != ProtocolVersion::Mls10
        || u16::from_be_bytes([w0, w1]) != expected as u16
    {
        return Err(Error::Rejected);
    }
    #[cfg(test)]
    tests::count_decode();
    MlsMessageIn::tls_deserialize_exact(bytes)
        .map(MlsMessageIn::extract)
        .map_err(|_| Error::Rejected)
}

// ---- Key packages --------------------------------------------------------------------------

/// A key package that passed openmls's validation and is in a supported suite.
pub(crate) struct ValidKeyPackage(KeyPackage);

/// What `parse_key_package` returns: the validated key package, its member view (leaf index
/// 0, meaningless until added) and its suite.
pub(crate) struct ParsedKeyPackage {
    pub(crate) key_package: ValidKeyPackage,
    pub(crate) member: Member,
    pub(crate) suite: Suite,
}

/// Parses and validates a key package (`MLSMessage` with a `KeyPackage` body): self-signature,
/// leaf-node signature, lifetime against the clock, protocol version, suite. Every failure is
/// [`Error::Rejected`].
pub(crate) fn parse_key_package<P: MlsPrimitives>(bytes: &[u8]) -> Result<ParsedKeyPackage, Error> {
    let MlsMessageBodyIn::KeyPackage(key_package) =
        parse_message(bytes, MAX_KEY_PACKAGE_LEN, WireFormat::KeyPackage)?
    else {
        return Err(Error::Rejected);
    };
    let store = MlsStore::default();
    run::<P, _>(None, &store, |provider| {
        let key_package = key_package
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| Error::Rejected)?;
        let suite = from_ciphersuite(key_package.ciphersuite())?;
        let member = leaf_member::<P>(0, key_package.leaf_node())?;
        Ok(ParsedKeyPackage {
            key_package: ValidKeyPackage(key_package),
            member,
            suite,
        })
    })
}

// ---- Client --------------------------------------------------------------------------------

/// A Client's state (D87): credentials and the store of its unused key packages.
pub(crate) struct ClientCore {
    credentials: Credentials,
    store: MlsStore,
}

/// The `(ref, bundle)` of every key package in `store`.
fn stored_key_packages(store: &MlsStore) -> Result<Vec<(KeyPackageRef, KeyPackageBundle)>, Error> {
    let snapshot = store.snapshot().map_err(|_| Error::InvalidParameter)?;
    let mut found = Vec::new();
    for (table, key, value) in snapshot.iter() {
        if table == Table::KeyPackage.byte() {
            let hash_ref: KeyPackageRef =
                serde_json::from_slice(key).map_err(|_| Error::Rejected)?;
            let bundle: KeyPackageBundle =
                serde_json::from_slice(value).map_err(|_| Error::Rejected)?;
            found.push((hash_ref, bundle));
        }
    }
    Ok(found)
}

impl ClientCore {
    pub(crate) fn generate<P: MlsPrimitives>(
        rng: &mut (dyn Rng + Send),
        identity: &[u8],
    ) -> Result<Self, Error> {
        if !(1..=MAX_IDENTITY_LEN).contains(&identity.len()) {
            return Err(Error::InvalidParameter);
        }
        let key = Ed25519SigningKey::generate(rng)?;
        Ok(Self {
            credentials: Credentials::new::<P>(key, identity)?,
            store: MlsStore::default(),
        })
    }

    pub(crate) const fn from_parts(credentials: Credentials, store: MlsStore) -> Self {
        Self { credentials, store }
    }

    pub(crate) const fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    pub(crate) const fn store(&self) -> &MlsStore {
        &self.store
    }

    /// The number of unused key packages.
    pub(crate) fn key_package_count(&self) -> usize {
        self.store.snapshot().map_or(0, |snapshot| {
            snapshot
                .iter()
                .filter(|(table, _, _)| *table == Table::KeyPackage.byte())
                .count()
        })
    }

    /// `n` new key packages in `suite`, as `MLSMessage` bytes; all or none are stored.
    pub(crate) fn key_packages<P: MlsPrimitives>(
        &mut self,
        rng: &mut (dyn Rng + Send),
        suite: Suite,
        n: usize,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let total = self
            .key_package_count()
            .checked_add(n)
            .ok_or(Error::InvalidParameter)?;
        if total > MAX_KEY_PACKAGES {
            return Err(Error::InvalidParameter);
        }
        let work = self.store.clone();
        let signer = KeySigner::<P>::new(&self.credentials.key);
        let out = run::<P, _>(Some(rng), &work, |provider| {
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                let bundle = KeyPackage::builder()
                    .build(
                        to_ciphersuite(suite),
                        provider,
                        &signer,
                        self.credentials.with_key(),
                    )
                    .map_err(|_| Error::InvalidParameter)?;
                out.push(serialize(&MlsMessageOut::from(
                    bundle.key_package().clone(),
                ))?);
            }
            Ok(out)
        })?;
        self.store = work;
        Ok(out)
    }

    /// Deletes every unused key package whose lifetime starts before `not_before` (seconds
    /// since the Unix epoch); returns how many.
    pub(crate) fn forget_key_packages_before(&mut self, not_before: u64) -> Result<usize, Error> {
        let work = self.store.clone();
        let mut forgotten = 0usize;
        for (hash_ref, bundle) in stored_key_packages(&work)? {
            if bundle.key_package().life_time().not_before() < not_before {
                work.delete_key_package(&hash_ref)
                    .map_err(|_| Error::InvalidParameter)?;
                forgotten = forgotten.saturating_add(1);
            }
        }
        self.store = work;
        Ok(forgotten)
    }

    /// Processes a Welcome for one of this client's key packages, in a new store holding a
    /// copy of that key package only. The client is not changed.
    pub(crate) fn join<P: MlsPrimitives>(
        &self,
        rng: &mut (dyn Rng + Send),
        welcome: &[u8],
    ) -> Result<JoinCore, Error> {
        let MlsMessageBodyIn::Welcome(welcome) =
            parse_message(welcome, MAX_WELCOME_LEN, WireFormat::Welcome)?
        else {
            return Err(Error::Rejected);
        };
        // Read-only lookup in the client's store: the first secret addressed to one of ours.
        let mut found = None;
        for secrets in welcome.secrets() {
            let hash_ref = secrets.new_member();
            let bundle: Option<KeyPackageBundle> = self
                .store
                .key_package(&hash_ref)
                .map_err(|_| Error::Rejected)?;
            if bundle.is_some() {
                found = Some(hash_ref);
                break;
            }
        }
        let hash_ref = found.ok_or(Error::Rejected)?;
        let store = MlsStore::default();
        if !store
            .copy_key_package(&self.store, &hash_ref)
            .map_err(|_| Error::Rejected)?
        {
            return Err(Error::Rejected);
        }
        let (staged, inviter, members) = run::<P, _>(Some(rng), &store, |provider| {
            let staged = StagedWelcome::new_from_welcome(provider, &join_config(), welcome, None)
                .map_err(|_| Error::Rejected)?;
            from_ciphersuite(staged.group_context().ciphersuite())?;
            let inviter = leaf_member::<P>(
                staged.welcome_sender_index().u32(),
                staged.welcome_sender().map_err(|_| Error::Rejected)?,
            )?;
            let members = staged
                .members()
                .map(|m| member::<P>(m.index.u32(), &m.credential, &m.signature_key))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((staged, inviter, members))
        })?;
        Ok(JoinCore {
            staged: Some(staged),
            store,
            hash_ref,
            owner: self.credentials.public,
            inviter,
            members,
        })
    }
}

// ---- Joining -------------------------------------------------------------------------------

/// A processed, not yet accepted Welcome (D87, D91).
pub(crate) struct JoinCore {
    staged: Option<StagedWelcome>,
    store: MlsStore,
    hash_ref: KeyPackageRef,
    owner: [u8; 32],
    inviter: Member,
    members: Vec<Member>,
}

impl JoinCore {
    pub(crate) const fn inviter(&self) -> &Member {
        &self.inviter
    }

    pub(crate) fn members(&self) -> &[Member] {
        &self.members
    }

    /// Accepts the join if the inviter's fingerprint is `expected_inviter`: builds the group
    /// and only then deletes the key package from the client (the commit point, D87).
    pub(crate) fn accept<P: MlsPrimitives>(
        &mut self,
        client: &mut ClientCore,
        expected_inviter: &[u8; 32],
    ) -> Result<GroupCore, Error> {
        if !fingerprints_equal(&self.inviter.fingerprint(), expected_inviter) {
            return Err(Error::Rejected);
        }
        if client.credentials.public != self.owner {
            return Err(Error::InvalidParameter);
        }
        let staged = self.staged.take().ok_or(Error::InvalidParameter)?;
        let store = core::mem::take(&mut self.store);
        let mls = run::<P, _>(None, &store, |provider| {
            staged.into_group(provider).map_err(|_| Error::Rejected)
        })?;
        client
            .store
            .delete_key_package(&self.hash_ref)
            .map_err(|_| Error::InvalidParameter)?;
        Ok(GroupCore {
            credentials: client.credentials.duplicate(),
            store,
            mls,
            staged: None,
        })
    }
}

// ---- Group ---------------------------------------------------------------------------------

/// A commit made by this member: the commit to send, and the Welcome when it adds members.
pub(crate) struct OutgoingCore {
    pub(crate) commit: Vec<u8>,
    pub(crate) welcome: Option<Vec<u8>>,
}

/// What `process` found.
pub(crate) enum ProcessedCore {
    Application {
        sender: Member,
        plaintext: SecretVec,
    },
    Proposal {
        sender: Member,
    },
    Commit(CommitCore),
}

/// The view of an incoming commit, staged until merged or discarded.
#[derive(Clone)]
pub(crate) struct CommitCore {
    pub(crate) sender: Member,
    pub(crate) added: Vec<Member>,
    pub(crate) changed: Vec<Member>,
    pub(crate) removed: Vec<Member>,
    pub(crate) removes_self: bool,
}

/// An incoming commit staged by `process`, with the fingerprints its merge requires.
struct Staged {
    commit: StagedCommit,
    required: Vec<[u8; 32]>,
}

/// One group's state (D87).
pub(crate) struct GroupCore {
    credentials: Credentials,
    store: MlsStore,
    mls: MlsGroup,
    staged: Option<Staged>,
}

/// Whether `leaf` carries a different credential or signature key than `before`.
fn leaf_changed(before: &openmls::prelude::Member, leaf: &LeafNode) -> bool {
    &before.credential != leaf.credential()
        || before.signature_key != leaf.signature_key().as_slice()
}

/// The D91 view of a staged commit from `sender`, against the group before the commit.
fn commit_view<P: MlsPrimitives>(
    mls: &MlsGroup,
    sender: LeafNodeIndex,
    commit: &StagedCommit,
) -> Result<(CommitCore, Vec<[u8; 32]>), Error> {
    let sender_member = group_member::<P>(mls, sender)?;
    let mut removed = Vec::new();
    let mut occupied: BTreeSet<u32> = mls.members().map(|m| m.index.u32()).collect();
    for proposal in commit.remove_proposals() {
        let index = proposal.remove_proposal().removed();
        removed.push(group_member::<P>(mls, index)?);
        occupied.remove(&index.u32());
    }
    // Adds fill the leftmost blank leaf, or extend the tree (RFC 9420 §12.1.1); removals of
    // the same commit are applied first (§12.3).
    let mut added = Vec::new();
    for proposal in commit.add_proposals() {
        let mut index = 0u32;
        while occupied.contains(&index) {
            index = index.checked_add(1).ok_or(Error::Rejected)?;
        }
        occupied.insert(index);
        added.push(leaf_member::<P>(
            index,
            proposal.add_proposal().key_package().leaf_node(),
        )?);
    }
    let mut changed = Vec::new();
    for proposal in commit.update_proposals() {
        let Sender::Member(index) = proposal.sender() else {
            return Err(Error::Rejected);
        };
        let before = mls.member_at(*index).ok_or(Error::Rejected)?;
        let leaf = proposal.update_proposal().leaf_node();
        if leaf_changed(&before, leaf) {
            changed.push(leaf_member::<P>(index.u32(), leaf)?);
        }
    }
    // The committer's own path update can change its credential or key too (D91).
    if let Some(leaf) = commit.update_path_leaf_node() {
        let before = mls.member_at(sender).ok_or(Error::Rejected)?;
        if leaf_changed(&before, leaf) {
            changed.push(leaf_member::<P>(sender.u32(), leaf)?);
        }
    }
    let required = added
        .iter()
        .chain(changed.iter())
        .map(Member::fingerprint)
        .collect();
    Ok((
        CommitCore {
            sender: sender_member,
            added,
            changed,
            removed,
            removes_self: commit.self_removed(),
        },
        required,
    ))
}

impl GroupCore {
    /// A new group of one member, `credentials`'s owner, in `suite`.
    pub(crate) fn create<P: MlsPrimitives>(
        rng: &mut (dyn Rng + Send),
        credentials: &Credentials,
        suite: Suite,
    ) -> Result<Self, Error> {
        let store = MlsStore::default();
        let signer = KeySigner::<P>::new(&credentials.key);
        let mls = run::<P, _>(Some(rng), &store, |provider| {
            MlsGroup::new(
                provider,
                &signer,
                &create_config(suite),
                credentials.with_key(),
            )
            .map_err(|_| Error::InvalidParameter)
        })?;
        Ok(Self {
            credentials: credentials.duplicate(),
            store,
            mls,
            staged: None,
        })
    }

    /// Loads a group from an imported store.
    pub(crate) fn load(
        credentials: Credentials,
        group_id: &[u8],
        store: MlsStore,
    ) -> Result<Self, Error> {
        let mls = MlsGroup::load(&store, &GroupId::from_slice(group_id))
            .map_err(|_| Error::Rejected)?
            .ok_or(Error::Rejected)?;
        // The signing key must be the one of the own leaf while the group is active.
        if mls.is_active() {
            let own = mls.own_leaf_node().ok_or(Error::Rejected)?;
            if own.signature_key().as_slice() != credentials.public {
                return Err(Error::Rejected);
            }
        }
        Ok(Self {
            credentials,
            store,
            mls,
            staged: None,
        })
    }

    pub(crate) const fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    pub(crate) const fn store(&self) -> &MlsStore {
        &self.store
    }

    /// Runs `f` on a copy of the state and keeps the copy only if `f` succeeded.
    fn transact<P: MlsPrimitives, T>(
        &mut self,
        rng: Option<&mut (dyn Rng + Send)>,
        f: impl FnOnce(&mut MlsGroup, &Provider<'_, P>, &KeySigner<'_, P>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let work = self.store.clone();
        let mut mls = MlsGroup::load(&work, self.mls.group_id())
            .map_err(|_| Error::InvalidParameter)?
            .ok_or(Error::InvalidParameter)?;
        let signer = KeySigner::<P>::new(&self.credentials.key);
        let value = run::<P, _>(rng, &work, |provider| f(&mut mls, provider, &signer))?;
        self.store = work;
        self.mls = mls;
        Ok(value)
    }

    /// Refuses a call that starts a commit or sends: inactive, a pending outgoing commit or
    /// a staged incoming one.
    fn ready_to_send(&self) -> Result<(), Error> {
        if !self.mls.is_active() || self.mls.pending_commit().is_some() || self.staged.is_some() {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }

    fn commit<P: MlsPrimitives>(
        &mut self,
        rng: &mut (dyn Rng + Send),
        build: impl FnOnce(CommitBuilder<'_, Initial>) -> CommitBuilder<'_, Initial>,
    ) -> Result<OutgoingCore, Error> {
        self.ready_to_send()?;
        self.transact::<P, _>(Some(rng), |mls, provider, signer| {
            // Proposals queued from others are never committed by reference (D90):
            // `consume_proposal_store(false)` leaves the store out of the commit. The filter
            // sees only the proposals passed inline here, and keeps them all.
            let builder = build(mls.commit_builder().consume_proposal_store(false));
            let bundle = builder
                .load_psks(provider.storage())
                .map_err(|_| Error::InvalidParameter)?
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .map_err(|_| Error::InvalidParameter)?
                .stage_commit(provider)
                .map_err(|_| Error::InvalidParameter)?;
            let welcome = bundle.to_welcome_msg().map(|w| serialize(&w)).transpose()?;
            let commit = serialize(bundle.commit())?;
            Ok(OutgoingCore { commit, welcome })
        })
    }

    pub(crate) fn add<P: MlsPrimitives>(
        &mut self,
        rng: &mut (dyn Rng + Send),
        key_packages: &[&ValidKeyPackage],
    ) -> Result<OutgoingCore, Error> {
        let members = self.mls.members().count();
        if key_packages.is_empty() || members.saturating_add(key_packages.len()) > MAX_GROUP_MEMBERS
        {
            return Err(Error::InvalidParameter);
        }
        let adds: Vec<KeyPackage> = key_packages.iter().map(|kp| kp.0.clone()).collect();
        self.commit::<P>(rng, |builder| builder.propose_adds(adds))
    }

    pub(crate) fn remove<P: MlsPrimitives>(
        &mut self,
        rng: &mut (dyn Rng + Send),
        leaf_indices: &[u32],
    ) -> Result<OutgoingCore, Error> {
        let own = self.mls.own_leaf_index().u32();
        let mut seen = BTreeSet::new();
        for &index in leaf_indices {
            if index == own
                || !seen.insert(index)
                || self.mls.member_at(LeafNodeIndex::new(index)).is_none()
            {
                return Err(Error::InvalidParameter);
            }
        }
        if seen.is_empty() {
            return Err(Error::InvalidParameter);
        }
        let removals: Vec<LeafNodeIndex> = seen.into_iter().map(LeafNodeIndex::new).collect();
        self.commit::<P>(rng, |builder| builder.propose_removals(removals))
    }

    pub(crate) fn self_update<P: MlsPrimitives>(
        &mut self,
        rng: &mut (dyn Rng + Send),
    ) -> Result<OutgoingCore, Error> {
        self.commit::<P>(rng, |builder| builder.force_self_update(true))
    }

    pub(crate) fn has_pending_commit(&self) -> bool {
        self.mls.pending_commit().is_some()
    }

    pub(crate) fn confirm_commit<P: MlsPrimitives>(&mut self) -> Result<(), Error> {
        if !self.has_pending_commit() {
            return Err(Error::InvalidParameter);
        }
        self.transact::<P, _>(None, |mls, provider, _| {
            mls.merge_pending_commit(provider)
                .map_err(|_| Error::InvalidParameter)
        })
    }

    pub(crate) fn discard_commit<P: MlsPrimitives>(&mut self) -> Result<(), Error> {
        if !self.has_pending_commit() {
            return Err(Error::InvalidParameter);
        }
        self.transact::<P, _>(None, |mls, provider, _| {
            mls.clear_pending_commit(provider.storage())
                .map_err(|_| Error::InvalidParameter)
        })
    }

    pub(crate) fn encrypt<P: MlsPrimitives>(
        &mut self,
        rng: &mut (dyn Rng + Send),
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.ready_to_send()?;
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::InvalidParameter);
        }
        self.transact::<P, _>(Some(rng), |mls, provider, signer| {
            let message = mls
                .create_message(provider, signer, plaintext)
                .map_err(|_| Error::InvalidParameter)?;
            serialize(&message)
        })
    }

    pub(crate) fn process<P: MlsPrimitives>(
        &mut self,
        message: &[u8],
    ) -> Result<ProcessedCore, Error> {
        if !self.mls.is_active() || self.staged.is_some() {
            return Err(Error::InvalidParameter);
        }
        // Members send only PrivateMessages (D90); a PublicMessage is an external commit or
        // proposal, or a member ignoring the policy.
        let MlsMessageBodyIn::PrivateMessage(message) =
            parse_message(message, MAX_MESSAGE_LEN, WireFormat::PrivateMessage)?
        else {
            return Err(Error::Rejected);
        };
        let pending = self.has_pending_commit();
        let mut staged = None;
        let processed = self.transact::<P, _>(None, |mls, provider, _| {
            let processed = mls
                .process_message(provider, message)
                .map_err(|_| Error::Rejected)?;
            let Sender::Member(sender) = *processed.sender() else {
                return Err(Error::Rejected);
            };
            match processed.into_content() {
                ProcessedMessageContent::ApplicationMessage(message) => {
                    Ok(ProcessedCore::Application {
                        sender: group_member::<P>(mls, sender)?,
                        plaintext: SecretVec::from(message.into_bytes()),
                    })
                }
                ProcessedMessageContent::ProposalMessage(proposal) => {
                    let sender = group_member::<P>(mls, sender)?;
                    mls.store_pending_proposal(provider.storage(), *proposal)
                        .map_err(|_| Error::InvalidParameter)?;
                    Ok(ProcessedCore::Proposal { sender })
                }
                ProcessedMessageContent::StagedCommitMessage(commit) => {
                    // A competing commit while ours is pending: the caller discards ours
                    // first (D88 rev 1), and this message stays unprocessed.
                    if pending {
                        return Err(Error::InvalidParameter);
                    }
                    let (view, required) = commit_view::<P>(mls, sender, &commit)?;
                    staged = Some(Staged {
                        commit: *commit,
                        required,
                    });
                    Ok(ProcessedCore::Commit(view))
                }
                _ => Err(Error::Rejected),
            }
        })?;
        self.staged = staged;
        Ok(processed)
    }

    /// Merges the staged commit if every added or changed member's fingerprint is in
    /// `verified` (D91); otherwise `Rejected` and the commit stays staged.
    pub(crate) fn merge_staged<P: MlsPrimitives>(
        &mut self,
        verified: &[[u8; 32]],
    ) -> Result<(), Error> {
        let staged = self.staged.as_ref().ok_or(Error::InvalidParameter)?;
        // Every required fingerprint is compared, whatever the first one gave.
        let mut all = true;
        for fingerprint in &staged.required {
            all &= verified_contains(verified, fingerprint);
        }
        if !all {
            return Err(Error::Rejected);
        }
        let staged = self.staged.take().ok_or(Error::InvalidParameter)?;
        self.transact::<P, _>(None, |mls, provider, _| {
            mls.merge_staged_commit(provider, staged.commit)
                .map_err(|_| Error::Rejected)
        })
    }

    pub(crate) fn discard_staged(&mut self) -> Result<(), Error> {
        self.staged
            .take()
            .map(|_| ())
            .ok_or(Error::InvalidParameter)
    }

    pub(crate) const fn has_staged_commit(&self) -> bool {
        self.staged.is_some()
    }

    pub(crate) fn members<P: MlsPrimitives>(&self) -> Result<Vec<Member>, Error> {
        self.mls
            .members()
            .map(|m| member::<P>(m.index.u32(), &m.credential, &m.signature_key))
            .collect()
    }

    pub(crate) fn leaf_index(&self) -> u32 {
        self.mls.own_leaf_index().u32()
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.mls.epoch().as_u64()
    }

    pub(crate) fn group_id(&self) -> &[u8] {
        self.mls.group_id().as_slice()
    }

    pub(crate) fn epoch_authenticator(&self) -> Vec<u8> {
        self.mls.epoch_authenticator().as_slice().to_vec()
    }

    pub(crate) fn suite(&self) -> Suite {
        from_ciphersuite(self.mls.ciphersuite()).unwrap_or_default()
    }

    pub(crate) fn is_active(&self) -> bool {
        self.mls.is_active()
    }
}

// The storage trait's read used by `join` above names the store's own version.
const _: () = assert!(CURRENT_VERSION == crate::openmls::storage::STORAGE_VERSION);

#[cfg(test)]
mod tests {
    //! Gates that need an input only openmls can forge (another implementation's commit
    //! that changes a signature key or a credential, a PublicMessage commit, an external
    //! commit, a member proposal, a key package with a large extension), the signer's known
    //! answers, the length and type checks that come before openmls's parser (D89, D142) and
    //! the Welcome `info` bound at the provider seam.

    use std::sync::{Mutex, PoisonError};
    use std::thread::{self, ThreadId};

    use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls as P, XChaCha20Poly1305};
    use lunecrypto_core::Secret;
    use lunecrypto_core::aead::XChaCha20Poly1305Key;
    use openmls::prelude::{
        ApplicationIdExtension, Extension, Extensions, LeafNodeParameters, NewSignerBundle,
        PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
    };
    use openmls_traits::crypto::OpenMlsCrypto as _;
    use openmls_traits::types::{HpkeAeadType, HpkeConfig, HpkeKdfType, HpkeKemType};

    use super::*;
    use crate::Group;
    use crate::envelope::{self, Fields, Kind};

    type TestResult = Result<(), String>;

    /// The thread of every call that reached openmls's parser. Tests run on threads of their
    /// own, so each one counts its own.
    static DECODES: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());

    /// The decodes of this thread since the last call, and none left.
    fn take_decodes() -> usize {
        let mut all = DECODES.lock().unwrap_or_else(PoisonError::into_inner);
        let before = all.len();
        all.retain(|id| *id != thread::current().id());
        before - all.len()
    }

    /// `parse_message` calls this when it hands input to openmls's parser.
    pub(super) fn count_decode() {
        let mut all = DECODES.lock().unwrap_or_else(PoisonError::into_inner);
        all.push(thread::current().id());
    }

    /// Runs `f` and returns its error and how often it reached openmls's parser.
    fn decodes<T>(f: impl FnOnce() -> Result<T, Error>) -> (Option<Error>, usize) {
        take_decodes();
        let error = f().err();
        (error, take_decodes())
    }

    fn e<T: core::fmt::Debug>(what: &'static str) -> impl FnOnce(T) -> String {
        move |x| format!("{what}: {x:?}")
    }

    fn hex(s: &str) -> Result<Vec<u8>, String> {
        (0..s.len())
            .step_by(2)
            .map(|i| {
                s.get(i..i + 2)
                    .and_then(|b| u8::from_str_radix(b, 16).ok())
                    .ok_or_else(|| "bad hex".to_string())
            })
            .collect()
    }

    struct Pair {
        alice: ClientCore,
        a: GroupCore,
        bob: ClientCore,
        b: GroupCore,
    }

    /// Alice's group with Bob joined, through the adapter the handles use.
    fn pair() -> Result<Pair, String> {
        let alice = ClientCore::generate::<P>(&mut OsRng, b"alice").map_err(e("alice"))?;
        let mut bob = ClientCore::generate::<P>(&mut OsRng, b"bob").map_err(e("bob"))?;
        let mut a = GroupCore::create::<P>(&mut OsRng, &alice.credentials, Suite::default())
            .map_err(e("create"))?;
        let bytes = bob
            .key_packages::<P>(&mut OsRng, Suite::default(), 1)
            .map_err(e("kp"))?
            .remove(0);
        let parsed = parse_key_package::<P>(&bytes).map_err(e("parse"))?;
        let out = a
            .add::<P>(&mut OsRng, &[&parsed.key_package])
            .map_err(e("add"))?;
        a.confirm_commit::<P>().map_err(e("confirm"))?;
        let welcome = out.welcome.ok_or("no welcome")?;
        let mut join = bob.join::<P>(&mut OsRng, &welcome).map_err(e("join"))?;
        let inviter = alice.credentials.fingerprint::<P>().map_err(e("fp"))?;
        let b = join.accept::<P>(&mut bob, &inviter).map_err(e("accept"))?;
        Ok(Pair { alice, a, bob, b })
    }

    /// Runs `f` on a member's openmls group directly, as another implementation would, and
    /// keeps the resulting state.
    fn forge(
        group: &mut GroupCore,
        f: impl FnOnce(&mut MlsGroup, &Provider<'_, P>, &KeySigner<'_, P>) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>, String> {
        group
            .transact::<P, _>(Some(&mut OsRng), |mls, provider, signer| {
                f(mls, provider, signer).ok_or(Error::InvalidParameter)
            })
            .map_err(e("forge"))
    }

    fn staged_view(group: &mut GroupCore, message: &[u8]) -> Result<CommitCore, String> {
        match group.process::<P>(message).map_err(e("process"))? {
            ProcessedCore::Commit(view) => Ok(view),
            _ => Err("not a commit".into()),
        }
    }

    #[test]
    fn the_signer_gives_the_rfc8032_signatures() -> TestResult {
        // RFC 8032 §7.1 TEST 1–3: (seed, public key, message, signature).
        let cases = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];
        for (index, (seed, public, message, signature)) in cases.iter().enumerate() {
            let seed: [u8; 32] = hex(seed)?.try_into().map_err(e("seed"))?;
            let key = Ed25519SigningKey::from_bytes(seed);
            let credentials = Credentials::new::<P>(key, b"rfc8032").map_err(e("credentials"))?;
            if credentials.public.as_slice() != hex(public)? {
                return Err(format!("TEST {}: public key differs", index + 1));
            }
            let signer = KeySigner::<P>::new(credentials.key());
            let got = signer.sign(&hex(message)?).map_err(e("sign"))?;
            if got != hex(signature)? {
                return Err(format!("TEST {}: signature differs", index + 1));
            }
            if signer.signature_scheme() != MlsSignatureScheme::ED25519 {
                return Err("scheme".into());
            }
        }
        Ok(())
    }

    #[test]
    fn a_committer_that_changes_its_signature_key_needs_the_new_fingerprint() -> TestResult {
        let Pair {
            mut a, bob, mut b, ..
        } = pair()?;
        let old = bob.credentials.fingerprint::<P>().map_err(e("fp"))?;
        let new = Credentials::new::<P>(
            Ed25519SigningKey::generate(&mut OsRng).map_err(e("key"))?,
            b"bob",
        )
        .map_err(e("credentials"))?;
        let new_fp = new.fingerprint::<P>().map_err(e("fp"))?;
        let commit = forge(&mut b, |mls, provider, signer| {
            let new_signer = KeySigner::<P>::new(new.key());
            let bundle = mls
                .commit_builder()
                .consume_proposal_store(false)
                .load_psks(provider.storage())
                .ok()?
                .build_with_new_signer(
                    provider.rand(),
                    provider.crypto(),
                    signer,
                    NewSignerBundle {
                        signer: &new_signer,
                        credential_with_key: new.with_key(),
                    },
                    |_| true,
                )
                .ok()?
                .stage_commit(provider)
                .ok()?;
            serialize(bundle.commit()).ok()
        })?;
        let epoch = a.epoch();
        let view = staged_view(&mut a, &commit)?;
        let [changed] = view.changed.as_slice() else {
            return Err("one changed member expected".into());
        };
        if changed.fingerprint() != new_fp || changed.leaf_index() != b.leaf_index() {
            return Err("the changed member is not bob's new key".into());
        }
        for verified in [vec![], vec![old]] {
            if a.merge_staged::<P>(&verified) != Err(Error::Rejected)
                || a.epoch() != epoch
                || !a.has_staged_commit()
            {
                return Err("merge without bob's new fingerprint".into());
            }
        }
        a.merge_staged::<P>(&[new_fp]).map_err(e("merge"))?;
        if a.epoch() != epoch + 1 {
            return Err("not merged".into());
        }
        Ok(())
    }

    #[test]
    fn a_committer_that_changes_its_credential_needs_the_new_fingerprint() -> TestResult {
        let Pair {
            mut a, bob, mut b, ..
        } = pair()?;
        let renamed = Credentials::new::<P>(
            Ed25519SigningKey::from_bytes(*bob.credentials.key().expose_secret()),
            b"robert",
        )
        .map_err(e("credentials"))?;
        let new_fp = renamed.fingerprint::<P>().map_err(e("fp"))?;
        let commit = forge(&mut b, |mls, provider, signer| {
            let bundle = mls
                .commit_builder()
                .consume_proposal_store(false)
                .leaf_node_parameters(
                    LeafNodeParameters::builder()
                        .with_credential_with_key(renamed.with_key())
                        .build(),
                )
                .load_psks(provider.storage())
                .ok()?
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .ok()?
                .stage_commit(provider)
                .ok()?;
            serialize(bundle.commit()).ok()
        })?;
        let view = staged_view(&mut a, &commit)?;
        let [changed] = view.changed.as_slice() else {
            return Err("one changed member expected".into());
        };
        if changed.identity() != b"robert" || changed.fingerprint() != new_fp {
            return Err("the changed member is not the renamed bob".into());
        }
        if a.merge_staged::<P>(&[bob.credentials.fingerprint::<P>().map_err(e("fp"))?])
            != Err(Error::Rejected)
        {
            return Err("merge with the old fingerprint".into());
        }
        a.merge_staged::<P>(&[new_fp]).map_err(e("merge"))
    }

    #[test]
    fn a_public_message_commit_from_a_member_is_rejected() -> TestResult {
        let Pair { mut a, mut b, .. } = pair()?;
        let commit = forge(&mut b, |mls, provider, signer| {
            let plaintext = MlsGroupJoinConfig::builder()
                .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .use_ratchet_tree_extension(true)
                .build();
            mls.set_configuration(provider.storage(), &plaintext).ok()?;
            let bundle = mls
                .self_update(provider, signer, LeafNodeParameters::default())
                .ok()?;
            serialize(bundle.commit()).ok()
        })?;
        let epoch = a.epoch();
        if a.process::<P>(&commit).err() != Some(Error::Rejected)
            || a.epoch() != epoch
            || a.has_staged_commit()
        {
            return Err("a PublicMessage commit was not rejected".into());
        }
        Ok(())
    }

    /// `group`'s signed `GroupInfo` as an `MLSMessage`, which lunecrypto itself never sends.
    fn group_info(member: &ClientCore, group: &GroupCore) -> Result<Vec<u8>, String> {
        let signer = KeySigner::<P>::new(member.credentials.key());
        run::<P, _>(Some(&mut OsRng), &group.store, |provider| {
            let info = group
                .mls
                .export_group_info(provider.crypto(), &signer, true)
                .map_err(|_| Error::InvalidParameter)?;
            serialize(&info)
        })
        .map_err(e("group info"))
    }

    #[test]
    fn an_external_commit_is_rejected() -> TestResult {
        let Pair { alice, mut a, .. } = pair()?;
        let carol = ClientCore::generate::<P>(&mut OsRng, b"carol").map_err(e("carol"))?;
        let group_info = group_info(&alice, &a)?;
        let MlsMessageBodyIn::GroupInfo(info) =
            parse_message(&group_info, MAX_MESSAGE_LEN, WireFormat::GroupInfo)
                .map_err(e("parse"))?
        else {
            return Err("not a group info".into());
        };
        let store = MlsStore::default();
        let carol_signer = KeySigner::<P>::new(carol.credentials.key());
        let commit = run::<P, _>(Some(&mut OsRng), &store, |provider| {
            #[expect(
                deprecated,
                reason = "the one-call external join still makes a real external commit"
            )]
            let (_, commit, _) = MlsGroup::join_by_external_commit(
                provider,
                &carol_signer,
                None,
                info,
                &join_config(),
                None,
                None,
                &[],
                carol.credentials.with_key(),
            )
            .map_err(|_| Error::InvalidParameter)?;
            serialize(&commit)
        })
        .map_err(e("external commit"))?;
        let epoch = a.epoch();
        if a.process::<P>(&commit).err() != Some(Error::Rejected) || a.epoch() != epoch {
            return Err("an external commit was not rejected".into());
        }
        Ok(())
    }

    #[test]
    fn a_member_proposal_is_kept_and_never_committed_by_reference() -> TestResult {
        let Pair { mut a, mut b, .. } = pair()?;
        let proposal = forge(&mut b, |mls, provider, signer| {
            let (message, _) = mls
                .propose_self_update(provider, signer, LeafNodeParameters::default())
                .ok()?;
            serialize(&message).ok()
        })?;
        match a.process::<P>(&proposal).map_err(e("process"))? {
            ProcessedCore::Proposal { sender } if sender.leaf_index() == b.leaf_index() => {}
            _ => return Err("not bob's proposal".into()),
        }
        if a.mls.pending_proposals().count() != 1 {
            return Err("the proposal was not kept".into());
        }
        let out = a.self_update::<P>(&mut OsRng).map_err(e("update"))?;
        a.confirm_commit::<P>().map_err(e("confirm"))?;
        b.process::<P>(&out.commit).map_err(e("bob process"))?;
        let staged = b.staged.as_ref().ok_or("not staged")?;
        if staged.commit.update_proposals().count() != 0
            || staged.commit.queued_proposals().count() != 0
        {
            return Err("the commit included a proposal".into());
        }
        Ok(())
    }

    // ---- What is checked before openmls's parser runs (D89, D142) --------------------------

    const REFUSED_UNREAD: (Option<Error>, usize) = (Some(Error::Rejected), 0);
    const REJECTED_BY_THE_PARSER: (Option<Error>, usize) = (Some(Error::Rejected), 1);

    /// A group of Alice and Bob, and one valid message of every type a stranger can send.
    struct Messages {
        pair: Pair,
        key_package: Vec<u8>,
        welcome: Vec<u8>,
        private: Vec<u8>,
        group_info: Vec<u8>,
    }

    fn messages() -> Result<Messages, String> {
        let mut pair = pair()?;
        let mut carol = ClientCore::generate::<P>(&mut OsRng, b"carol").map_err(e("carol"))?;
        let key_package = carol
            .key_packages::<P>(&mut OsRng, Suite::default(), 1)
            .map_err(e("kp"))?
            .remove(0);
        let parsed = parse_key_package::<P>(&key_package).map_err(e("parse"))?;
        let private = pair
            .b
            .encrypt::<P>(&mut OsRng, b"from bob")
            .map_err(e("encrypt"))?;
        let group_info = group_info(&pair.alice, &pair.a)?;
        let out = pair
            .a
            .add::<P>(&mut OsRng, &[&parsed.key_package])
            .map_err(e("add"))?;
        pair.a.discard_commit::<P>().map_err(e("discard"))?;
        Ok(Messages {
            pair,
            key_package,
            welcome: out.welcome.ok_or("no welcome")?,
            private,
            group_info,
        })
    }

    /// The header of an `MLSMessage` of type `wire_format` and zeros, `len` bytes in all.
    fn header_and_zeros(wire_format: WireFormat, len: usize) -> Vec<u8> {
        let mut out = vec![0, 1];
        out.extend_from_slice(&(wire_format as u16).to_be_bytes());
        out.resize(len, 0);
        out
    }

    #[test]
    fn only_the_expected_type_within_its_cap_reaches_the_parser() -> TestResult {
        let m = messages()?;
        let valid = [
            (WireFormat::KeyPackage, &m.key_package),
            (WireFormat::Welcome, &m.welcome),
            (WireFormat::PrivateMessage, &m.private),
            (WireFormat::GroupInfo, &m.group_info),
        ];
        for (wire_format, bytes) in valid {
            // A valid body under another type's header check is not decoded; under its own it
            // is, up to a cap of exactly its length.
            for (expected, _) in valid {
                let got = decodes(|| parse_message(bytes, bytes.len(), expected));
                let want = if expected == wire_format {
                    (None, 1)
                } else {
                    REFUSED_UNREAD
                };
                if got != want {
                    return Err(format!("{wire_format:?} as {expected:?}: {got:?}"));
                }
            }
            if decodes(|| parse_message(bytes, bytes.len() - 1, wire_format)) != REFUSED_UNREAD {
                return Err(format!("{wire_format:?} one byte over the cap was read"));
            }
            // The right header with a broken body does reach the parser.
            let broken = bytes.get(..bytes.len() - 1).ok_or("empty")?;
            if decodes(|| parse_message(broken, bytes.len(), wire_format)) != REJECTED_BY_THE_PARSER
            {
                return Err(format!("{wire_format:?} broken: not the parser's answer"));
            }
            // Too short for a header, and another protocol version.
            for n in 0..4 {
                let short = bytes.get(..n).ok_or("empty")?;
                if decodes(|| parse_message(short, bytes.len(), wire_format)) != REFUSED_UNREAD {
                    return Err(format!("{wire_format:?}: {n} bytes were read"));
                }
            }
            for version in [[0, 0], [0, 2], [1, 1]] {
                let mut other = bytes.clone();
                other.splice(..2, version);
                if decodes(|| parse_message(&other, bytes.len(), wire_format)) != REFUSED_UNREAD {
                    return Err(format!("{wire_format:?} of version {version:?} was read"));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn every_entry_point_refuses_another_type_and_an_oversize_input_unread() -> TestResult {
        let Messages {
            pair: Pair { mut a, bob, .. },
            key_package,
            welcome,
            private,
            group_info,
        } = messages()?;

        for (what, bytes) in [
            ("a Welcome", &welcome),
            ("a GroupInfo", &group_info),
            ("a KeyPackage", &key_package),
        ] {
            if decodes(|| a.process::<P>(bytes)) != REFUSED_UNREAD {
                return Err(format!("process read {what}"));
            }
        }
        for (what, bytes) in [
            ("a KeyPackage", &key_package),
            ("a GroupInfo", &group_info),
            ("a PrivateMessage", &private),
        ] {
            if decodes(|| bob.join::<P>(&mut OsRng, bytes)) != REFUSED_UNREAD {
                return Err(format!("join read {what}"));
            }
        }
        for (what, bytes) in [
            ("a Welcome", &welcome),
            ("a GroupInfo", &group_info),
            ("a PrivateMessage", &private),
        ] {
            if decodes(|| parse_key_package::<P>(bytes)) != REFUSED_UNREAD {
                return Err(format!("parse_key_package read {what}"));
            }
        }

        // Each entry point reads its own type up to its cap and not one byte more.
        for (cap, want) in [(0, REJECTED_BY_THE_PARSER), (1, REFUSED_UNREAD)] {
            let bytes = header_and_zeros(WireFormat::PrivateMessage, MAX_MESSAGE_LEN + cap);
            if decodes(|| a.process::<P>(&bytes)) != want {
                return Err(format!("process at its cap and {cap}"));
            }
            let bytes = header_and_zeros(WireFormat::Welcome, MAX_WELCOME_LEN + cap);
            if decodes(|| bob.join::<P>(&mut OsRng, &bytes)) != want {
                return Err(format!("join at its cap and {cap}"));
            }
            let bytes = header_and_zeros(WireFormat::KeyPackage, MAX_KEY_PACKAGE_LEN + cap);
            if decodes(|| parse_key_package::<P>(&bytes)) != want {
                return Err(format!("parse_key_package at its cap and {cap}"));
            }
        }

        // The group still reads its own type.
        if decodes(|| a.process::<P>(&private)) != (None, 1) {
            return Err("bob's message was not read".into());
        }
        Ok(())
    }

    #[test]
    fn welcome_info_beyond_the_hpke_bound_is_an_error_not_a_panic() -> TestResult {
        // D142: `info` up to MAX_MLS_INFO_LEN works through the provider; one byte more is
        // refused when sealing and when opening (the joiner's side), never a panic.
        let config = || {
            HpkeConfig(
                HpkeKemType::DhKem25519,
                HpkeKdfType::HkdfSha256,
                HpkeAeadType::ChaCha20Poly1305,
            )
        };
        let store = MlsStore::default();
        run::<P, _>(Some(&mut OsRng), &store, |provider| {
            let crypto = provider.crypto();
            let pair = crypto
                .derive_hpke_keypair(config(), &[7u8; 32])
                .map_err(|_| Error::InvalidParameter)?;
            let at = vec![1u8; MAX_MLS_INFO_LEN];
            let over = vec![1u8; MAX_MLS_INFO_LEN + 1];
            let sealed = crypto
                .hpke_seal(config(), &pair.public, &at, b"", b"group secrets")
                .map_err(|_| Error::InvalidParameter)?;
            let opened = crypto
                .hpke_open(config(), &sealed, &pair.private, &at, b"")
                .map_err(|_| Error::InvalidParameter)?;
            if opened != b"group secrets"
                || crypto
                    .hpke_seal(config(), &pair.public, &over, b"", b"x")
                    .is_ok()
                || crypto
                    .hpke_open(config(), &sealed, &pair.private, &over, b"")
                    .is_ok()
            {
                return Err(Error::InvalidParameter);
            }
            Ok(())
        })
        .map_err(e("provider seam"))
    }

    // ---- The group information bound of `add` (D142) ---------------------------------------

    /// A valid key package, from another implementation as far as lunecrypto knows, whose
    /// leaf carries an `application_id` extension of `len` bytes: it becomes part of the
    /// ratchet tree, so of every later invitation's group information.
    fn heavy_key_package(n: usize, len: usize) -> Result<ParsedKeyPackage, String> {
        let key = Ed25519SigningKey::generate(&mut OsRng).map_err(e("key"))?;
        let credentials =
            Credentials::new::<P>(key, format!("peer-{n}").as_bytes()).map_err(e("credentials"))?;
        let extensions = Extensions::single(Extension::ApplicationId(ApplicationIdExtension::new(
            &vec![0xC8; len],
        )))
        .map_err(e("extensions"))?;
        let store = MlsStore::default();
        let signer = KeySigner::<P>::new(credentials.key());
        let bytes = run::<P, _>(Some(&mut OsRng), &store, |provider| {
            let bundle = KeyPackage::builder()
                .leaf_node_extensions(extensions)
                .build(
                    to_ciphersuite(Suite::default()),
                    provider,
                    &signer,
                    credentials.with_key(),
                )
                .map_err(|_| Error::InvalidParameter)?;
            serialize(&MlsMessageOut::from(bundle.key_package().clone()))
        })
        .map_err(e("heavy key package"))?;
        parse_key_package::<P>(&bytes).map_err(e("parse heavy"))
    }

    /// `group` can be exported and the export imported, with the same pending state.
    fn exportable(group: &GroupCore, what: &str) -> TestResult {
        let key = XChaCha20Poly1305Key::from_bytes([0x5A; 32]);
        let credentials = group.credentials();
        let fields = Fields {
            signing_seed: Secret::from_bytes(*credentials.key().expose_secret()),
            identity: credentials.identity().to_vec(),
            group_id: Some(group.group_id().to_vec()),
        };
        let envelope = envelope::encode::<XChaCha20Poly1305>(
            Kind::Group,
            &fields,
            group.store(),
            &key,
            &mut OsRng,
        )
        .map_err(|x| format!("{what}: export: {x:?}"))?;
        let back = Group::<P, XChaCha20Poly1305>::import(&key, &envelope)
            .map_err(|x| format!("{what}: import: {x:?}"))?;
        if back.has_pending_commit() != group.has_pending_commit() || back.epoch() != group.epoch()
        {
            return Err(format!("{what}: the imported group differs"));
        }
        Ok(())
    }

    /// The refused `add` leaves no pending commit and the same epoch, and the group still
    /// sends to Bob.
    fn refused_and_still_usable(
        a: &mut GroupCore,
        b: &mut GroupCore,
        kps: &[&ValidKeyPackage],
    ) -> TestResult {
        let epoch = a.epoch();
        match a.add::<P>(&mut OsRng, kps) {
            Err(Error::InvalidParameter) => {}
            Err(x) => return Err(format!("add over the bound: {x:?}")),
            Ok(_) => return Err("add over the bound was accepted".into()),
        }
        if a.has_pending_commit() || a.epoch() != epoch {
            return Err("the refused add changed the group".into());
        }
        exportable(a, "after a refused add")?;
        let message = a
            .encrypt::<P>(&mut OsRng, b"still usable")
            .map_err(e("encrypt"))?;
        match b.process::<P>(&message).map_err(e("bob decrypts"))? {
            ProcessedCore::Application { plaintext, .. }
                if plaintext.expose_secret() == b"still usable" =>
            {
                Ok(())
            }
            _ => Err("bob did not read the message".into()),
        }
    }

    #[test]
    fn an_add_over_the_group_information_bound_is_refused_and_an_accepted_one_confirms()
    -> TestResult {
        let Pair { mut a, mut b, .. } = pair()?;

        // One leaf larger than the bound, and several that pass it together: nothing is sent.
        let huge = heavy_key_package(0, MAX_MLS_INFO_LEN)?;
        refused_and_still_usable(&mut a, &mut b, &[&huge.key_package])?;
        let many = (1..=6)
            .map(|n| heavy_key_package(n, 100_000))
            .collect::<Result<Vec<_>, _>>()?;
        let all: Vec<&ValidKeyPackage> = many.iter().map(|p| &p.key_package).collect();
        refused_and_still_usable(&mut a, &mut b, &all)?;

        // One at a time, until the bound: each accepted commit confirms, the state exports
        // while it is pending and after, and Bob follows.
        let mut accepted = 0;
        for heavy in &many {
            let out = match a.add::<P>(&mut OsRng, &[&heavy.key_package]) {
                Ok(out) => out,
                Err(Error::InvalidParameter) => break,
                Err(x) => return Err(format!("add {accepted}: {x:?}")),
            };
            exportable(&a, "pending")?;
            a.confirm_commit::<P>().map_err(e("confirm"))?;
            exportable(&a, "confirmed")?;
            staged_view(&mut b, &out.commit)?;
            b.merge_staged::<P>(&[heavy.member.fingerprint()])
                .map_err(e("bob merges"))?;
            exportable(&b, "bob")?;
            accepted += 1;
        }
        // 100,000 bytes each under 512 KiB.
        if accepted != 5 {
            return Err(format!(
                "{accepted} packages of 100,000 bytes were accepted"
            ));
        }
        let last = many.last().ok_or("no packages")?;
        refused_and_still_usable(&mut a, &mut b, &[&last.key_package])
    }

    #[test]
    fn the_openmls_defaults_d90_leaves_open() -> TestResult {
        // Recorded for D90: what openmls 0.10.0 uses where lunecrypto sets nothing, read from
        // the configurations' own serialization (their fields are crate-private).
        let created = serde_json::to_value(create_config(Suite::default()).join_config())
            .map_err(e("json"))?;
        let joined = serde_json::to_value(join_config()).map_err(e("json"))?;
        if created != joined {
            return Err(format!(
                "create and join configurations differ: {created} vs {joined}"
            ));
        }
        let ratchet = *join_config().sender_ratchet_configuration();
        if ratchet.out_of_order_tolerance() != 5 || ratchet.maximum_forward_distance() != 1000 {
            return Err(format!("sender ratchet {ratchet:?}"));
        }
        let expect = |field: &str, value: serde_json::Value| -> TestResult {
            match joined.get(field) {
                Some(got) if *got == value => Ok(()),
                got => Err(format!("{field}: {got:?}")),
            }
        };
        expect("padding_size", serde_json::json!(0))?;
        expect("number_of_resumption_psks", serde_json::json!(0))?;
        expect("past_epoch_deletion_policy", serde_json::json!(0))?;
        expect("use_ratchet_tree_extension", serde_json::json!(true))?;
        println!("D90 join config: {joined}");
        Ok(())
    }
}
