//! Envelope v1 tests (M6 step 4, D86, D88): round trips over real openmls state, every
//! rejection case of the contract, the bounds at and one past each limit, the
//! parser-differential check, the zeroize guarantee, and the D98 mutation set.
//!
//! The codec is crate-private (no public API exists before step 5), so these are unit tests:
//! an integration test under `tests/` could not reach it (the same finding as the provider
//! tests of revision 2).

use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
use lunecrypto_core::aead::XChaCha20Poly1305Key;
use lunecrypto_core::{Error, Secret};
use lunecrypto_testkit::rng::FixedRng;
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::provider::{Crypto, SharedRng};
use super::storage::{MlsStore, Table};
use crate::envelope::{
    self, Fields, HEADER_LEN, Kind, MAX_ENTRIES, MAX_IDENTITY_LEN, MAX_INNER_LEN, MAX_KEY_LEN,
    MAX_KEY_PACKAGES, MAX_VALUE_LEN, decode, decode_inner, encode, encode_inner,
};

type TestResult = Result<(), String>;
type Aead = XChaCha20Poly1305;

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

fn e<T: core::fmt::Debug>(what: &'static str) -> impl FnOnce(T) -> String {
    move |x| format!("{what}: {x:?}")
}

/// openmls over the D85 provider and the D86 store.
struct TestProvider {
    crypto: Crypto<RustCryptoMls, SharedRng>,
    store: MlsStore,
}

impl TestProvider {
    fn new() -> Self {
        Self {
            crypto: Crypto::new(SharedRng::new(Box::new(OsRng))),
            store: MlsStore::default(),
        }
    }

    fn with_store(store: MlsStore) -> Self {
        Self {
            crypto: Crypto::new(SharedRng::new(Box::new(OsRng))),
            store,
        }
    }
}

impl OpenMlsProvider for TestProvider {
    type CryptoProvider = Crypto<RustCryptoMls, SharedRng>;
    type RandProvider = Crypto<RustCryptoMls, SharedRng>;
    type StorageProvider = MlsStore;

    fn storage(&self) -> &MlsStore {
        &self.store
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

/// Signs through the provider.
struct TestSigner {
    crypto: Crypto<RustCryptoMls, SharedRng>,
    seed: Vec<u8>,
}

impl Signer for TestSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.crypto
            .sign(SignatureScheme::ED25519, payload, &self.seed)
            .map_err(SignerError::CryptoError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// One party: its provider (and store), signer and credential.
struct Party {
    provider: TestProvider,
    signer: TestSigner,
    cwk: CredentialWithKey,
    identity: Vec<u8>,
}

impl Party {
    fn new(identity: &[u8]) -> Result<Self, String> {
        let provider = TestProvider::new();
        let (seed, public) = provider
            .crypto
            .signature_key_gen(SignatureScheme::ED25519)
            .map_err(e("keygen"))?;
        let signer = TestSigner {
            crypto: provider.crypto.clone(),
            seed,
        };
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(identity.to_vec()).into(),
            signature_key: public.into(),
        };
        Ok(Self {
            provider,
            signer,
            cwk,
            identity: identity.to_vec(),
        })
    }

    fn key_package(&self) -> Result<KeyPackageBundle, String> {
        KeyPackage::builder()
            .build(SUITE, &self.provider, &self.signer, self.cwk.clone())
            .map_err(e("key package"))
    }

    fn fields(&self, group_id: Option<Vec<u8>>) -> Result<Fields, String> {
        let seed: [u8; 32] = self
            .signer
            .seed
            .as_slice()
            .try_into()
            .map_err(e("seed length"))?;
        Ok(Fields {
            signing_seed: Secret::from_bytes(seed),
            identity: self.identity.clone(),
            group_id,
        })
    }
}

/// The D90 configuration; `tree_in_welcome` = false only for the size measurement.
fn config_with(tree_in_welcome: bool) -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(tree_in_welcome)
        .max_past_epochs(0)
        .build()
}

/// A creator, its group, and the second member with its joined group.
type Built = (Party, MlsGroup, Option<(Party, MlsGroup)>);

/// An entry as `(table, key, value)`.
type RawEntry = (u8, Vec<u8>, Vec<u8>);

/// A group of `members` parties created by the first, all added in one commit. Returns the
/// creator, its group, and the second party's joined group (when there is one).
fn group(members: usize) -> Result<Built, String> {
    group_with(members, true)
}

/// [`group`] with the ratchet tree in the Welcome or not.
fn group_with(members: usize, tree_in_welcome: bool) -> Result<Built, String> {
    let creator = Party::new(b"member-0")?;
    let mut group = MlsGroup::new_with_group_id(
        &creator.provider,
        &creator.signer,
        &config_with(tree_in_welcome),
        GroupId::from_slice(b"envelope-test-group"),
        creator.cwk.clone(),
    )
    .map_err(e("create"))?;
    let mut others = Vec::new();
    let mut key_packages = Vec::new();
    for i in 1..members {
        let party = Party::new(format!("member-{i}").as_bytes())?;
        key_packages.push(party.key_package()?.key_package().clone());
        others.push(party);
    }
    let mut joined = None;
    if !key_packages.is_empty() {
        let (_, welcome, _) = group
            .add_members(&creator.provider, &creator.signer, &key_packages)
            .map_err(e("add"))?;
        group
            .merge_pending_commit(&creator.provider)
            .map_err(e("merge"))?;
        if !tree_in_welcome {
            // Joining would need the tree delivered separately; the measurement needs only
            // the creator's state.
            return Ok((creator, group, None));
        }
        let second = others.swap_remove(0);
        let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::from(welcome).extract() else {
            return Err("not a welcome".into());
        };
        let second_group = StagedWelcome::new_from_welcome(
            &second.provider,
            config_with(tree_in_welcome).join_config(),
            welcome,
            None,
        )
        .map_err(e("staged welcome"))?
        .into_group(&second.provider)
        .map_err(e("join"))?;
        joined = Some((second, second_group));
    }
    Ok((creator, group, joined))
}

fn key() -> XChaCha20Poly1305Key {
    XChaCha20Poly1305Key::from_bytes([0x42; 32])
}

fn rng() -> FixedRng {
    FixedRng::new([7; 32])
}

/// The store's entries as plain tuples, for comparison.
fn dump(store: &MlsStore) -> Result<Vec<RawEntry>, String> {
    let snapshot = store.snapshot().map_err(e("snapshot"))?;
    Ok(snapshot
        .iter()
        .map(|(t, k, v)| (t, k.to_vec(), v.to_vec()))
        .collect())
}

/// A client with three unused key packages.
fn client() -> Result<(Party, Fields), String> {
    let party = Party::new(b"alice@example")?;
    for _ in 0..3 {
        party.key_package()?;
    }
    let fields = party.fields(None)?;
    Ok((party, fields))
}

/// A synthetic inner layout, written independently of `encode_inner`.
#[derive(Clone)]
struct Inner {
    version: u8,
    storage_version: u16,
    identity: Vec<u8>,
    group_id: Option<Vec<u8>>,
    count: Option<u32>,
    entries: Vec<(u8, Vec<u8>, Vec<u8>)>,
}

impl Inner {
    fn client(entries: Vec<(u8, Vec<u8>, Vec<u8>)>) -> Self {
        Self {
            version: 1,
            storage_version: 1,
            identity: b"id".to_vec(),
            group_id: None,
            count: None,
            entries,
        }
    }

    fn bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = vec![self.version];
        out.extend_from_slice(&self.storage_version.to_be_bytes());
        out.extend_from_slice(&[0x11; 32]);
        let len = u16::try_from(self.identity.len()).map_err(e("identity"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.identity);
        if let Some(group_id) = &self.group_id {
            let len = u16::try_from(group_id.len()).map_err(e("group id"))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(group_id);
        }
        let count = match self.count {
            Some(count) => count,
            None => u32::try_from(self.entries.len()).map_err(e("count"))?,
        };
        out.extend_from_slice(&count.to_be_bytes());
        for (table, k, v) in &self.entries {
            out.push(*table);
            out.extend_from_slice(&u32::try_from(k.len()).map_err(e("key"))?.to_be_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&u32::try_from(v.len()).map_err(e("value"))?.to_be_bytes());
            out.extend_from_slice(v);
        }
        Ok(out)
    }
}

fn entry(table: Table, key: &[u8], value: &[u8]) -> (u8, Vec<u8>, Vec<u8>) {
    (table.byte(), key.to_vec(), value.to_vec())
}

fn rejected(kind: Kind, inner: &[u8]) -> bool {
    matches!(decode_inner(kind, inner), Err(Error::Rejected))
}

/// Seals `inner` as an envelope of `kind` and decodes it.
fn through_envelope(kind: Kind, inner: &[u8]) -> Result<Result<(), Error>, String> {
    let sealed = envelope::seal::<Aead>(kind, inner, &key(), &mut rng()).map_err(e("seal"))?;
    Ok(decode::<Aead>(kind, &sealed, &key()).map(|_| ()))
}

// ---- Round trips ----------------------------------------------------------------------

#[test]
fn a_client_round_trips() -> TestResult {
    let (party, fields) = client()?;
    let sealed = encode::<Aead>(
        Kind::Client,
        &fields,
        &party.provider.store,
        &key(),
        &mut rng(),
    )
    .map_err(e("encode"))?;
    assert_eq!(
        sealed.get(..HEADER_LEN),
        Some(&[0x01, 0x00, 0x05, 0x01][..])
    );
    let (decoded, store) = decode::<Aead>(Kind::Client, &sealed, &key()).map_err(e("decode"))?;
    assert_eq!(decoded, fields);
    let original = dump(&party.provider.store)?;
    assert_eq!(dump(&store)?, original);
    assert_eq!(
        original
            .iter()
            .filter(|(t, _, _)| *t == Table::KeyPackage.byte())
            .count(),
        3
    );
    Ok(())
}

#[test]
fn a_group_round_trips_and_keeps_working() -> TestResult {
    let (creator, group, joined) = group(3)?;
    let (second, mut second_group) = joined.ok_or("no second member")?;
    let fields = creator.fields(Some(group.group_id().as_slice().to_vec()))?;
    let sealed = encode::<Aead>(
        Kind::Group,
        &fields,
        &creator.provider.store,
        &key(),
        &mut rng(),
    )
    .map_err(e("encode"))?;
    assert_eq!(
        sealed.get(..HEADER_LEN),
        Some(&[0x01, 0x00, 0x05, 0x02][..])
    );
    let (decoded, store) = decode::<Aead>(Kind::Group, &sealed, &key()).map_err(e("decode"))?;
    assert_eq!(decoded, fields);
    assert_eq!(dump(&store)?, dump(&creator.provider.store)?);

    // The decoded store loads the group, which still talks to the other members.
    let provider = TestProvider::with_store(store);
    let mut loaded = MlsGroup::load(provider.storage(), group.group_id())
        .map_err(e("load"))?
        .ok_or("no group in the decoded store")?;
    assert_eq!(loaded.epoch(), group.epoch());
    assert_eq!(loaded.members().count(), 3);
    let message = loaded
        .create_message(&provider, &creator.signer, b"after import")
        .map_err(e("send"))?;
    let bytes = message.tls_serialize_detached().map_err(e("serialize"))?;
    let protocol = MlsMessageIn::tls_deserialize_exact_bytes(&bytes)
        .map_err(e("parse"))?
        .try_into_protocol_message()
        .map_err(e("protocol"))?;
    let processed = second_group
        .process_message(&second.provider, protocol)
        .map_err(e("process"))?;
    match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(m) => {
            assert_eq!(m.into_bytes(), b"after import");
        }
        _ => return Err("expected an application message".into()),
    }
    Ok(())
}

// ---- Rejections -----------------------------------------------------------------------

/// A sealed client envelope and its inner layout.
fn sealed_client() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    let (party, fields) = client()?;
    let inner = encode_inner(Kind::Client, &fields, &party.provider.store).map_err(e("inner"))?;
    let sealed =
        envelope::seal::<Aead>(Kind::Client, &inner, &key(), &mut rng()).map_err(e("seal"))?;
    Ok((sealed, inner))
}

#[test]
fn a_wrong_key_or_kind_is_rejected() -> TestResult {
    let (sealed, _) = sealed_client()?;
    let other = XChaCha20Poly1305Key::from_bytes([0x43; 32]);
    assert_eq!(
        decode::<Aead>(Kind::Client, &sealed, &other).map(|_| ()),
        Err(Error::Rejected)
    );
    // A client envelope is not a group envelope (the kind is in the header and the aad).
    assert_eq!(
        decode::<Aead>(Kind::Group, &sealed, &key()).map(|_| ()),
        Err(Error::Rejected)
    );
    let mut relabelled = sealed.clone();
    if let Some(kind) = relabelled.get_mut(3) {
        *kind = Kind::Group as u8;
    }
    assert_eq!(
        decode::<Aead>(Kind::Group, &relabelled, &key()).map(|_| ()),
        Err(Error::Rejected)
    );
    assert!(decode::<Aead>(Kind::Client, &sealed, &key()).is_ok());
    Ok(())
}

#[test]
fn a_flipped_bit_anywhere_is_rejected() -> TestResult {
    let (sealed, _) = sealed_client()?;
    let mut tried = 0usize;
    for i in 0..sealed.len() {
        for bit in 0..8 {
            let mut copy = sealed.clone();
            if let Some(byte) = copy.get_mut(i) {
                *byte ^= 1 << bit;
            }
            assert_eq!(
                decode::<Aead>(Kind::Client, &copy, &key()).map(|_| ()),
                Err(Error::Rejected),
                "byte {i} bit {bit}"
            );
            tried += 1;
        }
    }
    assert_eq!(tried, sealed.len() * 8);
    Ok(())
}

#[test]
fn truncation_and_trailing_bytes_are_rejected() -> TestResult {
    let (sealed, inner) = sealed_client()?;
    // The envelope cut at every offset (its header, the box header, nonce, body).
    for cut in 0..sealed.len() {
        assert_eq!(
            decode::<Aead>(Kind::Client, sealed.get(..cut).unwrap_or_default(), &key()).map(|_| ()),
            Err(Error::Rejected),
            "envelope cut at {cut}"
        );
    }
    let mut longer = sealed.clone();
    longer.push(0);
    assert_eq!(
        decode::<Aead>(Kind::Client, &longer, &key()).map(|_| ()),
        Err(Error::Rejected)
    );

    // The inner layout cut at every offset of its header and of its first entry, sealed
    // properly so only the parser can refuse it.
    // Fixed part: version 1 + storage 2 + seed 32 + identity_len 2 + identity + count 4.
    let header_end = 1 + 2 + 32 + 2 + b"alice@example".len() + 4;
    let key_len = inner
        .get(header_end + 1..header_end + 5)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_be_bytes)
        .ok_or("no first entry")?;
    let value_at = header_end + 5 + usize::try_from(key_len).map_err(e("len"))?;
    let value_len = inner
        .get(value_at..value_at + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_be_bytes)
        .ok_or("no first value")?;
    let first_entry_end = value_at + 4 + usize::try_from(value_len).map_err(e("len"))?;
    assert!(first_entry_end < inner.len());
    for cut in 0..=first_entry_end {
        let truncated = inner.get(..cut).ok_or("cut")?;
        assert!(rejected(Kind::Client, truncated), "inner cut at {cut}");
        if cut % 64 == 0 || cut < header_end + 16 {
            assert_eq!(
                through_envelope(Kind::Client, truncated)?,
                Err(Error::Rejected),
                "sealed inner cut at {cut}"
            );
        }
    }
    // A trailing byte after the last entry.
    let mut trailing = inner.to_vec();
    trailing.push(0);
    assert!(rejected(Kind::Client, &trailing));
    assert_eq!(
        through_envelope(Kind::Client, &trailing)?,
        Err(Error::Rejected)
    );
    assert_eq!(through_envelope(Kind::Client, &inner)?, Ok(()));
    Ok(())
}

#[test]
fn duplicate_and_out_of_order_entries_are_rejected() -> TestResult {
    let a = entry(Table::Tree, b"a", b"1");
    let b = entry(Table::Tree, b"b", b"2");
    let c = entry(Table::GroupState, b"a", b"3");
    let ok = Inner::client(vec![a.clone(), b.clone(), c.clone()]);
    assert!(decode_inner(Kind::Client, &ok.bytes()?).is_ok());
    for entries in [
        vec![a.clone(), a.clone()],
        vec![b.clone(), a.clone()],
        vec![c.clone(), a.clone()],
        vec![a.clone(), entry(Table::Tree, b"a", b"other value")],
        // A key that is a prefix sorts first: "ab" after "a" is fine, "a" after "ab" is not.
        vec![
            entry(Table::Tree, b"ab", b""),
            entry(Table::Tree, b"a", b""),
        ],
    ] {
        let inner = Inner::client(entries).bytes()?;
        assert!(rejected(Kind::Client, &inner));
        assert_eq!(
            through_envelope(Kind::Client, &inner)?,
            Err(Error::Rejected)
        );
    }
    let prefix = Inner::client(vec![
        entry(Table::Tree, b"a", b""),
        entry(Table::Tree, b"ab", b""),
    ]);
    assert!(decode_inner(Kind::Client, &prefix.bytes()?).is_ok());
    Ok(())
}

#[test]
fn an_unknown_table_is_rejected() -> TestResult {
    for table in [0u8, 19, 0x7f, 0xff] {
        let inner = Inner::client(vec![(table, b"k".to_vec(), b"v".to_vec())]).bytes()?;
        assert!(rejected(Kind::Client, &inner), "table {table}");
        assert_eq!(
            through_envelope(Kind::Client, &inner)?,
            Err(Error::Rejected)
        );
    }
    for table in 1u8..=18 {
        let inner = Inner::client(vec![(table, b"k".to_vec(), b"v".to_vec())]).bytes()?;
        assert!(decode_inner(Kind::Client, &inner).is_ok(), "table {table}");
    }
    Ok(())
}

#[test]
fn other_versions_are_rejected() -> TestResult {
    let base = Inner::client(vec![entry(Table::Tree, b"k", b"v")]);
    assert!(decode_inner(Kind::Client, &base.bytes()?).is_ok());
    for storage_version in [0u16, 2, 0x0100, u16::MAX] {
        let mut inner = base.clone();
        inner.storage_version = storage_version;
        assert!(
            rejected(Kind::Client, &inner.bytes()?),
            "storage {storage_version}"
        );
        assert_eq!(
            through_envelope(Kind::Client, &inner.bytes()?)?,
            Err(Error::Rejected)
        );
    }
    for inner_version in [0u8, 2, 0xff] {
        let mut inner = base.clone();
        inner.version = inner_version;
        assert!(
            rejected(Kind::Client, &inner.bytes()?),
            "inner {inner_version}"
        );
        assert_eq!(
            through_envelope(Kind::Client, &inner.bytes()?)?,
            Err(Error::Rejected)
        );
    }
    // The envelope header's format byte and suite id.
    let (sealed, _) = sealed_client()?;
    for (at, value) in [(0usize, 0x02u8), (0, 0x00), (1, 0x01), (2, 0x04), (2, 0x06)] {
        let mut copy = sealed.clone();
        if let Some(byte) = copy.get_mut(at) {
            *byte = value;
        }
        assert_eq!(
            decode::<Aead>(Kind::Client, &copy, &key()).map(|_| ()),
            Err(Error::Rejected)
        );
    }
    Ok(())
}

#[test]
fn each_bound_holds_at_the_limit_and_fails_one_past_it() -> TestResult {
    // Identity: 1..=1024 bytes.
    for (len, ok) in [
        (0usize, false),
        (1, true),
        (MAX_IDENTITY_LEN, true),
        (MAX_IDENTITY_LEN + 1, false),
    ] {
        let mut inner = Inner::client(vec![]);
        inner.identity = vec![b'x'; len];
        assert_eq!(
            decode_inner(Kind::Client, &inner.bytes()?).is_ok(),
            ok,
            "identity {len}"
        );
    }
    // Key length.
    for (len, ok) in [(MAX_KEY_LEN, true), (MAX_KEY_LEN + 1, false)] {
        let inner = Inner::client(vec![(Table::Tree.byte(), vec![1; len], vec![])]);
        assert_eq!(
            decode_inner(Kind::Client, &inner.bytes()?).is_ok(),
            ok,
            "key {len}"
        );
    }
    // Value length.
    for (len, ok) in [(MAX_VALUE_LEN, true), (MAX_VALUE_LEN + 1, false)] {
        let inner = Inner::client(vec![(Table::Tree.byte(), vec![1], vec![2; len])]);
        assert_eq!(
            decode_inner(Kind::Client, &inner.bytes()?).is_ok(),
            ok,
            "value {len}"
        );
    }
    // Key packages per store.
    for (n, ok) in [(MAX_KEY_PACKAGES, true), (MAX_KEY_PACKAGES + 1, false)] {
        let entries = (0..n)
            .map(|i| u32::try_from(i).map(|i| entry(Table::KeyPackage, &i.to_be_bytes(), b"kp")))
            .collect::<Result<Vec<_>, _>>()
            .map_err(e("index"))?;
        let inner = Inner::client(entries);
        assert_eq!(
            decode_inner(Kind::Client, &inner.bytes()?).is_ok(),
            ok,
            "key packages {n}"
        );
    }
    // Entry count: the real number of entries, at the bound and one past it.
    for (n, ok) in [(MAX_ENTRIES, true), (MAX_ENTRIES + 1, false)] {
        let entries = (0..n)
            .map(|i| {
                u32::try_from(i).map(|i| (Table::Tree.byte(), i.to_be_bytes().to_vec(), vec![]))
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(e("index"))?;
        let inner = Inner::client(entries);
        assert_eq!(
            decode_inner(Kind::Client, &inner.bytes()?).is_ok(),
            ok,
            "entries {n}"
        );
    }
    // A count over the bound is refused before any entry is read.
    let mut over = Inner::client(vec![]);
    over.count = Some(u32::try_from(MAX_ENTRIES + 1).map_err(e("count"))?);
    assert!(rejected(Kind::Client, &over.bytes()?));
    // The whole inner layout: exactly 32 MiB passes, one byte more fails.
    // Fixed part: 1 + 2 + 32 + 2 + identity (2) + 4 = 43; each entry 9 + key (1) + value.
    let fixed = 43;
    let first = MAX_VALUE_LEN;
    let second = MAX_INNER_LEN - fixed - 2 * 10 - first;
    for (extra, ok) in [(0usize, true), (1, false)] {
        let inner = Inner::client(vec![
            (Table::Tree.byte(), vec![1], vec![0; first]),
            (Table::Tree.byte(), vec![2], vec![0; second + extra]),
        ])
        .bytes()?;
        assert_eq!(inner.len(), MAX_INNER_LEN + extra);
        assert_eq!(
            decode_inner(Kind::Client, &inner).is_ok(),
            ok,
            "inner + {extra}"
        );
    }
    // An envelope too long to hold an inner layout within bounds is refused unopened.
    let huge = vec![0u8; HEADER_LEN + 3 + 24 + 16 + MAX_INNER_LEN + 1];
    assert_eq!(
        decode::<Aead>(Kind::Client, &huge, &key()).map(|_| ()),
        Err(Error::Rejected)
    );
    Ok(())
}

#[test]
fn encode_refuses_fields_that_do_not_fit() -> TestResult {
    let (party, fields) = client()?;
    let store = &party.provider.store;
    let with = |identity: Vec<u8>, group_id: Option<Vec<u8>>| Fields {
        signing_seed: Secret::from_bytes([1; 32]),
        identity,
        group_id,
    };
    for (kind, bad) in [
        (Kind::Client, with(vec![], None)),
        (Kind::Client, with(vec![b'x'; MAX_IDENTITY_LEN + 1], None)),
        (Kind::Client, with(b"id".to_vec(), Some(b"g".to_vec()))),
        (Kind::Group, with(b"id".to_vec(), None)),
        (
            Kind::Group,
            with(b"id".to_vec(), Some(vec![0; usize::from(u16::MAX) + 1])),
        ),
    ] {
        assert_eq!(
            encode::<Aead>(kind, &bad, store, &key(), &mut rng()).map(|_| ()),
            Err(Error::InvalidParameter)
        );
    }
    assert!(encode::<Aead>(Kind::Client, &fields, store, &key(), &mut rng()).is_ok());
    // An empty group id fits its u16 field and round-trips.
    let empty_group = with(b"id".to_vec(), Some(vec![]));
    let sealed = encode::<Aead>(Kind::Group, &empty_group, store, &key(), &mut rng())
        .map_err(e("encode"))?;
    let (decoded, _) = decode::<Aead>(Kind::Group, &sealed, &key()).map_err(e("decode"))?;
    assert_eq!(decoded, empty_group);
    // A store holding an entry of another storage version cannot be carried.
    let mixed = MlsStore::default();
    mixed
        .insert_versioned_for_test(2, Table::Tree, b"k", b"v")
        .map_err(e("insert"))?;
    assert_eq!(
        encode::<Aead>(Kind::Client, &fields, &mixed, &key(), &mut rng()).map(|_| ()),
        Err(Error::InvalidParameter)
    );
    Ok(())
}

// ---- Parser differential, zeroize, mutations -----------------------------------------

#[test]
fn a_valid_inner_layout_re_encodes_byte_for_byte() -> TestResult {
    let (party, fields) = client()?;
    let client_inner =
        encode_inner(Kind::Client, &fields, &party.provider.store).map_err(e("inner"))?;
    let (creator, group, _) = group(3)?;
    let group_fields = creator.fields(Some(group.group_id().as_slice().to_vec()))?;
    let group_inner =
        encode_inner(Kind::Group, &group_fields, &creator.provider.store).map_err(e("inner"))?;
    let mut synthetic = Inner::client(vec![
        entry(Table::JoinConfig, b"", b""),
        entry(Table::Tree, b"a", b"1"),
        entry(Table::Tree, b"ab", b"2"),
        entry(Table::Psk, &[0xff; 3], &[0; 100]),
    ]);
    synthetic.group_id = Some(b"gid".to_vec());
    let cases: [(Kind, Vec<u8>); 3] = [
        (Kind::Client, client_inner.to_vec()),
        (Kind::Group, group_inner.to_vec()),
        (Kind::Group, synthetic.bytes()?),
    ];
    for (kind, inner) in cases {
        let (fields, store) = decode_inner(kind, &inner).map_err(e("decode"))?;
        let again = encode_inner(kind, &fields, &store).map_err(e("re-encode"))?;
        assert!(
            again.as_slice() == inner.as_slice(),
            "{kind:?} differs after a round trip"
        );
    }
    Ok(())
}

#[test]
fn secrets_are_held_in_zeroize_on_drop_types() {
    // The type guarantee (as M5 did): stored values, the signing seed and the inner buffers
    // are wiped when dropped.
    fn zeroize_on_drop<T: ZeroizeOnDrop>() {}
    zeroize_on_drop::<super::storage::Value>();
    zeroize_on_drop::<Secret<32>>();
    zeroize_on_drop::<Zeroizing<Vec<u8>>>();
    zeroize_on_drop::<lunecrypto_core::SecretVec>();
}

/// xorshift64*: a deterministic mutation source.
struct Mutator(u64);

impl Mutator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap_or(1)).unwrap_or(0)
    }
}

#[test]
fn the_d98_mutation_set_never_panics() -> TestResult {
    // Group inner layout: single-byte mutations and truncations through the parser, and
    // every accepted mutant through openmls's `MlsGroup::load`.
    let (creator, group, _) = group(3)?;
    let fields = creator.fields(Some(group.group_id().as_slice().to_vec()))?;
    let inner = encode_inner(Kind::Group, &fields, &creator.provider.store).map_err(e("inner"))?;
    let mut m = Mutator(0x9e37_79b9_7f4a_7c15);
    let (mut runs, mut accepted) = (0usize, 0usize);
    for _ in 0..10_000 {
        let mut copy = inner.to_vec();
        let at = m.below(copy.len());
        let byte = u8::try_from(m.next() & 0xff).unwrap_or(0);
        if let Some(b) = copy.get_mut(at) {
            *b = if *b == byte { byte ^ 0x01 } else { byte };
        }
        if let Ok((_, store)) = decode_inner(Kind::Group, &copy) {
            accepted += 1;
            let _ = MlsGroup::load(&store, group.group_id());
        }
        runs += 1;
    }
    for cut in 0..inner.len() {
        let _ = decode_inner(Kind::Group, inner.get(..cut).unwrap_or_default());
        runs += 1;
    }
    // Sealed client envelopes: single-byte mutations and truncations through `decode`.
    let (sealed, _) = sealed_client()?;
    for _ in 0..10_000 {
        let mut copy = sealed.clone();
        let at = m.below(copy.len());
        if let Some(b) = copy.get_mut(at) {
            *b ^= u8::try_from(m.next() % 255 + 1).unwrap_or(1);
        }
        assert!(decode::<Aead>(Kind::Client, &copy, &key()).is_err());
        runs += 1;
    }
    for cut in 0..sealed.len() {
        assert!(
            decode::<Aead>(Kind::Client, sealed.get(..cut).unwrap_or_default(), &key()).is_err()
        );
        runs += 1;
    }
    assert!(runs >= 20_000 + inner.len() + sealed.len(), "{runs} runs");
    // Mutations inside values pass the parser (values are opaque to it) and reach openmls.
    assert!(accepted > 0, "no mutant reached MlsGroup::load");
    Ok(())
}

// ---- Measurement (D88 bounds) ---------------------------------------------------------

/// Measures a 1,000-member group's group envelope and a client with many key packages,
/// and finds where a Welcome carrying the ratchet tree stops being producible.
/// Run with `cargo test -p lunecrypto-mls --release --lib measure -- --ignored --nocapture`.
#[test]
#[ignore = "slow; a measurement recorded in notes.md"]
fn measure_envelope_sizes() -> TestResult {
    // The ratchet tree is left out of the Welcome here only: with it in (D90), the Welcome of
    // a group this large cannot be produced (see the probe below). The creator's stored
    // state, which the envelope carries, is the same either way.
    let (creator, group, _) = group_with(1000, false)?;
    let fields = creator.fields(Some(group.group_id().as_slice().to_vec()))?;
    let sealed = encode::<Aead>(
        Kind::Group,
        &fields,
        &creator.provider.store,
        &key(),
        &mut rng(),
    )
    .map_err(e("encode"))?;
    let entries = dump(&creator.provider.store)?;
    let mut by_table: Vec<(u8, usize, usize)> = Vec::new();
    for (t, k, v) in &entries {
        match by_table.iter_mut().find(|(tt, _, _)| tt == t) {
            Some(row) => {
                row.1 += 1;
                row.2 += k.len() + v.len();
            }
            None => by_table.push((*t, 1, k.len() + v.len())),
        }
    }
    println!(
        "group of {}: envelope {} bytes, {} entries, per table (table, entries, bytes) {:?}",
        group.members().count(),
        sealed.len(),
        entries.len(),
        by_table
    );
    let party = Party::new(b"client")?;
    for _ in 0..100 {
        party.key_package()?;
    }
    let client_fields = party.fields(None)?;
    let client = encode::<Aead>(
        Kind::Client,
        &client_fields,
        &party.provider.store,
        &key(),
        &mut rng(),
    )
    .map_err(e("encode"))?;
    println!(
        "client with 100 key packages: envelope {} bytes",
        client.len()
    );
    assert!(sealed.len() < MAX_INNER_LEN);

    // The largest group whose add-all Welcome (ratchet tree inside) is produced.
    let (mut low, mut high) = (2usize, 1000usize);
    while low + 1 < high {
        let mid = usize::midpoint(low, high);
        match group_with(mid, true) {
            Ok(_) => low = mid,
            Err(err) => {
                println!("{mid} members: {err}");
                high = mid;
            }
        }
    }
    println!("largest group with the tree in its Welcome: {low} members");
    Ok(())
}

// ---- Moving key packages between stores (D87) ------------------------------------------

#[test]
fn a_key_package_moves_between_stores_by_type() -> TestResult {
    let alice = Party::new(b"alice")?;
    let first = alice.key_package()?;
    let second = alice.key_package()?;
    let crypto = &alice.provider.crypto;
    let first_ref = first.key_package().hash_ref(crypto).map_err(e("ref"))?;
    let second_ref = second.key_package().hash_ref(crypto).map_err(e("ref"))?;
    let client = &alice.provider.store;
    let count = |store: &MlsStore, table: Table| -> Result<usize, String> {
        Ok(dump(store)?
            .iter()
            .filter(|(t, _, _)| *t == table.byte())
            .count())
    };
    assert_eq!(count(client, Table::KeyPackage)?, 2);
    // openmls 0.10.0 keeps the leaf's private encryption key inside the bundle; no separate
    // encryption key pair is written for a key package.
    assert_eq!(count(client, Table::EncryptionKeyPair)?, 0);

    let group_store = MlsStore::default();
    assert!(
        group_store
            .copy_key_package(client, &first_ref)
            .map_err(e("copy"))?
    );
    let copied: Option<KeyPackageBundle> =
        openmls_traits::storage::StorageProvider::<1>::key_package(&group_store, &first_ref)
            .map_err(e("read"))?;
    let copied = copied.ok_or("not copied")?;
    assert_eq!(copied.key_package(), first.key_package());
    // Not `assert_eq!`: a failure would print the private key.
    let same_key = copied.init_private_key().to_vec() == first.init_private_key().to_vec();
    assert!(same_key);
    assert_eq!(count(&group_store, Table::KeyPackage)?, 1);
    // The client is unchanged until its commit point.
    assert_eq!(count(client, Table::KeyPackage)?, 2);

    // A stored encryption key pair of the leaf, when present, moves with the bundle.
    let leaf_key = first.key_package().leaf_node().encryption_key();
    let pair_key = serde_json::to_vec(leaf_key).map_err(e("json"))?;
    client
        .insert_versioned_for_test(1, Table::EncryptionKeyPair, &pair_key, b"pair")
        .map_err(e("insert"))?;
    let other_store = MlsStore::default();
    assert!(
        other_store
            .copy_key_package(client, &first_ref)
            .map_err(e("copy"))?
    );
    assert_eq!(count(&other_store, Table::EncryptionKeyPair)?, 1);

    // Deleting removes the bundle and its pair, and nothing else.
    client.delete_key_package(&first_ref).map_err(e("delete"))?;
    assert_eq!(count(client, Table::KeyPackage)?, 1);
    assert_eq!(count(client, Table::EncryptionKeyPair)?, 0);
    let left: Option<KeyPackageBundle> =
        openmls_traits::storage::StorageProvider::<1>::key_package(client, &second_ref)
            .map_err(e("read"))?;
    assert!(left.is_some());
    // Absent: copy says so, delete is a no-op.
    assert!(
        !MlsStore::default()
            .copy_key_package(client, &first_ref)
            .map_err(e("copy"))?
    );
    client
        .delete_key_package(&first_ref)
        .map_err(e("delete again"))?;
    Ok(())
}

#[test]
fn a_full_target_store_refuses_the_copy_unchanged() -> TestResult {
    let alice = Party::new(b"alice")?;
    let bundle = alice.key_package()?;
    let hash_ref = bundle
        .key_package()
        .hash_ref(&alice.provider.crypto)
        .map_err(e("ref"))?;
    let full = MlsStore::default();
    for i in 0..MAX_KEY_PACKAGES {
        let i = u32::try_from(i).map_err(e("index"))?;
        full.insert_versioned_for_test(1, Table::KeyPackage, &i.to_be_bytes(), b"kp")
            .map_err(e("fill"))?;
    }
    let before = dump(&full)?;
    assert!(
        full.copy_key_package(&alice.provider.store, &hash_ref)
            .is_err()
    );
    assert_eq!(dump(&full)?, before);
    Ok(())
}
