//! The D86 store: lunecrypto's own `openmls_traits::storage::StorageProvider`, the state a
//! `Client` or a `Group` envelope carries (D88).
//!
//! - **Typed tables.** Every entry lives in one [`Table`] under a key that is the serde_json
//!   of openmls's key type, so the entries of one object (a key package bundle and its leaf
//!   encryption key pair) can be found and moved between stores by type
//!   ([`MlsStore::copy_key_package`], [`MlsStore::delete_key_package`]).
//! - **Values** are serde_json bytes, as openmls's own memory store writes them, serialized
//!   straight into zeroizing buffers ([`SecretWriter`]: a buffer that grows copies into a new
//!   zeroizing one and wipes the old) and held as `Zeroizing<Vec<u8>>` until dropped. A list
//!   value (own leaf nodes, the proposal queue) is `(u32be len ‖ item serde_json)*`, items in
//!   insertion order.
//! - **Hard caps** (the envelope bounds of D88, from [`crate::envelope`]): key length, value
//!   length, entry count, key packages, and the summed encoded size of all entries. A write
//!   over a cap is [`StoreError::Capacity`], and the store is unchanged.
//! - **Locking.** One `Mutex` around the table map: the trait takes `&self`, and the harness
//!   and native openmls need `Send + Sync`. A poisoned lock is [`StoreError::Poisoned`].
//!
//! The store is generic over the storage version `V` (the version is part of every slot), so
//! openmls's own `V_TEST` tests run on it in the upstream harness. Envelopes carry only
//! [`STORAGE_VERSION`] entries ([`MlsStore::snapshot`] refuses any other).

use core::fmt;
use std::collections::BTreeMap;
use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};

use openmls::prelude::{KeyPackageBundle, KeyPackageRef};
use openmls_traits::storage::{CURRENT_VERSION, Entity, Key, StorageProvider, traits};
use zeroize::Zeroizing;

use crate::envelope::{
    ENTRY_OVERHEAD, MAX_ENTRIES, MAX_INNER_LEN, MAX_KEY_LEN, MAX_KEY_PACKAGES, MAX_VALUE_LEN,
};

/// The openmls storage version the envelopes carry (`storage_version` of D88). An openmls
/// bump that changes it stops the build here: the envelope format then needs a new version.
pub(crate) const STORAGE_VERSION: u16 = CURRENT_VERSION;
const _: () = assert!(
    STORAGE_VERSION == 1,
    "D88 v1 envelopes carry storage version 1"
);

/// The store's error. Every variant maps to one opaque lunecrypto error at the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "upstream-harness"),
    expect(
        unreachable_pub,
        reason = "public only for the harness provider's associated types"
    )
)]
pub enum StoreError {
    /// A value failed to serialize, a stored value failed to deserialize, or the store is
    /// inconsistent (a queued reference without its proposal).
    Serialization,
    /// The lock was poisoned by a panic elsewhere.
    Poisoned,
    /// A write would exceed a cap (key, value, entry count, key packages or total size).
    Capacity,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialization => f.write_str("storage value (de)serialization failed"),
            Self::Poisoned => f.write_str("storage lock poisoned"),
            Self::Capacity => f.write_str("storage capacity exceeded"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<serde_json::Error> for StoreError {
    fn from(error: serde_json::Error) -> Self {
        // The only io error comes from `SecretWriter`, which refuses a value over its cap.
        if error.is_io() {
            Self::Capacity
        } else {
            Self::Serialization
        }
    }
}

/// The tables of the store. The discriminant is the `table` byte of an envelope entry
/// (D88), part of the persisted format: never renumber one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub(crate) enum Table {
    JoinConfig = 1,
    OwnLeafNodes = 2,
    QueuedProposal = 3,
    ProposalQueueRefs = 4,
    Tree = 5,
    InterimTranscriptHash = 6,
    GroupContext = 7,
    ConfirmationTag = 8,
    GroupState = 9,
    MessageSecrets = 10,
    ResumptionPsk = 11,
    OwnLeafIndex = 12,
    EpochSecrets = 13,
    SignatureKeyPair = 14,
    EncryptionKeyPair = 15,
    EpochKeyPairs = 16,
    KeyPackage = 17,
    Psk = 18,
}

impl Table {
    /// The table of an envelope's `table` byte; `None` for an unknown one.
    pub(crate) const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            1 => Self::JoinConfig,
            2 => Self::OwnLeafNodes,
            3 => Self::QueuedProposal,
            4 => Self::ProposalQueueRefs,
            5 => Self::Tree,
            6 => Self::InterimTranscriptHash,
            7 => Self::GroupContext,
            8 => Self::ConfirmationTag,
            9 => Self::GroupState,
            10 => Self::MessageSecrets,
            11 => Self::ResumptionPsk,
            12 => Self::OwnLeafIndex,
            13 => Self::EpochSecrets,
            14 => Self::SignatureKeyPair,
            15 => Self::EncryptionKeyPair,
            16 => Self::EpochKeyPairs,
            17 => Self::KeyPackage,
            18 => Self::Psk,
            _ => return None,
        })
    }

    /// The envelope's `table` byte.
    pub(crate) const fn byte(self) -> u8 {
        self as u8
    }
}

/// A stored value: wiped when dropped or replaced.
pub(crate) type Value = Zeroizing<Vec<u8>>;

/// `(storage version, table, key)`. Ordered by version, then table, then key bytes, so the
/// entries of one version iterate in the canonical order of D88.
type Slot = (u16, Table, Vec<u8>);

/// The encoded size of one envelope entry.
const fn entry_len(key: &[u8], value: &[u8]) -> usize {
    ENTRY_OVERHEAD
        .saturating_add(key.len())
        .saturating_add(value.len())
}

/// The table map and its running totals; every mutation goes through [`Entries::insert`]
/// and [`Entries::remove`], which keep the totals and enforce the caps.
#[derive(Clone, Default)]
struct Entries {
    map: BTreeMap<Slot, Value>,
    /// The summed [`entry_len`] of all entries.
    bytes: usize,
    /// The entries in [`Table::KeyPackage`].
    key_packages: usize,
}

impl Entries {
    /// Inserts or replaces one entry; over a cap, the map is unchanged.
    fn insert(&mut self, slot: Slot, value: Value) -> Result<(), StoreError> {
        let (_, table, key) = &slot;
        if key.len() > MAX_KEY_LEN || value.len() > MAX_VALUE_LEN {
            return Err(StoreError::Capacity);
        }
        let new_len = entry_len(key, &value);
        let (bytes, entries, key_packages) = match self.map.get(&slot) {
            Some(old) => (
                self.bytes
                    .saturating_sub(entry_len(key, old))
                    .saturating_add(new_len),
                self.map.len(),
                self.key_packages,
            ),
            None => (
                self.bytes.saturating_add(new_len),
                self.map.len().saturating_add(1),
                self.key_packages
                    .saturating_add(usize::from(*table == Table::KeyPackage)),
            ),
        };
        if bytes > MAX_INNER_LEN || entries > MAX_ENTRIES || key_packages > MAX_KEY_PACKAGES {
            return Err(StoreError::Capacity);
        }
        self.map.insert(slot, value);
        self.bytes = bytes;
        self.key_packages = key_packages;
        Ok(())
    }

    fn remove(&mut self, slot: &Slot) {
        if let Some(old) = self.map.remove(slot) {
            let (_, table, key) = slot;
            self.bytes = self.bytes.saturating_sub(entry_len(key, &old));
            if *table == Table::KeyPackage {
                self.key_packages = self.key_packages.saturating_sub(1);
            }
        }
    }

    /// Removes every entry of `table` at `version` whose key starts with `prefix`, keeping
    /// the totals.
    fn remove_prefix(&mut self, version: u16, table: Table, prefix: &[u8]) {
        let slots: Vec<Slot> = self
            .map
            .range((version, table, prefix.to_vec())..)
            .take_while(|((v, t, key), _)| *v == version && *t == table && key.starts_with(prefix))
            .map(|(slot, _)| slot.clone())
            .collect();
        for slot in &slots {
            self.remove(slot);
        }
    }
}

/// The D86 store. `Clone` is a deep copy (writes through one copy are not seen by the
/// other); `Debug` prints nothing stored (hard rule 5).
#[derive(Default)]
#[cfg_attr(
    not(feature = "upstream-harness"),
    expect(
        unreachable_pub,
        reason = "public only for the harness provider's associated types"
    )
)]
pub struct MlsStore {
    entries: Mutex<Entries>,
}

impl Clone for MlsStore {
    /// A deep copy. A poisoned lock still yields the data it guards: a clone never panics.
    fn clone(&self) -> Self {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        Self {
            entries: Mutex::new(entries.clone()),
        }
    }
}

impl fmt::Debug for MlsStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlsStore { .. }")
    }
}

/// A read view of the [`STORAGE_VERSION`] entries, holding the store's lock.
pub(crate) struct Snapshot<'a>(MutexGuard<'a, Entries>);

impl Snapshot<'_> {
    /// The number of entries.
    pub(crate) fn len(&self) -> usize {
        self.0.map.len()
    }

    /// The summed encoded size of the entries (`table ‖ key_len ‖ key ‖ value_len ‖ value`).
    pub(crate) fn encoded_len(&self) -> usize {
        self.0.bytes
    }

    /// The entries as `(table byte, key, value)`, in canonical order: strictly increasing by
    /// `(table, key)`.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (u8, &[u8], &[u8])> {
        self.0
            .map
            .iter()
            .map(|((_, table, key), value)| (table.byte(), key.as_slice(), value.as_slice()))
    }
}

impl MlsStore {
    fn lock(&self) -> Result<MutexGuard<'_, Entries>, StoreError> {
        self.entries.lock().map_err(|_| StoreError::Poisoned)
    }

    /// The entries for an envelope.
    ///
    /// # Errors
    ///
    /// [`StoreError::Poisoned`]; [`StoreError::Serialization`] if any entry has a storage
    /// version other than [`STORAGE_VERSION`] (an envelope v1 cannot carry it).
    pub(crate) fn snapshot(&self) -> Result<Snapshot<'_>, StoreError> {
        let entries = self.lock()?;
        if entries
            .map
            .keys()
            .any(|(version, _, _)| *version != STORAGE_VERSION)
        {
            return Err(StoreError::Serialization);
        }
        Ok(Snapshot(entries))
    }

    /// Adds one decoded envelope entry (version [`STORAGE_VERSION`]). The caller checks the
    /// canonical order; this checks the table byte and every cap.
    ///
    /// # Errors
    ///
    /// [`StoreError::Serialization`] for an unknown table, [`StoreError::Capacity`] over a
    /// cap, [`StoreError::Poisoned`].
    pub(crate) fn insert_raw(
        &mut self,
        table: u8,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StoreError> {
        let table = Table::from_byte(table).ok_or(StoreError::Serialization)?;
        let entries = self.entries.get_mut().map_err(|_| StoreError::Poisoned)?;
        entries.insert(
            (STORAGE_VERSION, table, key.to_vec()),
            Zeroizing::new(value.to_vec()),
        )
    }

    fn write<const V: u16>(
        &self,
        table: Table,
        key: Vec<u8>,
        value: Value,
    ) -> Result<(), StoreError> {
        self.lock()?.insert((V, table, key), value)
    }

    fn read_value<const V: u16>(
        &self,
        table: Table,
        key: Vec<u8>,
    ) -> Result<Option<Value>, StoreError> {
        Ok(self.lock()?.map.get(&(V, table, key)).cloned())
    }

    fn read<const V: u16, T: Entity<V>>(
        &self,
        table: Table,
        key: Vec<u8>,
    ) -> Result<Option<T>, StoreError> {
        let entries = self.lock()?;
        match entries.map.get(&(V, table, key)) {
            Some(value) => Ok(Some(serde_json::from_slice(value)?)),
            None => Ok(None),
        }
    }

    fn delete<const V: u16>(&self, table: Table, key: Vec<u8>) -> Result<(), StoreError> {
        self.lock()?.remove(&(V, table, key));
        Ok(())
    }

    /// Appends `item` to the list value at `key` (created empty if absent).
    fn append<const V: u16>(
        &self,
        table: Table,
        key: Vec<u8>,
        item: &[u8],
    ) -> Result<(), StoreError> {
        let mut entries = self.lock()?;
        let slot = (V, table, key);
        let old: &[u8] = entries.map.get(&slot).map_or(&[], |v| v.as_slice());
        let item_len = u32::try_from(item.len()).map_err(|_| StoreError::Capacity)?;
        let mut list =
            SecretWriter::with_capacity(old.len().saturating_add(4).saturating_add(item.len()));
        list.put(old)?;
        list.put(&item_len.to_be_bytes())?;
        list.put(item)?;
        entries.insert(slot, list.0)
    }

    /// Removes the first item equal to `item` from the list value at `key`.
    fn remove_item<const V: u16>(
        &self,
        table: Table,
        key: Vec<u8>,
        item: &[u8],
    ) -> Result<(), StoreError> {
        let mut entries = self.lock()?;
        let slot = (V, table, key);
        let Some(old) = entries.map.get(&slot) else {
            return Ok(());
        };
        let items = list_items(old)?;
        let mut list = SecretWriter::with_capacity(old.len());
        let mut removed = false;
        for stored in items {
            if !removed && stored == item {
                removed = true;
                continue;
            }
            let len = u32::try_from(stored.len()).map_err(|_| StoreError::Capacity)?;
            list.put(&len.to_be_bytes())?;
            list.put(stored)?;
        }
        if removed {
            entries.insert(slot, list.0)?;
        }
        Ok(())
    }

    fn read_list<const V: u16, T: Entity<V>>(
        &self,
        table: Table,
        key: Vec<u8>,
    ) -> Result<Vec<T>, StoreError> {
        let entries = self.lock()?;
        match entries.map.get(&(V, table, key)) {
            Some(list) => list_items(list)?
                .into_iter()
                .map(|item| serde_json::from_slice(item).map_err(StoreError::from))
                .collect(),
            None => Ok(Vec::new()),
        }
    }

    /// Copies the key package bundle at `hash_ref`, with the stored encryption key pair of
    /// its leaf if there is one, from `from` into `self`: the entries a join hands from a
    /// `Client` to its new `Group` (D87). The bytes are copied as stored. `Ok(false)` if
    /// `from` holds no such bundle; on an error, `self` is unchanged.
    ///
    /// openmls 0.10.0 keeps a key package's private leaf encryption key inside the bundle
    /// and writes no separate encryption key pair for it; the pair is copied when present
    /// so a later openmls that writes one still moves both.
    ///
    /// # Errors
    ///
    /// [`StoreError::Serialization`] if the stored bundle does not deserialize,
    /// [`StoreError::Capacity`] over a cap of `self`, [`StoreError::Poisoned`].
    pub(crate) fn copy_key_package(
        &self,
        from: &Self,
        hash_ref: &KeyPackageRef,
    ) -> Result<bool, StoreError> {
        let kp_key = key_json(hash_ref)?;
        let Some(bundle_bytes) =
            from.read_value::<CURRENT_VERSION>(Table::KeyPackage, kp_key.clone())?
        else {
            return Ok(false);
        };
        let bundle: KeyPackageBundle = serde_json::from_slice(&bundle_bytes)?;
        let ek_key = key_json(bundle.key_package().leaf_node().encryption_key())?;
        let pair = from.read_value::<CURRENT_VERSION>(Table::EncryptionKeyPair, ek_key.clone())?;
        let mut entries = self.lock()?;
        let mut staged = entries.clone();
        staged.insert((CURRENT_VERSION, Table::KeyPackage, kp_key), bundle_bytes)?;
        if let Some(pair) = pair {
            staged.insert((CURRENT_VERSION, Table::EncryptionKeyPair, ek_key), pair)?;
        }
        *entries = staged;
        Ok(true)
    }

    /// Deletes the key package bundle at `hash_ref` and the stored encryption key pair of
    /// its leaf, if any (the Client's commit point of a join, D87). Absent is not an error.
    ///
    /// # Errors
    ///
    /// [`StoreError::Serialization`] if the stored bundle does not deserialize,
    /// [`StoreError::Poisoned`].
    pub(crate) fn delete_key_package(&self, hash_ref: &KeyPackageRef) -> Result<(), StoreError> {
        let kp_key = key_json(hash_ref)?;
        let mut entries = self.lock()?;
        let kp_slot = (CURRENT_VERSION, Table::KeyPackage, kp_key);
        let Some(bundle_bytes) = entries.map.get(&kp_slot) else {
            return Ok(());
        };
        let bundle: KeyPackageBundle = serde_json::from_slice(bundle_bytes)?;
        let ek_key = key_json(bundle.key_package().leaf_node().encryption_key())?;
        entries.remove(&(CURRENT_VERSION, Table::EncryptionKeyPair, ek_key));
        entries.remove(&kp_slot);
        Ok(())
    }
}

#[cfg(test)]
impl MlsStore {
    /// Inserts an entry of any storage version (tests of the version refusal).
    pub(crate) fn insert_versioned_for_test(
        &self,
        version: u16,
        table: Table,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StoreError> {
        self.lock()?.insert(
            (version, table, key.to_vec()),
            Zeroizing::new(value.to_vec()),
        )
    }
}

/// The items of a list value: `(u32be len ‖ item)*`.
fn list_items(list: &[u8]) -> Result<Vec<&[u8]>, StoreError> {
    let mut items = Vec::new();
    let mut rest = list;
    while !rest.is_empty() {
        let (len, tail) = rest
            .split_first_chunk::<4>()
            .ok_or(StoreError::Serialization)?;
        let len =
            usize::try_from(u32::from_be_bytes(*len)).map_err(|_| StoreError::Serialization)?;
        let (item, tail) = tail
            .split_at_checked(len)
            .ok_or(StoreError::Serialization)?;
        items.push(item);
        rest = tail;
    }
    Ok(items)
}

/// A storage key: the serde_json of openmls's key type (public data: group ids, references,
/// public keys).
fn key_json<const V: u16>(key: &impl Key<V>) -> Result<Vec<u8>, StoreError> {
    Ok(serde_json::to_vec(key)?)
}

/// Concatenated keys (`group_id ‖ proposal_ref`, `group_id ‖ epoch ‖ leaf_index`), each
/// part already serde_json. serde_json values are self-delimiting, so the concatenation is
/// unambiguous.
fn concat_keys(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

/// The key of one epoch's encryption key pairs.
fn epoch_key<const V: u16>(
    group_id: &impl traits::GroupId<V>,
    epoch: &impl traits::EpochKey<V>,
    leaf_index: u32,
) -> Result<Vec<u8>, StoreError> {
    Ok(concat_keys(&[
        key_json(group_id)?,
        key_json(epoch)?,
        serde_json::to_vec(&leaf_index)?,
    ]))
}

/// The key of one queued proposal.
fn proposal_key<const V: u16>(
    group_id: &impl traits::GroupId<V>,
    proposal_ref: &impl traits::ProposalRef<V>,
) -> Result<Vec<u8>, StoreError> {
    Ok(concat_keys(&[key_json(group_id)?, key_json(proposal_ref)?]))
}

/// A value's serde_json, written straight into a zeroizing buffer.
fn value_json<const V: u16>(value: &impl Entity<V>) -> Result<Value, StoreError> {
    let mut out = SecretWriter::with_capacity(256);
    serde_json::to_writer(&mut out, value)?;
    Ok(out.0)
}

/// A slice of values as one serde_json array (`[a,b]`, as serde_json writes a slice),
/// written into a zeroizing buffer.
fn values_json<const V: u16, T: Entity<V>>(values: &[T]) -> Result<Value, StoreError> {
    let mut out = SecretWriter::with_capacity(256);
    out.put(b"[")?;
    for (i, value) in values.iter().enumerate() {
        if i > 0 {
            out.put(b",")?;
        }
        serde_json::to_writer(&mut out, value)?;
    }
    out.put(b"]")?;
    Ok(out.0)
}

/// A writer into a zeroizing buffer that never leaves a copy behind: growing moves the bytes
/// into a new zeroizing buffer and wipes the old one. It refuses to grow past
/// [`MAX_VALUE_LEN`] (an io error, which [`StoreError`] reads as `Capacity`).
pub(crate) struct SecretWriter(Value);

impl SecretWriter {
    fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(
            capacity.min(MAX_VALUE_LEN),
        )))
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        io::Write::write_all(self, bytes).map_err(|_| StoreError::Capacity)
    }
}

impl io::Write for SecretWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let need = self
            .0
            .len()
            .checked_add(buf.len())
            .filter(|need| *need <= MAX_VALUE_LEN)
            .ok_or_else(|| io::Error::other("value over the store's cap"))?;
        if need > self.0.capacity() {
            let capacity = need
                .max(self.0.capacity().saturating_mul(2))
                .min(MAX_VALUE_LEN);
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&self.0);
            // The old buffer is wiped when it drops here.
            self.0 = grown;
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Generic over the storage version, so openmls's own `V_TEST` tests run on it in the
// upstream harness. The method bodies are the same for every version; the version is part of
// every slot.
impl<const V: u16> StorageProvider<V> for MlsStore {
    type Error = StoreError;

    fn write_mls_join_config<
        GroupId: traits::GroupId<V>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<V>,
    >(
        &self,
        group_id: &GroupId,
        value: &MlsGroupJoinConfig,
    ) -> Result<(), StoreError> {
        self.write::<V>(Table::JoinConfig, key_json(group_id)?, value_json(value)?)
    }

    fn mls_group_join_config<
        GroupId: traits::GroupId<V>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, StoreError> {
        self.read::<V, _>(Table::JoinConfig, key_json(group_id)?)
    }

    fn delete_group_config<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::JoinConfig, key_json(group_id)?)
    }

    fn write_tree<GroupId: traits::GroupId<V>, TreeSync: traits::TreeSync<V>>(
        &self,
        group_id: &GroupId,
        value: &TreeSync,
    ) -> Result<(), StoreError> {
        self.write::<V>(Table::Tree, key_json(group_id)?, value_json(value)?)
    }

    fn tree<GroupId: traits::GroupId<V>, TreeSync: traits::TreeSync<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, StoreError> {
        self.read::<V, _>(Table::Tree, key_json(group_id)?)
    }

    fn delete_tree<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::Tree, key_json(group_id)?)
    }

    fn write_interim_transcript_hash<
        GroupId: traits::GroupId<V>,
        InterimTranscriptHash: traits::InterimTranscriptHash<V>,
    >(
        &self,
        group_id: &GroupId,
        value: &InterimTranscriptHash,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::InterimTranscriptHash,
            key_json(group_id)?,
            value_json(value)?,
        )
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<V>,
        InterimTranscriptHash: traits::InterimTranscriptHash<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, StoreError> {
        self.read::<V, _>(Table::InterimTranscriptHash, key_json(group_id)?)
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::InterimTranscriptHash, key_json(group_id)?)
    }

    fn write_context<GroupId: traits::GroupId<V>, GroupContext: traits::GroupContext<V>>(
        &self,
        group_id: &GroupId,
        value: &GroupContext,
    ) -> Result<(), StoreError> {
        self.write::<V>(Table::GroupContext, key_json(group_id)?, value_json(value)?)
    }

    fn group_context<GroupId: traits::GroupId<V>, GroupContext: traits::GroupContext<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, StoreError> {
        self.read::<V, _>(Table::GroupContext, key_json(group_id)?)
    }

    fn delete_context<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::GroupContext, key_json(group_id)?)
    }

    fn write_confirmation_tag<
        GroupId: traits::GroupId<V>,
        ConfirmationTag: traits::ConfirmationTag<V>,
    >(
        &self,
        group_id: &GroupId,
        value: &ConfirmationTag,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::ConfirmationTag,
            key_json(group_id)?,
            value_json(value)?,
        )
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<V>,
        ConfirmationTag: traits::ConfirmationTag<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, StoreError> {
        self.read::<V, _>(Table::ConfirmationTag, key_json(group_id)?)
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::ConfirmationTag, key_json(group_id)?)
    }

    fn write_group_state<GroupState: traits::GroupState<V>, GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::GroupState,
            key_json(group_id)?,
            value_json(group_state)?,
        )
    }

    fn group_state<GroupState: traits::GroupState<V>, GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, StoreError> {
        self.read::<V, _>(Table::GroupState, key_json(group_id)?)
    }

    fn delete_group_state<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::GroupState, key_json(group_id)?)
    }

    fn write_message_secrets<
        GroupId: traits::GroupId<V>,
        MessageSecrets: traits::MessageSecrets<V>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::MessageSecrets,
            key_json(group_id)?,
            value_json(message_secrets)?,
        )
    }

    fn message_secrets<GroupId: traits::GroupId<V>, MessageSecrets: traits::MessageSecrets<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, StoreError> {
        self.read::<V, _>(Table::MessageSecrets, key_json(group_id)?)
    }

    fn delete_message_secrets<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::MessageSecrets, key_json(group_id)?)
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<V>,
        ResumptionPskStore: traits::ResumptionPskStore<V>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::ResumptionPsk,
            key_json(group_id)?,
            value_json(resumption_psk_store)?,
        )
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<V>,
        ResumptionPskStore: traits::ResumptionPskStore<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, StoreError> {
        self.read::<V, _>(Table::ResumptionPsk, key_json(group_id)?)
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::ResumptionPsk, key_json(group_id)?)
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<V>,
        LeafNodeIndex: traits::LeafNodeIndex<V>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::OwnLeafIndex,
            key_json(group_id)?,
            value_json(own_leaf_index)?,
        )
    }

    fn own_leaf_index<GroupId: traits::GroupId<V>, LeafNodeIndex: traits::LeafNodeIndex<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, StoreError> {
        self.read::<V, _>(Table::OwnLeafIndex, key_json(group_id)?)
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::OwnLeafIndex, key_json(group_id)?)
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<V>,
        GroupEpochSecrets: traits::GroupEpochSecrets<V>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::EpochSecrets,
            key_json(group_id)?,
            value_json(group_epoch_secrets)?,
        )
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<V>,
        GroupEpochSecrets: traits::GroupEpochSecrets<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, StoreError> {
        self.read::<V, _>(Table::EpochSecrets, key_json(group_id)?)
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::EpochSecrets, key_json(group_id)?)
    }

    fn append_own_leaf_node<GroupId: traits::GroupId<V>, LeafNode: traits::LeafNode<V>>(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), StoreError> {
        self.append::<V>(
            Table::OwnLeafNodes,
            key_json(group_id)?,
            &value_json(leaf_node)?,
        )
    }

    fn own_leaf_nodes<GroupId: traits::GroupId<V>, LeafNode: traits::LeafNode<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, StoreError> {
        self.read_list::<V, _>(Table::OwnLeafNodes, key_json(group_id)?)
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::OwnLeafNodes, key_json(group_id)?)
    }

    fn queue_proposal<
        GroupId: traits::GroupId<V>,
        ProposalRef: traits::ProposalRef<V>,
        QueuedProposal: traits::QueuedProposal<V>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::QueuedProposal,
            proposal_key(group_id, proposal_ref)?,
            value_json(proposal)?,
        )?;
        self.append::<V>(
            Table::ProposalQueueRefs,
            key_json(group_id)?,
            &key_json(proposal_ref)?,
        )
    }

    fn queued_proposal_refs<GroupId: traits::GroupId<V>, ProposalRef: traits::ProposalRef<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, StoreError> {
        self.read_list::<V, _>(Table::ProposalQueueRefs, key_json(group_id)?)
    }

    fn queued_proposals<
        GroupId: traits::GroupId<V>,
        ProposalRef: traits::ProposalRef<V>,
        QueuedProposal: traits::QueuedProposal<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, StoreError> {
        let refs: Vec<ProposalRef> =
            self.read_list::<V, _>(Table::ProposalQueueRefs, key_json(group_id)?)?;
        refs.into_iter()
            .map(|proposal_ref| {
                // A listed reference without its proposal is an inconsistent store.
                let proposal = self
                    .read::<V, _>(
                        Table::QueuedProposal,
                        proposal_key(group_id, &proposal_ref)?,
                    )?
                    .ok_or(StoreError::Serialization)?;
                Ok((proposal_ref, proposal))
            })
            .collect()
    }

    fn remove_proposal<GroupId: traits::GroupId<V>, ProposalRef: traits::ProposalRef<V>>(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), StoreError> {
        self.remove_item::<V>(
            Table::ProposalQueueRefs,
            key_json(group_id)?,
            &key_json(proposal_ref)?,
        )?;
        self.delete::<V>(Table::QueuedProposal, proposal_key(group_id, proposal_ref)?)
    }

    fn clear_proposal_queue<GroupId: traits::GroupId<V>, ProposalRef: traits::ProposalRef<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        let refs: Vec<ProposalRef> =
            self.read_list::<V, _>(Table::ProposalQueueRefs, key_json(group_id)?)?;
        for proposal_ref in &refs {
            self.delete::<V>(Table::QueuedProposal, proposal_key(group_id, proposal_ref)?)?;
        }
        self.delete::<V>(Table::ProposalQueueRefs, key_json(group_id)?)
    }

    fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<V>,
        SignatureKeyPair: traits::SignatureKeyPair<V>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::SignatureKeyPair,
            key_json(public_key)?,
            value_json(signature_key_pair)?,
        )
    }

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<V>,
        SignatureKeyPair: traits::SignatureKeyPair<V>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, StoreError> {
        self.read::<V, _>(Table::SignatureKeyPair, key_json(public_key)?)
    }

    fn delete_signature_key_pair<SignaturePublicKey: traits::SignaturePublicKey<V>>(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::SignatureKeyPair, key_json(public_key)?)
    }

    fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<V>,
        HpkeKeyPair: traits::HpkeKeyPair<V>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::EncryptionKeyPair,
            key_json(public_key)?,
            value_json(key_pair)?,
        )
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<V>,
        EncryptionKey: traits::EncryptionKey<V>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, StoreError> {
        self.read::<V, _>(Table::EncryptionKeyPair, key_json(public_key)?)
    }

    fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<V>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::EncryptionKeyPair, key_json(public_key)?)
    }

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<V>,
        EpochKey: traits::EpochKey<V>,
        HpkeKeyPair: traits::HpkeKeyPair<V>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::EpochKeyPairs,
            epoch_key(group_id, epoch, leaf_index)?,
            values_json(key_pairs)?,
        )
    }

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<V>,
        EpochKey: traits::EpochKey<V>,
        HpkeKeyPair: traits::HpkeKeyPair<V>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, StoreError> {
        let key = epoch_key(group_id, epoch, leaf_index)?;
        let entries = self.lock()?;
        match entries.map.get(&(V, Table::EpochKeyPairs, key)) {
            Some(value) => Ok(serde_json::from_slice(value)?),
            None => Ok(Vec::new()),
        }
    }

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<V>,
        EpochKey: traits::EpochKey<V>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), StoreError> {
        self.delete::<V>(
            Table::EpochKeyPairs,
            epoch_key(group_id, epoch, leaf_index)?,
        )
    }

    /// Every epoch and leaf of one group (openmls 0.10 calls it on leaving, deleting and
    /// replacing a group). The key is `group_id_json ‖ epoch_json ‖ leaf_index_json`, and
    /// openmls's `GroupId` serializes to a JSON object, which is never a proper prefix of
    /// another one, so the prefix match takes exactly the named group's entries.
    fn delete_all_encryption_epoch_key_pairs<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        let prefix = key_json(group_id)?;
        self.lock()?.remove_prefix(V, Table::EpochKeyPairs, &prefix);
        Ok(())
    }

    fn write_key_package<
        HashReference: traits::HashReference<V>,
        KeyPackage: traits::KeyPackage<V>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::KeyPackage,
            key_json(hash_ref)?,
            value_json(key_package)?,
        )
    }

    fn key_package<KeyPackageRef: traits::HashReference<V>, KeyPackage: traits::KeyPackage<V>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, StoreError> {
        self.read::<V, _>(Table::KeyPackage, key_json(hash_ref)?)
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<V>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::KeyPackage, key_json(hash_ref)?)
    }

    fn write_psk<PskId: traits::PskId<V>, PskBundle: traits::PskBundle<V>>(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), StoreError> {
        self.write::<V>(Table::Psk, key_json(psk_id)?, value_json(psk)?)
    }

    fn psk<PskBundle: traits::PskBundle<V>, PskId: traits::PskId<V>>(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, StoreError> {
        self.read::<V, _>(Table::Psk, key_json(psk_id)?)
    }

    fn delete_psk<PskKey: traits::PskId<V>>(&self, psk_id: &PskKey) -> Result<(), StoreError> {
        self.delete::<V>(Table::Psk, key_json(psk_id)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), String>;

    fn e<T: fmt::Debug>(what: &'static str) -> impl FnOnce(T) -> String {
        move |x| format!("{what}: {x:?}")
    }

    #[test]
    fn list_values_append_remove_and_read_in_order() -> TestResult {
        let store = MlsStore::default();
        let key = b"group".to_vec();
        for item in [3u8, 5, 3, 7] {
            store
                .append::<CURRENT_VERSION>(
                    Table::OwnLeafNodes,
                    key.clone(),
                    &value_json(&item).map_err(e("json"))?,
                )
                .map_err(e("append"))?;
        }
        let read = |store: &MlsStore| {
            store.read_list::<CURRENT_VERSION, u8>(Table::OwnLeafNodes, key.clone())
        };
        assert_eq!(read(&store).map_err(e("read"))?, vec![3, 5, 3, 7]);
        // Removes the first equal item only.
        store
            .remove_item::<CURRENT_VERSION>(Table::OwnLeafNodes, key.clone(), b"3")
            .map_err(e("remove"))?;
        assert_eq!(read(&store).map_err(e("read"))?, vec![5, 3, 7]);
        // An absent item or list changes nothing.
        store
            .remove_item::<CURRENT_VERSION>(Table::OwnLeafNodes, key.clone(), b"9")
            .map_err(e("remove"))?;
        store
            .remove_item::<CURRENT_VERSION>(Table::OwnLeafNodes, b"other".to_vec(), b"9")
            .map_err(e("remove"))?;
        assert_eq!(read(&store).map_err(e("read"))?, vec![5, 3, 7]);
        // The framing: (u32be len ‖ item)*.
        let raw = store
            .read_value::<CURRENT_VERSION>(Table::OwnLeafNodes, key.clone())
            .map_err(e("raw"))?
            .ok_or("no list")?;
        assert_eq!(raw.as_slice(), b"\0\0\0\x015\0\0\0\x013\0\0\0\x017");
        // A malformed list is a serialization error, not a panic.
        let bad = MlsStore::default();
        bad.write::<CURRENT_VERSION>(
            Table::OwnLeafNodes,
            key.clone(),
            Zeroizing::new(vec![0, 0, 0, 9, 1]),
        )
        .map_err(e("write"))?;
        assert_eq!(read(&bad).map(|_| ()), Err(StoreError::Serialization));
        Ok(())
    }

    #[test]
    fn values_are_serde_json_and_slices_match_serde_json() -> TestResult {
        assert_eq!(
            value_json::<CURRENT_VERSION>(&true)
                .map_err(e("json"))?
                .as_slice(),
            b"true"
        );
        let list = values_json::<CURRENT_VERSION, u8>(&[1, 2, 3]).map_err(e("json"))?;
        assert_eq!(
            list.as_slice(),
            serde_json::to_vec(&[1u8, 2, 3])
                .map_err(e("json"))?
                .as_slice()
        );
        let empty = values_json::<CURRENT_VERSION, u8>(&[]).map_err(e("json"))?;
        assert_eq!(empty.as_slice(), b"[]");
        let back: Vec<u8> = serde_json::from_slice(&list).map_err(e("parse"))?;
        assert_eq!(back, vec![1, 2, 3]);
        Ok(())
    }

    #[test]
    fn the_secret_writer_grows_and_stops_at_the_value_cap() -> TestResult {
        let mut writer = SecretWriter::with_capacity(1);
        for _ in 0..100 {
            writer.put(b"0123456789").map_err(e("put"))?;
        }
        assert_eq!(writer.0.len(), 1000);
        let mut full = SecretWriter::with_capacity(0);
        full.put(&vec![7; MAX_VALUE_LEN]).map_err(e("put"))?;
        assert_eq!(full.put(b"x"), Err(StoreError::Capacity));
        assert_eq!(full.0.len(), MAX_VALUE_LEN);
        // Through serde_json, the io error reads as Capacity.
        let error = serde_json::to_writer(&mut full, &1u8)
            .err()
            .ok_or("no error")?;
        assert_eq!(StoreError::from(error), StoreError::Capacity);
        Ok(())
    }

    #[test]
    fn writes_over_a_cap_fail_and_leave_the_store_unchanged() -> TestResult {
        let store = MlsStore::default();
        let write = |table, key: Vec<u8>, len: usize| {
            store.write::<CURRENT_VERSION>(table, key, Zeroizing::new(vec![0; len]))
        };
        write(Table::Tree, vec![1; MAX_KEY_LEN], 0).map_err(e("key at cap"))?;
        assert_eq!(
            write(Table::Tree, vec![2; MAX_KEY_LEN + 1], 0),
            Err(StoreError::Capacity)
        );
        write(Table::Tree, vec![3], MAX_VALUE_LEN).map_err(e("value at cap"))?;
        assert_eq!(
            write(Table::Tree, vec![4], MAX_VALUE_LEN + 1),
            Err(StoreError::Capacity)
        );
        for i in 0..MAX_KEY_PACKAGES {
            let i = u32::try_from(i).map_err(e("index"))?;
            write(Table::KeyPackage, i.to_be_bytes().to_vec(), 1).map_err(e("key package"))?;
        }
        assert_eq!(
            write(Table::KeyPackage, b"one more".to_vec(), 1),
            Err(StoreError::Capacity)
        );
        // Replacing an existing key package is not a new one.
        write(Table::KeyPackage, 0u32.to_be_bytes().to_vec(), 2).map_err(e("replace"))?;
        // Total size: a second 16 MiB value would pass MAX_INNER_LEN.
        assert_eq!(
            write(Table::Psk, vec![5], MAX_VALUE_LEN),
            Err(StoreError::Capacity)
        );
        let snapshot = store.snapshot().map_err(e("snapshot"))?;
        assert_eq!(snapshot.len(), 2 + MAX_KEY_PACKAGES);
        assert_eq!(
            snapshot.encoded_len(),
            snapshot
                .iter()
                .map(|(_, k, v)| entry_len(k, v))
                .sum::<usize>()
        );
        drop(snapshot);
        // Deleting keeps the totals right: the freed room is usable again.
        store
            .delete::<CURRENT_VERSION>(Table::Tree, vec![3])
            .map_err(e("delete"))?;
        write(Table::Psk, vec![5], MAX_VALUE_LEN).map_err(e("after delete"))?;
        store
            .delete::<CURRENT_VERSION>(Table::KeyPackage, 0u32.to_be_bytes().to_vec())
            .map_err(e("delete"))?;
        write(Table::KeyPackage, b"one more".to_vec(), 1).map_err(e("after kp delete"))?;
        Ok(())
    }

    #[test]
    fn clone_is_deep_and_debug_prints_nothing_stored() -> TestResult {
        let original = MlsStore::default();
        original
            .write::<CURRENT_VERSION>(
                Table::Psk,
                b"k".to_vec(),
                Zeroizing::new(b"SENTINEL-SECRET".to_vec()),
            )
            .map_err(e("write"))?;
        let copy = original.clone();
        original
            .write::<CURRENT_VERSION>(Table::Psk, b"after".to_vec(), Zeroizing::new(vec![1]))
            .map_err(e("write"))?;
        assert!(
            copy.read_value::<CURRENT_VERSION>(Table::Psk, b"after".to_vec())
                .map_err(e("read"))?
                .is_none()
        );
        assert!(
            copy.read_value::<CURRENT_VERSION>(Table::Psk, b"k".to_vec())
                .map_err(e("read"))?
                .is_some()
        );
        let shown = format!("{original:?} {copy:?}");
        assert_eq!(shown, "MlsStore { .. } MlsStore { .. }");
        assert!(!shown.contains("SENTINEL"));
        Ok(())
    }

    #[test]
    fn delete_all_epoch_key_pairs_takes_exactly_one_group() -> TestResult {
        use openmls::group::{GroupEpoch, GroupId};

        let store = MlsStore::default();
        // The raw id of the first group is a prefix of the second's.
        let short = GroupId::from_slice(b"ab");
        let long = GroupId::from_slice(b"abc");
        let other_table = |id: &GroupId| key_json::<CURRENT_VERSION>(id).map_err(e("key"));
        let put = |table: Table, key: Vec<u8>| {
            store
                .write::<CURRENT_VERSION>(table, key, Zeroizing::new(vec![1, 2, 3]))
                .map_err(e("write"))
        };
        let mut keys = Vec::new();
        for id in [&short, &long] {
            for epoch in [0u64, 1, 10] {
                for leaf in [0u32, 1, 12] {
                    let key = epoch_key::<CURRENT_VERSION>(id, &GroupEpoch::from(epoch), leaf)
                        .map_err(e("key"))?;
                    put(Table::EpochKeyPairs, key.clone())?;
                    keys.push((id == &short, key));
                }
            }
            // The same key bytes in the tables either side of `EpochKeyPairs`.
            put(Table::GroupContext, other_table(id)?)?;
            put(Table::Psk, other_table(id)?)?;
        }
        // A second storage version of the first group's entry.
        let versioned =
            epoch_key::<CURRENT_VERSION>(&short, &GroupEpoch::from(0), 0).map_err(e("key"))?;
        store
            .write::<2>(
                Table::EpochKeyPairs,
                versioned.clone(),
                Zeroizing::new(vec![9]),
            )
            .map_err(e("write"))?;
        let present = |table: Table, key: &[u8]| -> Result<bool, String> {
            Ok(store
                .read_value::<CURRENT_VERSION>(table, key.to_vec())
                .map_err(e("read"))?
                .is_some())
        };

        StorageProvider::<CURRENT_VERSION>::delete_all_encryption_epoch_key_pairs(&store, &short)
            .map_err(e("delete"))?;
        for (is_short, key) in &keys {
            assert_eq!(present(Table::EpochKeyPairs, key)?, !is_short);
        }
        for id in [&short, &long] {
            assert!(present(Table::GroupContext, &other_table(id)?)?);
            assert!(present(Table::Psk, &other_table(id)?)?);
        }
        assert!(
            store
                .read_value::<2>(Table::EpochKeyPairs, versioned)
                .map_err(e("read"))?
                .is_some()
        );
        // The running totals follow the removals.
        let entries = store.lock().map_err(e("lock"))?;
        let sum: usize = entries
            .map
            .iter()
            .map(|((_, _, key), value)| entry_len(key, value))
            .sum();
        assert_eq!(entries.bytes, sum);
        assert_eq!(entries.map.len(), 9 + 4 + 1);
        drop(entries);

        // A group with nothing stored is a no-op; deleting the longer id takes its own.
        StorageProvider::<CURRENT_VERSION>::delete_all_encryption_epoch_key_pairs(&store, &short)
            .map_err(e("delete"))?;
        StorageProvider::<CURRENT_VERSION>::delete_all_encryption_epoch_key_pairs(&store, &long)
            .map_err(e("delete"))?;
        for (_, key) in &keys {
            assert!(!present(Table::EpochKeyPairs, key)?);
        }
        assert_eq!(store.lock().map_err(e("lock"))?.map.len(), 4 + 1);
        Ok(())
    }

    #[test]
    fn table_bytes_round_trip_and_unknown_ones_are_refused() {
        for byte in 0u8..=255 {
            match Table::from_byte(byte) {
                Some(table) => assert_eq!(table.byte(), byte),
                None => assert!(byte == 0 || byte > 18, "{byte}"),
            }
        }
        let mut store = MlsStore::default();
        assert_eq!(
            store.insert_raw(0, b"k", b"v"),
            Err(StoreError::Serialization)
        );
        assert_eq!(
            store.insert_raw(19, b"k", b"v"),
            Err(StoreError::Serialization)
        );
        assert_eq!(store.insert_raw(17, b"k", b"v"), Ok(()));
    }
}
