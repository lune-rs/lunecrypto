//! The upstream harness's provider (D100 rev 2): the only way `scripts/mls-upstream-check.sh`
//! reaches the provider, behind the non-default feature `upstream-harness`, which no
//! workspace crate may enable (`cargo xtask boundaries`).
//!
//! [`HarnessProvider`] is `openmls_traits::OpenMlsProvider` over the D85 provider
//! ([`Crypto`]), an owned Rng ([`SharedRng`]) and [`HarnessStore`], a minimal in-memory store
//! that M6 step 5 replaces with the D86 store. Its `Clone` shares the Rng and deep-copies the
//! store, the semantics of `openmls_memory_storage::MemoryStorage`'s `Clone` that openmls's
//! own tests were written against. Its `Debug` prints neither store content nor a key
//! (hard rule 5).

use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use lunecrypto_core::{MlsPrimitives, Rng};
use openmls_traits::OpenMlsProvider;
use openmls_traits::storage::{Entity, StorageProvider, traits};
use zeroize::Zeroizing;

use super::provider::{Crypto, SharedRng};

/// The provider of the upstream conformance harness: crypto and rand over `P` and an owned
/// Rng, plus an in-memory store.
///
/// # Examples
///
/// ```
/// use lunecrypto_mls::HarnessProvider;
/// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls};
///
/// let provider = HarnessProvider::<RustCryptoMls>::new(Box::new(OsRng));
/// assert_eq!(format!("{provider:?}"), "HarnessProvider { .. }");
/// ```
pub struct HarnessProvider<P> {
    crypto: Crypto<P, SharedRng>,
    storage: HarnessStore,
}

impl<P: MlsPrimitives> HarnessProvider<P> {
    /// A provider that draws every random byte from `rng` and starts with an empty store.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_mls::HarnessProvider;
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls};
    ///
    /// let _provider = HarnessProvider::<RustCryptoMls>::new(Box::new(OsRng));
    /// ```
    #[must_use]
    pub fn new(rng: Box<dyn Rng + Send>) -> Self {
        Self {
            crypto: Crypto::new(SharedRng::new(rng)),
            storage: HarnessStore::default(),
        }
    }
}

impl<P> Clone for HarnessProvider<P> {
    /// Shares the Rng and deep-copies the store: writes made through one copy after the
    /// clone are not seen by the other.
    fn clone(&self) -> Self {
        Self {
            crypto: self.crypto.clone(),
            storage: self.storage.clone(),
        }
    }
}

impl<P> fmt::Debug for HarnessProvider<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HarnessProvider { .. }")
    }
}

impl<P: MlsPrimitives> OpenMlsProvider for HarnessProvider<P> {
    type CryptoProvider = Crypto<P, SharedRng>;
    type RandProvider = Crypto<P, SharedRng>;
    type StorageProvider = HarnessStore;

    fn storage(&self) -> &HarnessStore {
        &self.storage
    }

    fn crypto(&self) -> &Crypto<P, SharedRng> {
        &self.crypto
    }

    fn rand(&self) -> &Crypto<P, SharedRng> {
        &self.crypto
    }
}

/// The store's error: a value that does not (de)serialize, or a poisoned lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// A value failed to serialize or a stored value failed to deserialize.
    Serialization,
    /// The lock was poisoned by a panic elsewhere.
    Poisoned,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialization => f.write_str("storage value (de)serialization failed"),
            Self::Poisoned => f.write_str("storage lock poisoned"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<serde_json::Error> for StoreError {
    fn from(_: serde_json::Error) -> Self {
        Self::Serialization
    }
}

/// The tables of the store; the first byte of every storage key.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Table {
    JoinConfig = 1,
    OwnLeafNodes,
    QueuedProposal,
    ProposalQueueRefs,
    Tree,
    InterimTranscriptHash,
    GroupContext,
    ConfirmationTag,
    GroupState,
    MessageSecrets,
    ResumptionPsk,
    OwnLeafIndex,
    EpochSecrets,
    SignatureKeyPair,
    EncryptionKeyPair,
    EpochKeyPairs,
    KeyPackage,
    Psk,
}

type Map = BTreeMap<Vec<u8>, Zeroizing<Vec<u8>>>;

/// A minimal in-memory store: serde_json values in zeroizing buffers, keyed by
/// `table ‖ version (u16 BE) ‖ serde_json key`. Temporary: M6 step 5 replaces it with the
/// D86 store.
#[derive(Default)]
pub struct HarnessStore {
    values: Mutex<Map>,
}

impl Clone for HarnessStore {
    /// A deep copy. A poisoned lock still yields the data it guards: a clone never panics.
    fn clone(&self) -> Self {
        let values = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        Self {
            values: Mutex::new(values.clone()),
        }
    }
}

impl fmt::Debug for HarnessStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HarnessStore { .. }")
    }
}

fn storage_key<const V: u16>(table: Table, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len().saturating_add(3));
    out.push(table as u8);
    out.extend_from_slice(&V.to_be_bytes());
    out.extend_from_slice(key);
    out
}

impl HarnessStore {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Map>, StoreError> {
        self.values.lock().map_err(|_| StoreError::Poisoned)
    }

    fn write<const V: u16>(
        &self,
        table: Table,
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<(), StoreError> {
        self.lock()?
            .insert(storage_key::<V>(table, key), Zeroizing::new(value));
        Ok(())
    }

    fn read<const V: u16, T: Entity<V>>(
        &self,
        table: Table,
        key: &[u8],
    ) -> Result<Option<T>, StoreError> {
        let values = self.lock()?;
        match values.get(&storage_key::<V>(table, key)) {
            Some(value) => Ok(Some(serde_json::from_slice(value)?)),
            None => Ok(None),
        }
    }

    fn delete<const V: u16>(&self, table: Table, key: &[u8]) -> Result<(), StoreError> {
        self.lock()?.remove(&storage_key::<V>(table, key));
        Ok(())
    }

    /// The raw items of a list entry; an absent entry is the empty list.
    fn items(values: &Map, key: &[u8]) -> Result<Vec<Zeroizing<Vec<u8>>>, StoreError> {
        match values.get(key) {
            Some(list) => {
                let items: Vec<Vec<u8>> = serde_json::from_slice(list)?;
                Ok(items.into_iter().map(Zeroizing::new).collect())
            }
            None => Ok(Vec::new()),
        }
    }

    fn put_items(
        values: &mut Map,
        key: Vec<u8>,
        items: &[Zeroizing<Vec<u8>>],
    ) -> Result<(), StoreError> {
        let plain: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
        values.insert(key, Zeroizing::new(serde_json::to_vec(&plain)?));
        Ok(())
    }

    fn append<const V: u16>(
        &self,
        table: Table,
        key: &[u8],
        item: Vec<u8>,
    ) -> Result<(), StoreError> {
        let mut values = self.lock()?;
        let key = storage_key::<V>(table, key);
        let mut items = Self::items(&values, &key)?;
        items.push(Zeroizing::new(item));
        Self::put_items(&mut values, key, &items)
    }

    fn remove_item<const V: u16>(
        &self,
        table: Table,
        key: &[u8],
        item: &[u8],
    ) -> Result<(), StoreError> {
        let mut values = self.lock()?;
        let key = storage_key::<V>(table, key);
        let mut items = Self::items(&values, &key)?;
        if let Some(position) = items.iter().position(|stored| stored.as_slice() == item) {
            items.remove(position);
        }
        Self::put_items(&mut values, key, &items)
    }

    fn read_list<const V: u16, T: Entity<V>>(
        &self,
        table: Table,
        key: &[u8],
    ) -> Result<Vec<T>, StoreError> {
        let values = self.lock()?;
        Self::items(&values, &storage_key::<V>(table, key))?
            .iter()
            .map(|item| serde_json::from_slice(item).map_err(StoreError::from))
            .collect()
    }
}

/// The key of one epoch's encryption key pairs: `group_id ‖ epoch ‖ leaf_index`, each in
/// serde_json.
fn epoch_key_pairs_key<const V: u16>(
    group_id: &impl traits::GroupId<V>,
    epoch: &impl traits::EpochKey<V>,
    leaf_index: u32,
) -> Result<Vec<u8>, StoreError> {
    let mut out = serde_json::to_vec(group_id)?;
    out.extend_from_slice(&serde_json::to_vec(epoch)?);
    out.extend_from_slice(&serde_json::to_vec(&leaf_index)?);
    Ok(out)
}

// Generic over the storage version, so openmls's own `V_TEST` tests run on it too. The
// method bodies are the same for every version; the version is part of every storage key.
impl<const V: u16> StorageProvider<V> for HarnessStore {
    type Error = StoreError;

    fn write_mls_join_config<
        GroupId: traits::GroupId<V>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<V>,
    >(
        &self,
        group_id: &GroupId,
        value: &MlsGroupJoinConfig,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::JoinConfig,
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(value)?,
        )
    }

    fn mls_group_join_config<
        GroupId: traits::GroupId<V>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, StoreError> {
        self.read::<V, _>(Table::JoinConfig, &serde_json::to_vec(group_id)?)
    }

    fn delete_group_config<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::JoinConfig, &serde_json::to_vec(group_id)?)
    }

    fn write_tree<GroupId: traits::GroupId<V>, TreeSync: traits::TreeSync<V>>(
        &self,
        group_id: &GroupId,
        value: &TreeSync,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::Tree,
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(value)?,
        )
    }

    fn tree<GroupId: traits::GroupId<V>, TreeSync: traits::TreeSync<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, StoreError> {
        self.read::<V, _>(Table::Tree, &serde_json::to_vec(group_id)?)
    }

    fn delete_tree<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::Tree, &serde_json::to_vec(group_id)?)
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
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(value)?,
        )
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<V>,
        InterimTranscriptHash: traits::InterimTranscriptHash<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, StoreError> {
        self.read::<V, _>(Table::InterimTranscriptHash, &serde_json::to_vec(group_id)?)
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::InterimTranscriptHash, &serde_json::to_vec(group_id)?)
    }

    fn write_context<GroupId: traits::GroupId<V>, GroupContext: traits::GroupContext<V>>(
        &self,
        group_id: &GroupId,
        value: &GroupContext,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::GroupContext,
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(value)?,
        )
    }

    fn group_context<GroupId: traits::GroupId<V>, GroupContext: traits::GroupContext<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, StoreError> {
        self.read::<V, _>(Table::GroupContext, &serde_json::to_vec(group_id)?)
    }

    fn delete_context<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::GroupContext, &serde_json::to_vec(group_id)?)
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
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(value)?,
        )
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<V>,
        ConfirmationTag: traits::ConfirmationTag<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, StoreError> {
        self.read::<V, _>(Table::ConfirmationTag, &serde_json::to_vec(group_id)?)
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::ConfirmationTag, &serde_json::to_vec(group_id)?)
    }

    fn write_group_state<GroupState: traits::GroupState<V>, GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
        value: &GroupState,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::GroupState,
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(value)?,
        )
    }

    fn group_state<GroupState: traits::GroupState<V>, GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, StoreError> {
        self.read::<V, _>(Table::GroupState, &serde_json::to_vec(group_id)?)
    }

    fn delete_group_state<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::GroupState, &serde_json::to_vec(group_id)?)
    }

    fn write_message_secrets<
        GroupId: traits::GroupId<V>,
        MessageSecrets: traits::MessageSecrets<V>,
    >(
        &self,
        group_id: &GroupId,
        value: &MessageSecrets,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::MessageSecrets,
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(value)?,
        )
    }

    fn message_secrets<GroupId: traits::GroupId<V>, MessageSecrets: traits::MessageSecrets<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, StoreError> {
        self.read::<V, _>(Table::MessageSecrets, &serde_json::to_vec(group_id)?)
    }

    fn delete_message_secrets<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::MessageSecrets, &serde_json::to_vec(group_id)?)
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<V>,
        ResumptionPskStore: traits::ResumptionPskStore<V>,
    >(
        &self,
        group_id: &GroupId,
        value: &ResumptionPskStore,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::ResumptionPsk,
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(value)?,
        )
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<V>,
        ResumptionPskStore: traits::ResumptionPskStore<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, StoreError> {
        self.read::<V, _>(Table::ResumptionPsk, &serde_json::to_vec(group_id)?)
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::ResumptionPsk, &serde_json::to_vec(group_id)?)
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<V>,
        LeafNodeIndex: traits::LeafNodeIndex<V>,
    >(
        &self,
        group_id: &GroupId,
        value: &LeafNodeIndex,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::OwnLeafIndex,
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(value)?,
        )
    }

    fn own_leaf_index<GroupId: traits::GroupId<V>, LeafNodeIndex: traits::LeafNodeIndex<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, StoreError> {
        self.read::<V, _>(Table::OwnLeafIndex, &serde_json::to_vec(group_id)?)
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::OwnLeafIndex, &serde_json::to_vec(group_id)?)
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<V>,
        GroupEpochSecrets: traits::GroupEpochSecrets<V>,
    >(
        &self,
        group_id: &GroupId,
        value: &GroupEpochSecrets,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::EpochSecrets,
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(value)?,
        )
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<V>,
        GroupEpochSecrets: traits::GroupEpochSecrets<V>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, StoreError> {
        self.read::<V, _>(Table::EpochSecrets, &serde_json::to_vec(group_id)?)
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::EpochSecrets, &serde_json::to_vec(group_id)?)
    }

    fn append_own_leaf_node<GroupId: traits::GroupId<V>, LeafNode: traits::LeafNode<V>>(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), StoreError> {
        self.append::<V>(
            Table::OwnLeafNodes,
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(leaf_node)?,
        )
    }

    fn own_leaf_nodes<GroupId: traits::GroupId<V>, LeafNode: traits::LeafNode<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, StoreError> {
        self.read_list::<V, _>(Table::OwnLeafNodes, &serde_json::to_vec(group_id)?)
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::OwnLeafNodes, &serde_json::to_vec(group_id)?)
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
        let proposal_key = serde_json::to_vec(&(group_id, proposal_ref))?;
        self.write::<V>(
            Table::QueuedProposal,
            &proposal_key,
            serde_json::to_vec(proposal)?,
        )?;
        self.append::<V>(
            Table::ProposalQueueRefs,
            &serde_json::to_vec(group_id)?,
            serde_json::to_vec(proposal_ref)?,
        )
    }

    fn queued_proposal_refs<GroupId: traits::GroupId<V>, ProposalRef: traits::ProposalRef<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, StoreError> {
        self.read_list::<V, _>(Table::ProposalQueueRefs, &serde_json::to_vec(group_id)?)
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
            self.read_list::<V, _>(Table::ProposalQueueRefs, &serde_json::to_vec(group_id)?)?;
        refs.into_iter()
            .map(|proposal_ref| {
                let proposal_key = serde_json::to_vec(&(group_id, &proposal_ref))?;
                // A listed reference without its proposal is an inconsistent store.
                let proposal = self
                    .read(Table::QueuedProposal, &proposal_key)?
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
            &serde_json::to_vec(group_id)?,
            &serde_json::to_vec(proposal_ref)?,
        )?;
        self.delete::<V>(
            Table::QueuedProposal,
            &serde_json::to_vec(&(group_id, proposal_ref))?,
        )
    }

    fn clear_proposal_queue<GroupId: traits::GroupId<V>, ProposalRef: traits::ProposalRef<V>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), StoreError> {
        let refs: Vec<ProposalRef> =
            self.read_list::<V, _>(Table::ProposalQueueRefs, &serde_json::to_vec(group_id)?)?;
        for proposal_ref in &refs {
            self.delete::<V>(
                Table::QueuedProposal,
                &serde_json::to_vec(&(group_id, proposal_ref))?,
            )?;
        }
        self.delete::<V>(Table::ProposalQueueRefs, &serde_json::to_vec(group_id)?)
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
            &serde_json::to_vec(public_key)?,
            serde_json::to_vec(signature_key_pair)?,
        )
    }

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<V>,
        SignatureKeyPair: traits::SignatureKeyPair<V>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, StoreError> {
        self.read::<V, _>(Table::SignatureKeyPair, &serde_json::to_vec(public_key)?)
    }

    fn delete_signature_key_pair<SignaturePublicKey: traits::SignaturePublicKey<V>>(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::SignatureKeyPair, &serde_json::to_vec(public_key)?)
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
            &serde_json::to_vec(public_key)?,
            serde_json::to_vec(key_pair)?,
        )
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<V>,
        EncryptionKey: traits::EncryptionKey<V>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, StoreError> {
        self.read::<V, _>(Table::EncryptionKeyPair, &serde_json::to_vec(public_key)?)
    }

    fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<V>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::EncryptionKeyPair, &serde_json::to_vec(public_key)?)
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
            &epoch_key_pairs_key(group_id, epoch, leaf_index)?,
            serde_json::to_vec(key_pairs)?,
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
        let storage_key = storage_key::<V>(
            Table::EpochKeyPairs,
            &epoch_key_pairs_key(group_id, epoch, leaf_index)?,
        );
        let values = self.lock()?;
        match values.get(&storage_key) {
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
            &epoch_key_pairs_key(group_id, epoch, leaf_index)?,
        )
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
            &serde_json::to_vec(hash_ref)?,
            serde_json::to_vec(key_package)?,
        )
    }

    fn key_package<KeyPackageRef: traits::HashReference<V>, KeyPackage: traits::KeyPackage<V>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, StoreError> {
        self.read::<V, _>(Table::KeyPackage, &serde_json::to_vec(hash_ref)?)
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<V>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), StoreError> {
        self.delete::<V>(Table::KeyPackage, &serde_json::to_vec(hash_ref)?)
    }

    fn write_psk<PskId: traits::PskId<V>, PskBundle: traits::PskBundle<V>>(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), StoreError> {
        self.write::<V>(
            Table::Psk,
            &serde_json::to_vec(psk_id)?,
            serde_json::to_vec(psk)?,
        )
    }

    fn psk<PskBundle: traits::PskBundle<V>, PskId: traits::PskId<V>>(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, StoreError> {
        self.read::<V, _>(Table::Psk, &serde_json::to_vec(psk_id)?)
    }

    fn delete_psk<PskKey: traits::PskId<V>>(&self, psk_id: &PskKey) -> Result<(), StoreError> {
        self.delete::<V>(Table::Psk, &serde_json::to_vec(psk_id)?)
    }
}
