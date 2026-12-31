//! The upstream harness's provider (D100 rev 2): the only way `scripts/mls-upstream-check.sh`
//! reaches the provider, behind the non-default feature `upstream-harness`, which no
//! workspace crate may enable (`cargo xtask boundaries`).
//!
//! [`HarnessProvider`] is `openmls_traits::OpenMlsProvider` over the D85 provider
//! ([`Crypto`]), an owned Rng ([`SharedRng`]) and [`MlsStore`], the D86 store the product
//! ships (since M6 step 5). Its `Clone` shares the Rng and deep-copies the
//! store, the semantics of `openmls_memory_storage::MemoryStorage`'s `Clone` that openmls's
//! own tests were written against. Its `Debug` prints neither store content nor a key
//! (hard rule 5).

use core::fmt;

use lunecrypto_core::{MlsPrimitives, Rng};
use openmls_traits::OpenMlsProvider;

use super::provider::{Crypto, SharedRng};
use super::storage::MlsStore;

/// The provider of the upstream conformance harness: crypto and rand over `P` and an owned
/// Rng, plus the D86 store.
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
    storage: MlsStore,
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
            storage: MlsStore::default(),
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

impl MlsStore {
    /// Whether both stores hold the same records. One openmls test compares its whole store
    /// before and after a failed operation through the stock store's public map, which no
    /// other store has; `scripts/mls-upstream/mls_group.patch` calls this instead. It gives
    /// out no key and no value. A store that cannot be read is never the same.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_mls::HarnessProvider;
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls};
    /// use openmls_traits::OpenMlsProvider;
    ///
    /// let provider = HarnessProvider::<RustCryptoMls>::new(Box::new(OsRng));
    /// let before = provider.storage().clone();
    /// assert!(provider.storage().harness_same_records(&before));
    /// ```
    pub fn harness_same_records(&self, other: &Self) -> bool {
        // A copy first, so that comparing a store with itself cannot deadlock.
        let other = other.clone();
        let (Ok(mine), Ok(theirs)) = (self.snapshot(), other.snapshot()) else {
            return false;
        };
        mine.iter().eq(theirs.iter())
    }
}

impl<P: MlsPrimitives> OpenMlsProvider for HarnessProvider<P> {
    type CryptoProvider = Crypto<P, SharedRng>;
    type RandProvider = Crypto<P, SharedRng>;
    type StorageProvider = MlsStore;

    fn storage(&self) -> &MlsStore {
        &self.storage
    }

    fn crypto(&self) -> &Crypto<P, SharedRng> {
        &self.crypto
    }

    fn rand(&self) -> &Crypto<P, SharedRng> {
        &self.crypto
    }
}
