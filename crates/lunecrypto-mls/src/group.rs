//! The `Group` handle: one MLS group's state, its own signing key copy and credential
//! (D87), with the commit lifecycle and the merge gate (D88 rev 1, D90, D91).

use core::fmt;
use core::marker::PhantomData;

use lunecrypto_core::aead::{Aead, XChaCha20Poly1305Key};
use lunecrypto_core::sign::Ed25519SigningKey;
use lunecrypto_core::{Error, MlsPrimitives, Rng, Secret, SecretVec};

use crate::client::Client;
use crate::envelope::{self, Fields, Kind};
use crate::openmls::group::{CommitCore, Credentials, GroupCore, OutgoingCore, ProcessedCore};
use crate::trust::{Member, Suite, TrustedKeyPackage};

/// A commit this member made: send [`Self::commit`] to the group through the delivery
/// service and [`Self::welcome`], when there is one, to the added members. Both are RFC 9420
/// `MLSMessage` bytes.
///
/// The commit is pending until [`Group::confirm_commit`] (the delivery service accepted it)
/// or [`Group::discard_commit`] (another commit won the epoch).
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
/// use lunecrypto_mls::{Client, Group};
///
/// let mut rng = OsRng;
/// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
/// let mut group = Group::create_with_rng(&mut rng, &alice)?;
/// let out = group.self_update_with_rng(&mut rng)?;
/// assert!(!out.commit().is_empty());
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub struct Outgoing {
    commit: Vec<u8>,
    welcome: Option<Vec<u8>>,
}

impl Outgoing {
    /// The commit, for every current member.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// let out = group.self_update_with_rng(&mut rng)?;
    /// assert!(!out.commit().is_empty());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn commit(&self) -> &[u8] {
        &self.commit
    }

    /// The Welcome for the added members; `None` when the commit adds nobody.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// let out = group.self_update_with_rng(&mut rng)?;
    /// // A self-update adds nobody, so there is no Welcome.
    /// assert!(out.welcome().is_none());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn welcome(&self) -> Option<&[u8]> {
        self.welcome.as_deref()
    }
}

impl fmt::Debug for Outgoing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outgoing")
            .field("commit_len", &self.commit.len())
            .field("welcome", &self.welcome.as_ref().map(Vec::len))
            .finish()
    }
}

impl From<OutgoingCore> for Outgoing {
    fn from(core: OutgoingCore) -> Self {
        Self {
            commit: core.commit,
            welcome: core.welcome,
        }
    }
}

/// An incoming commit that [`Group::process`] staged: who sent it, whom it adds, whose
/// credential or signature key it changes (the committer's own path update included), whom
/// it removes, and whether it removes this member.
///
/// Merge it with [`Group::merge_staged`], which requires every added and changed member's
/// fingerprint, or drop it with [`Group::discard_staged`].
///
/// # Examples
///
/// ```
/// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
/// # use lunecrypto_core::Error;
/// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
/// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
/// # let mut rng = OsRng;
/// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
/// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
/// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
/// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
/// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
/// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
/// # let out = group.add_with_rng(&mut rng, &[trusted])?;
/// # group.confirm_commit()?;
/// # let welcome = out.welcome().ok_or(Error::Rejected)?;
/// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
/// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
/// # let update = group.self_update_with_rng(&mut rng)?;
/// # let Processed::Commit(view) = bob_group.process(update.commit())? else {
/// #     return Err(Error::Rejected);
/// # };
/// assert_eq!(view.sender().identity(), b"alice");
/// assert!(view.added().is_empty() && view.removed().is_empty());
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
#[derive(Clone)]
pub struct CommitView {
    core: CommitCore,
}

impl CommitView {
    /// The committer.
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// # let update = group.self_update_with_rng(&mut rng)?;
    /// # let Processed::Commit(view) = bob_group.process(update.commit())? else {
    /// #     return Err(Error::Rejected);
    /// # };
    /// assert_eq!(view.sender().fingerprint(), alice_fp);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn sender(&self) -> &Member {
        &self.core.sender
    }

    /// The members the commit adds, at the leaves they will take.
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// # let update = group.self_update_with_rng(&mut rng)?;
    /// # let Processed::Commit(view) = bob_group.process(update.commit())? else {
    /// #     return Err(Error::Rejected);
    /// # };
    /// assert!(view.added().is_empty());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn added(&self) -> &[Member] {
        &self.core.added
    }

    /// The members whose credential or signature key the commit changes, with the new
    /// values.
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// # let update = group.self_update_with_rng(&mut rng)?;
    /// # let Processed::Commit(view) = bob_group.process(update.commit())? else {
    /// #     return Err(Error::Rejected);
    /// # };
    /// // A plain self-update keeps the credential and the signature key.
    /// assert!(view.changed().is_empty());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn changed(&self) -> &[Member] {
        &self.core.changed
    }

    /// The members the commit removes.
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// # let update = group.self_update_with_rng(&mut rng)?;
    /// # let Processed::Commit(view) = bob_group.process(update.commit())? else {
    /// #     return Err(Error::Rejected);
    /// # };
    /// assert!(view.removed().is_empty());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn removed(&self) -> &[Member] {
        &self.core.removed
    }

    /// Whether the commit removes this member; after the merge the group is inactive.
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// # let update = group.self_update_with_rng(&mut rng)?;
    /// # let Processed::Commit(view) = bob_group.process(update.commit())? else {
    /// #     return Err(Error::Rejected);
    /// # };
    /// assert!(!view.removes_self());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn removes_self(&self) -> bool {
        self.core.removes_self
    }
}

impl fmt::Debug for CommitView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommitView")
            .field("sender", &self.core.sender)
            .field("added", &self.core.added)
            .field("changed", &self.core.changed)
            .field("removed", &self.core.removed)
            .field("removes_self", &self.core.removes_self)
            .finish()
    }
}

/// What [`Group::process`] found in a message.
///
/// # Examples
///
/// ```
/// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
/// # use lunecrypto_core::Error;
/// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
/// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
/// # let mut rng = OsRng;
/// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
/// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
/// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
/// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
/// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
/// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
/// # let out = group.add_with_rng(&mut rng, &[trusted])?;
/// # group.confirm_commit()?;
/// # let welcome = out.welcome().ok_or(Error::Rejected)?;
/// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
/// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
/// let message = group.encrypt_with_rng(&mut rng, b"hello bob")?;
/// let Processed::Application { sender, plaintext } = bob_group.process(&message)? else {
///     return Err(Error::Rejected);
/// };
/// assert_eq!(sender.identity(), b"alice");
/// assert_eq!(plaintext.expose_secret(), b"hello bob");
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
#[derive(Debug)]
pub enum Processed {
    /// An application message and its plaintext (zeroized on drop).
    Application {
        /// The member who sent it.
        sender: Member,
        /// The plaintext.
        plaintext: SecretVec,
    },
    /// A proposal from a member, kept for a later commit of another member. lunecrypto's
    /// own commits never include proposals by reference (D90).
    Proposal {
        /// The member who sent it.
        sender: Member,
    },
    /// A commit, staged until [`Group::merge_staged`] or [`Group::discard_staged`].
    Commit(CommitView),
}

/// One MLS group: its state, a copy of the member's signing key and its credential (D87).
///
/// Every call that changes state either completes or leaves the group as it was.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
/// use lunecrypto_mls::{Client, Group};
///
/// let mut rng = OsRng;
/// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
/// let mut group = Group::create_with_rng(&mut rng, &alice)?;
/// assert_eq!(group.members()?.len(), 1);
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub struct Group<P, E> {
    core: GroupCore,
    types: PhantomData<fn() -> (P, E)>,
}

impl<P, E> fmt::Debug for Group<P, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Group { .. }")
    }
}

impl<P: MlsPrimitives, E: Aead<Key = XChaCha20Poly1305Key>> Group<P, E> {
    pub(crate) const fn wrap(core: GroupCore) -> Self {
        Self {
            core,
            types: PhantomData,
        }
    }

    /// A new group in the default suite (`0x0003`) whose only member is `client`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let group = Group::create_with_rng(&mut rng, &alice)?;
    /// assert_eq!(group.epoch(), 0);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn create_with_rng(
        rng: &mut (dyn Rng + Send),
        client: &Client<P, E>,
    ) -> Result<Self, Error> {
        Self::create_for_suite_with_rng(rng, client, Suite::default())
    }

    /// [`Self::create_with_rng`] in `suite`.
    ///
    /// # Errors
    ///
    /// As [`Self::create_with_rng`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group, Suite};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let suite = Suite::X25519Aes128GcmSha256Ed25519;
    /// assert_eq!(Group::create_for_suite_with_rng(&mut rng, &alice, suite)?.suite(), suite);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn create_for_suite_with_rng(
        rng: &mut (dyn Rng + Send),
        client: &Client<P, E>,
        suite: Suite,
    ) -> Result<Self, Error> {
        Ok(Self::wrap(GroupCore::create::<P>(
            rng,
            client.core().credentials(),
            suite,
        )?))
    }

    /// Commits adding the members of `key_packages`. The commit is pending: send its bytes,
    /// then [`Self::confirm_commit`] or [`Self::discard_commit`].
    ///
    /// The work grows with the number of new members times the size of the group, because
    /// the encryption for each new member hashes the group information, ratchet tree
    /// included: adding 999 members at once hashes about 180 MB with identities of 10 bytes
    /// and about 520 MB with identities of 356 bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `key_packages` is empty, a key package is in another
    /// suite, has expired or is already a member's, if a commit is pending or staged, if the
    /// group is inactive, if the members of the group plus the new ones would be more than
    /// 1000, or if the group information in the Welcome would be longer than 512 KiB
    /// ([`MAX_MLS_INFO_LEN`](lunecrypto_core::hpke_suite::MAX_MLS_INFO_LEN), D142). That
    /// information holds the ratchet tree with every member's identity, and grows as members
    /// commit. When one member adds everyone at once, 1000 members fit with identities of up
    /// to 356 bytes, and 439 members with identities of 1024 bytes; once every member has
    /// committed, 1000 members fit with identities of up to about 270 bytes.
    /// [`Error::Rng`] if `rng` fails. The group is unchanged on every error.
    ///
    /// # Security
    ///
    /// Only a [`TrustedKeyPackage`] is accepted: the fingerprint check has already happened.
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// assert_eq!(group.members()?.len(), 2);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn add_with_rng(
        &mut self,
        rng: &mut (dyn Rng + Send),
        key_packages: &[TrustedKeyPackage],
    ) -> Result<Outgoing, Error> {
        let key_packages: Vec<_> = key_packages
            .iter()
            .map(TrustedKeyPackage::key_package)
            .collect();
        Ok(self.core.add::<P>(rng, &key_packages)?.into())
    }

    /// Commits removing the members at `leaf_indices`. Pending as for [`Self::add_with_rng`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `leaf_indices` is empty, names this member, a leaf
    /// twice or no member, if a commit is pending or staged, or if the group is inactive;
    /// [`Error::Rng`] if `rng` fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_core::Error;
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// // A member cannot remove itself.
    /// assert_eq!(group.remove_with_rng(&mut rng, &[group.leaf_index()]).err(), Some(Error::InvalidParameter));
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn remove_with_rng(
        &mut self,
        rng: &mut (dyn Rng + Send),
        leaf_indices: &[u32],
    ) -> Result<Outgoing, Error> {
        Ok(self.core.remove::<P>(rng, leaf_indices)?.into())
    }

    /// Commits a fresh leaf key for this member (post-compromise security). Pending as for
    /// [`Self::add_with_rng`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if a commit is pending or staged or the group is
    /// inactive; [`Error::Rng`] if `rng` fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// let _out = group.self_update_with_rng(&mut rng)?;
    /// assert!(group.has_pending_commit());
    /// group.confirm_commit()?;
    /// assert_eq!(group.epoch(), 1);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn self_update_with_rng(&mut self, rng: &mut (dyn Rng + Send)) -> Result<Outgoing, Error> {
        Ok(self.core.self_update::<P>(rng)?.into())
    }

    /// Whether this member holds a commit it made and has neither confirmed nor discarded.
    /// After an import, it tells the application to ask the delivery service which commit
    /// won the epoch (D88 rev 1).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// assert!(!group.has_pending_commit());
    /// group.self_update_with_rng(&mut rng)?;
    /// assert!(group.has_pending_commit());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn has_pending_commit(&self) -> bool {
        self.core.has_pending_commit()
    }

    /// Applies this member's pending commit: the delivery service accepted it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if no commit is pending.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// group.self_update_with_rng(&mut rng)?;
    /// group.confirm_commit()?;
    /// assert_eq!(group.epoch(), 1);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn confirm_commit(&mut self) -> Result<(), Error> {
        self.core.confirm_commit::<P>()
    }

    /// Drops this member's pending commit: another commit won the epoch, or it was never
    /// sent. Process the winning commit afterwards.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if no commit is pending.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// group.self_update_with_rng(&mut rng)?;
    /// group.discard_commit()?;
    /// assert!(!group.has_pending_commit());
    /// assert_eq!(group.epoch(), 0);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn discard_commit(&mut self) -> Result<(), Error> {
        self.core.discard_commit::<P>()
    }

    /// Encrypts an application message to the group (an RFC 9420 `MLSMessage`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if a commit is pending or staged, the group is inactive,
    /// or `plaintext` is over 15 MiB; [`Error::Rng`] if `rng` fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// assert!(!group.encrypt_with_rng(&mut rng, b"hello")?.is_empty());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn encrypt_with_rng(
        &mut self,
        rng: &mut (dyn Rng + Send),
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.core.encrypt::<P>(rng, plaintext)
    }

    /// Processes a message from another member: decrypts an application message, keeps a
    /// proposal, or stages a commit.
    ///
    /// A commit is not applied here: inspect the [`CommitView`], then
    /// [`Self::merge_staged`] or [`Self::discard_staged`]. While a commit is staged, this
    /// returns `InvalidParameter`. While this member's own commit is pending, an incoming
    /// commit is `InvalidParameter` and left unprocessed: discard the own commit first (the
    /// delivery service orders commits; it delivers one per epoch).
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the message is over 16 MiB, does not parse, decrypt or verify,
    /// is from outside the group (external commits and proposals), is this member's own
    /// message, or carries a member without a Basic credential. [`Error::InvalidParameter`]
    /// as above, or if the group is inactive. The group is unchanged on every error.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_core::Error;
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// assert_eq!(group.process(b"not a message").err(), Some(Error::Rejected));
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn process(&mut self, message: &[u8]) -> Result<Processed, Error> {
        Ok(match self.core.process::<P>(message)? {
            ProcessedCore::Application { sender, plaintext } => {
                Processed::Application { sender, plaintext }
            }
            ProcessedCore::Proposal { sender } => Processed::Proposal { sender },
            ProcessedCore::Commit(core) => Processed::Commit(CommitView { core }),
        })
    }

    /// Applies the staged commit if every member it adds, and every member whose credential
    /// or signature key it changes, has its fingerprint in `verified` (D91). Removals and
    /// plain key updates need nothing in the list.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if a required fingerprint is missing (the commit stays staged and
    /// the epoch is unchanged) or the merge fails (the commit is dropped);
    /// [`Error::InvalidParameter`] if no commit is staged.
    ///
    /// # Security
    ///
    /// `verified` must hold fingerprints learned out of band, never ones copied from the
    /// [`CommitView`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_core::Error;
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// assert_eq!(group.merge_staged(&[]).err(), Some(Error::InvalidParameter));
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn merge_staged(&mut self, verified: &[[u8; 32]]) -> Result<(), Error> {
        self.core.merge_staged::<P>(verified)
    }

    /// Drops the staged commit. The epoch does not advance; the secret-tree state used to
    /// decrypt the commit stays consumed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if no commit is staged.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_core::Error;
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// assert_eq!(group.discard_staged().err(), Some(Error::InvalidParameter));
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn discard_staged(&mut self) -> Result<(), Error> {
        self.core.discard_staged()
    }

    /// Whether an incoming commit is staged.
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// # let update = group.self_update_with_rng(&mut rng)?;
    /// # let Processed::Commit(view) = bob_group.process(update.commit())? else {
    /// #     return Err(Error::Rejected);
    /// # };
    /// assert!(bob_group.has_staged_commit());
    /// bob_group.discard_staged()?;
    /// assert!(!bob_group.has_staged_commit());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn has_staged_commit(&self) -> bool {
        self.core.has_staged_commit()
    }

    /// The current members.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if a member has no Basic credential (lunecrypto never admits one).
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// assert_eq!(bob_group.members()?.len(), 2);
    /// assert_eq!(group.members()?[0].fingerprint(), alice_fp);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn members(&self) -> Result<Vec<Member>, Error> {
        self.core.members::<P>()
    }

    /// This member's leaf index.
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// assert_eq!(group.leaf_index(), 0);
    /// assert_eq!(bob_group.leaf_index(), 1);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn leaf_index(&self) -> u32 {
        self.core.leaf_index()
    }

    /// The current epoch (0 at creation, +1 per merged commit).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// assert_eq!(group.epoch(), 0);
    /// group.self_update_with_rng(&mut rng)?;
    /// group.confirm_commit()?;
    /// assert_eq!(group.epoch(), 1);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.core.epoch()
    }

    /// The group id.
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// assert_eq!(bob_group.group_id(), group.group_id());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn group_id(&self) -> &[u8] {
        self.core.group_id()
    }

    /// The epoch authenticator (RFC 9420 §8.7): equal for every member in the same epoch
    /// of the same group, for an out-of-band comparison.
    ///
    /// # Examples
    ///
    /// ```
    /// # use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// # use lunecrypto_core::Error;
    /// # use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    /// # type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// # let mut rng = OsRng;
    /// # let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// # let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// # let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// # let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// assert_eq!(bob_group.epoch_authenticator(), group.epoch_authenticator());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn epoch_authenticator(&self) -> Vec<u8> {
        self.core.epoch_authenticator()
    }

    /// The group's suite.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// assert_eq!(group.suite().id(), 0x0003);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.core.suite()
    }

    /// Whether this member is still in the group (false after a merged commit removed it).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// let mut rng = OsRng;
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// assert!(group.is_active());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.core.is_active()
    }

    /// Seals the group's state, signing key copy and credential as an MLS group envelope v1
    /// under `key` (D88). Allowed while this member's own commit is pending (the commit is
    /// in the state, so an import can confirm or discard it); refused while an incoming
    /// commit is staged.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if a commit is staged or the state exceeds an envelope
    /// bound; [`Error::Rng`] if `rng` fails.
    ///
    /// # Security
    ///
    /// After [`Self::add_with_rng`], [`Self::remove_with_rng`] or
    /// [`Self::self_update_with_rng`], export and persist before sending the commit, so a
    /// crash leaves a state that knows about it.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_core::aead::XChaCha20Poly1305Key;
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// type G = Group<RustCryptoMls, XChaCha20Poly1305>;
    /// let mut rng = OsRng;
    /// let key = XChaCha20Poly1305Key::from_bytes([7; 32]);
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let group = G::create_with_rng(&mut rng, &alice)?;
    /// let envelope = group.export_with_rng(&mut rng, &key)?;
    /// assert_eq!(G::import(&key, &envelope)?.group_id(), group.group_id());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn export_with_rng(
        &self,
        rng: &mut (dyn Rng + Send),
        key: &XChaCha20Poly1305Key,
    ) -> Result<Vec<u8>, Error> {
        if self.core.has_staged_commit() {
            return Err(Error::InvalidParameter);
        }
        let credentials = self.core.credentials();
        let fields = Fields {
            signing_seed: Secret::from_bytes(*credentials.key().expose_secret()),
            identity: credentials.identity().to_vec(),
            group_id: Some(self.core.group_id().to_vec()),
        };
        envelope::encode::<E>(Kind::Group, &fields, self.core.store(), key, rng)
    }

    /// Opens a group envelope made by [`Self::export_with_rng`].
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure (wrong key, not a group envelope, any
    /// malformation, a state that does not load), never saying which.
    ///
    /// # Security
    ///
    /// Opens key material, so the result holds private keys: keep the `key` and the envelope
    /// away from logs. An old envelope used again resurrects old state; store only the latest.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::aead::XChaCha20Poly1305Key;
    /// use lunecrypto_mls::{Client, Group};
    ///
    /// type G = Group<RustCryptoMls, XChaCha20Poly1305>;
    /// let mut rng = OsRng;
    /// let key = XChaCha20Poly1305Key::from_bytes([7; 32]);
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"alice")?;
    /// let group = G::create_with_rng(&mut rng, &alice)?;
    /// let envelope = group.export_with_rng(&mut rng, &key)?;
    /// assert_eq!(G::import(&key, &envelope)?.epoch(), 0);
    /// // A wrong key, and any modified byte, give `Rejected` and nothing more.
    /// let other = XChaCha20Poly1305Key::from_bytes([8; 32]);
    /// assert_eq!(G::import(&other, &envelope).err(), Some(Error::Rejected));
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn import(key: &XChaCha20Poly1305Key, envelope: &[u8]) -> Result<Self, Error> {
        let (fields, store) = envelope::decode::<E>(Kind::Group, envelope, key)?;
        let group_id = fields.group_id.ok_or(Error::Rejected)?;
        let signing_key = Ed25519SigningKey::from_bytes(*fields.signing_seed.expose_secret());
        let credentials =
            Credentials::new::<P>(signing_key, &fields.identity).map_err(|_| Error::Rejected)?;
        Ok(Self::wrap(GroupCore::load(credentials, &group_id, store)?))
    }
}
