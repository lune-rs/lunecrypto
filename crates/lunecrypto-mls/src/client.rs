//! The `Client` handle (one identity, its signing key and unused key packages) and
//! `PendingJoin` (a processed Welcome, not yet accepted). D87, D91.

use core::fmt;
use core::marker::PhantomData;

use lunecrypto_core::aead::{Aead, XChaCha20Poly1305Key};
use lunecrypto_core::sign::Ed25519SigningKey;
use lunecrypto_core::{Error, MlsPrimitives, Rng, Secret};

use crate::envelope::{self, Fields, Kind};
use crate::group::Group;
use crate::openmls::group::{ClientCore, Credentials, JoinCore};
use crate::trust::{Member, Suite};

/// An MLS client: one application identity (the Basic credential, 1 to 1024 bytes), one
/// Ed25519 signing key, and the store of its unused key packages.
///
/// `P` is the backend's primitive bundle; `E` the XChaCha20-Poly1305 AEAD of its state
/// envelopes. The facade fixes both.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
/// use lunecrypto_mls::Client;
///
/// let mut rng = OsRng;
/// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
/// let key_packages = bob.key_packages_with_rng(&mut rng, 2)?;
/// assert_eq!(key_packages.len(), 2);
/// assert_eq!(bob.key_package_count(), 2);
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub struct Client<P, E> {
    core: ClientCore,
    types: PhantomData<fn() -> (P, E)>,
}

impl<P, E> fmt::Debug for Client<P, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Client { .. }")
    }
}

impl<P: MlsPrimitives, E: Aead<Key = XChaCha20Poly1305Key>> Client<P, E> {
    /// A new client with a fresh signing key for `identity`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `identity` is empty or longer than 1024 bytes;
    /// [`Error::Rng`] if `rng` fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::Client;
    ///
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut OsRng, b"alice")?;
    /// assert_eq!(alice.identity(), b"alice");
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn generate_with_rng(rng: &mut (dyn Rng + Send), identity: &[u8]) -> Result<Self, Error> {
        Ok(Self::wrap(ClientCore::generate::<P>(rng, identity)?))
    }

    const fn wrap(core: ClientCore) -> Self {
        Self {
            core,
            types: PhantomData,
        }
    }

    pub(crate) const fn core(&self) -> &ClientCore {
        &self.core
    }

    /// The application identity.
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
    /// assert_eq!(alice.identity(), b"alice");
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn identity(&self) -> &[u8] {
        self.core.credentials().identity()
    }

    /// This client's member fingerprint (D91): what the other members compare before adding
    /// it, or before accepting a Welcome it sent. Share it out of band.
    ///
    /// # Errors
    ///
    /// None in practice: the identity is at most 1024 bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::Client;
    ///
    /// let alice = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut OsRng, b"alice")?;
    /// assert_eq!(alice.fingerprint()?.len(), 32);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn fingerprint(&self) -> Result<[u8; 32], Error> {
        self.core.credentials().fingerprint::<P>()
    }

    /// `n` new one-time key packages in the default suite (`0x0003`), as RFC 9420
    /// `MLSMessage` bytes to publish. They stay in this client until a Welcome uses one or
    /// [`Self::forget_key_packages_before`] deletes it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if the client would hold more than 2048 unused key
    /// packages (none is made); [`Error::Rng`] if `rng` fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::Client;
    ///
    /// let mut rng = OsRng;
    /// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
    /// assert_eq!(bob.key_packages_with_rng(&mut rng, 3)?.len(), 3);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn key_packages_with_rng(
        &mut self,
        rng: &mut (dyn Rng + Send),
        n: usize,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.core.key_packages::<P>(rng, Suite::default(), n)
    }

    /// [`Self::key_packages_with_rng`] in `suite`: only to join a group that uses
    /// `0x0001`.
    ///
    /// # Errors
    ///
    /// As [`Self::key_packages_with_rng`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Suite, parse_key_package};
    ///
    /// let mut rng = OsRng;
    /// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
    /// let kp = bob
    ///     .key_packages_for_suite_with_rng(&mut rng, Suite::X25519Aes128GcmSha256Ed25519, 1)?
    ///     .remove(0);
    /// assert_eq!(parse_key_package::<RustCryptoMls>(&kp)?.suite().id(), 0x0001);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn key_packages_for_suite_with_rng(
        &mut self,
        rng: &mut (dyn Rng + Send),
        suite: Suite,
        n: usize,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.core.key_packages::<P>(rng, suite, n)
    }

    /// The number of unused key packages this client holds.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::Client;
    ///
    /// let bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut OsRng, b"bob")?;
    /// assert_eq!(bob.key_package_count(), 0);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn key_package_count(&self) -> usize {
        self.core.key_package_count()
    }

    /// Deletes every unused key package whose lifetime starts before `not_before` (seconds
    /// since the Unix epoch) and returns how many. A key package made at time `t` starts its
    /// lifetime at `t - 3600` (openmls backdates by one hour); `u64::MAX` deletes all.
    ///
    /// This is how a client that reached the 2048 cap makes room. A Welcome that uses a
    /// deleted key package can no longer be joined.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if a stored key package does not deserialize;
    /// [`Error::InvalidParameter`] if the store fails. Nothing is deleted then.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::Client;
    ///
    /// let mut rng = OsRng;
    /// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
    /// bob.key_packages_with_rng(&mut rng, 2)?;
    /// assert_eq!(bob.forget_key_packages_before(u64::MAX)?, 2);
    /// assert_eq!(bob.key_package_count(), 0);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn forget_key_packages_before(&mut self, not_before: u64) -> Result<usize, Error> {
        self.core.forget_key_packages_before(not_before)
    }

    /// Processes a Welcome that adds this client through one of its key packages. The client
    /// is not changed: [`PendingJoin::accept`] does that, after the inviter's fingerprint is
    /// checked.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the Welcome is over 2 MiB or its group information is over
    /// 512 KiB ([`MAX_MLS_INFO_LEN`](lunecrypto_core::hpke_suite::MAX_MLS_INFO_LEN), D142),
    /// does not parse, names none of this client's key packages, does not decrypt or verify,
    /// is in an unsupported suite, or carries a member without a Basic credential. A group
    /// whose invitation carries more than that, as a larger group made by another
    /// implementation can, cannot be joined. [`Error::Rng`] if `rng` fails.
    ///
    /// # Security
    ///
    /// Takes untrusted input, and decodes two parts of it before the sender can be checked.
    /// The list of new members needs no key package of this client: a 2 MiB Welcome of empty
    /// entries costs about 57 MB of memory and 35 ms. The ratchet tree needs one: with both
    /// parts at their limits a call costs about 176 MB and 0.1 s, and other tree shapes take
    /// about 0.24 s with less memory (measured on a Mac mini, release build, whole process).
    /// A longer Welcome and any other type of message are refused before they are decoded.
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
    /// assert_eq!(pending.inviter().identity(), b"alice");
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn join_with_rng(
        &self,
        rng: &mut (dyn Rng + Send),
        welcome: &[u8],
    ) -> Result<PendingJoin<P, E>, Error> {
        Ok(PendingJoin {
            core: self.core.join::<P>(rng, welcome)?,
            types: PhantomData,
        })
    }

    /// Seals this client (signing key, identity, unused key packages) as an MLS client
    /// envelope v1 under `key` (D88).
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` fails; [`Error::InvalidParameter`] if the state exceeds an
    /// envelope bound.
    ///
    /// # Security
    ///
    /// Persist the export taken after every change (new key packages, a join) before acting
    /// on its output: an old export resurrects used key packages.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_core::aead::XChaCha20Poly1305Key;
    /// use lunecrypto_mls::Client;
    ///
    /// type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// let mut rng = OsRng;
    /// let key = XChaCha20Poly1305Key::from_bytes([7; 32]);
    /// let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// let envelope = alice.export_with_rng(&mut rng, &key)?;
    /// let again = C::import(&key, &envelope)?;
    /// assert_eq!(again.fingerprint()?, alice.fingerprint()?);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn export_with_rng(
        &self,
        rng: &mut (dyn Rng + Send),
        key: &XChaCha20Poly1305Key,
    ) -> Result<Vec<u8>, Error> {
        let credentials = self.core.credentials();
        let fields = Fields {
            signing_seed: Secret::from_bytes(*credentials.key().expose_secret()),
            identity: credentials.identity().to_vec(),
            group_id: None,
        };
        envelope::encode::<E>(Kind::Client, &fields, self.core.store(), key, rng)
    }

    /// Opens a client envelope made by [`Self::export_with_rng`].
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure: wrong key, not a client envelope, any
    /// malformation (D88), never saying which.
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
    /// use lunecrypto_mls::Client;
    ///
    /// type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// let mut rng = OsRng;
    /// let key = XChaCha20Poly1305Key::from_bytes([7; 32]);
    /// let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// let envelope = alice.export_with_rng(&mut rng, &key)?;
    /// assert_eq!(C::import(&key, &envelope)?.identity(), b"alice");
    /// // A wrong key, and any modified byte, give `Rejected` and nothing more.
    /// let other = XChaCha20Poly1305Key::from_bytes([8; 32]);
    /// assert_eq!(C::import(&other, &envelope).err(), Some(Error::Rejected));
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn import(key: &XChaCha20Poly1305Key, envelope: &[u8]) -> Result<Self, Error> {
        let (fields, store) = envelope::decode::<E>(Kind::Client, envelope, key)?;
        let signing_key = Ed25519SigningKey::from_bytes(*fields.signing_seed.expose_secret());
        let credentials =
            Credentials::new::<P>(signing_key, &fields.identity).map_err(|_| Error::Rejected)?;
        Ok(Self::wrap(ClientCore::from_parts(credentials, store)))
    }

    pub(crate) const fn core_mut(&mut self) -> &mut ClientCore {
        &mut self.core
    }
}

/// A Welcome processed by [`Client::join_with_rng`] and not yet accepted: shows who sent it
/// and who is in the group, so the application can decide (D91).
///
/// The joiner verifies only the inviter, the signer of the group information. Every other
/// member is on the inviter's word: the inviter added them through its own
/// [`TrustedKeyPackage::verify`](crate::TrustedKeyPackage::verify) gate. An application that
/// wants the whole roster checked compares [`Self::members`] with its directory before
/// accepting.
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
/// assert_eq!(pending.members().len(), 2);
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub struct PendingJoin<P, E> {
    core: JoinCore,
    types: PhantomData<fn() -> (P, E)>,
}

impl<P, E> fmt::Debug for PendingJoin<P, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingJoin { .. }")
    }
}

impl<P: MlsPrimitives, E: Aead<Key = XChaCha20Poly1305Key>> PendingJoin<P, E> {
    /// The member who sent the Welcome (signed the group information).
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
    /// assert_eq!(pending.inviter().identity(), b"alice");
    /// assert_eq!(pending.inviter().fingerprint(), alice_fp);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn inviter(&self) -> &Member {
        self.core.inviter()
    }

    /// Every member of the group, this client included.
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
    /// let mut identities: Vec<&[u8]> = pending.members().iter().map(|m| m.identity()).collect();
    /// identities.sort();
    /// assert_eq!(identities, [&b"alice"[..], &b"bob"[..]]);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn members(&self) -> &[Member] {
        self.core.members()
    }

    /// Joins the group if the inviter's fingerprint equals `expected_inviter` (learned out
    /// of band, compared in constant time). Only after the group is built is the key
    /// package deleted from `client`: export `client` and persist it before using the
    /// group.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the fingerprint differs (the pending join stays usable) or the
    /// group cannot be built; [`Error::InvalidParameter`] if `client` is not the client
    /// that processed the Welcome, or the join was already accepted. `client` is unchanged
    /// on every error.
    ///
    /// # Security
    ///
    /// `expected_inviter` must come from out of band, never from the Welcome.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, Group, TrustedKeyPackage, parse_key_package};
    ///
    /// type C = Client<RustCryptoMls, XChaCha20Poly1305>;
    /// let mut rng = OsRng;
    /// let alice = C::generate_with_rng(&mut rng, b"alice")?;
    /// let mut bob = C::generate_with_rng(&mut rng, b"bob")?;
    /// // Both fingerprints are exchanged out of band.
    /// let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    ///
    /// let kp = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// let mut group = Group::create_with_rng(&mut rng, &alice)?;
    /// let trusted = TrustedKeyPackage::verify(parse_key_package::<RustCryptoMls>(&kp)?, &bob_fp)?;
    /// let out = group.add_with_rng(&mut rng, &[trusted])?;
    /// group.confirm_commit()?;
    ///
    /// let welcome = out.welcome().ok_or(lunecrypto_core::Error::Rejected)?;
    /// let mut pending = bob.join_with_rng(&mut rng, welcome)?;
    /// let bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// assert_eq!(bob_group.epoch_authenticator(), group.epoch_authenticator());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn accept(
        &mut self,
        client: &mut Client<P, E>,
        expected_inviter: &[u8; 32],
    ) -> Result<Group<P, E>, Error> {
        let core = self.core.accept::<P>(client.core_mut(), expected_inviter)?;
        Ok(Group::wrap(core))
    }
}
