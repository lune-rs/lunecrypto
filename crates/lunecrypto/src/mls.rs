//! End-to-end encrypted groups: MLS (RFC 9420) for two or more members, with members who
//! join and leave over time.
//!
//! A [`Client`] is one identity (an application name, an Ed25519 signing key) and the key
//! packages it has published. A [`Group`] is one group's state held by one member. A
//! [`PendingJoin`] is a Welcome that a client has processed and not yet accepted. One member
//! creates a group with [`Group::create`], adds the others with [`Group::add`] (which needs
//! each one's published key package, checked against a fingerprint you learned out of band),
//! sends the commit to the group and the Welcome to the new members through a delivery
//! service, and everyone encrypts and decrypts with [`Group::encrypt`] and
//! [`Group::process`]. Members join with [`Client::join`] and [`PendingJoin::accept`], leave
//! or are removed with [`Group::remove`], and refresh their keys with [`Group::self_update`].
//! Key packages, Welcomes, commits and application messages are plain RFC 9420 `MLSMessage`
//! bytes, so another MLS implementation can read them. The state you persist
//! ([`Client::export`], [`Group::export`]) is lunecrypto's own encrypted envelope, suite id
//! `0x0005`.
//!
//! The protocol engine is `openmls` 0.10.0, run over a provider built on lunecrypto's own
//! primitives. The default cipher suite is `0x0003`
//! (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`); `0x0001`, the suite RFC 9420
//! requires every implementation to support, is accepted to join and interoperate with groups
//! that use it. See [`Suite`].
//!
//! # What this does not give you
//!
//! - **It is not post-quantum.** Both suites use X25519 and Ed25519. A recording of the
//!   traffic can be read by a later quantum computer, and a quantum adversary can forge
//!   signatures. NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it
//!   after 2027; ML-DSA is the replacement, which MLS here does not offer. The same notice
//!   deprecates all other elliptic curves smaller than 384 bits, so both suites are affected.
//!   For two parties who need post-quantum confidentiality use `session` (PQXDH with
//!   ML-KEM-1024); no MLS cipher suite with a post-quantum key exchange has an assigned code
//!   point yet, so none ships here. What an application does about it, today and later:
//!   `docs/guide/security.md`, "Moving sessions and groups off Ed25519".
//! - **It is unaudited glue over a library with a reported audit.** The provider that connects
//!   openmls to lunecrypto's primitives, the trust gates and the state envelopes are
//!   lunecrypto's own and have had no outside review. openmls's project reports an independent
//!   audit (SRLabs, published 2026-05-27) of a commit from October 2025, so it is not shown
//!   to cover 0.10.0 (`docs/guide/security.md`).
//! - **Fingerprints are yours to bring.** MLS authenticates keys, not people. Every trust
//!   decision here takes the fingerprint of the other party that you learned out of band (in
//!   person, from a directory you trust) and lunecrypto compares it: [`TrustedKeyPackage::verify`]
//!   before an add, [`PendingJoin::accept`] before a join and [`Group::merge_staged`] before an
//!   incoming commit that adds a member or changes one's key. Never read a fingerprint from the
//!   object it is meant to check. [`member_fingerprint`] and [`Client::fingerprint`] compute them.
//! - **A joiner verifies the inviter, not the roster.** [`PendingJoin::accept`] compares the
//!   fingerprint of the member who sent the Welcome. Every other member is on the inviter's
//!   word: the inviter added each of them through its own [`TrustedKeyPackage::verify`]. To
//!   check the whole roster, compare [`PendingJoin::members`] with your directory before
//!   calling `accept`; [`Group::members`] shows the same list afterwards.
//! - **The delivery service orders commits.** A group moves one epoch per commit, and two
//!   commits made from the same epoch conflict. The service that carries the messages must
//!   accept one commit per epoch and deliver them in order; members whose commit lost call
//!   [`Group::discard_commit`] and process the winner. Messages of an earlier epoch cannot be
//!   read once the group has moved on (`max_past_epochs` is 0, for forward secrecy).
//! - **Groups hold up to 1000 members, and an invitation holds at most 512 KiB of group
//!   information.** [`Group::add`] refuses, with `InvalidParameter` and the group unchanged,
//!   a commit that would take the group past 1000 members or make the group information in
//!   the Welcome longer than 512 KiB. That information holds the whole ratchet tree, with
//!   every member's identity, and grows as members commit. When one member adds everyone at
//!   once, 1000 members fit with identities of up to 356 bytes, and 439 members with
//!   identities of 1024 bytes; once every member has committed, 1000 members fit with
//!   identities of up to about 270 bytes. [`Client::join`] applies the same 512 KiB,
//!   so a larger group made by another implementation cannot be joined.
//!   [`Group::process`] does not count members. The work of one `add` grows with the number
//!   of new members times the size of the group. Update every member before a group grows
//!   large: a peer still on lunecrypto 1.0.0 cannot join once the group information in the
//!   Welcome is over 65530 bytes. With identities of 10 bytes that is about 245 members in
//!   a group where every member has committed, and about 360 in one that a single member
//!   filled at once. 1.0.0 members already in the group stay in it, but cannot add members.
//! - **No external commits, external proposals or pre-shared keys.** Every commit carries its
//!   proposals inline, handshake messages are encrypted, and credentials are Basic ones. An
//!   incoming external commit or proposal is `Rejected`.
//! - **openmls reads the clock.** Key-package lifetimes (valid from one hour before they are
//!   made, for about 84 days) and some stored timestamps come from the system clock, and openmls
//!   encrypts update-path nodes on several threads on native targets. So key packages, commits,
//!   Welcomes, messages and exports are not reproducible under an injected [`Rng`], though every
//!   byte of randomness is drawn from it.
//! - **Untrusted input reaches a large parser.** The size (key packages 1 MiB, Welcomes 2 MiB,
//!   commits and other group messages 16 MiB) and the message type are checked before parsing,
//!   and every failure is `Rejected` without a reason, but the parser is openmls's.
//!   [`Client::join`] says what a hostile Welcome costs.
//!
//! # State: persist before you act
//!
//! Every call that changes state needs its state stored again before you act on its output,
//! and an old copy must never be used again (it would reuse keys and resurrect used key
//! packages). Replace the stored copy atomically.
//!
//! - After [`Client::key_packages`] and after [`PendingJoin::accept`]: store [`Client::export`]
//!   (a join spends the key package it used).
//! - After [`PendingJoin::accept`] and after every [`Group::encrypt`], [`Group::process`] and
//!   [`Group::merge_staged`]: store [`Group::export`].
//! - After [`Group::add`], [`Group::remove`] and [`Group::self_update`]: store
//!   [`Group::export`] **before** sending the commit and Welcome. The commit stays pending
//!   (it is part of the stored state) until the delivery service accepts it:
//!   [`Group::confirm_commit`] applies it, [`Group::discard_commit`] drops it.
//!
//! # Recovering from a crash
//!
//! A restarted member imports its stored state. [`Group::has_pending_commit`] then tells it
//! that it made a commit it never resolved. It asks the delivery service which commit won that
//! epoch: if its own was accepted it calls [`Group::confirm_commit`] and reaches the same epoch
//! as the others; if another commit won, or it sent nothing, it calls
//! [`Group::discard_commit`] and processes the winner. The outgoing commit and Welcome bytes
//! are not stored, so a member that crashed after storing and before sending discards and
//! commits again. An incoming commit that was staged but not merged needs no recovery: the
//! stored state predates it, and the delivery service delivers the same message again.
//! [`Group::export`] refuses while an incoming commit is staged.
//!
//! # When to use
//!
//! For a conversation of two or more parties that changes membership over time: group chat,
//! multi-device accounts (one member per device), shared documents. Each message has forward
//! secrecy and the group heals after a member's keys are compromised once that member
//! updates ([`Group::self_update`]).
//!
//! # When not to use
//!
//! Not for two parties who need post-quantum confidentiality or who may be offline when the
//! conversation starts (use `session`), not for one message to a public key
//! ([`sealed`](crate::sealed)), and not where you cannot store state durably and atomically.
//! Not where the application cannot obtain the other members' fingerprints out of band: the
//! trust gates cannot be skipped.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::Error;
//! use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
//!
//! # fn main() -> Result<(), Error> {
//! let alice = Client::generate(b"alice")?;
//! let mut bob = Client::generate(b"bob")?;
//! // The fingerprints come from a directory both sides trust, never from the objects below.
//! // This example reads them off the clients to stay short.
//! let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
//!
//! // Bob publishes a key package; Alice creates a group and adds him, if his fingerprint matches.
//! let key_package = bob.key_packages(1)?.remove(0);
//! let mut group = Group::create(&alice)?;
//! let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
//! let out = group.add(&[trusted])?;
//! // (store Alice's `group.export(..)` here, then send `out.commit()` and `out.welcome()`)
//! group.confirm_commit()?;
//!
//! // Bob processes the Welcome, checks who invited him, and joins.
//! let welcome = out.welcome().ok_or(Error::Rejected)?;
//! let mut pending = bob.join(welcome)?;
//! let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
//! assert_eq!(bob_group.epoch_authenticator(), group.epoch_authenticator());
//!
//! // Both sides talk.
//! let message = group.encrypt(b"hello bob")?;
//! let Processed::Application { plaintext, .. } = bob_group.process(&message)? else {
//!     return Err(Error::Rejected);
//! };
//! assert_eq!(plaintext.expose_secret(), b"hello bob");
//! # Ok(())
//! # }
//! ```
//!
//! The engine's types are not reachable from here:
//!
//! ```compile_fail
//! use lunecrypto::mls::openmls;
//! ```
//!
//! A key package is trusted only through [`TrustedKeyPackage::verify`]; there is no default or
//! other constructor:
//!
//! ```compile_fail,E0599
//! use lunecrypto::mls::TrustedKeyPackage;
//!
//! let _ = TrustedKeyPackage::default();
//! ```

use alloc::vec::Vec;

use lunecrypto_backend_rustcrypto as backend;
use lunecrypto_mls as inner;

pub use lunecrypto_mls::{
    CommitView, KeyPackageInfo, Member, Outgoing, Processed, Suite, TrustedKeyPackage,
};

use crate::Error;
use crate::aead::Key;
use crate::rng::{OsRng, Rng};

/// The primitive bundle and the envelope AEAD this facade runs the MLS crate with. Private:
/// the public types below hide them.
type Primitives = backend::RustCryptoMls;
type EnvelopeAead = backend::XChaCha20Poly1305;

/// The member fingerprint of an identity and an Ed25519 public key: 32 bytes,
/// `SHA-256("lunecrypto-mls-member-v1" ‖ u32be(len identity) ‖ identity ‖ u16be(0x0807) ‖
/// public key)`. Show it to the other members, or publish it in a directory they trust, so
/// they can pass it to [`TrustedKeyPackage::verify`], [`PendingJoin::accept`] or
/// [`Group::merge_staged`].
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `identity` is longer than `u32::MAX` bytes.
///
/// # Security
///
/// Public data. The fingerprint is only as good as the channel you compare it over: read it
/// aloud, scan it, or take it from a directory the group's delivery service cannot change.
///
/// # Examples
///
/// ```
/// use lunecrypto::mls::{Client, member_fingerprint};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let alice = Client::generate(b"alice")?;
/// let fingerprint = member_fingerprint(b"alice", &[7u8; 32])?;
/// assert_eq!(fingerprint.len(), 32);
/// // The same identity with another key has another fingerprint.
/// assert_ne!(fingerprint, alice.fingerprint()?);
/// # Ok(())
/// # }
/// ```
pub fn member_fingerprint(identity: &[u8], signature_key: &[u8; 32]) -> Result<[u8; 32], Error> {
    inner::member_fingerprint::<Primitives>(identity, signature_key)
}

/// Parses and validates a key package (an RFC 9420 `MLSMessage` carrying a `KeyPackage`):
/// size cap (1 MiB), self-signature, leaf signature, lifetime against the clock, protocol
/// version, supported suite, Basic credential with an Ed25519 key. The result is not yet
/// trusted: pass it to [`TrustedKeyPackage::verify`] with a fingerprint learned out of band.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure, never saying which.
///
/// # Security
///
/// Takes untrusted input. A valid key package proves only that its owner holds the signing
/// key inside it; who that owner is comes from out of band.
///
/// # Examples
///
/// ```
/// use lunecrypto::mls::{Client, parse_key_package};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let mut bob = Client::generate(b"bob")?;
/// let key_package = bob.key_packages(1)?.remove(0);
/// let info = parse_key_package(&key_package)?;
/// assert_eq!(info.identity(), b"bob");
/// assert_eq!(info.fingerprint(), bob.fingerprint()?);
/// assert!(parse_key_package(&key_package[..key_package.len() - 1]).is_err());
/// # Ok(())
/// # }
/// ```
pub fn parse_key_package(bytes: &[u8]) -> Result<KeyPackageInfo, Error> {
    inner::parse_key_package::<Primitives>(bytes)
}

/// An MLS client: one application identity (1 to 1024 bytes, a Basic credential), one Ed25519
/// signing key, and the key packages it has made and not yet used.
///
/// There is no `Clone`: two live copies would each spend the same key packages. Persist it
/// with [`Client::export`] and restore it with [`Client::import`].
///
/// # Security
///
/// Holds a private signing key, zeroized on drop, with a redacted `Debug`. A copy of its export
/// is a copy of the identity.
///
/// # Examples
///
/// ```
/// use lunecrypto::mls::Client;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let mut bob = Client::generate(b"bob")?;
/// assert_eq!(bob.key_packages(2)?.len(), 2);
/// assert_eq!(bob.key_package_count(), 2);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Client(inner::Client<Primitives, EnvelopeAead>);

impl Client {
    /// A new client with a fresh signing key for `identity`, drawn from the operating system's
    /// randomness.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `identity` is empty or longer than 1024 bytes.
    /// - [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// # Security
    ///
    /// Returns key material. Export it ([`Client::export`]) and store it somewhere protected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::Client;
    ///
    /// # fn main() -> Result<(), Error> {
    /// let alice = Client::generate(b"alice")?;
    /// assert_eq!(alice.identity(), b"alice");
    /// assert_eq!(Client::generate(b"").map(|_| ()), Err(Error::InvalidParameter));
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate(identity: &[u8]) -> Result<Self, Error> {
        Self::generate_with_rng(&mut OsRng, identity)
    }

    /// [`Client::generate`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// As [`Client::generate`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The signing key is only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::Client;
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate_with_rng(&mut OsRng, b"alice")?;
    /// assert_eq!(alice.identity(), b"alice");
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate_with_rng(rng: &mut (dyn Rng + Send), identity: &[u8]) -> Result<Self, Error> {
        inner::Client::generate_with_rng(rng, identity).map(Self)
    }

    /// The application identity.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::Client;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// assert_eq!(Client::generate(b"alice")?.identity(), b"alice");
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn identity(&self) -> &[u8] {
        self.0.identity()
    }

    /// This client's member fingerprint: what the other members compare before adding it, or
    /// before accepting a Welcome it sent. Share it out of band.
    ///
    /// # Errors
    ///
    /// None in practice: the identity is at most 1024 bytes.
    ///
    /// # Security
    ///
    /// Public data. The other side must learn it through a channel the delivery service does
    /// not control.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, member_fingerprint};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// assert_eq!(alice.fingerprint()?.len(), 32);
    /// assert_ne!(alice.fingerprint()?, member_fingerprint(b"alice", &[0; 32])?);
    /// # Ok(())
    /// # }
    /// ```
    pub fn fingerprint(&self) -> Result<[u8; 32], Error> {
        self.0.fingerprint()
    }

    /// `n` new one-time key packages in the default suite (`0x0003`), as RFC 9420 `MLSMessage`
    /// bytes to publish. Each stays in this client until a Welcome uses it or
    /// [`Client::forget_key_packages_before`] deletes it. A key package is valid from one hour
    /// before it is made for about 84 days; publish new ones before the last expires.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if the client would hold more than 2048 unused key
    ///   packages (none is made).
    /// - [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// # Security
    ///
    /// The private halves stay in the client. Store [`Client::export`] after this call, or the
    /// published key packages cannot be joined after a restart. Hand each key package out once.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::Client;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let mut bob = Client::generate(b"bob")?;
    /// assert_eq!(bob.key_packages(3)?.len(), 3);
    /// assert_eq!(bob.key_package_count(), 3);
    /// # Ok(())
    /// # }
    /// ```
    pub fn key_packages(&mut self, n: usize) -> Result<Vec<Vec<u8>>, Error> {
        self.key_packages_with_rng(&mut OsRng, n)
    }

    /// [`Client::key_packages`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// As [`Client::key_packages`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The one-time keys are only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::Client;
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let mut bob = Client::generate(b"bob")?;
    /// assert_eq!(bob.key_packages_with_rng(&mut OsRng, 2)?.len(), 2);
    /// # Ok(())
    /// # }
    /// ```
    pub fn key_packages_with_rng(
        &mut self,
        rng: &mut (dyn Rng + Send),
        n: usize,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.0.key_packages_with_rng(rng, n)
    }

    /// [`Client::key_packages`] in `suite`: only to join a group that uses `0x0001`.
    ///
    /// # Errors
    ///
    /// As [`Client::key_packages`].
    ///
    /// # Security
    ///
    /// As [`Client::key_packages`]. Neither suite is post-quantum.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Suite, parse_key_package};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let mut bob = Client::generate(b"bob")?;
    /// let key_package = bob
    ///     .key_packages_for_suite(Suite::X25519Aes128GcmSha256Ed25519, 1)?
    ///     .remove(0);
    /// assert_eq!(parse_key_package(&key_package)?.suite().id(), 0x0001);
    /// # Ok(())
    /// # }
    /// ```
    pub fn key_packages_for_suite(
        &mut self,
        suite: Suite,
        n: usize,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.key_packages_for_suite_with_rng(&mut OsRng, suite, n)
    }

    /// [`Client::key_packages_for_suite`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// As [`Client::key_packages_for_suite`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The one-time keys are only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Suite};
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let mut bob = Client::generate(b"bob")?;
    /// let suite = Suite::X25519Aes128GcmSha256Ed25519;
    /// assert_eq!(bob.key_packages_for_suite_with_rng(&mut OsRng, suite, 1)?.len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn key_packages_for_suite_with_rng(
        &mut self,
        rng: &mut (dyn Rng + Send),
        suite: Suite,
        n: usize,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.0.key_packages_for_suite_with_rng(rng, suite, n)
    }

    /// The number of unused key packages this client holds.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::Client;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let bob = Client::generate(b"bob")?;
    /// assert_eq!(bob.key_package_count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn key_package_count(&self) -> usize {
        self.0.key_package_count()
    }

    /// Deletes every unused key package whose validity starts before `not_before` (seconds
    /// since the Unix epoch) and returns how many. A key package made at time `t` is valid from
    /// `t - 3600` (openmls backdates by one hour), so to drop the key packages made more than
    /// 30 days ago, pass `now - 30 * 24 * 60 * 60`; `u64::MAX` deletes all of them.
    ///
    /// This is how a client that reached the 2048 cap makes room. A Welcome that uses a
    /// deleted key package can no longer be joined.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if a stored key package does not deserialize;
    /// [`Error::InvalidParameter`] if the store fails. Nothing is deleted then.
    ///
    /// # Security
    ///
    /// Deleting a key package destroys its private keys, which is what limits how long a
    /// compromise of the client reveals. Store [`Client::export`] afterwards.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::{SystemTime, UNIX_EPOCH};
    ///
    /// use lunecrypto::mls::Client;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let mut bob = Client::generate(b"bob")?;
    /// bob.key_packages(2)?;
    /// let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    /// // Nothing made just now is 30 days old, so nothing is deleted.
    /// let thirty_days = 30 * 24 * 60 * 60;
    /// assert_eq!(bob.forget_key_packages_before(now.saturating_sub(thirty_days))?, 0);
    /// assert_eq!(bob.key_package_count(), 2);
    /// // `u64::MAX` deletes every unused key package.
    /// assert_eq!(bob.forget_key_packages_before(u64::MAX)?, 2);
    /// assert_eq!(bob.key_package_count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    pub fn forget_key_packages_before(&mut self, not_before: u64) -> Result<usize, Error> {
        self.0.forget_key_packages_before(not_before)
    }

    /// Processes a Welcome that adds this client through one of its key packages. The client
    /// is not changed: [`PendingJoin::accept`] does that, after the inviter's fingerprint is
    /// checked.
    ///
    /// # Errors
    ///
    /// - [`Error::Rejected`] if the Welcome is over 2 MiB or its group information is over
    ///   512 KiB, does not parse, names none of this client's key packages, does not decrypt
    ///   or verify, is in an unsupported suite, or carries a member without a Basic
    ///   credential.
    /// - [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// # Security
    ///
    /// Takes untrusted input. Nothing in a Welcome is trustworthy until
    /// [`PendingJoin::accept`] has compared the inviter's fingerprint. Two parts are decoded
    /// before the sender can be checked, so a hostile Welcome costs memory and time:
    ///
    /// - The list of new members, from anyone: a 2 MiB Welcome of empty entries costs about
    ///   57 MB and 35 ms.
    /// - The ratchet tree, from anyone who holds one of your key packages: with both parts at
    ///   their limits a call costs about 176 MB and 0.1 s, and other tree shapes take about
    ///   0.24 s with less memory.
    ///
    /// These were measured on a Mac mini (release build, whole process). A longer Welcome and
    /// any other type of message are refused before they are decoded.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// assert_eq!(pending.inviter().identity(), b"alice");
    /// # Ok(())
    /// # }
    /// ```
    pub fn join(&self, welcome: &[u8]) -> Result<PendingJoin, Error> {
        self.join_with_rng(&mut OsRng, welcome)
    }

    /// [`Client::join`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// As [`Client::join`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// Takes untrusted input; see [`Client::join`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::rng::OsRng;
    ///
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// let pending = bob.join_with_rng(&mut OsRng, welcome)?;
    /// assert_eq!(pending.members().len(), 2);
    /// # Ok(())
    /// # }
    /// ```
    pub fn join_with_rng(
        &self,
        rng: &mut (dyn Rng + Send),
        welcome: &[u8],
    ) -> Result<PendingJoin, Error> {
        self.0.join_with_rng(rng, welcome).map(PendingJoin)
    }

    /// Exports the client (signing key, identity, unused key packages) as an encrypted
    /// envelope (MLS client envelope v1) under `key`.
    ///
    /// # Errors
    ///
    /// - [`Error::Rng`] if the operating system's randomness source failed (the box nonce).
    /// - [`Error::InvalidParameter`] if the state exceeds an envelope bound.
    ///
    /// # Security
    ///
    /// The envelope holds the signing key and every unused key package's private keys: store it
    /// under a key only this party holds, and replace the stored copy atomically after every
    /// [`Client::key_packages`] and every [`PendingJoin::accept`], before acting on their
    /// output. An old copy resurrects used key packages.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead;
    /// use lunecrypto::mls::Client;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = aead::generate_key()?;
    /// let alice = Client::generate(b"alice")?;
    /// let envelope = alice.export(&key)?;
    /// assert_eq!(Client::import(&key, &envelope)?.fingerprint()?, alice.fingerprint()?);
    /// # Ok(())
    /// # }
    /// ```
    pub fn export(&self, key: &Key) -> Result<Vec<u8>, Error> {
        self.export_with_rng(&mut OsRng, key)
    }

    /// [`Client::export`] with an injected randomness source (for tests): the box nonce is
    /// drawn from `rng`.
    ///
    /// # Errors
    ///
    /// As [`Client::export`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The envelope holds the signing key. A repeated nonce under one key breaks the
    /// encryption: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead;
    /// use lunecrypto::mls::Client;
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = aead::generate_key()?;
    /// let alice = Client::generate(b"alice")?;
    /// let envelope = alice.export_with_rng(&mut OsRng, &key)?;
    /// assert!(Client::import(&key, &envelope).is_ok());
    /// # Ok(())
    /// # }
    /// ```
    pub fn export_with_rng(&self, rng: &mut (dyn Rng + Send), key: &Key) -> Result<Vec<u8>, Error> {
        self.0.export_with_rng(rng, key)
    }

    /// Opens a client envelope made by [`Client::export`].
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure: a wrong key, an envelope of another kind, any
    /// malformation, never saying which.
    ///
    /// # Security
    ///
    /// Takes untrusted input. The result holds the private signing key: keep `key` and the
    /// envelope away from logs, and never restore an older envelope than the latest you stored.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead;
    /// use lunecrypto::mls::Client;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = aead::generate_key()?;
    /// let envelope = Client::generate(b"alice")?.export(&key)?;
    /// assert_eq!(Client::import(&key, &envelope)?.identity(), b"alice");
    /// // A wrong key gives `Rejected` and nothing more.
    /// let other = aead::generate_key()?;
    /// assert_eq!(Client::import(&other, &envelope).map(|_| ()), Err(lunecrypto::Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn import(key: &Key, envelope: &[u8]) -> Result<Self, Error> {
        inner::Client::import(key, envelope).map(Self)
    }
}

/// A Welcome processed by [`Client::join`] and not yet accepted: it shows who sent it and who
/// is in the group, so the application can decide before [`PendingJoin::accept`].
///
/// The joiner verifies only the inviter, the signer of the group information. Every other
/// member is on the inviter's word; compare [`PendingJoin::members`] with your directory to
/// check the whole roster before accepting (see the [module documentation](crate::mls)).
///
/// # Examples
///
/// ```
/// use lunecrypto::Error;
/// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
///
/// # fn main() -> Result<(), Error> {
/// # let alice = Client::generate(b"alice")?;
/// # let mut bob = Client::generate(b"bob")?;
/// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
/// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
/// # let key_package = bob.key_packages(1)?.remove(0);
/// # let mut group = Group::create(&alice)?;
/// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
/// # let out = group.add(&[trusted])?;
/// # group.confirm_commit()?;
/// # let welcome = out.welcome().ok_or(Error::Rejected)?;
/// # let mut pending = bob.join(welcome)?;
/// assert_eq!(pending.members().len(), 2);
/// assert_eq!(pending.inviter().fingerprint(), alice_fp);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct PendingJoin(inner::PendingJoin<Primitives, EnvelopeAead>);

impl PendingJoin {
    /// The member who sent the Welcome (signed its group information).
    ///
    /// # Security
    ///
    /// What the Welcome says about its sender is the Welcome's own claim. Compare
    /// [`Member::fingerprint`] with one learned out of band, which is what
    /// [`PendingJoin::accept`] does with `expected_inviter`.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// assert_eq!(pending.inviter().identity(), b"alice");
    /// assert_eq!(pending.inviter().fingerprint(), alice_fp);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn inviter(&self) -> &Member {
        self.0.inviter()
    }

    /// Every member of the group, the joining client included, as the inviter's group
    /// information lists them.
    ///
    /// # Security
    ///
    /// Not verified beyond the inviter's signature. To check the roster, compare the
    /// fingerprints with your directory before [`PendingJoin::accept`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// let mut fingerprints: Vec<_> = pending.members().iter().map(Member::fingerprint).collect();
    /// fingerprints.sort();
    /// let mut expected = [alice_fp, bob_fp];
    /// expected.sort();
    /// assert_eq!(fingerprints, expected);
    /// # use lunecrypto::mls::Member;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn members(&self) -> &[Member] {
        self.0.members()
    }

    /// Joins the group if the inviter's fingerprint equals `expected_inviter` (learned out of
    /// band, compared in constant time). Only after the group is built is the key package
    /// deleted from `client`: store [`Client::export`] before using the group.
    ///
    /// # Errors
    ///
    /// - [`Error::Rejected`] if the fingerprint differs (the pending join stays usable) or the
    ///   group cannot be built.
    /// - [`Error::InvalidParameter`] if `client` is not the client that processed the Welcome,
    ///   or the join was already accepted.
    ///
    /// `client` is unchanged on every error.
    ///
    /// # Security
    ///
    /// `expected_inviter` must come from out of band, never from the Welcome. Store both
    /// [`Client::export`] and the new group's [`Group::export`] before acting on the group.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// // A wrong fingerprint is refused, and the pending join stays usable.
    /// assert_eq!(pending.accept(&mut bob, &[0; 32]).map(|_| ()), Err(Error::Rejected));
    /// let bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// assert_eq!(bob_group.epoch_authenticator(), group.epoch_authenticator());
    /// # Ok(())
    /// # }
    /// ```
    pub fn accept(
        &mut self,
        client: &mut Client,
        expected_inviter: &[u8; 32],
    ) -> Result<Group, Error> {
        self.0.accept(&mut client.0, expected_inviter).map(Group)
    }
}

/// One MLS group: its state, a copy of the member's signing key and its credential.
///
/// Every call that changes state either completes or leaves the group as it was. There is no
/// `Clone`: two live copies of one member's state would reuse keys. Persist it with
/// [`Group::export`] and restore it with [`Group::import`].
///
/// # Security
///
/// Holds the group's secrets and a private signing key, zeroized on drop, with a redacted
/// `Debug`. A copy of its export is a copy of the member.
///
/// # Examples
///
/// ```
/// use lunecrypto::mls::{Client, Group};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let alice = Client::generate(b"alice")?;
/// let group = Group::create(&alice)?;
/// assert_eq!(group.members()?.len(), 1);
/// assert_eq!(group.epoch(), 0);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Group(inner::Group<Primitives, EnvelopeAead>);

impl Group {
    /// A new group in the default suite (`0x0003`) whose only member is `client`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// # Security
    ///
    /// Store [`Group::export`] before acting on the group.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let group = Group::create(&alice)?;
    /// assert_eq!(group.suite().id(), 0x0003);
    /// # Ok(())
    /// # }
    /// ```
    pub fn create(client: &Client) -> Result<Self, Error> {
        Self::create_with_rng(&mut OsRng, client)
    }

    /// [`Group::create`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The group's secrets are only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group};
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let group = Group::create_with_rng(&mut OsRng, &alice)?;
    /// assert_eq!(group.epoch(), 0);
    /// # Ok(())
    /// # }
    /// ```
    pub fn create_with_rng(rng: &mut (dyn Rng + Send), client: &Client) -> Result<Self, Error> {
        inner::Group::create_with_rng(rng, &client.0).map(Self)
    }

    /// [`Group::create`] in `suite`: only to create a group that others require in `0x0001`.
    ///
    /// # Errors
    ///
    /// As [`Group::create`].
    ///
    /// # Security
    ///
    /// As [`Group::create`]. Neither suite is post-quantum.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group, Suite};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let suite = Suite::X25519Aes128GcmSha256Ed25519;
    /// assert_eq!(Group::create_for_suite(&alice, suite)?.suite(), suite);
    /// # Ok(())
    /// # }
    /// ```
    pub fn create_for_suite(client: &Client, suite: Suite) -> Result<Self, Error> {
        Self::create_for_suite_with_rng(&mut OsRng, client, suite)
    }

    /// [`Group::create_for_suite`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The group's secrets are only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group, Suite};
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let suite = Suite::X25519Aes128GcmSha256Ed25519;
    /// let group = Group::create_for_suite_with_rng(&mut OsRng, &alice, suite)?;
    /// assert_eq!(group.suite().id(), 0x0001);
    /// # Ok(())
    /// # }
    /// ```
    pub fn create_for_suite_with_rng(
        rng: &mut (dyn Rng + Send),
        client: &Client,
        suite: Suite,
    ) -> Result<Self, Error> {
        inner::Group::create_for_suite_with_rng(rng, &client.0, suite).map(Self)
    }

    /// Commits adding the members of `key_packages`. The commit is pending: store
    /// [`Group::export`], send [`Outgoing::commit`] to the group and [`Outgoing::welcome`] to
    /// the new members through the delivery service, then [`Group::confirm_commit`] (it was
    /// accepted) or [`Group::discard_commit`] (another commit won the epoch).
    ///
    /// The work grows with the number of new members times the size of the group, because
    /// the encryption for each new member hashes the group information, ratchet tree
    /// included: adding 999 members at once hashes about 180 MB with identities of 10 bytes
    /// and about 520 MB with identities of 356 bytes.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `key_packages` is empty, a key package is in another
    ///   suite, has expired or is already a member's, if a commit is pending or staged, if the
    ///   group is inactive, if the members of the group plus the new ones would be more than
    ///   1000, or if the group information in the Welcome would be longer than 512 KiB (see
    ///   the [module documentation](crate::mls)).
    /// - [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// The group is unchanged on every error.
    ///
    /// # Security
    ///
    /// Only a [`TrustedKeyPackage`] is accepted: the fingerprint check has already happened,
    /// against a value from out of band.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// assert!(group.members()?.len() == 2 && !group.has_pending_commit());
    /// # Ok(())
    /// # }
    /// ```
    pub fn add(&mut self, key_packages: &[TrustedKeyPackage]) -> Result<Outgoing, Error> {
        self.add_with_rng(&mut OsRng, key_packages)
    }

    /// [`Group::add`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// As [`Group::add`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The commit's secrets are only as good as `rng`: use [`OsRng`] outside tests. Only a
    /// [`TrustedKeyPackage`] is accepted.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group, TrustedKeyPackage, parse_key_package};
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let mut bob = Client::generate(b"bob")?;
    /// let bob_fp = bob.fingerprint()?;
    /// let key_package = bob.key_packages(1)?.remove(0);
    /// let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// let mut group = Group::create(&alice)?;
    /// let out = group.add_with_rng(&mut OsRng, &[trusted])?;
    /// assert!(out.welcome().is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn add_with_rng(
        &mut self,
        rng: &mut (dyn Rng + Send),
        key_packages: &[TrustedKeyPackage],
    ) -> Result<Outgoing, Error> {
        self.0.add_with_rng(rng, key_packages)
    }

    /// Commits removing the members at `leaf_indices` (see [`Member::leaf_index`]). Pending as
    /// for [`Group::add`]. A member cannot remove itself: another member removes it, or it
    /// stops using the group.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `leaf_indices` is empty, names this member, a leaf
    ///   twice or no member, if a commit is pending or staged, or if the group is inactive.
    /// - [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// # Security
    ///
    /// The removed member keeps what it already had: secrets of earlier epochs. Messages of
    /// later epochs are closed to it.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// let out = group.remove(&[1])?;
    /// group.confirm_commit()?;
    /// assert_eq!(group.members()?.len(), 1);
    /// // Bob processes the commit and learns he is out.
    /// let Processed::Commit(view) = bob_group.process(out.commit())? else {
    ///     return Err(Error::Rejected);
    /// };
    /// assert!(view.removes_self());
    /// bob_group.merge_staged(&[])?;
    /// assert!(!bob_group.is_active());
    /// # Ok(())
    /// # }
    /// ```
    pub fn remove(&mut self, leaf_indices: &[u32]) -> Result<Outgoing, Error> {
        self.remove_with_rng(&mut OsRng, leaf_indices)
    }

    /// [`Group::remove`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// As [`Group::remove`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The commit's secrets are only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group};
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let mut group = Group::create(&alice)?;
    /// // A member cannot remove itself.
    /// let own = group.leaf_index();
    /// assert_eq!(group.remove_with_rng(&mut OsRng, &[own]).map(|_| ()), Err(Error::InvalidParameter));
    /// # Ok(())
    /// # }
    /// ```
    pub fn remove_with_rng(
        &mut self,
        rng: &mut (dyn Rng + Send),
        leaf_indices: &[u32],
    ) -> Result<Outgoing, Error> {
        self.0.remove_with_rng(rng, leaf_indices)
    }

    /// Commits a fresh leaf key for this member: post-compromise security, since whoever held
    /// the old key is locked out of later epochs. Pending as for [`Group::add`]. Call it
    /// regularly.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if a commit is pending or staged or the group is inactive.
    /// - [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// # Security
    ///
    /// Heals the group only once the commit is confirmed and the other members have merged it.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let mut group = Group::create(&alice)?;
    /// let _out = group.self_update()?;
    /// assert!(group.has_pending_commit());
    /// group.confirm_commit()?;
    /// assert_eq!(group.epoch(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn self_update(&mut self) -> Result<Outgoing, Error> {
        self.self_update_with_rng(&mut OsRng)
    }

    /// [`Group::self_update`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// As [`Group::self_update`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The new leaf key is only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group};
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let mut group = Group::create(&alice)?;
    /// group.self_update_with_rng(&mut OsRng)?;
    /// assert!(group.has_pending_commit());
    /// # Ok(())
    /// # }
    /// ```
    pub fn self_update_with_rng(&mut self, rng: &mut (dyn Rng + Send)) -> Result<Outgoing, Error> {
        self.0.self_update_with_rng(rng)
    }

    /// Whether this member holds a commit it made and has neither confirmed nor discarded.
    /// After [`Group::import`] it tells the application that a commit is unresolved: ask the
    /// delivery service which commit won that epoch, then [`Group::confirm_commit`] or
    /// [`Group::discard_commit`] (see the [module documentation](crate::mls)).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let mut group = Group::create(&alice)?;
    /// assert!(!group.has_pending_commit());
    /// group.self_update()?;
    /// assert!(group.has_pending_commit());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn has_pending_commit(&self) -> bool {
        self.0.has_pending_commit()
    }

    /// Applies this member's pending commit: the delivery service accepted it. While a commit
    /// is pending, [`Group::encrypt`], [`Group::add`], [`Group::remove`] and
    /// [`Group::self_update`] are `InvalidParameter`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if no commit is pending.
    ///
    /// # Security
    ///
    /// Store [`Group::export`] after this call before acting on the new epoch.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let mut group = Group::create(&alice)?;
    /// assert_eq!(group.confirm_commit(), Err(Error::InvalidParameter));
    /// group.self_update()?;
    /// group.confirm_commit()?;
    /// assert_eq!(group.epoch(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn confirm_commit(&mut self) -> Result<(), Error> {
        self.0.confirm_commit()
    }

    /// Drops this member's pending commit: another commit won the epoch, or it was never sent.
    /// Process the winning commit afterwards.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if no commit is pending.
    ///
    /// # Security
    ///
    /// Store [`Group::export`] after this call.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let mut group = Group::create(&alice)?;
    /// group.self_update()?;
    /// group.discard_commit()?;
    /// assert!(!group.has_pending_commit());
    /// assert_eq!(group.epoch(), 0);
    /// # Ok(())
    /// # }
    /// ```
    pub fn discard_commit(&mut self) -> Result<(), Error> {
        self.0.discard_commit()
    }

    /// Encrypts an application message to the group (an RFC 9420 `MLSMessage`).
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if a commit is pending or staged, the group is inactive,
    ///   or `plaintext` is over 15 MiB.
    /// - [`Error::Rng`] if the operating system's randomness source failed.
    ///
    /// # Security
    ///
    /// Each call advances the sender's key ratchet: store [`Group::export`] after it, because
    /// restoring an older copy repeats message keys. The message is addressed to the group's
    /// current epoch and unreadable by members who have not merged it.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// let message = group.encrypt(b"hello bob")?;
    /// let Processed::Application { sender, plaintext } = bob_group.process(&message)? else {
    ///     return Err(Error::Rejected);
    /// };
    /// assert_eq!(sender.fingerprint(), alice_fp);
    /// assert_eq!(plaintext.expose_secret(), b"hello bob");
    /// # Ok(())
    /// # }
    /// ```
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.encrypt_with_rng(&mut OsRng, plaintext)
    }

    /// [`Group::encrypt`] with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// As [`Group::encrypt`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// Message keys come from the key schedule, not from `rng`, but the sender-data nonce does:
    /// use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group};
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let mut group = Group::create(&alice)?;
    /// assert!(!group.encrypt_with_rng(&mut OsRng, b"hello")?.is_empty());
    /// # Ok(())
    /// # }
    /// ```
    pub fn encrypt_with_rng(
        &mut self,
        rng: &mut (dyn Rng + Send),
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.0.encrypt_with_rng(rng, plaintext)
    }

    /// Processes a message from another member: decrypts an application message, keeps a
    /// proposal, or stages a commit.
    ///
    /// A commit is not applied here: inspect the [`CommitView`], then [`Group::merge_staged`]
    /// or [`Group::discard_staged`]. While a commit is staged this returns `InvalidParameter`.
    /// While this member's own commit is pending, an incoming commit is `InvalidParameter` and
    /// left unprocessed: discard the own commit first (the delivery service delivers one
    /// commit per epoch).
    ///
    /// # Errors
    ///
    /// - [`Error::Rejected`] if the message is over 16 MiB, does not parse, decrypt or verify,
    ///   is from outside the group (external commits and proposals), is this member's own
    ///   message, or carries a member without a Basic credential.
    /// - [`Error::InvalidParameter`] as above, or if the group is inactive.
    ///
    /// The group is unchanged on every error.
    ///
    /// # Security
    ///
    /// Takes untrusted input. Store [`Group::export`] after every call that changes state
    /// (an application message advances the receiver's ratchet), before acting on the
    /// plaintext. A staged commit is not stored (it is transient): after a crash, process the
    /// same message again.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// let message = group.encrypt(b"hello bob")?;
    /// let Processed::Application { plaintext, .. } = bob_group.process(&message)? else {
    ///     return Err(Error::Rejected);
    /// };
    /// assert_eq!(plaintext.expose_secret(), b"hello bob");
    /// // Garbage is `Rejected` and changes nothing.
    /// assert_eq!(bob_group.process(b"not a message").map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn process(&mut self, message: &[u8]) -> Result<Processed, Error> {
        self.0.process(message)
    }

    /// Applies the staged commit if every member it adds, and every member whose credential or
    /// signature key it changes (the committer's own path update included), has its fingerprint
    /// in `verified`. Removals and plain key updates need nothing in the list.
    ///
    /// # Errors
    ///
    /// - [`Error::Rejected`] if a required fingerprint is missing (the commit stays staged and
    ///   the epoch is unchanged) or the merge fails (the commit is dropped).
    /// - [`Error::InvalidParameter`] if no commit is staged.
    ///
    /// # Security
    ///
    /// `verified` must hold fingerprints learned out of band, never ones copied from the
    /// [`CommitView`]. Store [`Group::export`] after a successful merge.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// let mut carol = Client::generate(b"carol")?;
    /// let carol_fp = carol.fingerprint()?; // learned out of band in a real application
    /// let key_package = carol.key_packages(1)?.remove(0);
    /// let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &carol_fp)?;
    /// let out = group.add(&[trusted])?;
    ///
    /// // Bob stages the commit, sees it adds Carol, and merges it only with Carol's fingerprint.
    /// let Processed::Commit(view) = bob_group.process(out.commit())? else {
    ///     return Err(Error::Rejected);
    /// };
    /// assert_eq!(view.added().len(), 1);
    /// assert_eq!(bob_group.merge_staged(&[]).map(|_| ()), Err(Error::Rejected));
    /// assert!(bob_group.has_staged_commit());
    /// bob_group.merge_staged(&[carol_fp])?;
    /// group.confirm_commit()?;
    /// assert_eq!(bob_group.epoch_authenticator(), group.epoch_authenticator());
    /// # Ok(())
    /// # }
    /// ```
    pub fn merge_staged(&mut self, verified: &[[u8; 32]]) -> Result<(), Error> {
        self.0.merge_staged(verified)
    }

    /// Drops the staged commit. The epoch does not advance, and the secret-tree state used to
    /// decrypt the commit stays consumed: the commit cannot be processed again.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if no commit is staged.
    ///
    /// # Security
    ///
    /// A member that discards a commit the rest of the group merged falls out of step with
    /// them; it can rejoin only through a new Welcome. Discard only commits the delivery
    /// service did not order.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// # let update = group.self_update()?;
    /// # let Processed::Commit(view) = bob_group.process(update.commit())? else {
    /// #     return Err(Error::Rejected);
    /// # };
    /// assert!(bob_group.has_staged_commit());
    /// bob_group.discard_staged()?;
    /// assert!(!bob_group.has_staged_commit());
    /// assert_eq!(bob_group.discard_staged(), Err(Error::InvalidParameter));
    /// # Ok(())
    /// # }
    /// ```
    pub fn discard_staged(&mut self) -> Result<(), Error> {
        self.0.discard_staged()
    }

    /// Whether an incoming commit is staged.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// # let update = group.self_update()?;
    /// # let Processed::Commit(view) = bob_group.process(update.commit())? else {
    /// #     return Err(Error::Rejected);
    /// # };
    /// assert!(bob_group.has_staged_commit());
    /// bob_group.merge_staged(&[])?;
    /// assert!(!bob_group.has_staged_commit());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn has_staged_commit(&self) -> bool {
        self.0.has_staged_commit()
    }

    /// The current members, with their leaf indices, identities and fingerprints.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if a member has no Basic credential (lunecrypto never admits one).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// let members = bob_group.members()?;
    /// assert_eq!(members.len(), 2);
    /// assert!(members.iter().any(|m| m.fingerprint() == alice_fp));
    /// assert!(members.iter().any(|m| m.fingerprint() == bob_fp));
    /// # Ok(())
    /// # }
    /// ```
    pub fn members(&self) -> Result<Vec<Member>, Error> {
        self.0.members()
    }

    /// This member's leaf index: what another member passes to [`Group::remove`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// assert_eq!(group.leaf_index(), 0);
    /// assert_eq!(bob_group.leaf_index(), 1);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn leaf_index(&self) -> u32 {
        self.0.leaf_index()
    }

    /// The current epoch (0 at creation, plus one per merged commit).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// let mut group = Group::create(&alice)?;
    /// assert_eq!(group.epoch(), 0);
    /// group.self_update()?;
    /// group.confirm_commit()?;
    /// assert_eq!(group.epoch(), 1);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.0.epoch()
    }

    /// The group id: equal for every member, and what a delivery service routes by.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// assert_eq!(bob_group.group_id(), group.group_id());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn group_id(&self) -> &[u8] {
        self.0.group_id()
    }

    /// The epoch authenticator (RFC 9420 section 8.7): equal for every member in the same epoch
    /// of the same group, for an out-of-band comparison that shows no member was given a
    /// different view of the group.
    ///
    /// # Security
    ///
    /// Derived from the group's secrets but safe to show: compare it over a channel the
    /// delivery service does not control.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// assert_eq!(bob_group.epoch_authenticator(), group.epoch_authenticator());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn epoch_authenticator(&self) -> Vec<u8> {
        self.0.epoch_authenticator()
    }

    /// The group's suite.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::mls::{Client, Group};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let alice = Client::generate(b"alice")?;
    /// assert_eq!(Group::create(&alice)?.suite().id(), 0x0003);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.0.suite()
    }

    /// Whether this member is still in the group (false after a merged commit removed it).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
    ///
    /// # fn main() -> Result<(), Error> {
    /// # let alice = Client::generate(b"alice")?;
    /// # let mut bob = Client::generate(b"bob")?;
    /// # // Each side learned the other's fingerprint out of band; here we read them off the clients.
    /// # let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);
    /// # let key_package = bob.key_packages(1)?.remove(0);
    /// # let mut group = Group::create(&alice)?;
    /// # let trusted = TrustedKeyPackage::verify(parse_key_package(&key_package)?, &bob_fp)?;
    /// # let out = group.add(&[trusted])?;
    /// # group.confirm_commit()?;
    /// # let welcome = out.welcome().ok_or(Error::Rejected)?;
    /// # let mut pending = bob.join(welcome)?;
    /// # let mut bob_group = pending.accept(&mut bob, &alice_fp)?;
    /// assert!(bob_group.is_active());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.0.is_active()
    }

    /// Exports the group (state, signing key copy, credential) as an encrypted envelope (MLS
    /// group envelope v1) under `key`. Allowed while this member's own commit is pending (the
    /// commit is in the state, so an import can confirm or discard it); refused while an
    /// incoming commit is staged.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if a commit is staged or the state exceeds an envelope
    ///   bound.
    /// - [`Error::Rng`] if the operating system's randomness source failed (the box nonce).
    ///
    /// # Security
    ///
    /// The envelope holds the group's secrets and the signing key: store it under a key only
    /// this party holds. Replace the stored copy atomically after every call that changes the
    /// group, before acting on its output; after [`Group::add`], [`Group::remove`] and
    /// [`Group::self_update`] store it before sending the commit. An older copy used again
    /// repeats message keys.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead;
    /// use lunecrypto::mls::{Client, Group};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = aead::generate_key()?;
    /// let alice = Client::generate(b"alice")?;
    /// let mut group = Group::create(&alice)?;
    /// group.self_update()?;
    /// // Exporting with a pending commit is allowed: it is part of the stored state.
    /// let envelope = group.export(&key)?;
    /// let mut again = Group::import(&key, &envelope)?;
    /// assert!(again.has_pending_commit());
    /// again.confirm_commit()?;
    /// assert_eq!(again.epoch(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn export(&self, key: &Key) -> Result<Vec<u8>, Error> {
        self.export_with_rng(&mut OsRng, key)
    }

    /// [`Group::export`] with an injected randomness source (for tests): the box nonce is
    /// drawn from `rng`.
    ///
    /// # Errors
    ///
    /// As [`Group::export`], with [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The envelope holds the group's secrets. A repeated nonce under one key breaks the
    /// encryption: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead;
    /// use lunecrypto::mls::{Client, Group};
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = aead::generate_key()?;
    /// let alice = Client::generate(b"alice")?;
    /// let group = Group::create(&alice)?;
    /// let envelope = group.export_with_rng(&mut OsRng, &key)?;
    /// assert!(Group::import(&key, &envelope).is_ok());
    /// # Ok(())
    /// # }
    /// ```
    pub fn export_with_rng(&self, rng: &mut (dyn Rng + Send), key: &Key) -> Result<Vec<u8>, Error> {
        self.0.export_with_rng(rng, key)
    }

    /// Opens a group envelope made by [`Group::export`].
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every failure (a wrong key, an envelope of another kind, any
    /// malformation, a state that does not load), never saying which.
    ///
    /// # Security
    ///
    /// Takes untrusted input. The result holds the group's secrets and the private signing
    /// key: keep `key` and the envelope away from logs, and never restore an older envelope
    /// than the latest you stored. If [`Group::has_pending_commit`] is true, resolve the commit
    /// first (see the [module documentation](crate::mls)).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::aead;
    /// use lunecrypto::mls::{Client, Group};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let key = aead::generate_key()?;
    /// let alice = Client::generate(b"alice")?;
    /// let group = Group::create(&alice)?;
    /// let envelope = group.export(&key)?;
    /// assert_eq!(Group::import(&key, &envelope)?.group_id(), group.group_id());
    /// // A wrong key, and a modified byte, give `Rejected` and nothing more.
    /// let other = aead::generate_key()?;
    /// assert_eq!(Group::import(&other, &envelope).map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn import(key: &Key, envelope: &[u8]) -> Result<Self, Error> {
        inner::Group::import(key, envelope).map(Self)
    }
}
