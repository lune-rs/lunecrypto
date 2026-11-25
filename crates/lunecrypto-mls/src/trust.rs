//! Member fingerprints, key-package parsing and the trust gate on adding a member (D91).
//!
//! MLS authenticates keys, not people. lunecrypto makes every trust decision take the
//! fingerprint the caller learned out of band (in person, from a directory it trusts) and
//! compares it in constant time: [`TrustedKeyPackage::verify`] before an add,
//! [`PendingJoin::accept`](crate::PendingJoin::accept) before a join,
//! [`Group::merge_staged`](crate::Group::merge_staged) before an incoming commit that adds a
//! member or changes one's key.

use core::fmt;

use lunecrypto_core::{Error, MlsPrimitives};

use crate::openmls::group::{self as adapter, ValidKeyPackage};

/// An MLS cipher suite lunecrypto supports. The default is `0x0003`
/// (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`, D13); `0x0001`, RFC 9420's
/// mandatory suite, is there to join and interoperate with groups that use it.
///
/// Neither suite is post-quantum.
///
/// # Examples
///
/// ```
/// use lunecrypto_mls::Suite;
///
/// assert_eq!(Suite::default().id(), 0x0003);
/// assert_eq!(Suite::X25519Aes128GcmSha256Ed25519.id(), 0x0001);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Suite {
    /// `0x0003`, `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`: the default.
    #[default]
    X25519ChaCha20Poly1305Sha256Ed25519,
    /// `0x0001`, `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`: RFC 9420's mandatory suite.
    X25519Aes128GcmSha256Ed25519,
}

impl Suite {
    /// The suite's RFC 9420 code point.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_mls::Suite;
    ///
    /// assert_eq!(Suite::X25519ChaCha20Poly1305Sha256Ed25519.id(), 0x0003);
    /// ```
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::X25519ChaCha20Poly1305Sha256Ed25519 => 0x0003,
            Self::X25519Aes128GcmSha256Ed25519 => 0x0001,
        }
    }
}

/// A group member, or a would-be member, as lunecrypto shows it: leaf index, application
/// identity (the Basic credential's bytes), Ed25519 signature key and member fingerprint.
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
/// let members = group.members()?;
/// assert_eq!(members[0].identity(), b"alice");
/// assert_eq!(members[0].fingerprint(), alice.fingerprint()?);
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Member {
    leaf_index: u32,
    identity: Vec<u8>,
    signature_key: [u8; 32],
    fingerprint: [u8; 32],
}

impl Member {
    pub(crate) const fn new(
        leaf_index: u32,
        identity: Vec<u8>,
        signature_key: [u8; 32],
        fingerprint: [u8; 32],
    ) -> Self {
        Self {
            leaf_index,
            identity,
            signature_key,
            fingerprint,
        }
    }

    /// The member's leaf index in the group's tree (0 in a [`KeyPackageInfo`], which is in no
    /// tree yet).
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
    /// let members = group.members()?;
    /// assert_eq!(members[0].leaf_index(), group.leaf_index());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn leaf_index(&self) -> u32 {
        self.leaf_index
    }

    /// The application identity of the member's Basic credential.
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
    /// assert_eq!(group.members()?[0].identity(), b"alice");
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    /// The member's Ed25519 signature public key.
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
    /// assert_eq!(group.members()?[0].signature_key().len(), 32);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn signature_key(&self) -> &[u8; 32] {
        &self.signature_key
    }

    /// The member fingerprint (D91), to compare with the one learned out of band.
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
    /// assert_eq!(group.members()?[0].fingerprint(), alice.fingerprint()?);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
}

impl fmt::Debug for Member {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Member")
            .field("leaf_index", &self.leaf_index)
            .field("identity_len", &self.identity.len())
            .finish_non_exhaustive()
    }
}

/// The member fingerprint of an identity and an Ed25519 public key (D91):
/// `SHA-256("lunecrypto-mls-member-v1" ‖ u32be(len identity) ‖ identity ‖ u16be(0x0807) ‖
/// public key)`.
///
/// Show it to users, or publish it in a directory they trust, so that the other side can
/// pass it to [`TrustedKeyPackage::verify`],
/// [`PendingJoin::accept`](crate::PendingJoin::accept) or
/// [`Group::merge_staged`](crate::Group::merge_staged).
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `identity` is longer than `u32::MAX` bytes.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::RustCryptoMls;
/// use lunecrypto_mls::member_fingerprint;
///
/// let fingerprint = member_fingerprint::<RustCryptoMls>(b"alice", &[7u8; 32])?;
/// assert_eq!(fingerprint.len(), 32);
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub fn member_fingerprint<P: MlsPrimitives>(
    identity: &[u8],
    signature_key: &[u8; 32],
) -> Result<[u8; 32], Error> {
    adapter::fingerprint::<P>(identity, signature_key)
}

/// A key package that passed MLS validation (self-signature, lifetime, protocol version,
/// supported suite), with the member it would add. Not yet trusted: pass it to
/// [`TrustedKeyPackage::verify`] with the fingerprint learned out of band.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
/// use lunecrypto_mls::{Client, parse_key_package};
///
/// let mut rng = OsRng;
/// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
/// let key_package = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
/// let info = parse_key_package::<RustCryptoMls>(&key_package)?;
/// assert_eq!(info.suite().id(), 0x0003);
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub struct KeyPackageInfo {
    key_package: ValidKeyPackage,
    member: Member,
    suite: Suite,
}

impl KeyPackageInfo {
    /// The member the key package would add (its leaf index is 0 until added).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, parse_key_package};
    ///
    /// let mut rng = OsRng;
    /// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
    /// let key_package = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// let info = parse_key_package::<RustCryptoMls>(&key_package)?;
    /// assert_eq!(info.member().leaf_index(), 0);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn member(&self) -> &Member {
        &self.member
    }

    /// The key package's application identity.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, parse_key_package};
    ///
    /// let mut rng = OsRng;
    /// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
    /// let key_package = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// let info = parse_key_package::<RustCryptoMls>(&key_package)?;
    /// assert_eq!(info.identity(), b"bob");
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub fn identity(&self) -> &[u8] {
        self.member.identity()
    }

    /// The key package's Ed25519 signature public key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, parse_key_package};
    ///
    /// let mut rng = OsRng;
    /// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
    /// let key_package = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// let info = parse_key_package::<RustCryptoMls>(&key_package)?;
    /// assert_eq!(info.signature_key().len(), 32);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn signature_key(&self) -> &[u8; 32] {
        self.member.signature_key()
    }

    /// The key package's member fingerprint.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, parse_key_package};
    ///
    /// let mut rng = OsRng;
    /// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
    /// let key_package = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// let info = parse_key_package::<RustCryptoMls>(&key_package)?;
    /// assert_eq!(info.fingerprint(), bob.fingerprint()?);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn fingerprint(&self) -> [u8; 32] {
        self.member.fingerprint()
    }

    /// The key package's suite.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, parse_key_package};
    ///
    /// let mut rng = OsRng;
    /// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
    /// let key_package = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// let info = parse_key_package::<RustCryptoMls>(&key_package)?;
    /// assert_eq!(info.suite().id(), 0x0003);
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn suite(&self) -> Suite {
        self.suite
    }
}

impl fmt::Debug for KeyPackageInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPackageInfo")
            .field("member", &self.member)
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// Parses and validates a key package (an RFC 9420 `MLSMessage` carrying a `KeyPackage`).
///
/// Checks the size cap (1 MiB) before parsing, then the self-signature, the leaf
/// signature, the lifetime against the clock, the protocol version, that the suite is one
/// of [`Suite`]'s, and that the credential is a Basic one with an Ed25519 key.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure, never saying which.
///
/// # Security
///
/// A valid key package proves only that its owner holds the signing key. Who that owner is
/// comes from out of band: compare with [`TrustedKeyPackage::verify`].
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
/// use lunecrypto_mls::{Client, parse_key_package};
///
/// let mut rng = OsRng;
/// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
/// let key_package = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
/// let info = parse_key_package::<RustCryptoMls>(&key_package)?;
/// assert_eq!(info.identity(), b"bob");
/// assert_eq!(info.fingerprint(), bob.fingerprint()?);
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub fn parse_key_package<P: MlsPrimitives>(bytes: &[u8]) -> Result<KeyPackageInfo, Error> {
    let parsed = adapter::parse_key_package::<P>(bytes)?;
    Ok(KeyPackageInfo {
        key_package: parsed.key_package,
        member: parsed.member,
        suite: parsed.suite,
    })
}

/// A key package whose fingerprint matched the one the caller learned out of band: the only
/// input [`Group::add_with_rng`](crate::Group::add_with_rng) takes. [`Self::verify`] is its
/// only constructor.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
/// use lunecrypto_mls::{Client, TrustedKeyPackage, parse_key_package};
///
/// let mut rng = OsRng;
/// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
/// let expected = bob.fingerprint()?; // learned out of band in a real application
/// let key_package = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
/// let info = parse_key_package::<RustCryptoMls>(&key_package)?;
/// let trusted = TrustedKeyPackage::verify(info, &expected)?;
/// assert_eq!(trusted.member().identity(), b"bob");
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
///
/// It has no `Default` and no other constructor:
///
/// ```compile_fail,E0599
/// use lunecrypto_mls::TrustedKeyPackage;
///
/// let _ = TrustedKeyPackage::default();
/// ```
pub struct TrustedKeyPackage {
    key_package: ValidKeyPackage,
    member: Member,
}

impl TrustedKeyPackage {
    /// Trusts `info` if its fingerprint equals `expected` (compared in constant time).
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the fingerprints differ.
    ///
    /// # Security
    ///
    /// `expected` must come from out of band, never from the key package itself.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, TrustedKeyPackage, parse_key_package};
    ///
    /// let mut rng = OsRng;
    /// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
    /// let expected = bob.fingerprint()?; // learned out of band in a real application
    /// let key_package = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// let info = parse_key_package::<RustCryptoMls>(&key_package)?;
    /// let _trusted = TrustedKeyPackage::verify(info, &expected)?;
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    pub fn verify(info: KeyPackageInfo, expected: &[u8; 32]) -> Result<Self, Error> {
        if !adapter::fingerprints_equal(&info.member.fingerprint(), expected) {
            return Err(Error::Rejected);
        }
        Ok(Self {
            key_package: info.key_package,
            member: info.member,
        })
    }

    /// The member it adds.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
    /// use lunecrypto_mls::{Client, TrustedKeyPackage, parse_key_package};
    ///
    /// let mut rng = OsRng;
    /// let mut bob = Client::<RustCryptoMls, XChaCha20Poly1305>::generate_with_rng(&mut rng, b"bob")?;
    /// let expected = bob.fingerprint()?; // learned out of band in a real application
    /// let key_package = bob.key_packages_with_rng(&mut rng, 1)?.remove(0);
    /// let info = parse_key_package::<RustCryptoMls>(&key_package)?;
    /// let trusted = TrustedKeyPackage::verify(info, &expected)?;
    /// assert_eq!(trusted.member().identity(), b"bob");
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn member(&self) -> &Member {
        &self.member
    }

    pub(crate) const fn key_package(&self) -> &ValidKeyPackage {
        &self.key_package
    }
}

impl fmt::Debug for TrustedKeyPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedKeyPackage")
            .field("member", &self.member)
            .finish_non_exhaustive()
    }
}
