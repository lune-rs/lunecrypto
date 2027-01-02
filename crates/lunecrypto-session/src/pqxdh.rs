//! PQXDH (Signal, Revision 3) over lunecrypto's core traits: the primitive set, identity
//! keys, verified bundles, signed-message encodings and the key schedule (D69, D72).
//!
//! The D12 exception covers this composition; it is unaudited.

use std::fmt;
use std::marker::PhantomData;

use lunecrypto_core::aead::{Aead, XChaCha20Poly1305Key};
use lunecrypto_core::hash::Hash;
use lunecrypto_core::kdf::{Hkdf, HkdfSha256Prk};
use lunecrypto_core::kem::{Kem, MlKem1024DecapsulationKey, MlKem1024EncapsulationKey};
use lunecrypto_core::kex::{KeyAgreement, X25519PublicKey, X25519SecretKey};
use lunecrypto_core::sign::{Ed25519SigningKey, Ed25519VerifyingKey, SignatureScheme};
use lunecrypto_core::{Error, Rng, Secret};
use zeroize::Zeroizing;

use crate::wire::{self, SignedIdentity};

/// The primitives a session runs on: one implementation of each core trait, fixed to the
/// algorithms of suite `0x0004`. The facade supplies its backend; nothing else picks one.
///
/// # Security
///
/// Each associated type must be a correct implementation of the named algorithm: the session
/// composition trusts every one of them. lunecrypto's own backend includes crates with no
/// independent audit, `ml-kem` among them (see `docs/guide/security.md`).
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto as backend;
/// use lunecrypto_session::{Account, Primitives};
///
/// struct Suite;
/// impl Primitives for Suite {
///     type X25519 = backend::X25519;
///     type MlKem1024 = backend::MlKem1024;
///     type Ed25519 = backend::Ed25519;
///     type HkdfSha256 = backend::HkdfSha256;
///     type XChaCha20Poly1305 = backend::XChaCha20Poly1305;
///     type Sha256 = backend::Sha256;
/// }
///
/// # fn main() -> Result<(), lunecrypto_core::Error> {
/// let account = Account::<Suite>::generate(&mut backend::OsRng)?;
/// assert_eq!(account.identity_key().as_bytes().len(), 65);
/// # Ok(())
/// # }
/// ```
pub trait Primitives {
    /// X25519 (RFC 7748); `agree` rejects an all-zero output.
    type X25519: KeyAgreement<SecretKey = X25519SecretKey, PublicKey = X25519PublicKey>;
    /// ML-KEM-1024 (FIPS 203).
    type MlKem1024: Kem<
            DecapsulationKey = MlKem1024DecapsulationKey,
            EncapsulationKey = MlKem1024EncapsulationKey,
        >;
    /// Ed25519 (RFC 8032), strict verification.
    type Ed25519: SignatureScheme<SigningKey = Ed25519SigningKey, VerifyingKey = Ed25519VerifyingKey>;
    /// HKDF-SHA-256 (RFC 5869).
    type HkdfSha256: Hkdf<Prk = HkdfSha256Prk>;
    /// XChaCha20-Poly1305, used through `aead_box` v1 for the initial box.
    type XChaCha20Poly1305: Aead<Key = XChaCha20Poly1305Key>;
    /// SHA-256 (FIPS 180-4).
    type Sha256: Hash<Output = [u8; 32]>;
}

/// The PQXDH KDF info string (D69).
pub(crate) const INFO: &[u8] = b"lunecrypto-pqxdh-v1_CURVE25519_SHA-256_ML-KEM-1024";
/// Signature label over an `IdentityKey`.
pub(crate) const LABEL_IDENTITY: &[u8] = b"lunecrypto-pqxdh-v1 identity";
/// Signature label over a signed prekey.
pub(crate) const LABEL_SPK: &[u8] = b"lunecrypto-pqxdh-v1 spk";
/// Signature label over a PQ prekey.
pub(crate) const LABEL_PQPK: &[u8] = b"lunecrypto-pqxdh-v1 pqpk";
/// Hash label of the identity fingerprint.
pub(crate) const LABEL_FINGERPRINT: &[u8] = b"lunecrypto-pqxdh-v1 fingerprint";
/// Hash label of the session id.
pub(crate) const LABEL_SESSION: &[u8] = b"lunecrypto-pqxdh-v1 session";
/// HKDF-Expand info of the initial-box key `k0`.
pub(crate) const LABEL_INITIAL_AEAD: &[u8] = b"lunecrypto-pqxdh-v1 initial-aead";
/// HKDF-Expand info of the Olm root `R`.
pub(crate) const LABEL_OLM_ROOT: &[u8] = b"lunecrypto-pqxdh-v1 olm-root";
/// Olm's `KDF_RK` info (vodozemac 0.11.2 `root_key.rs`); valid for the pinned version only.
pub(crate) const OLM_RATCHET_INFO: &[u8] = b"OLM_RATCHET";

/// A two-key identity (D24 A): `0x03 ‖ Ed25519 key ‖ X25519 key` (65 bytes). Public data.
///
/// Compare a peer's identity with the one you verified out of band (by
/// [`identity_fingerprint`]) before trusting it; see [`TrustedIdentity`].
///
/// # Security
///
/// Public data, safe to share and log. The key proves nothing about who holds it until you
/// have compared its fingerprint through a channel you trust (PQXDH §4.1).
///
/// # Examples
///
/// ```
/// lunecrypto_session::doctest_suite!();
/// let (alice, _session, _bob, _first) = started();
/// let key = alice.identity_key();
/// assert_eq!(key.as_bytes()[0], 0x03);
/// assert_eq!(lunecrypto_session::IdentityKey::from_bytes(key.as_bytes()).as_ref(), Ok(key));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityKey([u8; wire::IDENTITY_KEY_LEN]);

impl IdentityKey {
    /// Reads an identity key from its 65-byte encoding.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if `bytes` is not 65 bytes starting with the type byte `0x03`.
    ///
    /// # Security
    ///
    /// Reads public data from outside. Only the shape is checked: the result is not a
    /// [`TrustedIdentity`] until you have verified its fingerprint.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_session::IdentityKey;
    ///
    /// let mut bytes = [7u8; 65];
    /// bytes[0] = 0x03;
    /// assert!(IdentityKey::from_bytes(&bytes).is_ok());
    /// assert_eq!(IdentityKey::from_bytes(&bytes[..64]), Err(Error::Rejected));
    /// bytes[0] = 0x04;
    /// assert_eq!(IdentityKey::from_bytes(&bytes), Err(Error::Rejected));
    /// ```
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let array: [u8; wire::IDENTITY_KEY_LEN] = bytes.try_into().map_err(|_| Error::Rejected)?;
        if array.first() != Some(&wire::IDENTITY_TYPE) {
            return Err(Error::Rejected);
        }
        Ok(Self(array))
    }

    /// The 65-byte encoding.
    ///
    /// # Examples
    ///
    /// ```
    /// lunecrypto_session::doctest_suite!();
    /// let (alice, _session, _bob, _first) = started();
    /// assert_eq!(alice.identity_key().as_bytes().len(), 65);
    /// ```
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; wire::IDENTITY_KEY_LEN] {
        &self.0
    }

    pub(crate) fn from_signed(identity: &SignedIdentity<'_>) -> Self {
        Self(identity.identity_key())
    }

    pub(crate) fn ed25519(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        if let Some(src) = self.0.get(1..33) {
            out.copy_from_slice(src);
        }
        out
    }

    pub(crate) fn x25519(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        if let Some(src) = self.0.get(33..65) {
            out.copy_from_slice(src);
        }
        out
    }
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityKey(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// The identity fingerprint: `SHA-256("lunecrypto-pqxdh-v1 fingerprint" ‖ IdentityKey)`.
/// It covers the keys only, so re-signing never changes it. Compare it out of band.
///
/// # Security
///
/// Public data. The fingerprint is only as good as the channel you compare it over: read it
/// aloud, scan it, or fetch it from a source the peer's server does not control (§4.1).
///
/// # Examples
///
/// ```
/// lunecrypto_session::doctest_suite!();
/// let (alice, _session, _bob, _first) = started();
/// let one = lunecrypto_session::identity_fingerprint::<Suite>(alice.identity_key());
/// let two = lunecrypto_session::identity_fingerprint::<Suite>(alice.identity_key());
/// assert_eq!(one, two);
/// assert_eq!(one.len(), 32);
/// ```
#[must_use]
pub fn identity_fingerprint<P: Primitives>(key: &IdentityKey) -> [u8; 32] {
    P::Sha256::digest(&concat(&[LABEL_FINGERPRINT, key.as_bytes()]))
}

/// An identity key the application has verified out of band (§4.1): the only input
/// [`Session::initiate`](crate::Session::initiate) accepts as the peer to trust.
///
/// It has no `Default` and only [`TrustedIdentity::from_verified`] builds one.
///
/// # Examples
///
/// ```
/// use lunecrypto_session::TrustedIdentity;
///
/// lunecrypto_session::doctest_suite!();
/// let (_alice, _session, bob, _first) = started();
/// let trusted = TrustedIdentity::from_verified(*bob.identity_key());
/// assert_eq!(trusted.identity_key(), bob.identity_key());
/// ```
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TrustedIdentity(IdentityKey);

impl TrustedIdentity {
    /// Marks `key` as verified.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_session::TrustedIdentity;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (alice, _session, _bob, _first) = started();
    /// let trusted = TrustedIdentity::from_verified(*alice.identity_key());
    /// assert_eq!(trusted.identity_key(), alice.identity_key());
    /// ```
    ///
    /// # Security
    ///
    /// Call this only after comparing the peer's fingerprint through a trusted channel;
    /// the session authenticates the peer only as far as this check goes.
    #[must_use]
    pub const fn from_verified(key: IdentityKey) -> Self {
        Self(key)
    }

    /// The verified identity key.
    ///
    /// # Security
    ///
    /// Public data; it is verified only because the caller said so at
    /// [`TrustedIdentity::from_verified`].
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_session::TrustedIdentity;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (alice, _session, _bob, _first) = started();
    /// let trusted = TrustedIdentity::from_verified(*alice.identity_key());
    /// assert_eq!(trusted.identity_key().as_bytes().len(), 65);
    /// ```
    #[must_use]
    pub const fn identity_key(&self) -> &IdentityKey {
        &self.0
    }
}

/// A prekey bundle whose three signatures (identity, signed prekey, PQ prekey) verified.
///
/// # Examples
///
/// ```
/// use lunecrypto_session::Bundle;
///
/// lunecrypto_session::doctest_suite!();
/// let (_alice, _session, bob, _first) = started();
/// let bundle = Bundle::<Suite>::parse(&bob.last_resort_bundle())?;
/// assert_eq!(bundle.identity_key(), bob.identity_key());
/// # Ok::<(), lunecrypto_core::Error>(())
/// ```
pub struct Bundle<P> {
    pub(crate) identity: IdentityKey,
    pub(crate) spk_id: u32,
    pub(crate) spk: X25519PublicKey,
    pub(crate) pq_id: u32,
    pub(crate) pqpk: MlKem1024EncapsulationKey,
    pub(crate) opk: Option<(u32, X25519PublicKey)>,
    pub(crate) _primitives: PhantomData<fn() -> P>,
}

impl<P: Primitives> Bundle<P> {
    /// Parses a bundle (D70) and checks the identity self-signature and the signatures over
    /// the signed prekey and the PQ prekey.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for any malformed bundle or failed signature.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_session::Bundle;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, _session, bob, _first) = started();
    /// let mut bytes = bob.last_resort_bundle();
    /// assert!(Bundle::<Suite>::parse(&bytes).is_ok());
    /// bytes[10] ^= 1;
    /// assert_eq!(Bundle::<Suite>::parse(&bytes).map(|_| ()), Err(Error::Rejected));
    /// ```
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let fields = wire::parse_bundle(bytes)?;
        let identity = verify_signed_identity::<P>(&fields.identity)?;
        let signer = identity.ed25519();
        verify::<P>(
            &signer,
            &spk_message(fields.spk_id, fields.spk),
            fields.spk_signature,
        )?;
        verify::<P>(
            &signer,
            &pqpk_message(fields.pq_id, fields.pqpk),
            fields.pqpk_signature,
        )?;
        Ok(Self {
            identity,
            spk_id: fields.spk_id,
            spk: X25519PublicKey::from_bytes(*fields.spk),
            pq_id: fields.pq_id,
            pqpk: MlKem1024EncapsulationKey::from_bytes(*fields.pqpk),
            opk: fields
                .opk
                .map(|o| (o.id, X25519PublicKey::from_bytes(*o.key))),
            _primitives: PhantomData,
        })
    }

    /// The identity key the bundle is signed by. Compare it with the trusted one.
    ///
    /// # Security
    ///
    /// Public data. The bundle's own signatures only bind it to this key: whether the key is
    /// the peer's is the caller's check (see [`TrustedIdentity`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_session::Bundle;
    ///
    /// lunecrypto_session::doctest_suite!();
    /// let (_alice, _session, bob, _first) = started();
    /// let bundle = Bundle::<Suite>::parse(&bob.last_resort_bundle())?;
    /// assert_eq!(bundle.identity_key(), bob.identity_key());
    /// # Ok::<(), lunecrypto_core::Error>(())
    /// ```
    #[must_use]
    pub const fn identity_key(&self) -> &IdentityKey {
        &self.identity
    }
}

impl<P> fmt::Debug for Bundle<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bundle")
            .field("identity", &self.identity)
            .field("spk_id", &self.spk_id)
            .field("pq_id", &self.pq_id)
            .field("opk_id", &self.opk.as_ref().map(|o| o.0))
            .finish_non_exhaustive()
    }
}

pub(crate) fn concat(parts: &[&[u8]]) -> Vec<u8> {
    let len = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(len);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// `"lunecrypto-pqxdh-v1 identity" ‖ IdentityKey`.
pub(crate) fn identity_message(identity: &[u8; wire::IDENTITY_KEY_LEN]) -> Vec<u8> {
    concat(&[LABEL_IDENTITY, identity])
}

/// `"lunecrypto-pqxdh-v1 spk" ‖ id ‖ EncodeEC(SPK)`.
pub(crate) fn spk_message(id: u32, spk: &[u8; 32]) -> Vec<u8> {
    concat(&[LABEL_SPK, &id.to_be_bytes(), &wire::encode_ec(spk)])
}

/// `"lunecrypto-pqxdh-v1 pqpk" ‖ id ‖ EncodeKEM(PQPK)`.
pub(crate) fn pqpk_message(id: u32, pqpk: &[u8; wire::KEM_KEY_LEN]) -> Vec<u8> {
    concat(&[LABEL_PQPK, &id.to_be_bytes(), &wire::encode_kem(pqpk)])
}

/// Signs with Ed25519 and an empty context.
pub(crate) fn sign<P: Primitives>(
    key: &Ed25519SigningKey,
    message: &[u8],
    rng: &mut dyn Rng,
) -> Result<[u8; wire::SIGNATURE_LEN], Error> {
    let signature = P::Ed25519::sign(key, message, b"", rng)?;
    signature.as_slice().try_into().map_err(|_| Error::Rejected)
}

/// Verifies an Ed25519 signature (empty context, strict); every failure is `Rejected`.
pub(crate) fn verify<P: Primitives>(
    key: &[u8; 32],
    message: &[u8],
    signature: &[u8; wire::SIGNATURE_LEN],
) -> Result<(), Error> {
    let key = Ed25519VerifyingKey::from_bytes(*key);
    P::Ed25519::verify(&key, message, b"", signature).map_err(|_| Error::Rejected)
}

/// Checks a signed identity's self-signature and returns its identity key.
pub(crate) fn verify_signed_identity<P: Primitives>(
    identity: &SignedIdentity<'_>,
) -> Result<IdentityKey, Error> {
    let key = IdentityKey::from_signed(identity);
    verify::<P>(
        identity.ed25519,
        &identity_message(key.as_bytes()),
        identity.signature,
    )?;
    Ok(key)
}

/// One X25519 agreement; every failure (an all-zero output from a low-order point included)
/// is `Rejected`.
pub(crate) fn agree<P: Primitives>(
    ours: &X25519SecretKey,
    theirs: &X25519PublicKey,
) -> Result<Secret<32>, Error> {
    P::X25519::agree(ours, theirs).map_err(|_| Error::Rejected)
}

/// The PQXDH outputs (D72): the initial-box key `k0` and the Olm root `R`. `SK` itself
/// keys nothing and is dropped inside [`schedule`].
pub(crate) struct Schedule {
    pub(crate) initial_key: XChaCha20Poly1305Key,
    pub(crate) root: Secret<32>,
}

/// The DH outputs and the KEM secret, in PQXDH order.
pub(crate) struct Agreed {
    pub(crate) dh1: Secret<32>,
    pub(crate) dh2: Secret<32>,
    pub(crate) dh3: Secret<32>,
    pub(crate) dh4: Option<Secret<32>>,
    pub(crate) ss: Secret<32>,
}

/// `SK = HKDF(salt = 0^32, IKM = 0xFF^32 ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS, info, 32)` (§2.2,
/// §3.3), then `k0 = Expand(SK, "… initial-aead", 32)` and `R = Expand(SK, "… olm-root", 32)`
/// with `SK` used as the PRK. Every intermediate zeroizes on drop.
pub(crate) fn schedule<P: Primitives>(agreed: &Agreed) -> Result<Schedule, Error> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * 6));
    ikm.extend_from_slice(&[0xFF; 32]);
    ikm.extend_from_slice(agreed.dh1.expose_secret());
    ikm.extend_from_slice(agreed.dh2.expose_secret());
    ikm.extend_from_slice(agreed.dh3.expose_secret());
    if let Some(dh4) = &agreed.dh4 {
        ikm.extend_from_slice(dh4.expose_secret());
    }
    ikm.extend_from_slice(agreed.ss.expose_secret());
    let sk_bytes = P::HkdfSha256::derive(&[0u8; 32], &ikm, INFO, 32)?;
    let sk = HkdfSha256Prk::try_from_slice(sk_bytes.expose_secret())?;
    drop(sk_bytes);
    let k0 = P::HkdfSha256::expand(&sk, LABEL_INITIAL_AEAD, 32)?;
    let root = P::HkdfSha256::expand(&sk, LABEL_OLM_ROOT, 32)?;
    Ok(Schedule {
        initial_key: XChaCha20Poly1305Key::try_from_slice(k0.expose_secret())?,
        root: Secret::try_from_slice(root.expose_secret())?,
    })
}

/// Olm's `KDF_RK` (Double Ratchet §3.3 RatchetInitAlice): `R1 ‖ C1 = HKDF(salt = R,
/// IKM = X25519(a, SPK_B), info = "OLM_RATCHET", 64)`.
pub(crate) fn kdf_rk<P: Primitives>(
    root: &Secret<32>,
    ours: &X25519SecretKey,
    theirs: &X25519PublicKey,
) -> Result<(Secret<32>, Secret<32>), Error> {
    let dh = agree::<P>(ours, theirs)?;
    let okm = P::HkdfSha256::derive(
        root.expose_secret(),
        dh.expose_secret(),
        OLM_RATCHET_INFO,
        64,
    )?;
    let (r1, c1) = okm
        .expose_secret()
        .split_at_checked(32)
        .ok_or(Error::Rejected)?;
    Ok((Secret::try_from_slice(r1)?, Secret::try_from_slice(c1)?))
}

/// The session id: `SHA-256("lunecrypto-pqxdh-v1 session" ‖ the initial header)`.
pub(crate) fn session_id<P: Primitives>(before_box: &[u8]) -> [u8; 32] {
    P::Sha256::digest(&concat(&[LABEL_SESSION, before_box]))
}

/// The fixed part of the initial box's aad: `IdentityKey(IK_A) ‖ IdentityKey(IK_B) ‖
/// EncodeKEM(PQPK_B)`. The header bytes follow it.
pub(crate) fn ad_prefix(
    initiator: &IdentityKey,
    responder: &IdentityKey,
    pqpk: &[u8; wire::KEM_KEY_LEN],
) -> Vec<u8> {
    concat(&[
        initiator.as_bytes(),
        responder.as_bytes(),
        &wire::encode_kem(pqpk),
    ])
}
