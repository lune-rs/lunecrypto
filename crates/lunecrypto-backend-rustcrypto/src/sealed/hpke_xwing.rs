//! HPKE (RFC 9180) over the `hpke` crate. The only module that names it.
//!
//! Three base-mode, single-shot suites (no Auth mode appears here; it panics in the vendor
//! with X-Wing):
//!
//! - X-Wing / HKDF-SHA256 / ChaCha20-Poly1305, the sealed box and `kex` suite (`0x0003`);
//! - DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305 and the same with
//!   AES-128-GCM, the HPKE of MLS suites `0x0003` and `0x0001` (D83). They have no
//!   lunecrypto suite id and implement `DeriveKeyPair` (RFC 9180 §7.1.3).
//!
//! and one PSK-mode suite, export only:
//!
//! - ML-KEM-1024 / HKDF-SHA384 / the AES-256-GCM id, the HPKE of the pairing message
//!   (`PskHpkeSuite`). It never seals: the AEAD key HPKE derives is unused.
//!
//! Every public SPI function checks `info`, decodes the public key (the ML-KEM modulus
//! check for X-Wing; DHKEM(X25519) decodes every 32-byte key) before any randomness is
//! drawn, takes one 32-byte generator from the Rng bridge per call, and calls a private
//! inner function that is generic over the vendor's `CryptoRng`, AEAD and KEM. The inner
//! functions hold every vendor call, so the upstream vector runners at the bottom of this
//! file drive the very code production runs, with a replay generator in place of the
//! bridge.
//!
//! The PSK suite checks `psk_id` and the `info` length, decodes the key, then draws, in the
//! same order; its inner functions `setup_s` and `setup_r` are the ones every mode and suite
//! goes through, so they hold the two vendor setup calls.
//!
//! The decapsulation key is the 32-byte X-Wing seed, the 32-byte X25519 private key or the
//! 64-byte ML-KEM-1024 seed (D40): the vendor key is rebuilt from it for every call and dropped (the vendor
//! zeroizes it on drop). Errors: every `open` failure is `Rejected`; on `seal` and
//! `export_sender` an invalid public key is `Rejected` (for DHKEM(X25519), a low-order
//! key, found by the encapsulation's all-zero check after the draw), and every other
//! vendor error is unreachable and also `Rejected` (never a fabricated value, never a
//! panic) (D57).

use alloc::vec::Vec;

use hpke::aead::{
    Aead as VendorAeadTrait, AeadCtxR, AeadCtxS, AeadTag, AesGcm128 as VendorAes128,
    AesGcm256 as VendorAes256, ChaCha20Poly1305 as VendorAead,
};
use hpke::inout::InOutBuf;
use hpke::kdf::{HkdfSha256 as VendorKdf, HkdfSha384 as VendorSha384, Kdf as VendorKdfTrait};
use hpke::kem::{MlKem1024 as VendorMlKem, X25519HkdfSha256 as VendorDhKem, XWing as VendorKem};
use hpke::rand_core::CryptoRng;
use hpke::{
    Deserializable as _, Kem as VendorKemTrait, OpModeR, OpModeS, PskBundle, Serializable as _,
    setup_receiver, setup_sender_with_rng,
};
use lunecrypto_core::hpke_psk::{PskExporter, PskHpkeSuite};
use lunecrypto_core::hpke_suite::{
    DeriveKeyPair, HpkeSuite, MAX_IKM_LEN, MAX_INFO_LEN, MAX_MLS_INFO_LEN, SealedBoxSuite,
};
use lunecrypto_core::kem::{
    Kem as CoreKem, MlKem1024DecapsulationKey, MlKem1024EncapsulationKey, XWingDecapsulationKey,
    XWingEncapsulationKey,
};
use lunecrypto_core::kex::{KeyAgreement as _, X25519PublicKey, X25519SecretKey};
use lunecrypto_core::wire::SuiteId;
use lunecrypto_core::{Error, Rng, Secret, SecretVec};
use zeroize::Zeroize as _;

use crate::rng::bridge::seeded;
use crate::{MlKem1024, X25519, XWing};

/// The vendor's public key, secret key and encapsulated key types for X-Wing.
type VendorPublicKey = <VendorKem as VendorKemTrait>::PublicKey;
type VendorPrivateKey = <VendorKem as VendorKemTrait>::PrivateKey;
type VendorEnc = <VendorKem as VendorKemTrait>::EncappedKey;

/// The same three for DHKEM(X25519, HKDF-SHA256).
type DhPublicKey = <VendorDhKem as VendorKemTrait>::PublicKey;
type DhPrivateKey = <VendorDhKem as VendorKemTrait>::PrivateKey;
type DhEnc = <VendorDhKem as VendorKemTrait>::EncappedKey;

/// The same three for ML-KEM-1024.
type MlKemPublicKey = <VendorMlKem as VendorKemTrait>::PublicKey;
type MlKemPrivateKey = <VendorMlKem as VendorKemTrait>::PrivateKey;
type MlKemEnc = <VendorMlKem as VendorKemTrait>::EncappedKey;

/// What a sender's setup in any mode returns: `(enc, context)`.
type SenderSetup<A, D, K> = Result<(Vec<u8>, AeadCtxS<A, D, K>), Error>;

/// The PSK suite's sender and receiver contexts.
type PskSenderCtx = AeadCtxS<VendorAes256, VendorSha384, VendorMlKem>;
type PskReceiverCtx = AeadCtxR<VendorAes256, VendorSha384, VendorMlKem>;

/// The sender's and the receiver's contexts, for AEAD `A` and KEM `K` (KDF HKDF-SHA256).
type SenderCtx<A, K> = AeadCtxS<A, VendorKdf, K>;
type ReceiverCtx<A, K> = AeadCtxR<A, VendorKdf, K>;

/// The HPKE suite X-Wing (KEM `0x647a`, draft-ietf-hpke-pq), HKDF-SHA256 (KDF `0x0001`),
/// ChaCha20-Poly1305 (AEAD `0x0003`), base mode, single-shot. Registry id `0x0003`.
///
/// Implements the core [`HpkeSuite`] SPI. `seal` and `export_sender` check the
/// encapsulation key first ([`Error::Rejected`] if it is invalid), then draw 32 bytes from
/// the `Rng`; every `open` failure is [`Error::Rejected`]; an `info` longer than
/// [`MAX_INFO_LEN`] is [`Error::InvalidParameter`] before any other work. A modified `enc`
/// of the right length gives an unrelated exported secret, not an error (implicit
/// rejection).
///
/// # Security
///
/// Takes key material and returns secrets. The X-Wing specification is an individual
/// draft, and the `hpke` crate has not been independently audited (see
/// `docs/guide/security.md`). Applications use `lunecrypto::sealed` and `lunecrypto::kex`,
/// not this type.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::XWingHkdfSha256ChaCha20Poly1305 as Suite;
/// use lunecrypto_core::hpke_suite::HpkeSuite;
/// use lunecrypto_core::kem::XWingDecapsulationKey;
/// use lunecrypto_core::sealed_box;
///
/// # fn main() -> Result<(), lunecrypto_core::Error> {
/// let key = XWingDecapsulationKey::generate(&mut OsRng)?;
/// let public = Suite::encapsulation_key(&key);
/// let boxed = sealed_box::seal::<Suite>(&public, b"hello", b"aad", &mut OsRng)?;
/// assert_eq!(boxed.len(), 5 + sealed_box::overhead::<Suite>());
/// assert_eq!(sealed_box::open::<Suite>(&key, &boxed, b"aad")?.expose_secret(), b"hello");
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct XWingHkdfSha256ChaCha20Poly1305;

/// The sealed box suite's bound on `info` (D57).
fn check_info(info: &[u8]) -> Result<(), Error> {
    if info.len() > MAX_INFO_LEN {
        return Err(Error::InvalidParameter);
    }
    Ok(())
}

/// The DHKEM suites' bound on `info` (D142): HKDF-SHA256 takes any length, but MLS puts
/// the whole encrypted group information there, and a joiner decodes the tree in it.
fn check_mls_info(info: &[u8]) -> Result<(), Error> {
    if info.len() > MAX_MLS_INFO_LEN {
        return Err(Error::InvalidParameter);
    }
    Ok(())
}

/// Parses the public key; the ML-KEM modulus check lives here. Before any draw.
fn vendor_public(pk: &XWingEncapsulationKey) -> Result<VendorPublicKey, Error> {
    VendorPublicKey::from_bytes(pk.as_bytes()).map_err(|_| Error::Rejected)
}

/// Rebuilds the vendor secret key from the seed; the vendor wipes its stack copy and
/// zeroizes the key on drop.
fn vendor_private(sk: &XWingDecapsulationKey) -> Result<VendorPrivateKey, Error> {
    VendorPrivateKey::from_bytes(sk.expose_secret()).map_err(|_| Error::Rejected)
}

/// Parses `enc`: a length check only (the vendor decapsulates any 1120 bytes).
fn vendor_enc(enc: &[u8]) -> Result<VendorEnc, Error> {
    VendorEnc::from_bytes(enc).map_err(|_| Error::Rejected)
}

/// Parses a DHKEM(X25519) public key: every 32-byte string decodes (RFC 9180 §7.1.1).
fn dh_public(pk: &X25519PublicKey) -> Result<DhPublicKey, Error> {
    DhPublicKey::from_bytes(pk.as_bytes()).map_err(|_| Error::Rejected)
}

/// Rebuilds the vendor DHKEM(X25519) secret key (the vendor clamps it, RFC 9180 §7.1.2,
/// and zeroizes it on drop).
fn dh_private(sk: &X25519SecretKey) -> Result<DhPrivateKey, Error> {
    DhPrivateKey::from_bytes(sk.expose_secret()).map_err(|_| Error::Rejected)
}

/// Parses a DHKEM(X25519) `enc`: a length check only.
fn dh_enc(enc: &[u8]) -> Result<DhEnc, Error> {
    DhEnc::from_bytes(enc).map_err(|_| Error::Rejected)
}

/// The sender's setup in any mode, for any AEAD, KDF and KEM: the one vendor sender call.
/// The encapsulation draws from `rng` (64 bytes for X-Wing, 32 for DHKEM(X25519) and
/// ML-KEM-1024). Returns `(enc, context)`.
fn setup_s<A: VendorAeadTrait, D: VendorKdfTrait, K: VendorKemTrait, R: CryptoRng>(
    mode: &OpModeS<'_, K>,
    pk: &K::PublicKey,
    info: &[u8],
    rng: &mut R,
) -> SenderSetup<A, D, K> {
    let (enc, ctx) =
        setup_sender_with_rng::<A, D, K>(mode, pk, info, rng).map_err(|_| Error::Rejected)?;
    Ok((enc.to_bytes().to_vec(), ctx))
}

/// The receiver's setup in any mode, for any AEAD, KDF and KEM: the one vendor receiver
/// call.
fn setup_r<A: VendorAeadTrait, D: VendorKdfTrait, K: VendorKemTrait>(
    mode: &OpModeR<'_, K>,
    sk: &K::PrivateKey,
    enc: &K::EncappedKey,
    info: &[u8],
) -> Result<AeadCtxR<A, D, K>, Error> {
    setup_receiver::<A, D, K>(mode, sk, enc, info).map_err(|_| Error::Rejected)
}

/// `SetupBaseS` with HKDF-SHA256.
fn sender_inner<A: VendorAeadTrait, K: VendorKemTrait, R: CryptoRng>(
    pk: &K::PublicKey,
    info: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, SenderCtx<A, K>), Error> {
    setup_s::<A, VendorKdf, K, R>(&OpModeS::Base, pk, info, rng)
}

/// `SetupBaseR` with HKDF-SHA256, for any AEAD and KEM.
fn receiver_inner<A: VendorAeadTrait, K: VendorKemTrait>(
    sk: &K::PrivateKey,
    enc: &K::EncappedKey,
    info: &[u8],
) -> Result<ReceiverCtx<A, K>, Error> {
    setup_r::<A, VendorKdf, K>(&OpModeR::Base, sk, enc, info)
}

/// `SetupPSKS`, for any AEAD, KDF and KEM.
fn psk_sender_inner<A: VendorAeadTrait, D: VendorKdfTrait, K: VendorKemTrait, R: CryptoRng>(
    pk: &K::PublicKey,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    rng: &mut R,
) -> SenderSetup<A, D, K> {
    let bundle = PskBundle::new(psk, psk_id).map_err(|_| Error::Rejected)?;
    setup_s::<A, D, K, R>(&OpModeS::Psk(bundle), pk, info, rng)
}

/// `SetupPSKR`, for any AEAD, KDF and KEM.
fn psk_receiver_inner<A: VendorAeadTrait, D: VendorKdfTrait, K: VendorKemTrait>(
    sk: &K::PrivateKey,
    enc: &K::EncappedKey,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
) -> Result<AeadCtxR<A, D, K>, Error> {
    let bundle = PskBundle::new(psk, psk_id).map_err(|_| Error::Rejected)?;
    setup_r::<A, D, K>(&OpModeR::Psk(bundle), sk, enc, info)
}

/// `Seal` on a sender context: the ciphertext with its 16-byte tag.
fn seal_with_ctx<A: VendorAeadTrait, K: VendorKemTrait>(
    ctx: &mut SenderCtx<A, K>,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    ctx.seal(plaintext, aad).map_err(|_| Error::Rejected)
}

/// `Open` on a receiver context. The plaintext is decrypted in place in a buffer that
/// wipes itself on drop, so a failed tag leaves nothing behind; every failure is
/// `Rejected`.
fn open_with_ctx<A: VendorAeadTrait, K: VendorKemTrait>(
    ctx: &mut ReceiverCtx<A, K>,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretVec, Error> {
    let body_len = ciphertext
        .len()
        .checked_sub(AeadTag::<A>::size())
        .ok_or(Error::Rejected)?;
    let (body, tag) = ciphertext
        .split_at_checked(body_len)
        .ok_or(Error::Rejected)?;
    let tag = AeadTag::<A>::from_bytes(tag).map_err(|_| Error::Rejected)?;
    let mut plaintext = SecretVec::from_slice(body);
    ctx.open_inout_detached(InOutBuf::from(plaintext.expose_secret_mut()), aad, &tag)
        .map_err(|_| Error::Rejected)?;
    Ok(plaintext)
}

/// `Export(context, 32)` on a sender context.
fn export_sender_ctx<A: VendorAeadTrait, K: VendorKemTrait>(
    ctx: &SenderCtx<A, K>,
    context: &[u8],
) -> Result<Secret<32>, Error> {
    let mut secret = Secret::<32>::from_bytes([0u8; 32]);
    ctx.export(context, secret.expose_secret_mut())
        .map_err(|_| Error::Rejected)?;
    Ok(secret)
}

/// `Export(context, 32)` on a receiver context.
fn export_receiver_ctx<A: VendorAeadTrait, K: VendorKemTrait>(
    ctx: &ReceiverCtx<A, K>,
    context: &[u8],
) -> Result<Secret<32>, Error> {
    let mut secret = Secret::<32>::from_bytes([0u8; 32]);
    ctx.export(context, secret.expose_secret_mut())
        .map_err(|_| Error::Rejected)?;
    Ok(secret)
}

/// `SealBase` over any generator: the inner function behind the SPI `seal`.
fn seal_inner<A: VendorAeadTrait, K: VendorKemTrait, R: CryptoRng>(
    pk: &K::PublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let (enc, mut ctx) = sender_inner::<A, K, R>(pk, info, rng)?;
    let ciphertext = seal_with_ctx(&mut ctx, aad, plaintext)?;
    Ok((enc, ciphertext))
}

/// `OpenBase`: the inner function behind the SPI `open`.
fn open_inner<A: VendorAeadTrait, K: VendorKemTrait>(
    sk: &K::PrivateKey,
    enc: &K::EncappedKey,
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretVec, Error> {
    let mut ctx = receiver_inner::<A, K>(sk, enc, info)?;
    open_with_ctx(&mut ctx, aad, ciphertext)
}

/// `SetupBaseS` and `Export`: the inner function behind the SPI `export_sender`.
fn export_sender_inner<A: VendorAeadTrait, K: VendorKemTrait, R: CryptoRng>(
    pk: &K::PublicKey,
    info: &[u8],
    context: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, Secret<32>), Error> {
    let (enc, ctx) = sender_inner::<A, K, R>(pk, info, rng)?;
    let secret = export_sender_ctx(&ctx, context)?;
    Ok((enc, secret))
}

/// `SetupBaseR` and `Export`: the inner function behind the SPI `export_receiver`.
fn export_receiver_inner<A: VendorAeadTrait, K: VendorKemTrait>(
    sk: &K::PrivateKey,
    enc: &K::EncappedKey,
    info: &[u8],
    context: &[u8],
) -> Result<Secret<32>, Error> {
    let ctx = receiver_inner::<A, K>(sk, enc, info)?;
    export_receiver_ctx(&ctx, context)
}

impl HpkeSuite for XWingHkdfSha256ChaCha20Poly1305 {
    type DecapsulationKey = XWingDecapsulationKey;
    type EncapsulationKey = XWingEncapsulationKey;

    const ENC_LEN: usize = 1120;

    fn encapsulation_key(sk: &Self::DecapsulationKey) -> Self::EncapsulationKey {
        <XWing as CoreKem>::encapsulation_key(sk)
    }

    fn seal(
        pk: &Self::EncapsulationKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        check_info(info)?;
        // The key check comes first: an invalid key is `Rejected` and draws nothing.
        let pk = vendor_public(pk)?;
        let mut generator = seeded(rng)?;
        seal_inner::<VendorAead, VendorKem, _>(&pk, info, aad, plaintext, &mut generator)
    }

    fn open(
        sk: &Self::DecapsulationKey,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, Error> {
        check_info(info)?;
        let enc = vendor_enc(enc)?;
        let sk = vendor_private(sk)?;
        open_inner::<VendorAead, VendorKem>(&sk, &enc, info, aad, ciphertext)
    }

    fn export_sender(
        pk: &Self::EncapsulationKey,
        info: &[u8],
        context: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Secret<32>), Error> {
        check_info(info)?;
        let pk = vendor_public(pk)?;
        let mut generator = seeded(rng)?;
        export_sender_inner::<VendorAead, VendorKem, _>(&pk, info, context, &mut generator)
    }

    fn export_receiver(
        sk: &Self::DecapsulationKey,
        enc: &[u8],
        info: &[u8],
        context: &[u8],
    ) -> Result<Secret<32>, Error> {
        check_info(info)?;
        let enc = vendor_enc(enc)?;
        let sk = vendor_private(sk)?;
        export_receiver_inner::<VendorAead, VendorKem>(&sk, &enc, info, context)
    }
}

impl SealedBoxSuite for XWingHkdfSha256ChaCha20Poly1305 {
    const SUITE: SuiteId = SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305;
}

/// `SealBase` for DHKEM(X25519) with AEAD `A`: the info check, the key decoding (every
/// 32-byte key decodes), then the one bridge draw, then the vendor.
fn dh_seal<A: VendorAeadTrait>(
    pk: &X25519PublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut dyn Rng,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    check_mls_info(info)?;
    let pk = dh_public(pk)?;
    let mut generator = seeded(rng)?;
    seal_inner::<A, VendorDhKem, _>(&pk, info, aad, plaintext, &mut generator)
}

/// `OpenBase` for DHKEM(X25519) with AEAD `A`.
fn dh_open<A: VendorAeadTrait>(
    sk: &X25519SecretKey,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretVec, Error> {
    check_mls_info(info)?;
    let enc = dh_enc(enc)?;
    let sk = dh_private(sk)?;
    open_inner::<A, VendorDhKem>(&sk, &enc, info, aad, ciphertext)
}

/// `SetupBaseS` and `Export` for DHKEM(X25519) with AEAD `A`.
fn dh_export_sender<A: VendorAeadTrait>(
    pk: &X25519PublicKey,
    info: &[u8],
    context: &[u8],
    rng: &mut dyn Rng,
) -> Result<(Vec<u8>, Secret<32>), Error> {
    check_mls_info(info)?;
    let pk = dh_public(pk)?;
    let mut generator = seeded(rng)?;
    export_sender_inner::<A, VendorDhKem, _>(&pk, info, context, &mut generator)
}

/// `SetupBaseR` and `Export` for DHKEM(X25519) with AEAD `A`.
fn dh_export_receiver<A: VendorAeadTrait>(
    sk: &X25519SecretKey,
    enc: &[u8],
    info: &[u8],
    context: &[u8],
) -> Result<Secret<32>, Error> {
    check_mls_info(info)?;
    let enc = dh_enc(enc)?;
    let sk = dh_private(sk)?;
    export_receiver_inner::<A, VendorDhKem>(&sk, &enc, info, context)
}

/// `DeriveKeyPair(ikm)` for DHKEM(X25519, HKDF-SHA256) (RFC 9180 §7.1.3). The vendor
/// returns the private key clamped (`SerializePrivateKey`, §7.1.2); the serialized copy is
/// wiped after it is copied into the core key.
fn dh_derive_key_pair(ikm: &[u8]) -> Result<X25519SecretKey, Error> {
    if ikm.len() > MAX_IKM_LEN {
        return Err(Error::InvalidParameter);
    }
    let (sk, _pk) = <VendorDhKem as VendorKemTrait>::derive_keypair(ikm);
    let mut bytes = sk.to_bytes();
    let key = X25519SecretKey::try_from_slice(bytes.as_slice());
    bytes.as_mut_slice().zeroize();
    key
}

/// The HPKE suite DHKEM(X25519, HKDF-SHA256) (KEM `0x0020`), HKDF-SHA256 (KDF `0x0001`),
/// ChaCha20-Poly1305 (AEAD `0x0003`), base mode, single-shot: the HPKE of MLS suite
/// `0x0003` (D83). No lunecrypto suite id: not a sealed-box suite.
///
/// Implements the core [`HpkeSuite`] and [`DeriveKeyPair`] SPI. Keys are the X25519 key
/// types. `seal` and `export_sender` draw 32 bytes from the `Rng` before any vendor call
/// (a failed `Rng` is [`Error::Rng`]); a low-order public key is [`Error::Rejected`] after
/// the draw (RFC 9180's all-zero check needs the encapsulation); every `open` failure is
/// [`Error::Rejected`]; an `info` longer than [`MAX_MLS_INFO_LEN`] (not the sealed box
/// suite's shorter [`MAX_INFO_LEN`]: MLS puts the encrypted group information there, D142)
/// is [`Error::InvalidParameter`] before any other work.
///
/// # Security
///
/// Hazmat for the MLS provider: raw HPKE, which does not authenticate the sender. Takes key
/// material and returns secrets. The `hpke` crate has not been independently audited (see
/// `docs/guide/security.md`).
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::DhKemX25519HkdfSha256ChaCha20Poly1305 as Suite;
/// use lunecrypto_core::hpke_suite::{DeriveKeyPair, HpkeSuite};
///
/// # fn main() -> Result<(), lunecrypto_core::Error> {
/// let key = Suite::derive_key_pair(&[7u8; 32])?;
/// let public = Suite::encapsulation_key(&key);
/// let (enc, ct) = Suite::seal(&public, b"info", b"aad", b"hello", &mut OsRng)?;
/// assert_eq!(enc.len(), Suite::ENC_LEN);
/// assert_eq!(Suite::open(&key, &enc, b"info", b"aad", &ct)?.expose_secret(), b"hello");
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct DhKemX25519HkdfSha256ChaCha20Poly1305;

/// The HPKE suite DHKEM(X25519, HKDF-SHA256) (KEM `0x0020`), HKDF-SHA256 (KDF `0x0001`),
/// AES-128-GCM (AEAD `0x0001`), base mode, single-shot: the HPKE of MLS suite `0x0001`
/// (D83). No lunecrypto suite id: not a sealed-box suite.
///
/// Implements the core [`HpkeSuite`] and [`DeriveKeyPair`] SPI, with the same rules as
/// [`DhKemX25519HkdfSha256ChaCha20Poly1305`].
///
/// # Security
///
/// Hazmat for the MLS provider: raw HPKE, which does not authenticate the sender. Takes key
/// material and returns secrets. The `hpke` crate has not been independently audited (see
/// `docs/guide/security.md`).
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::DhKemX25519HkdfSha256Aes128Gcm as Suite;
/// use lunecrypto_core::hpke_suite::{DeriveKeyPair, HpkeSuite};
///
/// # fn main() -> Result<(), lunecrypto_core::Error> {
/// let key = Suite::derive_key_pair(&[7u8; 32])?;
/// let (enc, secret) = Suite::export_sender(&Suite::encapsulation_key(&key), b"i", b"c", &mut OsRng)?;
/// assert_eq!(Suite::export_receiver(&key, &enc, b"i", b"c")?, secret);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct DhKemX25519HkdfSha256Aes128Gcm;

impl HpkeSuite for DhKemX25519HkdfSha256ChaCha20Poly1305 {
    type DecapsulationKey = X25519SecretKey;
    type EncapsulationKey = X25519PublicKey;

    const ENC_LEN: usize = 32;

    fn encapsulation_key(sk: &Self::DecapsulationKey) -> Self::EncapsulationKey {
        X25519::public_key(sk)
    }

    fn seal(
        pk: &Self::EncapsulationKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        dh_seal::<VendorAead>(pk, info, aad, plaintext, rng)
    }

    fn open(
        sk: &Self::DecapsulationKey,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, Error> {
        dh_open::<VendorAead>(sk, enc, info, aad, ciphertext)
    }

    fn export_sender(
        pk: &Self::EncapsulationKey,
        info: &[u8],
        context: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Secret<32>), Error> {
        dh_export_sender::<VendorAead>(pk, info, context, rng)
    }

    fn export_receiver(
        sk: &Self::DecapsulationKey,
        enc: &[u8],
        info: &[u8],
        context: &[u8],
    ) -> Result<Secret<32>, Error> {
        dh_export_receiver::<VendorAead>(sk, enc, info, context)
    }
}

impl DeriveKeyPair for DhKemX25519HkdfSha256ChaCha20Poly1305 {
    fn derive_key_pair(ikm: &[u8]) -> Result<X25519SecretKey, Error> {
        dh_derive_key_pair(ikm)
    }
}

impl HpkeSuite for DhKemX25519HkdfSha256Aes128Gcm {
    type DecapsulationKey = X25519SecretKey;
    type EncapsulationKey = X25519PublicKey;

    const ENC_LEN: usize = 32;

    fn encapsulation_key(sk: &Self::DecapsulationKey) -> Self::EncapsulationKey {
        X25519::public_key(sk)
    }

    fn seal(
        pk: &Self::EncapsulationKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        dh_seal::<VendorAes128>(pk, info, aad, plaintext, rng)
    }

    fn open(
        sk: &Self::DecapsulationKey,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, Error> {
        dh_open::<VendorAes128>(sk, enc, info, aad, ciphertext)
    }

    fn export_sender(
        pk: &Self::EncapsulationKey,
        info: &[u8],
        context: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Secret<32>), Error> {
        dh_export_sender::<VendorAes128>(pk, info, context, rng)
    }

    fn export_receiver(
        sk: &Self::DecapsulationKey,
        enc: &[u8],
        info: &[u8],
        context: &[u8],
    ) -> Result<Secret<32>, Error> {
        dh_export_receiver::<VendorAes128>(sk, enc, info, context)
    }
}

impl DeriveKeyPair for DhKemX25519HkdfSha256Aes128Gcm {
    fn derive_key_pair(ikm: &[u8]) -> Result<X25519SecretKey, Error> {
        dh_derive_key_pair(ikm)
    }
}

/// Refuses, before any other work, an empty `psk_id`, and an `info` and `psk_id` over the
/// suite's bound (the same as `check_info`, over their sum).
fn check_psk_inputs(info: &[u8], psk_id: &[u8]) -> Result<(), Error> {
    let fits = info
        .len()
        .checked_add(psk_id.len())
        .is_some_and(|total| total <= MAX_INFO_LEN);
    if psk_id.is_empty() || !fits {
        return Err(Error::InvalidParameter);
    }
    Ok(())
}

/// Parses an ML-KEM-1024 public key; the modulus check lives here. Before any draw.
fn mlkem_public(pk: &MlKem1024EncapsulationKey) -> Result<MlKemPublicKey, Error> {
    MlKemPublicKey::from_bytes(pk.as_bytes()).map_err(|_| Error::Rejected)
}

/// Rebuilds the vendor ML-KEM-1024 secret key from the seed; the vendor wipes its stack
/// copy and zeroizes the key on drop.
fn mlkem_private(sk: &MlKem1024DecapsulationKey) -> Result<MlKemPrivateKey, Error> {
    MlKemPrivateKey::from_bytes(sk.expose_secret()).map_err(|_| Error::Rejected)
}

/// Parses an ML-KEM-1024 `enc`: a length check only.
fn mlkem_enc(enc: &[u8]) -> Result<MlKemEnc, Error> {
    MlKemEnc::from_bytes(enc).map_err(|_| Error::Rejected)
}

/// The HPKE suite ML-KEM-1024 (KEM `0x0042`, draft-ietf-hpke-pq), HKDF-SHA384 (KDF
/// `0x0002`), AES-256-GCM (AEAD `0x0002`), PSK mode, export only: the HPKE of the pairing
/// message.
///
/// Implements the core [`PskHpkeSuite`] SPI. The AEAD id is part of the suite and so of
/// every export, but nothing is sealed: the AEAD key HPKE derives is never used.
/// `setup_psk_sender` checks `psk_id`, the `info` length and then the encapsulation key
/// ([`Error::Rejected`] if it is invalid), then draws 32 bytes from the `Rng`. An empty
/// `psk_id`, or `info` and `psk_id` longer than [`MAX_INFO_LEN`] together, is
/// [`Error::InvalidParameter`] before any other work.
///
/// # Security
///
/// Takes key material and returns secrets. ML-KEM in HPKE is an Internet-Draft, and the
/// `hpke` crate has not been independently audited (see `docs/guide/security.md`). A wrong
/// pre-shared key gives different exports, not an error: confirm the two sides match before
/// trusting a key.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::MlKem1024HkdfSha384Aes256GcmPsk as Suite;
/// use lunecrypto_core::Secret;
/// use lunecrypto_core::hpke_psk::{PskExporter, PskHpkeSuite};
/// use lunecrypto_core::kem::MlKem1024DecapsulationKey;
///
/// # fn main() -> Result<(), lunecrypto_core::Error> {
/// let key = MlKem1024DecapsulationKey::generate(&mut OsRng)?;
/// let public = Suite::encapsulation_key(&key);
/// let psk = Secret::<48>::generate(&mut OsRng)?;
///
/// let (enc, sender) = Suite::setup_psk_sender(&public, b"info", &psk, b"id", &mut OsRng)?;
/// let receiver = Suite::setup_psk_receiver(&key, &enc, b"info", &psk, b"id")?;
///
/// let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
/// sender.export(b"context", &mut a)?;
/// receiver.export(b"context", &mut b)?;
/// assert_eq!(a, b);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct MlKem1024HkdfSha384Aes256GcmPsk;

/// Which side's context an exporter holds; both export the same way.
enum PskContext {
    Sender(PskSenderCtx),
    Receiver(PskReceiverCtx),
}

/// The [`PskExporter`] of one [`MlKem1024HkdfSha384Aes256GcmPsk`] context, sender's or
/// receiver's. The vendor zeroizes the exporter secret and the unused AEAD key on drop.
///
/// # Security
///
/// Holds secrets; `Debug` prints `[redacted]`.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::MlKem1024HkdfSha384Aes256GcmPsk as Suite;
/// use lunecrypto_core::Secret;
/// use lunecrypto_core::hpke_psk::PskHpkeSuite;
/// use lunecrypto_core::kem::MlKem1024DecapsulationKey;
///
/// # fn main() -> Result<(), lunecrypto_core::Error> {
/// let key = MlKem1024DecapsulationKey::generate(&mut OsRng)?;
/// let public = Suite::encapsulation_key(&key);
/// let psk = Secret::<48>::generate(&mut OsRng)?;
/// let (_enc, exporter) = Suite::setup_psk_sender(&public, b"info", &psk, b"id", &mut OsRng)?;
/// assert!(format!("{exporter:?}").contains("[redacted]"));
/// # Ok(())
/// # }
/// ```
pub struct MlKem1024HkdfSha384Aes256GcmPskExporter(PskContext);

impl core::fmt::Debug for MlKem1024HkdfSha384Aes256GcmPskExporter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlKem1024HkdfSha384Aes256GcmPskExporter([redacted])")
    }
}

impl PskExporter for MlKem1024HkdfSha384Aes256GcmPskExporter {
    fn export(&self, context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        match &self.0 {
            PskContext::Sender(ctx) => ctx.export(context, out),
            PskContext::Receiver(ctx) => ctx.export(context, out),
        }
        .map_err(|_| Error::Rejected)
    }
}

impl PskHpkeSuite for MlKem1024HkdfSha384Aes256GcmPsk {
    type DecapsulationKey = MlKem1024DecapsulationKey; // gitleaks:allow (a type name, not a key)
    type EncapsulationKey = MlKem1024EncapsulationKey; // gitleaks:allow (a type name, not a key)
    type Exporter = MlKem1024HkdfSha384Aes256GcmPskExporter;

    const ENC_LEN: usize = 1568;

    fn encapsulation_key(sk: &Self::DecapsulationKey) -> Self::EncapsulationKey {
        <MlKem1024 as CoreKem>::encapsulation_key(sk)
    }

    fn setup_psk_sender(
        pk: &Self::EncapsulationKey,
        info: &[u8],
        psk: &Secret<48>,
        psk_id: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Self::Exporter), Error> {
        check_psk_inputs(info, psk_id)?;
        // The key check comes first: an invalid key is `Rejected` and draws nothing.
        let pk = mlkem_public(pk)?;
        let mut generator = seeded(rng)?;
        let (enc, ctx) = psk_sender_inner::<VendorAes256, VendorSha384, VendorMlKem, _>(
            &pk,
            info,
            psk.expose_secret(),
            psk_id,
            &mut generator,
        )?;
        let exporter = MlKem1024HkdfSha384Aes256GcmPskExporter(PskContext::Sender(ctx));
        Ok((enc, exporter))
    }

    fn setup_psk_receiver(
        sk: &Self::DecapsulationKey,
        enc: &[u8],
        info: &[u8],
        psk: &Secret<48>,
        psk_id: &[u8],
    ) -> Result<Self::Exporter, Error> {
        check_psk_inputs(info, psk_id)?;
        let enc = mlkem_enc(enc)?;
        let sk = mlkem_private(sk)?;
        let ctx = psk_receiver_inner::<VendorAes256, VendorSha384, VendorMlKem>(
            &sk,
            &enc,
            info,
            psk.expose_secret(),
            psk_id,
        )?;
        let context = PskContext::Receiver(ctx);
        Ok(MlKem1024HkdfSha384Aes256GcmPskExporter(context))
    }
}

/// Upstream vector runners and adapter checks. A failing vector case is a stop-and-report,
/// never a skip.
#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec;
    use core::convert::Infallible;

    use hpke::rand_core::{TryCryptoRng, TryRng};
    use lunecrypto_core::kem::KemKey;
    use lunecrypto_core::sealed_box;
    use lunecrypto_testkit::hpke_vectors::{HpkeVector, hpke_vectors, select};
    use lunecrypto_testkit::rng::{CountingRng, FailingRng, FixedRng};
    use lunecrypto_testkit::vectors;

    use super::*;

    type Suite = XWingHkdfSha256ChaCha20Poly1305;
    type TestResult = Result<(), String>;

    /// A generator that replays given bytes through `fill_bytes` and records any other
    /// use: drawing past the end or through `next_u32`/`next_u64` is flagged (not a
    /// panic: the workspace denies them), and the tests assert the flags are clear.
    struct Replay {
        bytes: Vec<u8>,
        used: usize,
        misused: bool,
    }

    impl Replay {
        fn new(bytes: &[u8]) -> Self {
            Self {
                bytes: bytes.to_vec(),
                used: 0,
                misused: false,
            }
        }
    }

    impl TryRng for Replay {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            self.misused = true;
            Ok(0)
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            self.misused = true;
            Ok(0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            let end = self.used.saturating_add(dst.len());
            if let Some(next) = self.bytes.get(self.used..end) {
                dst.copy_from_slice(next);
            } else {
                dst.fill(0);
                self.misused = true;
            }
            self.used = end;
            Ok(())
        }
    }

    impl TryCryptoRng for Replay {}

    fn one(
        all: &[HpkeVector],
        ids: (u16, u16, u16, u8),
        expected_total: usize,
    ) -> Result<&HpkeVector, String> {
        if all.len() != expected_total {
            return Err(format!("{} entries, expected {expected_total}", all.len()));
        }
        let found = select(all, ids.0, ids.1, ids.2, ids.3);
        match found.as_slice() {
            [only] => Ok(only),
            other => Err(format!("{} entries for {ids:?}, expected 1", other.len())),
        }
    }

    fn public_of(bytes: &[u8]) -> Result<XWingEncapsulationKey, String> {
        XWingEncapsulationKey::try_from_slice(bytes).map_err(|e| e.to_string())
    }

    #[test]
    fn hpke_pq_xwing_hkdf_sha256_chacha_mode0() -> TestResult {
        let all = hpke_vectors(&vectors::read("hpke-pq/test-vectors.json")?)?;
        let v = one(&all, (0x647a, 1, 3, 0), 13)?;
        // The other 12 entries are other suites, counted here and not run.
        assert_eq!(all.len() - 1, 12);
        assert_eq!((v.encryptions.len(), v.exports.len()), (10, 5));

        // The key: skRm is the 32-byte seed, and its public half is pkRm.
        let sk = XWingDecapsulationKey::try_from_slice(&v.sk_rm).map_err(|e| e.to_string())?;
        let pk_bytes = Suite::encapsulation_key(&sk);
        if pk_bytes.as_bytes() != v.pk_rm.as_slice() {
            return Err("encapsulation_key(skRm) differs from pkRm".into());
        }
        let their_secret = vendor_private(&sk).map_err(|e| e.to_string())?;
        if <VendorKem as VendorKemTrait>::sk_to_pk(&their_secret)
            .to_bytes()
            .as_slice()
            != v.pk_rm.as_slice()
        {
            return Err("the vendor's own public key differs from pkRm".into());
        }
        let their_public = vendor_public(&public_of(&v.pk_rm)?).map_err(|e| e.to_string())?;

        // Seal direction, byte for byte: the inner function behind `seal`, with a replay
        // of ikmE in place of the bridge generator. It draws exactly 64 bytes.
        let first = v.encryptions.first().ok_or("no encryption")?;
        let mut replay = Replay::new(&v.ikm_e);
        let (enc, ct) = seal_inner::<VendorAead, VendorKem, _>(
            &their_public,
            &v.info,
            &first.aad,
            &first.pt,
            &mut replay,
        )
        .map_err(|e| e.to_string())?;
        if replay.used != 64 || replay.bytes.len() != 64 || replay.misused {
            return Err(format!(
                "the seal drew {} bytes (misused: {})",
                replay.used, replay.misused
            ));
        }
        if enc != v.enc {
            return Err("enc differs from the vector".into());
        }
        if ct != first.ct {
            return Err("encryptions[0].ct differs from the vector".into());
        }

        // A sender context from the same inner setup seals all 10 in order and exports.
        let mut replay = Replay::new(&v.ikm_e);
        let (enc, mut sender) =
            sender_inner::<VendorAead, VendorKem, _>(&their_public, &v.info, &mut replay)
                .map_err(|e| e.to_string())?;
        if enc != v.enc || replay.used != 64 || replay.misused {
            return Err("the sender setup differs from the vector".into());
        }
        for (index, e) in v.encryptions.iter().enumerate() {
            let sealed = seal_with_ctx(&mut sender, &e.aad, &e.pt).map_err(|e| e.to_string())?;
            if sealed != e.ct {
                return Err(format!("encryption {index}: ct differs"));
            }
        }
        for (index, e) in v.exports.iter().enumerate() {
            if e.length != 32 {
                return Err(format!("export {index}: L = {}", e.length));
            }
            let got = export_sender_ctx(&sender, &e.context).map_err(|e| e.to_string())?;
            if got.expose_secret().as_slice() != e.value.as_slice() {
                return Err(format!("export {index}: the sender's value differs"));
            }
        }

        // Open direction: the receiver's context opens all 10 in order and exports.
        let their_enc = vendor_enc(&v.enc).map_err(|e| e.to_string())?;
        let mut receiver =
            receiver_inner::<VendorAead, VendorKem>(&their_secret, &their_enc, &v.info)
                .map_err(|e| e.to_string())?;
        for (index, e) in v.encryptions.iter().enumerate() {
            let opened = open_with_ctx(&mut receiver, &e.aad, &e.ct)
                .map_err(|err| format!("encryption {index}: open: {err}"))?;
            if opened.expose_secret() != e.pt.as_slice() {
                return Err(format!("encryption {index}: pt differs"));
            }
        }
        for (index, e) in v.exports.iter().enumerate() {
            let got = export_receiver_ctx(&receiver, &e.context).map_err(|e| e.to_string())?;
            if got.expose_secret().as_slice() != e.value.as_slice() {
                return Err(format!("export {index}: the receiver's value differs"));
            }
        }

        // The SPI (stateless) functions agree with the vector: sequence 0 opens, and every
        // export matches.
        let opened =
            Suite::open(&sk, &v.enc, &v.info, &first.aad, &first.ct).map_err(|e| e.to_string())?;
        if opened.expose_secret() != first.pt.as_slice() {
            return Err("SPI open of encryption 0 differs".into());
        }
        for (index, e) in v.exports.iter().enumerate() {
            let got = Suite::export_receiver(&sk, &v.enc, &v.info, &e.context)
                .map_err(|e| e.to_string())?;
            if got.expose_secret().as_slice() != e.value.as_slice() {
                return Err(format!("export {index}: the SPI value differs"));
            }
        }
        Ok(())
    }

    /// RFC 9180 clamps an X25519 private key on serialization (§7.1.2); the vectors list
    /// `skRm`/`skEm` unclamped.
    fn clamped(bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        if let Some(first) = out.first_mut() {
            *first &= 0xf8;
        }
        if let Some(last) = out.last_mut() {
            *last &= 0x7f;
            *last |= 0x40;
        }
        out
    }

    /// `DeriveKeyPair` against an RFC 9180 DHKEM(X25519) entry: returns the derived
    /// receiver key and the RFC's unclamped `skRm` as a key.
    fn dhkem_derive_key_pair<S>(
        v: &HpkeVector,
    ) -> Result<(X25519SecretKey, X25519SecretKey), String>
    where
        S: DeriveKeyPair<DecapsulationKey = X25519SecretKey, EncapsulationKey = X25519PublicKey>,
    {
        // DeriveKeyPair(ikmR) gives pkRm. The private key is compared in its clamped form:
        // the vendor serializes it clamped (RFC 9180 §7.1.2) and the vector lists it
        // unclamped, so the raw bytes differ by design (step 0(d)); the public key, the
        // only thing peers exchange, is compared as is.
        let sk = S::derive_key_pair(&v.ikm_r).map_err(|e| e.to_string())?;
        if S::encapsulation_key(&sk).as_bytes() != v.pk_rm.as_slice() {
            return Err("DeriveKeyPair(ikmR): the public key differs from pkRm".into());
        }
        if sk.expose_secret().as_slice() != clamped(&v.sk_rm).as_slice() {
            return Err("DeriveKeyPair(ikmR): the private key is not clamp(skRm)".into());
        }
        let eph = S::derive_key_pair(&v.ikm_e).map_err(|e| e.to_string())?;
        let pk_em = v.pk_em.as_deref().ok_or("no pkEm")?;
        let sk_em = v.sk_em.as_deref().ok_or("no skEm")?;
        if S::encapsulation_key(&eph).as_bytes() != pk_em || pk_em != v.enc.as_slice() {
            return Err("DeriveKeyPair(ikmE): the public key differs from pkEm/enc".into());
        }
        if eph.expose_secret().as_slice() != clamped(sk_em).as_slice() {
            return Err("DeriveKeyPair(ikmE): the private key is not clamp(skEm)".into());
        }
        // The vendor's own public key of the RFC's unclamped skRm is pkRm too.
        let unclamped = X25519SecretKey::try_from_slice(&v.sk_rm).map_err(|e| e.to_string())?;
        let their_secret = dh_private(&unclamped).map_err(|e| e.to_string())?;
        if <VendorDhKem as VendorKemTrait>::sk_to_pk(&their_secret)
            .to_bytes()
            .as_slice()
            != v.pk_rm.as_slice()
            || S::encapsulation_key(&unclamped).as_bytes() != v.pk_rm.as_slice()
        {
            return Err("the public key of the unclamped skRm differs from pkRm".into());
        }
        Ok((sk, unclamped))
    }

    /// Runs the RFC 9180 mode-0 entry for DHKEM(X25519) / HKDF-SHA256 / `aead_id` through
    /// suite `S` (whose vendor AEAD is `A`): DeriveKeyPair, the byte-exact seal of
    /// encryption 0 from `ikmE`, every encryption in sequence and every export in both
    /// directions, and the stateless SPI. A failing case is a stop-and-report.
    fn rfc9180_dhkem_mode0<A: VendorAeadTrait, S>(aead_id: u16) -> TestResult
    where
        S: DeriveKeyPair<DecapsulationKey = X25519SecretKey, EncapsulationKey = X25519PublicKey>,
    {
        let all = hpke_vectors(&vectors::read("hpke-rfc9180/test-vectors.json")?)?;
        let v = one(&all, (0x0020, 1, aead_id, 0), 128)?;
        assert_eq!((v.encryptions.len(), v.exports.len()), (257, 3));

        let (sk, unclamped) = dhkem_derive_key_pair::<S>(v)?;
        let pk = X25519PublicKey::try_from_slice(&v.pk_rm).map_err(|e| e.to_string())?;
        let their_public = dh_public(&pk).map_err(|e| e.to_string())?;

        // Seal direction, byte for byte: the inner function behind `seal`, with a replay
        // of ikmE in place of the bridge generator. It draws exactly 32 bytes.
        let first = v.encryptions.first().ok_or("no encryption")?;
        let mut replay = Replay::new(&v.ikm_e);
        let (enc, ct) = seal_inner::<A, VendorDhKem, _>(
            &their_public,
            &v.info,
            &first.aad,
            &first.pt,
            &mut replay,
        )
        .map_err(|e| e.to_string())?;
        if replay.used != 32 || replay.bytes.len() != 32 || replay.misused {
            return Err(format!(
                "the seal drew {} bytes (misused: {})",
                replay.used, replay.misused
            ));
        }
        if enc != v.enc || ct != first.ct {
            return Err("the seal of encryption 0 differs from the vector".into());
        }

        // A sender context seals all 257 in order and exports.
        let mut replay = Replay::new(&v.ikm_e);
        let (enc, mut sender) =
            sender_inner::<A, VendorDhKem, _>(&their_public, &v.info, &mut replay)
                .map_err(|e| e.to_string())?;
        if enc != v.enc || replay.used != 32 || replay.misused {
            return Err("the sender setup differs from the vector".into());
        }
        for (index, e) in v.encryptions.iter().enumerate() {
            let sealed = seal_with_ctx(&mut sender, &e.aad, &e.pt).map_err(|e| e.to_string())?;
            if sealed != e.ct {
                return Err(format!("encryption {index}: ct differs"));
            }
        }
        for (index, e) in v.exports.iter().enumerate() {
            if e.length != 32 {
                return Err(format!("export {index}: L = {}", e.length));
            }
            let got = export_sender_ctx(&sender, &e.context).map_err(|e| e.to_string())?;
            if got.expose_secret().as_slice() != e.value.as_slice() {
                return Err(format!("export {index}: the sender's value differs"));
            }
        }

        // Open direction, with the derived (clamped) key: all 257 in order, and exports.
        let derived = dh_private(&sk).map_err(|e| e.to_string())?;
        let their_enc = dh_enc(&v.enc).map_err(|e| e.to_string())?;
        let mut receiver = receiver_inner::<A, VendorDhKem>(&derived, &their_enc, &v.info)
            .map_err(|e| e.to_string())?;
        for (index, e) in v.encryptions.iter().enumerate() {
            let opened = open_with_ctx(&mut receiver, &e.aad, &e.ct)
                .map_err(|err| format!("encryption {index}: open: {err}"))?;
            if opened.expose_secret() != e.pt.as_slice() {
                return Err(format!("encryption {index}: pt differs"));
            }
        }
        for (index, e) in v.exports.iter().enumerate() {
            let got = export_receiver_ctx(&receiver, &e.context).map_err(|e| e.to_string())?;
            if got.expose_secret().as_slice() != e.value.as_slice() {
                return Err(format!("export {index}: the receiver's value differs"));
            }
        }

        // The stateless SPI agrees, with the derived and with the unclamped key.
        for key in [&sk, &unclamped] {
            let opened =
                S::open(key, &v.enc, &v.info, &first.aad, &first.ct).map_err(|e| e.to_string())?;
            if opened.expose_secret() != first.pt.as_slice() {
                return Err("SPI open of encryption 0 differs".into());
            }
            for (index, e) in v.exports.iter().enumerate() {
                let got = S::export_receiver(key, &v.enc, &v.info, &e.context)
                    .map_err(|e| e.to_string())?;
                if got.expose_secret().as_slice() != e.value.as_slice() {
                    return Err(format!("export {index}: the SPI value differs"));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn rfc9180_dhkem_x25519_hkdf_sha256_chacha_mode0() -> TestResult {
        rfc9180_dhkem_mode0::<VendorAead, DhKemX25519HkdfSha256ChaCha20Poly1305>(0x0003)
    }

    #[test]
    fn rfc9180_dhkem_x25519_hkdf_sha256_aes128gcm_mode0() -> TestResult {
        rfc9180_dhkem_mode0::<VendorAes128, DhKemX25519HkdfSha256Aes128Gcm>(0x0001)
    }

    /// `encapsulation_key` of the DHKEM suites is the backend's X25519 derivation; the
    /// vendor derives the same public key from the same private key.
    #[test]
    fn dhkem_encapsulation_key_equals_the_vendors_public_key() -> TestResult {
        for seed in [[1u8; 32], [2u8; 32], [0xffu8; 32], [0u8; 32]] {
            let sk = X25519SecretKey::from_bytes(seed);
            let vendor = dh_private(&sk).map_err(|e| e.to_string())?;
            let theirs = <VendorDhKem as VendorKemTrait>::sk_to_pk(&vendor).to_bytes();
            if DhKemX25519HkdfSha256ChaCha20Poly1305::encapsulation_key(&sk).as_bytes()
                != theirs.as_slice()
                || DhKemX25519HkdfSha256Aes128Gcm::encapsulation_key(&sk).as_bytes()
                    != theirs.as_slice()
            {
                return Err(format!("seed byte {}: public keys differ", seed[0]));
            }
        }
        Ok(())
    }

    /// `encapsulation_key` is the backend's X-Wing derivation; the vendor derives the
    /// same public key from the same seed.
    #[test]
    fn encapsulation_key_equals_the_vendors_public_key() -> TestResult {
        for seed in [[1u8; 32], [2u8; 32], [0xffu8; 32], [0u8; 32]] {
            let sk = XWingDecapsulationKey::from_bytes(seed);
            let vendor = vendor_private(&sk).map_err(|e| e.to_string())?;
            let theirs = <VendorKem as VendorKemTrait>::sk_to_pk(&vendor).to_bytes();
            if Suite::encapsulation_key(&sk).as_bytes() != theirs.as_slice() {
                return Err(format!("seed byte {}: public keys differ", seed[0]));
            }
        }
        Ok(())
    }

    #[test]
    fn an_info_over_the_limit_is_invalid_parameter_before_anything_else() -> TestResult {
        let sk = XWingDecapsulationKey::from_bytes([4u8; 32]);
        let pk = Suite::encapsulation_key(&sk);
        let invalid = public_of(&vec![0xffu8; 1216])?;
        let long = vec![0u8; MAX_INFO_LEN + 1];
        let mut rng = CountingRng::new(FixedRng::new([1u8; 32]));
        // Even an invalid key reports the info first (D57: before any other work).
        for result in [
            Suite::seal(&invalid, &long, b"", b"x", &mut rng).map(|_| ()),
            Suite::export_sender(&pk, &long, b"c", &mut rng).map(|_| ()),
            Suite::open(&sk, &[0u8; 5], &long, b"", &[0u8; 16]).map(|_| ()),
            Suite::export_receiver(&sk, &[0u8; 5], &long, b"c").map(|_| ()),
        ] {
            if result != Err(Error::InvalidParameter) {
                return Err(format!("expected InvalidParameter, got {result:?}"));
            }
        }
        if rng.delivered() != 0 {
            return Err("a draw happened for a long info".into());
        }
        // 65530 bytes still works, both directions.
        let exact = vec![7u8; MAX_INFO_LEN];
        let (enc, ct) = Suite::seal(&pk, &exact, b"", b"m", &mut FixedRng::new([2u8; 32]))
            .map_err(|e| e.to_string())?;
        let opened = Suite::open(&sk, &enc, &exact, b"", &ct).map_err(|e| e.to_string())?;
        if opened.expose_secret() != b"m" {
            return Err("an info of 65530 bytes does not round-trip".into());
        }
        Ok(())
    }

    /// The Rng contract: the key check first, then exactly one 32-byte draw (the bridge
    /// seed), and a failing Rng is `Rng`, whatever it returned.
    #[test]
    fn seal_and_export_sender_check_the_key_first_and_draw_32_bytes() -> TestResult {
        let sk = XWingDecapsulationKey::from_bytes([5u8; 32]);
        let pk = Suite::encapsulation_key(&sk);
        let invalid = public_of(&vec![0xffu8; 1216])?;

        let mut rng = CountingRng::new(FixedRng::new([1u8; 32]));
        Suite::seal(&pk, b"i", b"a", b"msg", &mut rng).map_err(|e| e.to_string())?;
        if rng.delivered() != 32 {
            return Err(format!("seal drew {} bytes", rng.delivered()));
        }
        let mut rng = CountingRng::new(FixedRng::new([1u8; 32]));
        Suite::export_sender(&pk, b"i", b"c", &mut rng).map_err(|e| e.to_string())?;
        if rng.delivered() != 32 {
            return Err(format!("export_sender drew {} bytes", rng.delivered()));
        }
        let mut rng = CountingRng::new(FixedRng::new([1u8; 32]));
        if Suite::seal(&invalid, b"i", b"a", b"m", &mut rng).err() != Some(Error::Rejected)
            || Suite::export_sender(&invalid, b"i", b"c", &mut rng).err() != Some(Error::Rejected)
            || rng.delivered() != 0
        {
            return Err("an invalid key must be Rejected with nothing drawn".into());
        }
        if Suite::seal(&pk, b"i", b"a", b"m", &mut FailingRng).err() != Some(Error::Rng)
            || Suite::export_sender(&pk, b"i", b"c", &mut FailingRng).err() != Some(Error::Rng)
        {
            return Err("a failing Rng must be Rng".into());
        }
        // The sealed box over the SPI is the same function the facade will call.
        let boxed = sealed_box::seal::<Suite>(&pk, b"m", b"", &mut FixedRng::new([3u8; 32]))
            .map_err(|e| e.to_string())?;
        sealed_box::open::<Suite>(&sk, &boxed, b"").map_err(|e| e.to_string())?;
        Ok(())
    }

    type PskSuite = MlKem1024HkdfSha384Aes256GcmPsk;
    type PskExp = MlKem1024HkdfSha384Aes256GcmPskExporter;

    fn exported(exporter: &PskExp, context: &[u8], length: usize) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; length];
        exporter
            .export(context, &mut out)
            .map_err(|e| e.to_string())?;
        Ok(out)
    }

    fn mlkem_public_of(bytes: &[u8]) -> Result<MlKem1024EncapsulationKey, String> {
        MlKem1024EncapsulationKey::try_from_slice(bytes).map_err(|e| e.to_string())
    }

    #[test]
    fn psk_suite_ids_and_lengths() {
        assert_eq!(<VendorMlKem as VendorKemTrait>::KEM_ID, 0x0042);
        assert_eq!(<VendorSha384 as VendorKdfTrait>::KDF_ID, 0x0002);
        assert_eq!(<VendorAes256 as VendorAeadTrait>::AEAD_ID, 0x0002);
        assert_eq!(PskSuite::ENC_LEN, MlKem1024DecapsulationKey::CIPHERTEXT_LEN);
    }

    /// The hpke-pq draft's base-mode entry for the PSK suite's three algorithms: its KEM,
    /// KDF, AEAD and export code, through the inner setup functions that PSK mode uses.
    #[test]
    fn hpke_pq_mlkem1024_hkdf_sha384_aes256gcm_mode0() -> TestResult {
        let all = hpke_vectors(&vectors::read("hpke-pq/test-vectors.json")?)?;
        let v = one(&all, (0x0042, 2, 2, 0), 13)?;
        assert_eq!((v.encryptions.len(), v.exports.len()), (10, 5));

        let sk = MlKem1024DecapsulationKey::try_from_slice(&v.sk_rm).map_err(|e| e.to_string())?;
        if PskSuite::encapsulation_key(&sk).as_bytes() != v.pk_rm.as_slice() {
            return Err("encapsulation_key(skRm) differs from pkRm".into());
        }
        let their_secret = mlkem_private(&sk).map_err(|e| e.to_string())?;
        if <VendorMlKem as VendorKemTrait>::sk_to_pk(&their_secret)
            .to_bytes()
            .as_slice()
            != v.pk_rm.as_slice()
        {
            return Err("the vendor's own public key differs from pkRm".into());
        }
        let their_public = mlkem_public(&mlkem_public_of(&v.pk_rm)?).map_err(|e| e.to_string())?;

        // Encapsulation byte for byte, with a replay of ikmE in place of the bridge
        // generator: exactly 32 bytes.
        let mut replay = Replay::new(&v.ikm_e);
        let (enc, mut sender) = setup_s::<VendorAes256, VendorSha384, VendorMlKem, _>(
            &OpModeS::Base,
            &their_public,
            &v.info,
            &mut replay,
        )
        .map_err(|e| e.to_string())?;
        if replay.used != 32 || replay.bytes.len() != 32 || replay.misused {
            return Err(format!(
                "the setup drew {} bytes (misused: {})",
                replay.used, replay.misused
            ));
        }
        if enc != v.enc {
            return Err("enc differs from the vector".into());
        }
        for (index, e) in v.encryptions.iter().enumerate() {
            let sealed = sender.seal(&e.pt, &e.aad).map_err(|e| e.to_string())?;
            if sealed != e.ct {
                return Err(format!("encryption {index}: ct differs"));
            }
        }

        let their_enc = mlkem_enc(&v.enc).map_err(|e| e.to_string())?;
        let mut receiver = setup_r::<VendorAes256, VendorSha384, VendorMlKem>(
            &OpModeR::Base,
            &their_secret,
            &their_enc,
            &v.info,
        )
        .map_err(|e| e.to_string())?;
        for (index, e) in v.encryptions.iter().enumerate() {
            let opened = receiver
                .open(&e.ct, &e.aad)
                .map_err(|err| format!("encryption {index}: open: {err}"))?;
            if opened != e.pt {
                return Err(format!("encryption {index}: pt differs"));
            }
        }

        // Every export, both directions, through the production exporter.
        let sender = MlKem1024HkdfSha384Aes256GcmPskExporter(PskContext::Sender(sender));
        let receiver = MlKem1024HkdfSha384Aes256GcmPskExporter(PskContext::Receiver(receiver));
        for (index, e) in v.exports.iter().enumerate() {
            if exported(&sender, &e.context, e.length)? != e.value {
                return Err(format!("export {index}: the sender's value differs"));
            }
            if exported(&receiver, &e.context, e.length)? != e.value {
                return Err(format!("export {index}: the receiver's value differs"));
            }
        }
        Ok(())
    }

    /// RFC 9180's mode-1 (PSK) entry for DHKEM(X25519) / HKDF-SHA256 / `aead_id` through
    /// the PSK inner functions: the receiver direction, and the sender direction with a
    /// replay of `ikmE`; every export and the first encryption.
    fn rfc9180_psk_mode1<A: VendorAeadTrait>(aead_id: u16) -> TestResult {
        let all = hpke_vectors(&vectors::read("hpke-rfc9180/test-vectors.json")?)?;
        let v = one(&all, (0x0020, 1, aead_id, 1), 128)?;
        let psk = v.psk.as_deref().ok_or("no psk")?;
        let psk_id = v.psk_id.as_deref().ok_or("no psk_id")?;
        assert_eq!((psk.len(), v.exports.len()), (32, 3));
        let first = v.encryptions.first().ok_or("no encryption")?;

        let unclamped = X25519SecretKey::try_from_slice(&v.sk_rm).map_err(|e| e.to_string())?;
        let their_secret = dh_private(&unclamped).map_err(|e| e.to_string())?;
        let their_enc = dh_enc(&v.enc).map_err(|e| e.to_string())?;
        let mut receiver = psk_receiver_inner::<A, VendorKdf, VendorDhKem>(
            &their_secret,
            &their_enc,
            &v.info,
            psk,
            psk_id,
        )
        .map_err(|e| e.to_string())?;
        for (index, e) in v.exports.iter().enumerate() {
            let mut out = vec![0u8; e.length];
            receiver
                .export(&e.context, &mut out)
                .map_err(|e| e.to_string())?;
            if out != e.value {
                return Err(format!("export {index}: the receiver's value differs"));
            }
        }
        let opened = receiver
            .open(&first.ct, &first.aad)
            .map_err(|e| e.to_string())?;
        if opened != first.pt {
            return Err("open of encryption 0 differs".into());
        }

        let pk = X25519PublicKey::try_from_slice(&v.pk_rm).map_err(|e| e.to_string())?;
        let their_public = dh_public(&pk).map_err(|e| e.to_string())?;
        let mut replay = Replay::new(&v.ikm_e);
        let (enc, mut sender) = psk_sender_inner::<A, VendorKdf, VendorDhKem, _>(
            &their_public,
            &v.info,
            psk,
            psk_id,
            &mut replay,
        )
        .map_err(|e| e.to_string())?;
        if enc != v.enc || replay.used != 32 || replay.misused {
            return Err("the sender setup differs from the vector".into());
        }
        for (index, e) in v.exports.iter().enumerate() {
            let mut out = vec![0u8; e.length];
            sender
                .export(&e.context, &mut out)
                .map_err(|e| e.to_string())?;
            if out != e.value {
                return Err(format!("export {index}: the sender's value differs"));
            }
        }
        let sealed = sender
            .seal(&first.pt, &first.aad)
            .map_err(|e| e.to_string())?;
        if sealed != first.ct {
            return Err("the seal of encryption 0 differs".into());
        }
        Ok(())
    }

    #[test]
    fn rfc9180_dhkem_x25519_hkdf_sha256_aes128gcm_mode1() -> TestResult {
        rfc9180_psk_mode1::<VendorAes128>(0x0001)
    }

    #[test]
    fn rfc9180_dhkem_x25519_hkdf_sha256_chacha_mode1() -> TestResult {
        rfc9180_psk_mode1::<VendorAead>(0x0003)
    }

    #[test]
    fn psk_round_trip_and_every_wrong_input_gives_another_export() -> TestResult {
        let sk = MlKem1024DecapsulationKey::from_bytes([6u8; 64]);
        let other_sk = MlKem1024DecapsulationKey::from_bytes([7u8; 64]);
        let pk = PskSuite::encapsulation_key(&sk);
        let psk = Secret::<48>::from_bytes([1u8; 48]);
        let unrelated = Secret::<48>::from_bytes([2u8; 48]);

        let mut rng = CountingRng::new(FixedRng::new([1u8; 32]));
        let (enc, sender) = PskSuite::setup_psk_sender(&pk, b"info", &psk, b"id", &mut rng)
            .map_err(|e| e.to_string())?;
        if rng.delivered() != 32 || enc.len() != PskSuite::ENC_LEN {
            return Err(format!("drew {}, enc {}", rng.delivered(), enc.len()));
        }
        let receive = |sk: &MlKem1024DecapsulationKey,
                       enc: &[u8],
                       info: &[u8],
                       psk: &Secret<48>,
                       psk_id: &[u8]|
         -> Result<Vec<u8>, String> {
            let exporter = PskSuite::setup_psk_receiver(sk, enc, info, psk, psk_id)
                .map_err(|e| e.to_string())?;
            exported(&exporter, b"context", 48)
        };
        let want = exported(&sender, b"context", 48)?;
        if receive(&sk, &enc, b"info", &psk, b"id")? != want {
            return Err("the two sides differ".into());
        }
        let mut flipped = enc.clone();
        if let Some(byte) = flipped.first_mut() {
            *byte ^= 1;
        }
        for (name, got) in [
            ("psk", receive(&sk, &enc, b"info", &unrelated, b"id")?),
            ("psk_id", receive(&sk, &enc, b"info", &psk, b"ie")?),
            ("info", receive(&sk, &enc, b"infp", &psk, b"id")?),
            ("key", receive(&other_sk, &enc, b"info", &psk, b"id")?),
            ("enc", receive(&sk, &flipped, b"info", &psk, b"id")?),
            ("context", exported(&sender, b"contexu", 48)?),
        ] {
            if got == want {
                return Err(format!("a wrong {name} gave the same export"));
            }
        }
        for len in [0usize, 1567, 1569] {
            let wrong = vec![0u8; len];
            let got = PskSuite::setup_psk_receiver(&sk, &wrong, b"info", &psk, b"id").map(|_| ());
            if got != Err(Error::Rejected) {
                return Err(format!("an enc of {len} bytes was not Rejected"));
            }
        }
        // HKDF-SHA384 gives at most 255 * 48 bytes.
        exported(&sender, b"context", 255 * 48)?;
        let mut long = vec![0u8; 255 * 48 + 1];
        if sender.export(b"context", &mut long) != Err(Error::Rejected) {
            return Err("an over-long export was not Rejected".into());
        }
        if format!("{sender:?}") != "MlKem1024HkdfSha384Aes256GcmPskExporter([redacted])" {
            return Err(format!("Debug: {sender:?}"));
        }
        Ok(())
    }

    #[test]
    fn psk_setup_checks_inputs_then_the_key_then_draws() -> TestResult {
        let sk = MlKem1024DecapsulationKey::from_bytes([8u8; 64]);
        let pk = PskSuite::encapsulation_key(&sk);
        let invalid = mlkem_public_of(&vec![0xffu8; 1568])?;
        let psk = Secret::<48>::from_bytes([3u8; 48]);
        let mut rng = CountingRng::new(FixedRng::new([1u8; 32]));

        // An empty psk_id, and 65531 bytes of info and psk_id together, are refused before
        // anything else: even with an invalid key, a bad enc and nothing drawn.
        let long = vec![0u8; MAX_INFO_LEN];
        let over = vec![0u8; MAX_INFO_LEN + 1];
        let cases: [(&[u8], &[u8]); 4] =
            [(&long, b"i"), (b"i", &long), (b"", &over), (b"info", b"")];
        for (index, (info, psk_id)) in cases.into_iter().enumerate() {
            let sent = PskSuite::setup_psk_sender(&invalid, info, &psk, psk_id, &mut rng);
            let received = PskSuite::setup_psk_receiver(&sk, &[0u8; 5], info, &psk, psk_id);
            if sent.map(|_| ()) != Err(Error::InvalidParameter)
                || received.map(|_| ()) != Err(Error::InvalidParameter)
            {
                return Err(format!("case {index}: not InvalidParameter"));
            }
        }
        // 65530 bytes together works, in both splits.
        let almost = vec![5u8; MAX_INFO_LEN - 1];
        let splits: [(&[u8], &[u8]); 2] = [(&almost, b"i"), (b"", &long)];
        for (info, psk_id) in splits {
            let mut seed = FixedRng::new([2u8; 32]);
            let (enc, sender) = PskSuite::setup_psk_sender(&pk, info, &psk, psk_id, &mut seed)
                .map_err(|e| e.to_string())?;
            let receiver = PskSuite::setup_psk_receiver(&sk, &enc, info, &psk, psk_id)
                .map_err(|e| e.to_string())?;
            if exported(&sender, b"c", 32)? != exported(&receiver, b"c", 32)? {
                return Err("an input of 65530 bytes does not round-trip".into());
            }
        }

        let refused = PskSuite::setup_psk_sender(&invalid, b"i", &psk, b"d", &mut rng).map(|_| ());
        if refused != Err(Error::Rejected) || rng.delivered() != 0 {
            return Err("an invalid key must be Rejected with nothing drawn".into());
        }
        let failed = PskSuite::setup_psk_sender(&pk, b"i", &psk, b"d", &mut FailingRng);
        if failed.map(|_| ()) != Err(Error::Rng) {
            return Err("a failing Rng must be Rng".into());
        }
        Ok(())
    }
}
