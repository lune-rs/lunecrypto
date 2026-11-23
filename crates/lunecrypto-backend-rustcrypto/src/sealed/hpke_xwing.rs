//! HPKE (RFC 9180) with X-Wing, HKDF-SHA256 and ChaCha20-Poly1305 over the `hpke` crate.
//! The only module that names it.
//!
//! Base mode and single-shot only: no PSK and no Auth mode appears here (Auth panics in
//! the vendor with X-Wing). Every public SPI function checks `info`, parses the public
//! key (the ML-KEM modulus check) before any randomness is drawn, takes one 32-byte
//! generator from the Rng bridge per call, and calls a private inner function that is
//! generic over the vendor's `CryptoRng`. The inner functions hold every vendor call, so
//! the upstream vector runner at the bottom of this file drives the very code production
//! runs, with a replay generator in place of the bridge.
//!
//! The decapsulation key is the 32-byte X-Wing seed (D40): the vendor key is rebuilt from
//! it for every call and dropped (the vendor zeroizes it on drop). Errors: every `open`
//! failure is `Rejected`; on `seal` and `export_sender` only an invalid public key is a
//! documented `Rejected`, and every other vendor error is unreachable and also `Rejected`
//! (never a fabricated value, never a panic) (D57).

use alloc::vec::Vec;

use hpke::aead::{AeadCtxR, AeadCtxS, AeadTag, ChaCha20Poly1305 as VendorAead};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256 as VendorKdf;
use hpke::kem::XWing as VendorKem;
use hpke::rand_core::CryptoRng;
use hpke::{
    Deserializable as _, Kem as VendorKemTrait, OpModeR, OpModeS, Serializable as _,
    setup_receiver, setup_sender_with_rng,
};
use lunecrypto_core::hpke_suite::{HpkeSuite, MAX_INFO_LEN};
use lunecrypto_core::kem::{Kem as CoreKem, XWingDecapsulationKey, XWingEncapsulationKey};
use lunecrypto_core::wire::SuiteId;
use lunecrypto_core::{Error, Rng, Secret, SecretVec};

use crate::XWing;
use crate::rng::bridge::seeded;

/// The vendor's public key, secret key and encapsulated key types for X-Wing.
type VendorPublicKey = <VendorKem as VendorKemTrait>::PublicKey;
type VendorPrivateKey = <VendorKem as VendorKemTrait>::PrivateKey;
type VendorEnc = <VendorKem as VendorKemTrait>::EncappedKey;

/// The sender's and the receiver's contexts for the one suite.
type SenderCtx = AeadCtxS<VendorAead, VendorKdf, VendorKem>;
type ReceiverCtx<K> = AeadCtxR<VendorAead, VendorKdf, K>;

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

/// Refuses an `info` the vendor would panic on (D57); the vendor limit is 2^16 including
/// its own 5 bytes of framing.
fn check_info(info: &[u8]) -> Result<(), Error> {
    if info.len() > MAX_INFO_LEN {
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

/// `SetupBaseS`: the encapsulation draws from `rng` (64 bytes for X-Wing). Returns
/// `(enc, context)`.
fn sender_inner<R: CryptoRng>(
    pk: &VendorPublicKey,
    info: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, SenderCtx), Error> {
    let (enc, ctx) =
        setup_sender_with_rng::<VendorAead, VendorKdf, VendorKem>(&OpModeS::Base, pk, info, rng)
            .map_err(|_| Error::Rejected)?;
    Ok((enc.to_bytes().to_vec(), ctx))
}

/// `SetupBaseR`, for any KEM (X-Wing in production, DHKEM(X25519) in the RFC test).
fn receiver_inner<K: VendorKemTrait>(
    sk: &K::PrivateKey,
    enc: &K::EncappedKey,
    info: &[u8],
) -> Result<ReceiverCtx<K>, Error> {
    setup_receiver::<VendorAead, VendorKdf, K>(&OpModeR::Base, sk, enc, info)
        .map_err(|_| Error::Rejected)
}

/// `Seal` on a sender context: the ciphertext with its 16-byte tag.
fn seal_with_ctx(ctx: &mut SenderCtx, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    ctx.seal(plaintext, aad).map_err(|_| Error::Rejected)
}

/// `Open` on a receiver context. The plaintext is decrypted in place in a buffer that
/// wipes itself on drop, so a failed tag leaves nothing behind; every failure is
/// `Rejected`.
fn open_with_ctx<K: VendorKemTrait>(
    ctx: &mut ReceiverCtx<K>,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretVec, Error> {
    let body_len = ciphertext
        .len()
        .checked_sub(AeadTag::<VendorAead>::size())
        .ok_or(Error::Rejected)?;
    let (body, tag) = ciphertext
        .split_at_checked(body_len)
        .ok_or(Error::Rejected)?;
    let tag = AeadTag::<VendorAead>::from_bytes(tag).map_err(|_| Error::Rejected)?;
    let mut plaintext = SecretVec::from_slice(body);
    ctx.open_inout_detached(InOutBuf::from(plaintext.expose_secret_mut()), aad, &tag)
        .map_err(|_| Error::Rejected)?;
    Ok(plaintext)
}

/// `Export(context, 32)` on a sender context.
fn export_sender_ctx(ctx: &SenderCtx, context: &[u8]) -> Result<Secret<32>, Error> {
    let mut secret = Secret::<32>::from_bytes([0u8; 32]);
    ctx.export(context, secret.expose_secret_mut())
        .map_err(|_| Error::Rejected)?;
    Ok(secret)
}

/// `Export(context, 32)` on a receiver context, for any KEM.
fn export_receiver_ctx<K: VendorKemTrait>(
    ctx: &ReceiverCtx<K>,
    context: &[u8],
) -> Result<Secret<32>, Error> {
    let mut secret = Secret::<32>::from_bytes([0u8; 32]);
    ctx.export(context, secret.expose_secret_mut())
        .map_err(|_| Error::Rejected)?;
    Ok(secret)
}

/// `SealBase` over any generator: the inner function behind the SPI `seal`.
fn seal_inner<R: CryptoRng>(
    pk: &VendorPublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let (enc, mut ctx) = sender_inner(pk, info, rng)?;
    let ciphertext = seal_with_ctx(&mut ctx, aad, plaintext)?;
    Ok((enc, ciphertext))
}

/// `OpenBase`: the inner function behind the SPI `open`.
fn open_inner(
    sk: &VendorPrivateKey,
    enc: &VendorEnc,
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretVec, Error> {
    let mut ctx = receiver_inner::<VendorKem>(sk, enc, info)?;
    open_with_ctx(&mut ctx, aad, ciphertext)
}

/// `SetupBaseS` and `Export`: the inner function behind the SPI `export_sender`.
fn export_sender_inner<R: CryptoRng>(
    pk: &VendorPublicKey,
    info: &[u8],
    context: &[u8],
    rng: &mut R,
) -> Result<(Vec<u8>, Secret<32>), Error> {
    let (enc, ctx) = sender_inner(pk, info, rng)?;
    let secret = export_sender_ctx(&ctx, context)?;
    Ok((enc, secret))
}

/// `SetupBaseR` and `Export`: the inner function behind the SPI `export_receiver`.
fn export_receiver_inner(
    sk: &VendorPrivateKey,
    enc: &VendorEnc,
    info: &[u8],
    context: &[u8],
) -> Result<Secret<32>, Error> {
    let ctx = receiver_inner::<VendorKem>(sk, enc, info)?;
    export_receiver_ctx(&ctx, context)
}

impl HpkeSuite for XWingHkdfSha256ChaCha20Poly1305 {
    type DecapsulationKey = XWingDecapsulationKey;
    type EncapsulationKey = XWingEncapsulationKey;

    const SUITE: SuiteId = SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305;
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
        seal_inner(&pk, info, aad, plaintext, &mut generator)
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
        open_inner(&sk, &enc, info, aad, ciphertext)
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
        export_sender_inner(&pk, info, context, &mut generator)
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
        export_receiver_inner(&sk, &enc, info, context)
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

    use hpke::kem::X25519HkdfSha256;
    use hpke::rand_core::{TryCryptoRng, TryRng};
    use lunecrypto_core::sealed_box;
    use lunecrypto_testkit::hpke_vectors::{HpkeVector, hpke_vectors, select};
    use lunecrypto_testkit::rng::{CountingRng, FailingRng, FixedRng};
    use lunecrypto_testkit::vectors;

    use super::*;

    type Suite = XWingHkdfSha256ChaCha20Poly1305;
    type X = X25519HkdfSha256;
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
        let (enc, ct) = seal_inner(&their_public, &v.info, &first.aad, &first.pt, &mut replay)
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
            sender_inner(&their_public, &v.info, &mut replay).map_err(|e| e.to_string())?;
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
        let mut receiver = receiver_inner::<VendorKem>(&their_secret, &their_enc, &v.info)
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

    /// The RFC 9180 DHKEM(X25519) / HKDF-SHA256 / ChaCha20-Poly1305 entry exercises the
    /// KDF and AEAD layer through the adapter's own receiver functions. DHKEM(X25519) is
    /// named here and nowhere else in the crate.
    #[test]
    fn rfc9180_x25519_hkdf_sha256_chacha_mode0() -> TestResult {
        let all = hpke_vectors(&vectors::read("hpke-rfc9180/test-vectors.json")?)?;
        let v = one(&all, (32, 1, 3, 0), 128)?;
        // The other 127 entries are other suites and modes, counted here and not run.
        assert_eq!(all.len() - 1, 127);
        assert_eq!((v.encryptions.len(), v.exports.len()), (257, 3));

        let sk = <X as VendorKemTrait>::PrivateKey::from_bytes(&v.sk_rm)
            .map_err(|e| format!("skRm: {e}"))?;
        let enc = <X as VendorKemTrait>::EncappedKey::from_bytes(&v.enc)
            .map_err(|e| format!("enc: {e}"))?;
        let mut receiver = receiver_inner::<X>(&sk, &enc, &v.info).map_err(|e| e.to_string())?;
        for (index, e) in v.encryptions.iter().enumerate() {
            let opened = open_with_ctx(&mut receiver, &e.aad, &e.ct)
                .map_err(|err| format!("encryption {index}: open: {err}"))?;
            if opened.expose_secret() != e.pt.as_slice() {
                return Err(format!("encryption {index}: pt differs"));
            }
        }
        for (index, e) in v.exports.iter().enumerate() {
            if e.length != 32 {
                return Err(format!("export {index}: L = {}", e.length));
            }
            let got = export_receiver_ctx(&receiver, &e.context).map_err(|e| e.to_string())?;
            if got.expose_secret().as_slice() != e.value.as_slice() {
                return Err(format!("export {index}: the value differs"));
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
}
