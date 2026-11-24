//! The openmls cryptography provider over lunecrypto's own primitives (D14, D85 rev 1).
//!
//! [`Crypto`] implements `openmls_traits`' `OpenMlsCrypto` (its 16 methods; every draft
//! feature is off, D84) and `OpenMlsRand` over the core-trait implementations of a
//! [`MlsPrimitives`] bundle. It supports exactly cipher suites `0x0003` (the default, D13)
//! and `0x0001` (RFC 9420 §17.1's mandatory suite). Every other suite, hash, AEAD,
//! signature scheme or HPKE configuration is refused with the matching `CryptoError`, never
//! a panic: openmls hands this module peer-controlled keys, ciphertexts and signatures, so
//! every length is checked by a fallible conversion.
//!
//! Errors: a failed AEAD decryption is always `AeadDecryptionError` and a failed HPKE open
//! always `HpkeDecryptionError`, whatever the cause (hard rule 6). Ed25519 verification is
//! the backend's strict one (D47).
//!
//! Randomness comes only from the injected [`Rng`] (hard rule 7, D95). The SPI's
//! `hpke_seal`, `hpke_setup_sender_and_export` and `signature_key_gen` take no Rng, so the
//! one object that implements both traits holds an [`RngCell`]. Two holders exist, and the
//! code over them is the same:
//!
//! - [`BorrowedRng`]: the API path, a `Mutex` around the caller's `&mut (dyn Rng + Send)`
//!   for the length of one call;
//! - [`SharedRng`]: the upstream harness (D100), an owned `Arc<Mutex<Box<dyn Rng + Send>>>`
//!   shared by every clone of the provider.
//!
//! openmls encrypts update-path nodes from rayon worker threads, so the cell is `Sync` and
//! every draw takes the lock. A poisoned lock is `Error::Rng`, never a panic.

use core::fmt;
use core::marker::PhantomData;
use std::sync::{Arc, Mutex};

use lunecrypto_core::aead::{Aead, Aes128GcmKey, ChaCha20Poly1305Key};
use lunecrypto_core::hash::Hash;
use lunecrypto_core::hpke_suite::{DeriveKeyPair, HpkeSuite};
use lunecrypto_core::kdf::{Hkdf, HkdfSha256Prk};
use lunecrypto_core::kex::{X25519PublicKey, X25519SecretKey};
use lunecrypto_core::mac::{HmacSha256Key, Mac};
use lunecrypto_core::sign::{Ed25519SigningKey, Ed25519VerifyingKey, SignatureScheme as _};
use lunecrypto_core::{Error, MlsPrimitives, Rng};
use openmls::prelude::tls_codec::SecretVLBytes;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::{
    AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeAeadType, HpkeCiphertext,
    HpkeConfig, HpkeKdfType, HpkeKemType, HpkeKeyPair, SignatureScheme,
};
use zeroize::Zeroizing;

/// The suites the provider supports, the D13 default first.
pub(crate) const SUPPORTED: [Ciphersuite; 2] = [
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
];

/// The one length `hpke_setup_*_and_export` accepts: the hash length of both suites, which
/// is the only length openmls asks for (external commits, D85).
const EXPORT_LEN: usize = 32;

/// Shared access to the injected randomness source (D85 rev 1).
#[cfg_attr(
    not(feature = "upstream-harness"),
    expect(
        unreachable_pub,
        reason = "public only for the harness provider's associated types"
    )
)]
pub trait RngCell: Send + Sync {
    /// Fills `dest` entirely.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the source failed or its lock is poisoned.
    fn fill(&self, dest: &mut [u8]) -> Result<(), Error>;
}

/// The API path's holder: the caller's Rng, borrowed for one call.
pub(crate) struct BorrowedRng<'a>(Mutex<&'a mut (dyn Rng + Send)>);

impl<'a> BorrowedRng<'a> {
    /// Wraps the caller's Rng for the length of one call.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the Client and Group API (M6 step 5) builds it per call"
        )
    )]
    pub(crate) fn new(rng: &'a mut (dyn Rng + Send)) -> Self {
        Self(Mutex::new(rng))
    }
}

impl RngCell for BorrowedRng<'_> {
    fn fill(&self, dest: &mut [u8]) -> Result<(), Error> {
        let mut rng = self.0.lock().map_err(|_| Error::Rng)?;
        rng.try_fill_bytes(dest).map_err(|_| Error::Rng)
    }
}

impl fmt::Debug for BorrowedRng<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BorrowedRng")
    }
}

/// The harness's holder: an owned Rng that every clone of the provider shares.
#[derive(Clone)]
#[cfg_attr(
    not(feature = "upstream-harness"),
    expect(
        unreachable_pub,
        reason = "public only for the harness provider's associated types"
    )
)]
pub struct SharedRng(Arc<Mutex<Box<dyn Rng + Send>>>);

impl SharedRng {
    /// Takes ownership of `rng`.
    #[cfg_attr(
        not(any(test, feature = "upstream-harness")),
        expect(
            dead_code,
            reason = "only the upstream harness and the tests own an Rng"
        )
    )]
    pub(crate) fn new(rng: Box<dyn Rng + Send>) -> Self {
        Self(Arc::new(Mutex::new(rng)))
    }
}

impl RngCell for SharedRng {
    fn fill(&self, dest: &mut [u8]) -> Result<(), Error> {
        let mut rng = self.0.lock().map_err(|_| Error::Rng)?;
        rng.try_fill_bytes(dest).map_err(|_| Error::Rng)
    }
}

impl fmt::Debug for SharedRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedRng")
    }
}

/// A core [`Rng`] that draws from a cell: what the core traits' `rng` arguments receive.
struct CellRng<'c, R>(&'c R);

impl<R: RngCell> Rng for CellRng<'_, R> {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.0.fill(dest)
    }
}

/// The provider's crypto and rand object over the bundle `P` and the Rng holder `R`.
#[cfg_attr(
    not(feature = "upstream-harness"),
    expect(
        unreachable_pub,
        reason = "public only for the harness provider's associated types"
    )
)]
pub struct Crypto<P, R> {
    rng: R,
    primitives: PhantomData<fn() -> P>,
}

impl<P: MlsPrimitives, R: RngCell> Crypto<P, R> {
    /// A provider object drawing from `rng`.
    pub(crate) fn new(rng: R) -> Self {
        Self {
            rng,
            primitives: PhantomData,
        }
    }
}

impl<P, R: Clone> Clone for Crypto<P, R> {
    fn clone(&self) -> Self {
        Self {
            rng: self.rng.clone(),
            primitives: PhantomData,
        }
    }
}

impl<P, R> fmt::Debug for Crypto<P, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Crypto { .. }")
    }
}

/// The two DHKEM(X25519, HKDF-SHA256) HPKE configurations of the supported suites.
#[derive(Clone, Copy)]
enum Hpke {
    /// AEAD AES-128-GCM: suite `0x0001`.
    Aes128Gcm,
    /// AEAD ChaCha20-Poly1305: suite `0x0003`.
    ChaCha20Poly1305,
}

impl Hpke {
    fn of(config: &HpkeConfig) -> Result<Self, CryptoError> {
        if config.0 != HpkeKemType::DhKem25519 {
            return Err(CryptoError::UnsupportedCiphersuite);
        }
        if config.1 != HpkeKdfType::HkdfSha256 {
            return Err(CryptoError::UnsupportedKdf);
        }
        match config.2 {
            HpkeAeadType::AesGcm128 => Ok(Self::Aes128Gcm),
            HpkeAeadType::ChaCha20Poly1305 => Ok(Self::ChaCha20Poly1305),
            HpkeAeadType::AesGcm256 | HpkeAeadType::Export => {
                Err(CryptoError::UnsupportedAeadAlgorithm)
            }
        }
    }
}

fn sha256_only(hash_type: HashType) -> Result<(), CryptoError> {
    match hash_type {
        HashType::Sha2_256 => Ok(()),
        HashType::Sha2_384 | HashType::Sha2_512 => Err(CryptoError::UnsupportedHashAlgorithm),
    }
}

fn ed25519_only(alg: SignatureScheme) -> Result<(), CryptoError> {
    if alg == SignatureScheme::ED25519 {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedSignatureScheme)
    }
}

/// Maps a core error from a call that draws: a failed draw is `InsufficientRandomness`,
/// anything else is `other`.
fn drawing(other: CryptoError) -> impl Fn(Error) -> CryptoError {
    move |e| {
        if e == Error::Rng {
            CryptoError::InsufficientRandomness
        } else {
            other
        }
    }
}

fn aead_seal<A: Aead>(
    key: &A::Key,
    data: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    A::encrypt(key, nonce, aad, data).map_err(|_| CryptoError::InvalidLength)
}

fn aead_open<A: Aead>(
    key: &A::Key,
    ct_tag: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    A::decrypt(key, nonce, aad, ct_tag)
        .map(|plaintext| plaintext.expose_secret().to_vec())
        .map_err(|_| CryptoError::AeadDecryptionError)
}

fn hpke_seal<H, R>(
    rng: &R,
    pk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    ptxt: &[u8],
) -> Result<HpkeCiphertext, CryptoError>
where
    H: HpkeSuite<EncapsulationKey = X25519PublicKey>,
    R: RngCell,
{
    let pk = X25519PublicKey::try_from_slice(pk_r).map_err(|_| CryptoError::InvalidPublicKey)?;
    let (enc, ct) = H::seal(&pk, info, aad, ptxt, &mut CellRng(rng))
        .map_err(drawing(CryptoError::HpkeEncryptionError))?;
    Ok(HpkeCiphertext {
        kem_output: enc.into(),
        ciphertext: ct.into(),
    })
}

fn hpke_open<H>(
    sk_r: &[u8],
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, CryptoError>
where
    H: HpkeSuite<DecapsulationKey = X25519SecretKey>,
{
    let sk = X25519SecretKey::try_from_slice(sk_r).map_err(|_| CryptoError::HpkeDecryptionError)?;
    H::open(&sk, enc, info, aad, ct)
        .map(|plaintext| plaintext.expose_secret().to_vec())
        .map_err(|_| CryptoError::HpkeDecryptionError)
}

fn hpke_export_sender<H, R>(
    rng: &R,
    pk_r: &[u8],
    info: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, ExporterSecret), CryptoError>
where
    H: HpkeSuite<EncapsulationKey = X25519PublicKey>,
    R: RngCell,
{
    let pk = X25519PublicKey::try_from_slice(pk_r).map_err(|_| CryptoError::InvalidPublicKey)?;
    let (enc, secret) = H::export_sender(&pk, info, context, &mut CellRng(rng))
        .map_err(drawing(CryptoError::SenderSetupError))?;
    Ok((enc, secret.expose_secret().to_vec().into()))
}

fn hpke_export_receiver<H>(
    sk_r: &[u8],
    enc: &[u8],
    info: &[u8],
    context: &[u8],
) -> Result<ExporterSecret, CryptoError>
where
    H: HpkeSuite<DecapsulationKey = X25519SecretKey>,
{
    let sk = X25519SecretKey::try_from_slice(sk_r).map_err(|_| CryptoError::ReceiverSetupError)?;
    let secret =
        H::export_receiver(&sk, enc, info, context).map_err(|_| CryptoError::ReceiverSetupError)?;
    Ok(secret.expose_secret().to_vec().into())
}

fn hpke_derive<H>(ikm: &[u8]) -> Result<HpkeKeyPair, CryptoError>
where
    H: DeriveKeyPair<DecapsulationKey = X25519SecretKey, EncapsulationKey = X25519PublicKey>,
{
    let sk = H::derive_key_pair(ikm).map_err(|_| CryptoError::CryptoLibraryError)?;
    let public = H::encapsulation_key(&sk).as_bytes().to_vec();
    Ok(HpkeKeyPair {
        private: sk.expose_secret().as_slice().into(),
        public,
    })
}

impl<P: MlsPrimitives, R: RngCell> OpenMlsCrypto for Crypto<P, R> {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        if SUPPORTED.contains(&ciphersuite) {
            Ok(())
        } else {
            Err(CryptoError::UnsupportedCiphersuite)
        }
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        SUPPORTED.to_vec()
    }

    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        sha256_only(hash_type)?;
        let prk = P::HkdfSha256::extract(salt, ikm);
        Ok(prk.expose_secret().to_vec().into())
    }

    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        sha256_only(hash_type)?;
        // RFC 2104 pads a key shorter than the block with zeros, so the empty key and the
        // one-byte key 0x00 are the same HMAC key. Core refuses an empty key (a caller bug
        // in its own API); openmls's SPI passes one (`Secret::default()` in its tests), so
        // it maps to the identical key instead of failing.
        let key = if key.is_empty() { &[0u8][..] } else { key };
        let key = HmacSha256Key::try_from_slice(key).map_err(|_| CryptoError::InvalidLength)?;
        let tag = Zeroizing::new(
            P::HmacSha256::compute(&key, message).map_err(|_| CryptoError::CryptoLibraryError)?,
        );
        Ok(tag.to_vec().into())
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        sha256_only(hash_type)?;
        let prk = HkdfSha256Prk::try_from_slice(prk).map_err(|_| CryptoError::InvalidLength)?;
        let okm = P::HkdfSha256::expand(&prk, info, okm_len)
            .map_err(|_| CryptoError::HkdfOutputLengthInvalid)?;
        Ok(okm.expose_secret().to_vec().into())
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        sha256_only(hash_type)?;
        Ok(P::Sha256::digest(data).to_vec())
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        match alg {
            AeadType::Aes128Gcm => {
                let key =
                    Aes128GcmKey::try_from_slice(key).map_err(|_| CryptoError::InvalidLength)?;
                aead_seal::<P::Aes128Gcm>(&key, data, nonce, aad)
            }
            AeadType::ChaCha20Poly1305 => {
                let key = ChaCha20Poly1305Key::try_from_slice(key)
                    .map_err(|_| CryptoError::InvalidLength)?;
                aead_seal::<P::ChaCha20Poly1305>(&key, data, nonce, aad)
            }
            AeadType::Aes256Gcm => Err(CryptoError::UnsupportedAeadAlgorithm),
        }
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        // Every failure past the algorithm check is the one opaque error (hard rule 6).
        match alg {
            AeadType::Aes128Gcm => {
                let key = Aes128GcmKey::try_from_slice(key)
                    .map_err(|_| CryptoError::AeadDecryptionError)?;
                aead_open::<P::Aes128Gcm>(&key, ct_tag, nonce, aad)
            }
            AeadType::ChaCha20Poly1305 => {
                let key = ChaCha20Poly1305Key::try_from_slice(key)
                    .map_err(|_| CryptoError::AeadDecryptionError)?;
                aead_open::<P::ChaCha20Poly1305>(&key, ct_tag, nonce, aad)
            }
            AeadType::Aes256Gcm => Err(CryptoError::UnsupportedAeadAlgorithm),
        }
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        ed25519_only(alg)?;
        // The private key is the 32-byte RFC 8032 seed, as openmls_rust_crypto encodes it.
        let key = Ed25519SigningKey::generate(&mut CellRng(&self.rng))
            .map_err(|_| CryptoError::InsufficientRandomness)?;
        let public = P::Ed25519::verifying_key(&key).as_bytes().to_vec();
        Ok((key.expose_secret().to_vec(), public))
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        ed25519_only(alg)?;
        let key =
            Ed25519VerifyingKey::try_from_slice(pk).map_err(|_| CryptoError::InvalidLength)?;
        P::Ed25519::verify(&key, data, b"", signature).map_err(|_| CryptoError::InvalidSignature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        ed25519_only(alg)?;
        let key = Ed25519SigningKey::try_from_slice(key).map_err(|_| CryptoError::InvalidLength)?;
        P::Ed25519::sign(&key, data, b"", &mut CellRng(&self.rng))
            .map_err(drawing(CryptoError::SigningError))
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        match Hpke::of(&config)? {
            Hpke::Aes128Gcm => {
                hpke_seal::<P::HpkeX25519Aes128Gcm, R>(&self.rng, pk_r, info, aad, ptxt)
            }
            Hpke::ChaCha20Poly1305 => {
                hpke_seal::<P::HpkeX25519ChaCha20Poly1305, R>(&self.rng, pk_r, info, aad, ptxt)
            }
        }
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let enc = input.kem_output.as_slice();
        let ct = input.ciphertext.as_slice();
        match Hpke::of(&config)? {
            Hpke::Aes128Gcm => hpke_open::<P::HpkeX25519Aes128Gcm>(sk_r, enc, info, aad, ct),
            Hpke::ChaCha20Poly1305 => {
                hpke_open::<P::HpkeX25519ChaCha20Poly1305>(sk_r, enc, info, aad, ct)
            }
        }
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(Vec<u8>, ExporterSecret), CryptoError> {
        let hpke = Hpke::of(&config)?;
        if exporter_length != EXPORT_LEN {
            return Err(CryptoError::ExporterError);
        }
        match hpke {
            Hpke::Aes128Gcm => hpke_export_sender::<P::HpkeX25519Aes128Gcm, R>(
                &self.rng,
                pk_r,
                info,
                exporter_context,
            ),
            Hpke::ChaCha20Poly1305 => hpke_export_sender::<P::HpkeX25519ChaCha20Poly1305, R>(
                &self.rng,
                pk_r,
                info,
                exporter_context,
            ),
        }
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        let hpke = Hpke::of(&config)?;
        if exporter_length != EXPORT_LEN {
            return Err(CryptoError::ExporterError);
        }
        match hpke {
            Hpke::Aes128Gcm => {
                hpke_export_receiver::<P::HpkeX25519Aes128Gcm>(sk_r, enc, info, exporter_context)
            }
            Hpke::ChaCha20Poly1305 => hpke_export_receiver::<P::HpkeX25519ChaCha20Poly1305>(
                sk_r,
                enc,
                info,
                exporter_context,
            ),
        }
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        match Hpke::of(&config)? {
            Hpke::Aes128Gcm => hpke_derive::<P::HpkeX25519Aes128Gcm>(ikm),
            Hpke::ChaCha20Poly1305 => hpke_derive::<P::HpkeX25519ChaCha20Poly1305>(ikm),
        }
    }
}

impl<P: MlsPrimitives, R: RngCell> OpenMlsRand for Crypto<P, R> {
    type Error = Error;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Error> {
        let mut out = [0u8; N];
        self.rng.fill(&mut out)?;
        Ok(out)
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; len];
        self.rng.fill(&mut out)?;
        Ok(out)
    }
}
