//! Offline known-answer and rule tests of the provider (M6 step 3), through the 16
//! `OpenMlsCrypto` functions with raw byte keys, over the real backend (`RustCryptoMls`).
//!
//! The upstream vector runners of `lunecrypto-testkit` take core-trait types, so each
//! primitive is wrapped in a test-only adapter (`Via*`) whose every call goes through the
//! provider. A failing case is a stop-and-report, never a skip.

use std::sync::{Arc, Mutex};

use lunecrypto_backend_rustcrypto::RustCryptoMls;
use lunecrypto_core::aead::{Aead, Aes128GcmKey, ChaCha20Poly1305Key};
use lunecrypto_core::hash::Hash;
use lunecrypto_core::kdf::{Hkdf, HkdfSha256Prk};
use lunecrypto_core::mac::{HmacSha256Key, Mac};
use lunecrypto_core::sign::{Ed25519SigningKey, Ed25519VerifyingKey, SignatureScheme as _};
use lunecrypto_core::{Error, MlsPrimitives, Rng, SecretVec};
use lunecrypto_testkit::hpke_vectors::{HpkeVector, hpke_vectors, select};
use lunecrypto_testkit::rng::{FailingRng, FixedRng};
use lunecrypto_testkit::wycheproof::{
    self, AcceptableTotals, AeadScope, FlagRule, Outcome, Totals,
};
use lunecrypto_testkit::{acvp, vectors};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::{
    AeadType, Ciphersuite, CryptoError, HashType, HpkeAeadType, HpkeCiphertext, HpkeConfig,
    HpkeKdfType, HpkeKemType, SignatureScheme,
};
use serde_json::Value;

use super::provider::{BorrowedRng, Crypto, RngCell, SUPPORTED, SharedRng};

type TestResult = Result<(), String>;
type Provider = Crypto<RustCryptoMls, SharedRng>;
type BackendEd25519 = <RustCryptoMls as MlsPrimitives>::Ed25519;

/// A provider that must not draw: its Rng always fails.
fn no_draw() -> Provider {
    Crypto::new(SharedRng::new(Box::new(FailingRng)))
}

fn drawing(seed: u8) -> Provider {
    Crypto::new(SharedRng::new(Box::new(FixedRng::new([seed; 32]))))
}

fn chacha() -> HpkeConfig {
    HpkeConfig(
        HpkeKemType::DhKem25519,
        HpkeKdfType::HkdfSha256,
        HpkeAeadType::ChaCha20Poly1305,
    )
}

fn aes128() -> HpkeConfig {
    HpkeConfig(
        HpkeKemType::DhKem25519,
        HpkeKdfType::HkdfSha256,
        HpkeAeadType::AesGcm128,
    )
}

/// Lower-case hex to bytes (test vectors only).
fn hex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err(format!("odd hex length {}", text.len()));
    }
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or(format!("bad hex at {at}"))
        })
        .collect()
}

// ---- Adapters: core traits whose every call goes through the provider ----------------

/// ChaCha20-Poly1305 (12-byte nonce) through `aead_encrypt`/`aead_decrypt`.
struct ViaChaCha20Poly1305;
/// AES-128-GCM through `aead_encrypt`/`aead_decrypt`.
struct ViaAes128Gcm;

fn via_decrypt(result: Result<Vec<u8>, CryptoError>) -> Result<SecretVec, Error> {
    match result {
        Ok(plaintext) => Ok(SecretVec::from(plaintext)),
        // The one opaque error (hard rule 6); any other code fails the vector run.
        Err(CryptoError::AeadDecryptionError) => Err(Error::Rejected),
        Err(_) => Err(Error::InvalidParameter),
    }
}

impl Aead for ViaChaCha20Poly1305 {
    type Key = ChaCha20Poly1305Key; // gitleaks:allow (a type name, not a key)

    fn encrypt(key: &Self::Key, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
        no_draw()
            .aead_encrypt(
                AeadType::ChaCha20Poly1305,
                key.expose_secret(),
                pt,
                nonce,
                aad,
            )
            .map_err(|_| Error::InvalidParameter)
    }

    fn decrypt(key: &Self::Key, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<SecretVec, Error> {
        via_decrypt(no_draw().aead_decrypt(
            AeadType::ChaCha20Poly1305,
            key.expose_secret(),
            ct,
            nonce,
            aad,
        ))
    }
}

impl Aead for ViaAes128Gcm {
    type Key = Aes128GcmKey;

    fn encrypt(key: &Self::Key, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
        no_draw()
            .aead_encrypt(AeadType::Aes128Gcm, key.expose_secret(), pt, nonce, aad)
            .map_err(|_| Error::InvalidParameter)
    }

    fn decrypt(key: &Self::Key, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<SecretVec, Error> {
        via_decrypt(no_draw().aead_decrypt(
            AeadType::Aes128Gcm,
            key.expose_secret(),
            ct,
            nonce,
            aad,
        ))
    }
}

/// HMAC-SHA-256 through `hmac`.
struct ViaHmacSha256;

impl Mac for ViaHmacSha256 {
    type Key = HmacSha256Key;
    type Tag = [u8; 32];

    fn compute(key: &Self::Key, data: &[u8]) -> Result<[u8; 32], Error> {
        let tag = no_draw()
            .hmac(HashType::Sha2_256, key.expose_secret(), data)
            .map_err(|_| Error::InvalidParameter)?;
        <[u8; 32]>::try_from(tag.as_slice()).map_err(|_| Error::InvalidParameter)
    }

    fn verify(key: &Self::Key, data: &[u8], tag: &[u8]) -> Result<(), Error> {
        if Self::compute(key, data)?.as_slice() == tag {
            Ok(())
        } else {
            Err(Error::Rejected)
        }
    }
}

/// HKDF-SHA-256 through `hkdf_extract`/`hkdf_expand`.
struct ViaHkdfSha256;

impl Hkdf for ViaHkdfSha256 {
    type Prk = HkdfSha256Prk;

    fn extract(salt: &[u8], ikm: &[u8]) -> HkdfSha256Prk {
        // A failure yields an all-zero key, which fails every vector that reaches it.
        no_draw()
            .hkdf_extract(HashType::Sha2_256, salt, ikm)
            .ok()
            .and_then(|prk| HkdfSha256Prk::try_from_slice(prk.as_slice()).ok())
            .unwrap_or_else(|| HkdfSha256Prk::from_bytes([0u8; 32]))
    }

    fn expand(prk: &HkdfSha256Prk, info: &[u8], len: usize) -> Result<SecretVec, Error> {
        no_draw()
            .hkdf_expand(HashType::Sha2_256, prk.expose_secret(), info, len)
            .map(|okm| SecretVec::from_slice(okm.as_slice()))
            .map_err(|_| Error::InvalidParameter)
    }
}

/// SHA-256 through `hash`.
struct ViaSha256;

impl Hash for ViaSha256 {
    type Output = [u8; 32];

    fn digest(data: &[u8]) -> [u8; 32] {
        // A failure yields all zeros, which fails every vector.
        no_draw()
            .hash(HashType::Sha2_256, data)
            .ok()
            .and_then(|digest| <[u8; 32]>::try_from(digest.as_slice()).ok())
            .unwrap_or([0u8; 32])
    }
}

/// Ed25519 through `sign`/`verify_signature` (the verifying key derivation is the
/// backend's: the provider has no such function).
struct ViaEd25519;

impl lunecrypto_core::sign::SignatureScheme for ViaEd25519 {
    type SigningKey = Ed25519SigningKey; // gitleaks:allow (a type name, not a key)
    type VerifyingKey = Ed25519VerifyingKey; // gitleaks:allow (a type name, not a key)

    fn verifying_key(key: &Ed25519SigningKey) -> Ed25519VerifyingKey {
        BackendEd25519::verifying_key(key)
    }

    fn sign(
        key: &Ed25519SigningKey,
        msg: &[u8],
        ctx: &[u8],
        _rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        if !ctx.is_empty() {
            return Err(Error::InvalidParameter);
        }
        no_draw()
            .sign(SignatureScheme::ED25519, msg, key.expose_secret())
            .map_err(|_| Error::InvalidParameter)
    }

    fn verify(key: &Ed25519VerifyingKey, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        if !ctx.is_empty() {
            return Err(Error::Rejected);
        }
        no_draw()
            .verify_signature(SignatureScheme::ED25519, msg, key.as_bytes(), sig)
            .map_err(|_| Error::Rejected)
    }
}

// ---- Upstream vectors through the provider ------------------------------------------------

#[test]
fn wycheproof_chacha20_poly1305() -> TestResult {
    let json = vectors::read("wycheproof/chacha20_poly1305_test.json")?;
    let scope = AeadScope {
        key_bits: 256,
        iv_bits: 96,
        out_of_scope_iv_may_be_valid: false,
    };
    let totals = wycheproof::run_aead::<ViaChaCha20Poly1305>(
        &json,
        &scope,
        ChaCha20Poly1305Key::try_from_slice,
    )?;
    // The backend's own totals (tests/wycheproof_aead.rs), now through the provider.
    assert_eq!(
        totals,
        Totals {
            cases: 325,
            valid_matched: 256,
            invalid_refused: 60,
            out_of_scope_refused: 9,
        }
    );
    Ok(())
}

#[test]
fn wycheproof_aes_128_gcm() -> TestResult {
    let json = vectors::read("wycheproof/aes_gcm_test.json")?;
    let scope = AeadScope {
        key_bits: 128,
        iv_bits: 96,
        out_of_scope_iv_may_be_valid: true,
    };
    let totals = wycheproof::run_aead::<ViaAes128Gcm>(&json, &scope, Aes128GcmKey::try_from_slice)?;
    assert_eq!(
        totals,
        Totals {
            cases: 316,
            valid_matched: 40,
            invalid_refused: 27,
            out_of_scope_refused: 249,
        }
    );
    Ok(())
}

#[test]
fn wycheproof_hmac_sha256() -> TestResult {
    let json = vectors::read("wycheproof/hmac_sha256_test.json")?;
    let totals = wycheproof::run_mac::<ViaHmacSha256>(&json, HmacSha256Key::try_from_slice)?;
    assert_eq!(
        totals,
        Totals {
            cases: 174,
            valid_matched: 66,
            invalid_refused: 108,
            out_of_scope_refused: 0,
        }
    );
    Ok(())
}

#[test]
fn wycheproof_hkdf_sha256() -> TestResult {
    let json = vectors::read("wycheproof/hkdf_sha256_test.json")?;
    let totals = wycheproof::run_hkdf::<ViaHkdfSha256>(&json)?;
    assert_eq!(
        totals,
        Totals {
            cases: 86,
            valid_matched: 83,
            invalid_refused: 3,
            out_of_scope_refused: 0,
        }
    );
    Ok(())
}

/// HMAC with the empty key is RFC 2104's zero-padded key: the known answer
/// HMAC-SHA-256(key = "", msg = "") and the one-byte key 0x00 give the same tag.
#[test]
fn hmac_with_the_empty_key() -> TestResult {
    let p = no_draw();
    let empty = p
        .hmac(HashType::Sha2_256, b"", b"")
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        empty.as_slice(),
        hex("b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad")?
    );
    let zero = p
        .hmac(HashType::Sha2_256, &[0u8], b"")
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(empty.as_slice(), zero.as_slice());
    Ok(())
}

#[test]
fn acvp_sha2_256() -> TestResult {
    let json = vectors::read("acvp/SHA2-256-1.0/internalProjection.json")?;
    let totals = acvp::run_sha2::<ViaSha256>(&json, "SHA2-256", 256)?;
    assert_eq!(
        totals,
        acvp::ShaTotals {
            aft: 512,
            mct_tests: 1,
            mct_outputs: 100,
            ldt_counted: 4,
        }
    );
    Ok(())
}

/// The backend's flag policy (tests/wycheproof_ed25519.rs): the provider verifies through
/// it, so the same cases end the same way.
const ED25519_RULES: &[FlagRule] = &[
    FlagRule {
        flag: "SmallOrderPublicKey",
        outcome: Outcome::Refused,
        reason: "verify_strict refuses a small-order public key (ed25519-dalek 3.0.0 \
                 verifying.rs, `verify_strict`)",
    },
    FlagRule {
        flag: "MixedOrderPublicKey",
        outcome: Outcome::Accepted,
        reason: "verify_strict checks small order only, not a torsion component (verifying.rs, \
                 `verify_strict`)",
    },
];

#[test]
fn wycheproof_ed25519_verify() -> TestResult {
    let json = vectors::read("wycheproof/ed25519_test.json")?;
    let totals = wycheproof::run_eddsa_verify::<ViaEd25519>(&json, ED25519_RULES)?;
    assert_eq!(
        totals,
        AcceptableTotals {
            cases: 210,
            valid_matched: 117,
            invalid_refused: 64,
            acceptable_accepted: 21,
            acceptable_refused: 8,
        }
    );
    Ok(())
}

/// RFC 8032 §7.1 TEST 1–3: (seed, public key, message, signature).
const RFC8032: [(&str, &str, &str, &str); 3] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

fn sign_case(seed: &[u8], public: &[u8], msg: &[u8], signature: &[u8]) -> TestResult {
    let provider = no_draw();
    let got = provider
        .sign(SignatureScheme::ED25519, msg, seed)
        .map_err(|e| format!("sign: {e:?}"))?;
    if got != signature {
        return Err("the signature differs from the known answer".into());
    }
    provider
        .verify_signature(SignatureScheme::ED25519, msg, public, &got)
        .map_err(|e| format!("verify: {e:?}"))?;
    let key = Ed25519SigningKey::try_from_slice(seed).map_err(|e| e.to_string())?;
    if BackendEd25519::verifying_key(&key).as_bytes() != public {
        return Err("the public key differs from the known answer".into());
    }
    Ok(())
}

#[test]
fn rfc8032_signatures_through_sign() -> TestResult {
    for (index, (seed, public, msg, signature)) in RFC8032.iter().enumerate() {
        sign_case(&hex(seed)?, &hex(public)?, &hex(msg)?, &hex(signature)?)
            .map_err(|e| format!("RFC 8032 TEST {}: {e}", index + 1))?;
    }
    Ok(())
}

/// The vendored Wycheproof file carries no private key (`eddsa_verify_schema_v1`), so the
/// byte-equal signing cases beyond RFC 8032 come from the repo's libsodium reference
/// (`reference/ed25519_sign.out.json`, 20 cases, an outside producer).
#[test]
fn libsodium_signatures_through_sign() -> TestResult {
    let path = vectors::root().join("../reference/ed25519_sign.out.json");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let cases = file
        .get("cases")
        .and_then(Value::as_array)
        .ok_or("no cases")?;
    assert_eq!(cases.len(), 20);
    for case in cases {
        let field = |name: &str| -> Result<Vec<u8>, String> {
            hex(case
                .get(name)
                .and_then(Value::as_str)
                .ok_or(format!("no {name}"))?)
        };
        let id = case.get("id").and_then(Value::as_str).unwrap_or("?");
        sign_case(
            &field("seed")?,
            &field("public_key")?,
            &field("msg")?,
            &field("signature")?,
        )
        .map_err(|e| format!("case {id}: {e}"))?;
    }
    Ok(())
}

#[test]
fn signature_key_gen_returns_the_drawn_seed_and_its_public_key() -> TestResult {
    let (seed, public) = drawing(7)
        .signature_key_gen(SignatureScheme::ED25519)
        .map_err(|e| format!("{e:?}"))?;
    let mut expected = [0u8; 32];
    FixedRng::new([7u8; 32])
        .try_fill_bytes(&mut expected)
        .map_err(|e| e.to_string())?;
    assert_eq!(seed, expected);
    let key = Ed25519SigningKey::from_bytes(expected);
    assert_eq!(public, BackendEd25519::verifying_key(&key).as_bytes());
    Ok(())
}

// ---- RFC 9180 through the HPKE functions -------------------------------------------------

/// RFC 7748 clamping, to compare a derived private key with the RFC's unclamped `skRm`.
fn clamp(bytes: &[u8]) -> Result<[u8; 32], String> {
    let mut key = <[u8; 32]>::try_from(bytes).map_err(|_| "not 32 bytes".to_string())?;
    if let Some(first) = key.first_mut() {
        *first &= 0xf8;
    }
    if let Some(last) = key.last_mut() {
        *last &= 0x7f;
        *last |= 0x40;
    }
    Ok(key)
}

fn rfc9180_mode0(config: fn() -> HpkeConfig, aead_id: u16) -> TestResult {
    let all = hpke_vectors(&vectors::read("hpke-rfc9180/test-vectors.json")?)?;
    let selected = select(&all, 0x0020, 1, aead_id, 0);
    let v: &HpkeVector = match selected.as_slice() {
        [one] => one,
        other => return Err(format!("{} entries for aead {aead_id}", other.len())),
    };
    let provider = drawing(9);

    // derive_hpke_keypair: the clamped private key and the RFC's public key (D95 rev 2).
    let pair = provider
        .derive_hpke_keypair(config(), &v.ikm_r)
        .map_err(|e| format!("derive: {e:?}"))?;
    assert_eq!(pair.public, v.pk_rm);
    assert_eq!(&*pair.private, clamp(&v.sk_rm)?.as_slice());
    let ephemeral = provider
        .derive_hpke_keypair(config(), &v.ikm_e)
        .map_err(|e| format!("derive ikmE: {e:?}"))?;
    assert_eq!(ephemeral.public, v.enc);

    // Open: encryption 0 is the single-shot open; both private-key forms open it.
    let first = v.encryptions.first().ok_or("no encryption")?;
    let input = HpkeCiphertext {
        kem_output: v.enc.clone().into(),
        ciphertext: first.ct.clone().into(),
    };
    for sk in [&*pair.private, v.sk_rm.as_slice()] {
        let opened = provider
            .hpke_open(config(), &input, sk, &v.info, &first.aad)
            .map_err(|e| format!("open: {e:?}"))?;
        assert_eq!(opened, first.pt);
    }

    // Exports: the receiver's values byte for byte, both key forms; the sender's equal the
    // receiver's for its own encapsulation.
    assert_eq!(v.exports.len(), 3);
    for export in &v.exports {
        assert_eq!(export.length, 32);
        for sk in [&*pair.private, v.sk_rm.as_slice()] {
            let got = provider
                .hpke_setup_receiver_and_export(config(), &v.enc, sk, &v.info, &export.context, 32)
                .map_err(|e| format!("export receiver: {e:?}"))?;
            assert_eq!(&*got, export.value.as_slice());
        }
        let (enc, sent) = provider
            .hpke_setup_sender_and_export(config(), &v.pk_rm, &v.info, &export.context, 32)
            .map_err(|e| format!("export sender: {e:?}"))?;
        let received = provider
            .hpke_setup_receiver_and_export(config(), &enc, &v.sk_rm, &v.info, &export.context, 32)
            .map_err(|e| format!("export receiver of own enc: {e:?}"))?;
        assert_eq!(&*sent, &*received);
    }

    // Seal: the encapsulation randomness comes from the Rng, so the vector's ciphertext is
    // not reproducible; a seal to pkRm opens with both key forms.
    let sealed = provider
        .hpke_seal(config(), &v.pk_rm, &v.info, &first.aad, &first.pt)
        .map_err(|e| format!("seal: {e:?}"))?;
    for sk in [&*pair.private, v.sk_rm.as_slice()] {
        let opened = provider
            .hpke_open(config(), &sealed, sk, &v.info, &first.aad)
            .map_err(|e| format!("open own seal: {e:?}"))?;
        assert_eq!(opened, first.pt);
    }
    Ok(())
}

#[test]
fn rfc9180_dhkem_x25519_chacha20poly1305() -> TestResult {
    rfc9180_mode0(chacha, 0x0003)
}

#[test]
fn rfc9180_dhkem_x25519_aes128gcm() -> TestResult {
    rfc9180_mode0(aes128, 0x0001)
}

// ---- MLS crypto-basics (RFC 9420 label functions over the provider) -----------------------

/// RFC 9420 §2.1.2 variable-length integer prefix.
fn varint(len: usize) -> Result<Vec<u8>, String> {
    let len = u32::try_from(len).map_err(|_| "too long".to_string())?;
    Ok(if len < 0x40 {
        vec![u8::try_from(len).map_err(|_| "varint")?]
    } else if len < 0x4000 {
        (u16::try_from(len).map_err(|_| "varint")? | 0x4000)
            .to_be_bytes()
            .to_vec()
    } else if len < 0x4000_0000 {
        (len | 0x8000_0000).to_be_bytes().to_vec()
    } else {
        return Err("too long".into());
    })
}

fn opaque(out: &mut Vec<u8>, bytes: &[u8]) -> TestResult {
    out.extend_from_slice(&varint(bytes.len())?);
    out.extend_from_slice(bytes);
    Ok(())
}

fn mls_label(label: &str) -> Vec<u8> {
    [b"MLS 1.0 ".as_slice(), label.as_bytes()].concat()
}

/// `ExpandWithLabel` (RFC 9420 §8).
fn expand_with_label(
    p: &Provider,
    secret: &[u8],
    label: &str,
    context: &[u8],
    length: usize,
) -> Result<Vec<u8>, String> {
    let mut info = u16::try_from(length)
        .map_err(|_| "length")?
        .to_be_bytes()
        .to_vec();
    opaque(&mut info, &mls_label(label))?;
    opaque(&mut info, context)?;
    p.hkdf_expand(HashType::Sha2_256, secret, &info, length)
        .map(|okm| okm.as_slice().to_vec())
        .map_err(|e| format!("expand: {e:?}"))
}

/// `SignContent` / `EncryptContext`: `opaque label<V> = "MLS 1.0 " + Label; opaque x<V>`.
fn labelled(label: &str, value: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    opaque(&mut out, &mls_label(label))?;
    opaque(&mut out, value)?;
    Ok(out)
}

fn get<'a>(entry: &'a Value, object: &str, name: &str) -> Result<&'a Value, String> {
    entry
        .get(object)
        .and_then(|o| o.get(name))
        .ok_or(format!("{object}.{name} missing"))
}

fn bytes(entry: &Value, object: &str, name: &str) -> Result<Vec<u8>, String> {
    hex(get(entry, object, name)?
        .as_str()
        .ok_or(format!("{object}.{name}"))?)
}

fn text<'a>(entry: &'a Value, object: &str, name: &str) -> Result<&'a str, String> {
    get(entry, object, name)?
        .as_str()
        .ok_or(format!("{object}.{name}"))
}

fn number(entry: &Value, object: &str, name: &str) -> Result<u64, String> {
    get(entry, object, name)?
        .as_u64()
        .ok_or(format!("{object}.{name}"))
}

fn crypto_basics_entry(p: &Provider, cs: Ciphersuite, e: &Value) -> TestResult {
    let config = cs.hpke_config();
    let hpke = || HpkeConfig(config.0, config.1, config.2);

    // ExpandWithLabel.
    let length = usize::try_from(number(e, "expand_with_label", "length")?).map_err(|_| "len")?;
    let got = expand_with_label(
        p,
        &bytes(e, "expand_with_label", "secret")?,
        text(e, "expand_with_label", "label")?,
        &bytes(e, "expand_with_label", "context")?,
        length,
    )?;
    if got != bytes(e, "expand_with_label", "out")? {
        return Err("expand_with_label differs".into());
    }

    // DeriveSecret = ExpandWithLabel(secret, label, "", Nh).
    let got = expand_with_label(
        p,
        &bytes(e, "derive_secret", "secret")?,
        text(e, "derive_secret", "label")?,
        b"",
        32,
    )?;
    if got != bytes(e, "derive_secret", "out")? {
        return Err("derive_secret differs".into());
    }

    // DeriveTreeSecret = ExpandWithLabel(secret, label, uint32 generation, length).
    let generation =
        u32::try_from(number(e, "derive_tree_secret", "generation")?).map_err(|_| "gen")?;
    let length = usize::try_from(number(e, "derive_tree_secret", "length")?).map_err(|_| "len")?;
    let got = expand_with_label(
        p,
        &bytes(e, "derive_tree_secret", "secret")?,
        text(e, "derive_tree_secret", "label")?,
        &generation.to_be_bytes(),
        length,
    )?;
    if got != bytes(e, "derive_tree_secret", "out")? {
        return Err("derive_tree_secret differs".into());
    }

    // RefHash = Hash(opaque label<V> ‖ opaque value<V>), the label without the prefix.
    let mut input = Vec::new();
    opaque(&mut input, text(e, "ref_hash", "label")?.as_bytes())?;
    opaque(&mut input, &bytes(e, "ref_hash", "value")?)?;
    let got = p
        .hash(HashType::Sha2_256, &input)
        .map_err(|e| format!("{e:?}"))?;
    if got != bytes(e, "ref_hash", "out")? {
        return Err("ref_hash differs".into());
    }

    // SignWithLabel: Ed25519 is deterministic, so the signature is byte-equal.
    let content = labelled(
        text(e, "sign_with_label", "label")?,
        &bytes(e, "sign_with_label", "content")?,
    )?;
    let signature = p
        .sign(
            SignatureScheme::ED25519,
            &content,
            &bytes(e, "sign_with_label", "priv")?,
        )
        .map_err(|e| format!("sign: {e:?}"))?;
    if signature != bytes(e, "sign_with_label", "signature")? {
        return Err("sign_with_label differs".into());
    }
    p.verify_signature(
        SignatureScheme::ED25519,
        &content,
        &bytes(e, "sign_with_label", "pub")?,
        &signature,
    )
    .map_err(|e| format!("verify_with_label: {e:?}"))?;

    // EncryptWithLabel: decrypt the vector's ciphertext with `priv`, then seal to `pub` and
    // open again.
    let info = labelled(
        text(e, "encrypt_with_label", "label")?,
        &bytes(e, "encrypt_with_label", "context")?,
    )?;
    let sk = bytes(e, "encrypt_with_label", "priv")?;
    let plaintext = bytes(e, "encrypt_with_label", "plaintext")?;
    let input = HpkeCiphertext {
        kem_output: bytes(e, "encrypt_with_label", "kem_output")?.into(),
        ciphertext: bytes(e, "encrypt_with_label", "ciphertext")?.into(),
    };
    let opened = p
        .hpke_open(hpke(), &input, &sk, &info, b"")
        .map_err(|e| format!("decrypt_with_label: {e:?}"))?;
    if opened != plaintext {
        return Err("decrypt_with_label differs".into());
    }
    let sealed = p
        .hpke_seal(
            hpke(),
            &bytes(e, "encrypt_with_label", "pub")?,
            &info,
            b"",
            &plaintext,
        )
        .map_err(|e| format!("encrypt_with_label: {e:?}"))?;
    let opened = p
        .hpke_open(hpke(), &sealed, &sk, &info, b"")
        .map_err(|e| format!("decrypt own: {e:?}"))?;
    if opened != plaintext {
        return Err("encrypt_with_label round trip differs".into());
    }
    Ok(())
}

#[test]
fn mls_crypto_basics() -> TestResult {
    let json: Value = serde_json::from_str(&vectors::read("mlswg/crypto-basics.json")?)
        .map_err(|e| e.to_string())?;
    let entries = json.as_array().ok_or("not an array")?;
    let p = drawing(3);
    let (mut ran, mut refused) = (Vec::new(), 0usize);
    for entry in entries {
        let id = entry
            .get("cipher_suite")
            .and_then(Value::as_u64)
            .ok_or("cipher_suite")?;
        let cs = Ciphersuite::try_from(u16::try_from(id).map_err(|_| "suite id")?)
            .map_err(|e| format!("suite {id}: {e:?}"))?;
        if p.supports(cs).is_err() {
            refused += 1;
            continue;
        }
        crypto_basics_entry(&p, cs, entry).map_err(|e| format!("suite {id}: {e}"))?;
        ran.push(id);
    }
    assert_eq!((entries.len(), ran.len(), refused), (7, 2, 5));
    assert_eq!(ran, [1, 3]);
    Ok(())
}

// ---- Rules: suites, refused arguments, opaque errors, the Rng ------------------------------

#[test]
fn supported_suites_are_exactly_the_default_then_the_mti() {
    let p = no_draw();
    assert_eq!(
        p.supported_ciphersuites(),
        [
            Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        ]
    );
    let mut known = 0;
    for id in 0..=u16::MAX {
        if let Ok(cs) = Ciphersuite::try_from(id) {
            known += 1;
            assert_eq!(p.supports(cs).is_ok(), SUPPORTED.contains(&cs), "{cs:?}");
            if !SUPPORTED.contains(&cs) {
                assert_eq!(p.supports(cs), Err(CryptoError::UnsupportedCiphersuite));
            }
        }
    }
    // Suites 1 to 7 without any draft feature (D84).
    assert_eq!(known, 7);
}

#[test]
fn every_unsupported_algorithm_is_refused() {
    let p = drawing(1);
    for hash in [HashType::Sha2_384, HashType::Sha2_512] {
        assert_eq!(
            p.hkdf_extract(hash, b"s", b"i").map(|_| ()),
            Err(CryptoError::UnsupportedHashAlgorithm)
        );
        assert_eq!(
            p.hkdf_expand(hash, &[0u8; 32], b"", 32).map(|_| ()),
            Err(CryptoError::UnsupportedHashAlgorithm)
        );
        assert_eq!(
            p.hmac(hash, b"k", b"m").map(|_| ()),
            Err(CryptoError::UnsupportedHashAlgorithm)
        );
        assert_eq!(
            p.hash(hash, b"m"),
            Err(CryptoError::UnsupportedHashAlgorithm)
        );
    }
    assert_eq!(
        p.aead_encrypt(AeadType::Aes256Gcm, &[0u8; 32], b"", &[0u8; 12], b""),
        Err(CryptoError::UnsupportedAeadAlgorithm)
    );
    assert_eq!(
        p.aead_decrypt(AeadType::Aes256Gcm, &[0u8; 32], &[0u8; 16], &[0u8; 12], b""),
        Err(CryptoError::UnsupportedAeadAlgorithm)
    );
    for scheme in [
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        SignatureScheme::ECDSA_SECP384R1_SHA384,
        SignatureScheme::ECDSA_SECP521R1_SHA512,
        SignatureScheme::ED448,
    ] {
        assert_eq!(
            p.signature_key_gen(scheme),
            Err(CryptoError::UnsupportedSignatureScheme)
        );
        assert_eq!(
            p.sign(scheme, b"m", &[0u8; 32]),
            Err(CryptoError::UnsupportedSignatureScheme)
        );
        assert_eq!(
            p.verify_signature(scheme, b"m", &[0u8; 32], &[0u8; 64]),
            Err(CryptoError::UnsupportedSignatureScheme)
        );
    }
    let kems = [
        HpkeKemType::DhKemP256,
        HpkeKemType::DhKemP384,
        HpkeKemType::DhKemP521,
        HpkeKemType::DhKem25519,
        HpkeKemType::DhKem448,
    ];
    let kdfs = [
        HpkeKdfType::HkdfSha256,
        HpkeKdfType::HkdfSha384,
        HpkeKdfType::HkdfSha512,
    ];
    let aeads = [
        HpkeAeadType::AesGcm128,
        HpkeAeadType::AesGcm256,
        HpkeAeadType::ChaCha20Poly1305,
        HpkeAeadType::Export,
    ];
    let mut refused = 0;
    for kem in kems {
        for kdf in kdfs {
            for aead in aeads {
                let supported = kem == HpkeKemType::DhKem25519
                    && kdf == HpkeKdfType::HkdfSha256
                    && matches!(
                        aead,
                        HpkeAeadType::AesGcm128 | HpkeAeadType::ChaCha20Poly1305
                    );
                if supported {
                    continue;
                }
                refused += 1;
                let c = || HpkeConfig(kem, kdf, aead);
                let input = HpkeCiphertext {
                    kem_output: vec![9u8; 32].into(),
                    ciphertext: vec![0u8; 32].into(),
                };
                assert!(p.hpke_seal(c(), &[9u8; 32], b"", b"", b"m").is_err());
                assert!(p.hpke_open(c(), &input, &[1u8; 32], b"", b"").is_err());
                assert!(
                    p.hpke_setup_sender_and_export(c(), &[9u8; 32], b"", b"", 32)
                        .is_err()
                );
                assert!(
                    p.hpke_setup_receiver_and_export(c(), &[9u8; 32], &[1u8; 32], b"", b"", 32)
                        .is_err()
                );
                assert!(p.derive_hpke_keypair(c(), &[1u8; 32]).is_err());
            }
        }
    }
    assert_eq!(refused, 5 * 3 * 4 - 2);
}

#[test]
fn bad_lengths_are_errors_never_panics() -> TestResult {
    let p = drawing(2);
    for (alg, key_len) in [(AeadType::Aes128Gcm, 16), (AeadType::ChaCha20Poly1305, 32)] {
        for key in [vec![0u8; key_len - 1], vec![0u8; key_len + 1], Vec::new()] {
            assert!(p.aead_encrypt(alg, &key, b"m", &[0u8; 12], b"").is_err());
        }
        for nonce in [vec![0u8; 11], vec![0u8; 13], vec![0u8; 24], Vec::new()] {
            assert!(
                p.aead_encrypt(alg, &vec![0u8; key_len], b"m", &nonce, b"")
                    .is_err()
            );
        }
    }
    assert!(
        p.hkdf_expand(HashType::Sha2_256, &[0u8; 31], b"", 32)
            .is_err()
    );
    assert!(
        p.hkdf_expand(HashType::Sha2_256, &[0u8; 32], b"", 255 * 32 + 1)
            .is_err()
    );
    assert!(
        p.hkdf_expand(HashType::Sha2_256, &[0u8; 32], b"", 255 * 32)
            .is_ok()
    );
    for key in [vec![0u8; 31], vec![0u8; 33], vec![0u8; 64], Vec::new()] {
        assert!(p.sign(SignatureScheme::ED25519, b"m", &key).is_err());
        assert!(
            p.verify_signature(SignatureScheme::ED25519, b"m", &key, &[0u8; 64])
                .is_err()
        );
    }
    let (_, public) = p
        .signature_key_gen(SignatureScheme::ED25519)
        .map_err(|e| format!("{e:?}"))?;
    for sig in [vec![0u8; 63], vec![0u8; 65], Vec::new()] {
        assert!(
            p.verify_signature(SignatureScheme::ED25519, b"m", &public, &sig)
                .is_err()
        );
    }
    for config in [chacha, aes128] {
        for pk in [vec![9u8; 31], vec![9u8; 33], Vec::new()] {
            assert!(p.hpke_seal(config(), &pk, b"", b"", b"m").is_err());
            assert!(
                p.hpke_setup_sender_and_export(config(), &pk, b"", b"", 32)
                    .is_err()
            );
        }
        let pair = p
            .derive_hpke_keypair(config(), &[5u8; 32])
            .map_err(|e| format!("{e:?}"))?;
        // Exporter lengths other than 32 are refused, in both directions.
        for len in [0usize, 16, 31, 33, 64] {
            assert_eq!(
                p.hpke_setup_sender_and_export(config(), &pair.public, b"", b"c", len)
                    .map(|_| ()),
                Err(CryptoError::ExporterError)
            );
            assert_eq!(
                p.hpke_setup_receiver_and_export(
                    config(),
                    &pair.public,
                    &pair.private,
                    b"",
                    b"c",
                    len
                )
                .map(|_| ()),
                Err(CryptoError::ExporterError)
            );
        }
        for sk in [vec![1u8; 31], vec![1u8; 33], Vec::new()] {
            assert!(
                p.hpke_setup_receiver_and_export(config(), &pair.public, &sk, b"", b"c", 32)
                    .is_err()
            );
        }
        for enc in [vec![9u8; 31], vec![9u8; 33], Vec::new()] {
            assert!(
                p.hpke_setup_receiver_and_export(config(), &enc, &pair.private, b"", b"c", 32)
                    .is_err()
            );
        }
    }
    Ok(())
}

#[test]
fn aead_decrypt_has_one_opaque_error() -> TestResult {
    let p = drawing(4);
    for (alg, key_len) in [(AeadType::Aes128Gcm, 16), (AeadType::ChaCha20Poly1305, 32)] {
        let key = vec![7u8; key_len];
        let nonce = [3u8; 12];
        let sealed = p
            .aead_encrypt(alg, &key, b"plaintext", &nonce, b"aad")
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            p.aead_decrypt(alg, &key, &sealed, &nonce, b"aad")
                .map_err(|e| format!("{e:?}"))?,
            b"plaintext"
        );
        let mut tampered = sealed.clone();
        if let Some(byte) = tampered.last_mut() {
            *byte ^= 1;
        }
        let short = sealed.get(..15).ok_or("short")?.to_vec();
        for (key, ct, nonce, aad) in [
            (key.clone(), tampered, nonce.to_vec(), b"aad".to_vec()),
            (
                key.clone(),
                sealed.clone(),
                nonce.to_vec(),
                b"other".to_vec(),
            ),
            (key.clone(), short, nonce.to_vec(), b"aad".to_vec()),
            (key.clone(), Vec::new(), nonce.to_vec(), b"aad".to_vec()),
            (key.clone(), sealed.clone(), vec![3u8; 11], b"aad".to_vec()),
            (
                vec![7u8; key_len - 1],
                sealed.clone(),
                nonce.to_vec(),
                b"aad".to_vec(),
            ),
            (
                vec![8u8; key_len],
                sealed.clone(),
                nonce.to_vec(),
                b"aad".to_vec(),
            ),
        ] {
            assert_eq!(
                p.aead_decrypt(alg, &key, &ct, &nonce, &aad),
                Err(CryptoError::AeadDecryptionError)
            );
        }
    }
    Ok(())
}

#[test]
fn hpke_open_has_one_opaque_error() -> TestResult {
    let p = drawing(5);
    for config in [chacha, aes128] {
        let pair = p
            .derive_hpke_keypair(config(), &[6u8; 32])
            .map_err(|e| format!("{e:?}"))?;
        let sealed = p
            .hpke_seal(config(), &pair.public, b"info", b"aad", b"plaintext")
            .map_err(|e| format!("{e:?}"))?;
        let sk = pair.private.to_vec();
        let opened = p
            .hpke_open(config(), &sealed, &sk, b"info", b"aad")
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(opened, b"plaintext");
        let mut tampered = sealed.ciphertext.as_slice().to_vec();
        if let Some(byte) = tampered.first_mut() {
            *byte ^= 1;
        }
        let with = |kem: Vec<u8>, ct: Vec<u8>| HpkeCiphertext {
            kem_output: kem.into(),
            ciphertext: ct.into(),
        };
        let enc = sealed.kem_output.as_slice().to_vec();
        let ct = sealed.ciphertext.as_slice().to_vec();
        for (input, sk, info, aad) in [
            (
                with(enc.clone(), tampered),
                sk.clone(),
                b"info".to_vec(),
                b"aad".to_vec(),
            ),
            (
                with(enc.clone(), ct.clone()),
                sk.clone(),
                b"other".to_vec(),
                b"aad".to_vec(),
            ),
            (
                with(enc.clone(), ct.clone()),
                sk.clone(),
                b"info".to_vec(),
                b"other".to_vec(),
            ),
            (
                with(Vec::new(), ct.clone()),
                sk.clone(),
                b"info".to_vec(),
                b"aad".to_vec(),
            ),
            (
                with(vec![0u8; 32], ct.clone()),
                sk.clone(),
                b"info".to_vec(),
                b"aad".to_vec(),
            ),
            (
                with(enc.clone(), Vec::new()),
                sk.clone(),
                b"info".to_vec(),
                b"aad".to_vec(),
            ),
            (
                with(enc.clone(), ct.clone()),
                vec![1u8; 31],
                b"info".to_vec(),
                b"aad".to_vec(),
            ),
            (
                with(enc.clone(), ct.clone()),
                vec![1u8; 32],
                b"info".to_vec(),
                b"aad".to_vec(),
            ),
        ] {
            assert_eq!(
                p.hpke_open(config(), &input, &sk, &info, &aad),
                Err(CryptoError::HpkeDecryptionError)
            );
        }
    }
    Ok(())
}

#[test]
fn a_failing_rng_is_an_error_never_a_panic() {
    let p = no_draw();
    assert_eq!(
        p.signature_key_gen(SignatureScheme::ED25519),
        Err(CryptoError::InsufficientRandomness)
    );
    for config in [chacha, aes128] {
        let public = [9u8; 32];
        assert_eq!(
            p.hpke_seal(config(), &public, b"", b"", b"m").map(|_| ()),
            Err(CryptoError::InsufficientRandomness)
        );
        assert_eq!(
            p.hpke_setup_sender_and_export(config(), &public, b"", b"", 32)
                .map(|_| ()),
            Err(CryptoError::InsufficientRandomness)
        );
    }
    assert_eq!(p.random_vec(16), Err(Error::Rng));
    assert_eq!(p.random_array::<32>(), Err(Error::Rng));
}

/// An Rng that panics on its first draw (to poison the lock), then fills with zeros.
struct PanicsOnce(bool);

impl Rng for PanicsOnce {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        if !self.0 {
            self.0 = true;
            unreachable!("deliberate panic that poisons the provider's Rng lock");
        }
        dest.fill(0);
        Ok(())
    }
}

#[test]
fn a_poisoned_rng_lock_is_an_error() {
    let shared = SharedRng::new(Box::new(PanicsOnce(false)));
    let p: Provider = Crypto::new(shared.clone());
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = p.random_vec(1);
    }));
    assert!(poisoned.is_err());
    // The source would fill now, but its lock is poisoned: every draw is an error.
    assert_eq!(p.random_vec(1), Err(Error::Rng));
    assert_eq!(
        p.signature_key_gen(SignatureScheme::ED25519),
        Err(CryptoError::InsufficientRandomness)
    );
    let mut sink = [0u8; 4];
    assert_eq!(shared.fill(&mut sink), Err(Error::Rng));
}

/// The API-path and the harness holders run the same code: under the same Rng stream they
/// give the same keys and draws, and each opens what the other sealed.
#[test]
fn both_rng_holders_run_the_same_code() -> TestResult {
    let mut fixed = FixedRng::new([11u8; 32]);
    let borrowed: Crypto<RustCryptoMls, BorrowedRng<'_>> =
        Crypto::new(BorrowedRng::new(&mut fixed));
    let owned = drawing(11);
    let a = borrowed
        .signature_key_gen(SignatureScheme::ED25519)
        .map_err(|e| format!("{e:?}"))?;
    let b = owned
        .signature_key_gen(SignatureScheme::ED25519)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(a, b);
    assert_eq!(borrowed.random_vec(40), owned.random_vec(40));
    for config in [chacha, aes128] {
        let pair = owned
            .derive_hpke_keypair(config(), &[12u8; 32])
            .map_err(|e| format!("{e:?}"))?;
        let sealed_a = borrowed
            .hpke_seal(config(), &pair.public, b"i", b"a", b"from borrowed")
            .map_err(|e| format!("{e:?}"))?;
        let sealed_b = owned
            .hpke_seal(config(), &pair.public, b"i", b"a", b"from borrowed")
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            sealed_a.kem_output.as_slice(),
            sealed_b.kem_output.as_slice()
        );
        let opened = owned
            .hpke_open(config(), &sealed_a, &pair.private, b"i", b"a")
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(opened, b"from borrowed");
        let opened = borrowed
            .hpke_open(config(), &sealed_b, &pair.private, b"i", b"a")
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(opened, b"from borrowed");
    }
    // A failing borrowed source is an error too.
    let mut failing = FailingRng;
    let borrowed: Crypto<RustCryptoMls, BorrowedRng<'_>> =
        Crypto::new(BorrowedRng::new(&mut failing));
    assert_eq!(borrowed.random_vec(1), Err(Error::Rng));
    Ok(())
}

/// The provider object is shareable across threads (rayon calls it from worker threads).
#[test]
fn the_provider_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Provider>();
    assert_send_sync::<Crypto<RustCryptoMls, BorrowedRng<'static>>>();
    let counter = Arc::new(Mutex::new(0usize));
    let p = Arc::new(drawing(13));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let p = Arc::clone(&p);
            let counter = Arc::clone(&counter);
            std::thread::spawn(move || {
                for _ in 0..25 {
                    if p.random_vec(8).is_ok()
                        && let Ok(mut n) = counter.lock()
                    {
                        *n += 1;
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        assert!(handle.join().is_ok());
    }
    assert_eq!(counter.lock().map(|n| *n).ok(), Some(100));
}

// ---- The harness provider (D100 rev 2) --------------------------------------------------

#[cfg(feature = "upstream-harness")]
mod harness {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls};
    use lunecrypto_testkit::rng::FixedRng;
    use openmls::prelude::{
        BasicCredential, CredentialWithKey, GroupId, KeyPackage, LeafNodeIndex,
    };
    use openmls_traits::OpenMlsProvider;
    use openmls_traits::crypto::OpenMlsCrypto;
    use openmls_traits::random::OpenMlsRand;
    use openmls_traits::signatures::{Signer, SignerError};
    use openmls_traits::storage::{CURRENT_VERSION, StorageProvider};
    use openmls_traits::types::{Ciphersuite, SignatureScheme};

    use lunecrypto_core::{Error, Rng};

    use super::TestResult;
    use crate::openmls::upstream_harness::HarnessProvider;

    type Harness = HarnessProvider<RustCryptoMls>;

    /// An Rng that counts the bytes it delivered, through a shared counter.
    struct Counted(Arc<AtomicUsize>, FixedRng);

    impl Rng for Counted {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            self.1.try_fill_bytes(dest)?;
            self.0.fetch_add(dest.len(), Ordering::SeqCst);
            Ok(())
        }
    }

    fn store_index(p: &Harness, group: &[u8], index: u32) -> TestResult {
        <_ as StorageProvider<CURRENT_VERSION>>::write_own_leaf_index(
            p.storage(),
            &GroupId::from_slice(group),
            &LeafNodeIndex::new(index),
        )
        .map_err(|e| format!("{e:?}"))
    }

    fn read_index(p: &Harness, group: &[u8]) -> Result<Option<u32>, String> {
        let got: Option<LeafNodeIndex> = <_ as StorageProvider<CURRENT_VERSION>>::own_leaf_index(
            p.storage(),
            &GroupId::from_slice(group),
        )
        .map_err(|e| format!("{e:?}"))?;
        Ok(got.map(|index| index.u32()))
    }

    #[test]
    fn clone_deep_copies_the_store() -> TestResult {
        let original = Harness::new(Box::new(OsRng));
        store_index(&original, b"before", 1)?;
        let copy = original.clone();
        assert_eq!(read_index(&copy, b"before")?, Some(1));
        // Writes after the clone are not shared, in either direction.
        store_index(&original, b"after-original", 2)?;
        store_index(&copy, b"after-copy", 3)?;
        assert_eq!(read_index(&copy, b"after-original")?, None);
        assert_eq!(read_index(&original, b"after-copy")?, None);
        store_index(&original, b"before", 4)?;
        assert_eq!(read_index(&copy, b"before")?, Some(1));
        Ok(())
    }

    #[test]
    fn same_records_sees_every_difference() -> TestResult {
        let original = Harness::new(Box::new(OsRng));
        store_index(&original, b"before", 1)?;
        let copy = original.clone();
        assert!(original.storage().harness_same_records(copy.storage()));
        assert!(original.storage().harness_same_records(original.storage()));
        // A changed value, then an added record, each seen from both sides.
        for (group, index) in [(&b"before"[..], 2), (b"added", 1)] {
            let changed = original.clone();
            store_index(&changed, group, index)?;
            assert!(!original.storage().harness_same_records(changed.storage()));
            assert!(!changed.storage().harness_same_records(original.storage()));
        }
        Ok(())
    }

    #[test]
    fn clone_shares_the_one_rng() -> TestResult {
        let delivered = Arc::new(AtomicUsize::new(0));
        let original = Harness::new(Box::new(Counted(
            Arc::clone(&delivered),
            FixedRng::new([1u8; 32]),
        )));
        let copy = original.clone();
        let a = original.rand().random_vec(5).map_err(|e| e.to_string())?;
        let b = copy.rand().random_vec(7).map_err(|e| e.to_string())?;
        let _ = copy
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(delivered.load(Ordering::SeqCst), 5 + 7 + 32);
        // One stream: the copy continued where the original stopped.
        let mut expected = [0u8; 12];
        Rng::try_fill_bytes(&mut FixedRng::new([1u8; 32]), &mut expected)
            .map_err(|e| e.to_string())?;
        assert_eq!([a, b].concat(), expected);
        Ok(())
    }

    /// Signs through the provider, as the interop crate's lunecrypto side does.
    struct ProviderSigner {
        provider: Harness,
        seed: Vec<u8>,
    }

    impl Signer for ProviderSigner {
        fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.provider
                .crypto()
                .sign(SignatureScheme::ED25519, payload, &self.seed)
                .map_err(SignerError::CryptoError)
        }

        fn signature_scheme(&self) -> SignatureScheme {
            SignatureScheme::ED25519
        }
    }

    #[test]
    fn debug_shows_no_stored_key() -> TestResult {
        let provider = Harness::new(Box::new(OsRng));
        let (seed, public) = provider
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .map_err(|e| format!("{e:?}"))?;
        let signer = ProviderSigner {
            provider: provider.clone(),
            seed,
        };
        let credential = CredentialWithKey {
            credential: BasicCredential::new(b"alice".to_vec()).into(),
            signature_key: public.into(),
        };
        // A key package bundle (with its private init and encryption keys) is now stored.
        let bundle = KeyPackage::builder()
            .build(
                Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
                &provider,
                &signer,
                credential,
            )
            .map_err(|e| format!("{e:?}"))?;
        let private = bundle.init_private_key().to_vec();
        assert_eq!(private.len(), 32);
        let shown = format!(
            "{provider:?} {:?} {:?}",
            provider.storage(),
            provider.crypto()
        );
        assert_eq!(
            shown,
            "HarnessProvider { .. } MlsStore { .. } Crypto { .. }"
        );
        let hex: String = private
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .concat();
        assert!(!shown.contains(&hex));
        assert!(!shown.contains(&format!("{private:?}")));
        Ok(())
    }
}
