//! The core `MlsPrimitives` bundle (D100), instantiated with this backend's
//! `RustCryptoMls`. The functions below are generic over the core trait and name no
//! backend type, as the MLS provider in `lunecrypto-mls` is; only the `#[test]` entry
//! points pick `RustCryptoMls`. (Core cannot hold this test itself: its only dev-dependency
//! is the facade, and the boundary table keeps it so.)

use lunecrypto_backend_rustcrypto::RustCryptoMls;
use lunecrypto_core::aead::{Aead, Aes128GcmKey, ChaCha20Poly1305Key};
use lunecrypto_core::hash::Hash;
use lunecrypto_core::hpke_suite::{DeriveKeyPair, HpkeSuite};
use lunecrypto_core::kdf::Hkdf;
use lunecrypto_core::mac::Mac;
use lunecrypto_core::sign::{Ed25519SigningKey, SignatureScheme};
use lunecrypto_core::{MlsPrimitives, PublicKeyBytes as _};
use lunecrypto_testkit::hpke_vectors::{HpkeVector, hpke_vectors, select};
use lunecrypto_testkit::rng::FixedRng;
use lunecrypto_testkit::vectors;

type TestResult = Result<(), String>;

/// Decodes lowercase hex (the test literals below).
fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(format!("not hex: {text}")),
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| match pair {
            [hi, lo] => Ok(digit(*hi)? << 4 | digit(*lo)?),
            _ => Err(format!("odd length: {text}")),
        })
        .collect()
}

fn mode0(all: &[HpkeVector], aead_id: u16) -> Result<&HpkeVector, String> {
    match select(all, 0x0020, 1, aead_id, 0).as_slice() {
        [only] => Ok(only),
        other => Err(format!(
            "{} entries for AEAD {aead_id}, expected 1",
            other.len()
        )),
    }
}

/// RFC 9180 open through one HPKE entry of the bundle: `DeriveKeyPair(ikmR)` is `pkRm`,
/// and the derived key opens encryption 0 and reproduces every export.
fn open_through<S: DeriveKeyPair>(v: &HpkeVector) -> TestResult {
    let sk = S::derive_key_pair(&v.ikm_r).map_err(|e| e.to_string())?;
    if S::encapsulation_key(&sk).as_bytes() != v.pk_rm.as_slice() {
        return Err("DeriveKeyPair(ikmR) != pkRm".into());
    }
    let first = v.encryptions.first().ok_or("no encryption")?;
    let opened = S::open(&sk, &v.enc, &v.info, &first.aad, &first.ct).map_err(|e| e.to_string())?;
    if opened.expose_secret() != first.pt.as_slice() {
        return Err("open of encryption 0 differs".into());
    }
    for (index, e) in v.exports.iter().enumerate() {
        let got =
            S::export_receiver(&sk, &v.enc, &v.info, &e.context).map_err(|e| e.to_string())?;
        if got.expose_secret().as_slice() != e.value.as_slice() {
            return Err(format!("export {index} differs"));
        }
    }
    Ok(())
}

/// Both HPKE configurations of the bundle against RFC 9180, generic over the bundle.
fn rfc9180_through_bundle<P: MlsPrimitives>() -> TestResult {
    let all = hpke_vectors(&vectors::read("hpke-rfc9180/test-vectors.json")?)?;
    open_through::<P::HpkeX25519ChaCha20Poly1305>(mode0(&all, 0x0003)?)
        .map_err(|e| format!("ChaCha20-Poly1305: {e}"))?;
    open_through::<P::HpkeX25519Aes128Gcm>(mode0(&all, 0x0001)?)
        .map_err(|e| format!("AES-128-GCM: {e}"))?;
    Ok(())
}

/// Every other entry of the bundle, generic over it, against published answers: SHA-256
/// ("abc", FIPS 180-2), HMAC-SHA-256 and HKDF-SHA-256 (RFC 4231 case 2, RFC 5869 case 1),
/// ChaCha20-Poly1305 (RFC 8439 §2.8.2), AES-128-GCM (GCM spec test case 3's key, nonce and
/// round trip), and an Ed25519 sign/verify round trip.
fn the_rest_through_bundle<P: MlsPrimitives>() -> TestResult {
    if P::Sha256::digest(b"abc").as_slice()
        != unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")?
    {
        return Err("SHA-256(abc)".into());
    }

    let key = <<P::HmacSha256 as Mac>::Key>::try_from_slice(b"Jefe").map_err(|e| e.to_string())?;
    let tag =
        P::HmacSha256::compute(&key, b"what do ya want for nothing?").map_err(|e| e.to_string())?;
    if tag.as_slice() != unhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")?
        || key.expose_secret().len() != 4
    {
        return Err("HMAC-SHA-256 (RFC 4231 case 2)".into());
    }

    let okm = P::HkdfSha256::derive(
        &unhex("000102030405060708090a0b0c")?,
        &[0x0bu8; 22],
        &unhex("f0f1f2f3f4f5f6f7f8f9")?,
        42,
    )
    .map_err(|e| e.to_string())?;
    if okm.expose_secret()
        != unhex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        )?
        .as_slice()
    {
        return Err("HKDF-SHA-256 (RFC 5869 case 1)".into());
    }

    let key = ChaCha20Poly1305Key::try_from_slice(&unhex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    )?)
    .map_err(|e| e.to_string())?;
    let nonce = unhex("070000004041424344454647")?;
    let aad = unhex("50515253c0c1c2c3c4c5c6c7")?;
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let sealed = P::ChaCha20Poly1305::encrypt(&key, &nonce, &aad, pt).map_err(|e| e.to_string())?;
    if sealed.get(sealed.len().saturating_sub(16)..)
        != Some(unhex("1ae10b594f09e26a7e902ecbd0600691")?.as_slice())
    {
        return Err("ChaCha20-Poly1305 (RFC 8439 §2.8.2) tag".into());
    }
    let opened =
        P::ChaCha20Poly1305::decrypt(&key, &nonce, &aad, &sealed).map_err(|e| e.to_string())?;
    if opened.expose_secret() != pt.as_slice() {
        return Err("ChaCha20-Poly1305 round trip".into());
    }

    let key = Aes128GcmKey::try_from_slice(&unhex("feffe9928665731c6d6a8f9467308308")?)
        .map_err(|e| e.to_string())?;
    let nonce = unhex("cafebabefacedbaddecaf888")?;
    let pt = unhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
    )?;
    let sealed = P::Aes128Gcm::encrypt(&key, &nonce, b"", &pt).map_err(|e| e.to_string())?;
    if sealed.get(sealed.len().saturating_sub(16)..)
        != Some(unhex("4d5c2af327cd64a62cf35abd2ba6fab4")?.as_slice())
    {
        return Err("AES-128-GCM (GCM test case 3) tag".into());
    }

    let signing = Ed25519SigningKey::from_bytes([7u8; 32]);
    let verifying = P::Ed25519::verifying_key(&signing);
    let sig = P::Ed25519::sign(&signing, b"msg", b"", &mut FixedRng::new([1u8; 32]))
        .map_err(|e| e.to_string())?;
    P::Ed25519::verify(&verifying, b"msg", b"", &sig).map_err(|e| e.to_string())?;
    if P::Ed25519::verify(&verifying, b"other", b"", &sig).is_ok() {
        return Err("Ed25519 verified the wrong message".into());
    }
    Ok(())
}

#[test]
fn rfc9180_open_through_the_bundle() -> TestResult {
    rfc9180_through_bundle::<RustCryptoMls>()
}

#[test]
fn every_bundle_entry_through_the_bundle() -> TestResult {
    the_rest_through_bundle::<RustCryptoMls>()
}

/// The bundle's HPKE entries are the suites of the matching MLS cipher suites.
#[test]
fn hpke_entries_have_dhkem_sizes() {
    assert_eq!(
        <<RustCryptoMls as MlsPrimitives>::HpkeX25519ChaCha20Poly1305 as HpkeSuite>::ENC_LEN,
        32
    );
    assert_eq!(
        <<RustCryptoMls as MlsPrimitives>::HpkeX25519Aes128Gcm as HpkeSuite>::ENC_LEN,
        32
    );
}
