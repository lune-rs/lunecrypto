//! The two DHKEM(X25519) HPKE suites of the MLS provider (D83) through the core SPI only:
//! RFC 9180 `DeriveKeyPair` for every mode of both configurations, the mode-0 open and
//! exports, round trips, and the Rng and error rules (D57). The byte-exact seal and the
//! in-sequence runs of every encryption are the adapter's unit tests, which can reach its
//! inner functions.

use lunecrypto_backend_rustcrypto::{
    DhKemX25519HkdfSha256Aes128Gcm, DhKemX25519HkdfSha256ChaCha20Poly1305,
};
use lunecrypto_core::Error;
use lunecrypto_core::hpke_suite::{DeriveKeyPair, HpkeSuite, MAX_IKM_LEN, MAX_MLS_INFO_LEN};
use lunecrypto_core::kex::{X25519PublicKey, X25519SecretKey};
use lunecrypto_testkit::hpke_vectors::{HpkeVector, hpke_vectors, select};
use lunecrypto_testkit::rng::{CountingRng, FailingRng, FixedRng};
use lunecrypto_testkit::vectors;

type TestResult = Result<(), String>;

trait Dhkem:
    DeriveKeyPair<DecapsulationKey = X25519SecretKey, EncapsulationKey = X25519PublicKey>
{
}
impl<S> Dhkem for S where
    S: DeriveKeyPair<DecapsulationKey = X25519SecretKey, EncapsulationKey = X25519PublicKey>
{
}

fn entries(aead_id: u16) -> Result<Vec<HpkeVector>, String> {
    let all = hpke_vectors(&vectors::read("hpke-rfc9180/test-vectors.json")?)?;
    // 128 entries in the file (counted with Python `json`); 4 modes per configuration.
    assert_eq!(all.len(), 128);
    let mut out = Vec::new();
    for mode in 0..=3u8 {
        let found = select(&all, 0x0020, 1, aead_id, mode);
        match found.as_slice() {
            [only] => out.push((*only).clone()),
            other => return Err(format!("mode {mode}: {} entries, expected 1", other.len())),
        }
    }
    Ok(out)
}

/// `DeriveKeyPair(ikmR)` gives `pkRm` in all four modes (the receiver key derivation does
/// not depend on the mode). Private keys are not compared here: the vendor serializes them
/// clamped and the vectors list them unclamped (the unit test compares the clamped form).
fn derive_key_pair_matches<S: Dhkem>(aead_id: u16) -> TestResult {
    for v in entries(aead_id)? {
        let sk = S::derive_key_pair(&v.ikm_r).map_err(|e| e.to_string())?;
        if S::encapsulation_key(&sk).as_bytes() != v.pk_rm.as_slice() {
            return Err(format!("mode {}: DeriveKeyPair(ikmR) != pkRm", v.mode));
        }
        // In every mode the encapsulation is DeriveKeyPair(ikmE): enc = pkEm.
        let eph = S::derive_key_pair(&v.ikm_e).map_err(|e| e.to_string())?;
        if S::encapsulation_key(&eph).as_bytes() != v.enc.as_slice()
            || v.pk_em.as_deref() != Some(v.enc.as_slice())
        {
            return Err(format!("mode {}: DeriveKeyPair(ikmE) != enc", v.mode));
        }
    }
    Ok(())
}

/// Mode 0 through the stateless SPI: open of encryption 0, every export, and a
/// derived key that opens what `seal` produced.
fn mode0_spi<S: Dhkem>(aead_id: u16) -> TestResult {
    let entries = entries(aead_id)?;
    let v = entries.first().ok_or("no mode 0")?;
    let sk = S::derive_key_pair(&v.ikm_r).map_err(|e| e.to_string())?;
    let first = v.encryptions.first().ok_or("no encryption")?;
    let opened = S::open(&sk, &v.enc, &v.info, &first.aad, &first.ct).map_err(|e| e.to_string())?;
    if opened.expose_secret() != first.pt.as_slice() {
        return Err("open of encryption 0 differs".into());
    }
    // Encryption 1 needs sequence number 1: a single-shot open refuses it.
    let second = v.encryptions.get(1).ok_or("no encryption 1")?;
    if S::open(&sk, &v.enc, &v.info, &second.aad, &second.ct).map(|_| ()) != Err(Error::Rejected) {
        return Err("a single-shot open accepted encryption 1".into());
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

/// Round trips, opaque failures and the Rng rules.
fn spi_rules<S: Dhkem>() -> TestResult {
    let sk = S::derive_key_pair(&[1u8; 32]).map_err(|e| e.to_string())?;
    let other = S::derive_key_pair(&[2u8; 32]).map_err(|e| e.to_string())?;
    let pk = S::encapsulation_key(&sk);
    if pk == S::encapsulation_key(&other) {
        return Err("two ikm gave the same key".into());
    }

    // Seal and export draw exactly the 32-byte bridge seed.
    let mut rng = CountingRng::new(FixedRng::new([3u8; 32]));
    let (enc, ct) = S::seal(&pk, b"info", b"aad", b"hello", &mut rng).map_err(|e| e.to_string())?;
    if rng.delivered() != 32 || enc.len() != S::ENC_LEN || ct.len() != 5 + 16 {
        return Err(format!(
            "seal drew {} bytes, enc {} bytes, ct {} bytes",
            rng.delivered(),
            enc.len(),
            ct.len()
        ));
    }
    let opened = S::open(&sk, &enc, b"info", b"aad", &ct).map_err(|e| e.to_string())?;
    if opened.expose_secret() != b"hello" {
        return Err("round trip differs".into());
    }
    let mut rng = CountingRng::new(FixedRng::new([4u8; 32]));
    let (xenc, secret) =
        S::export_sender(&pk, b"info", b"ctx", &mut rng).map_err(|e| e.to_string())?;
    if rng.delivered() != 32
        || S::export_receiver(&sk, &xenc, b"info", b"ctx").map_err(|e| e.to_string())? != secret
        || S::export_receiver(&sk, &xenc, b"info", b"other").map_err(|e| e.to_string())? == secret
    {
        return Err("export round trip".into());
    }

    // Every open failure is Rejected: wrong key, aad, info, a flipped byte, a short enc.
    let mut flipped = ct.clone();
    if let Some(b) = flipped.first_mut() {
        *b ^= 1;
    }
    for result in [
        S::open(&other, &enc, b"info", b"aad", &ct),
        S::open(&sk, &enc, b"info", b"AAD", &ct),
        S::open(&sk, &enc, b"other", b"aad", &ct),
        S::open(&sk, &enc, b"info", b"aad", &flipped),
        S::open(&sk, enc.get(..31).unwrap_or_default(), b"info", b"aad", &ct),
        S::open(&sk, &enc, b"info", b"aad", ct.get(..15).unwrap_or_default()),
    ] {
        if result.map(|_| ()) != Err(Error::Rejected) {
            return Err("an open failure was not Rejected".into());
        }
    }
    if S::export_receiver(&sk, &[0u8; 33], b"info", b"ctx").map(|_| ()) != Err(Error::Rejected) {
        return Err("an enc of 33 bytes was not Rejected".into());
    }

    // A failing Rng is `Rng` before any vendor call: even for the all-zero public key,
    // which the vendor would refuse (all-zero shared secret), the draw fails first.
    let zero = X25519PublicKey::from_bytes([0u8; 32]);
    for key in [&pk, &zero] {
        if S::seal(key, b"i", b"a", b"m", &mut FailingRng).map(|_| ()) != Err(Error::Rng)
            || S::export_sender(key, b"i", b"c", &mut FailingRng).map(|_| ()) != Err(Error::Rng)
        {
            return Err("a failing Rng was not Error::Rng first".into());
        }
    }
    // A low-order key is Rejected (after the draw: RFC 9180's check needs the encapsulation).
    let mut rng = FixedRng::new([5u8; 32]);
    if S::seal(&zero, b"i", b"a", b"m", &mut rng).map(|_| ()) != Err(Error::Rejected)
        || S::export_sender(&zero, b"i", b"c", &mut rng).map(|_| ()) != Err(Error::Rejected)
    {
        return Err("the all-zero public key was not Rejected".into());
    }

    // An info over the limit is InvalidParameter before any draw; the limit itself works.
    let long = vec![0u8; MAX_MLS_INFO_LEN + 1];
    let mut rng = CountingRng::new(FixedRng::new([6u8; 32]));
    for result in [
        S::seal(&pk, &long, b"", b"m", &mut rng).map(|_| ()),
        S::export_sender(&pk, &long, b"c", &mut rng).map(|_| ()),
        S::open(&sk, &enc, &long, b"", &ct).map(|_| ()),
        S::export_receiver(&sk, &enc, &long, b"c").map(|_| ()),
    ] {
        if result != Err(Error::InvalidParameter) {
            return Err(format!("long info: {result:?}"));
        }
    }
    if rng.delivered() != 0 {
        return Err("a draw happened for a long info".into());
    }
    // 512 KiB works, sealing, opening and exporting both ways.
    let exact = vec![7u8; MAX_MLS_INFO_LEN];
    let (e2, c2) = S::seal(&pk, &exact, b"", b"m", &mut FixedRng::new([8u8; 32]))
        .map_err(|e| e.to_string())?;
    let back = S::open(&sk, &e2, &exact, b"", &c2).map_err(|e| e.to_string())?;
    if back.expose_secret() != b"m" {
        return Err("a 512 KiB info did not round trip".into());
    }
    let (e3, s3) = S::export_sender(&pk, &exact, b"c", &mut FixedRng::new([9u8; 32]))
        .map_err(|e| e.to_string())?;
    if S::export_receiver(&sk, &e3, &exact, b"c").map_err(|e| e.to_string())? != s3 {
        return Err("a 512 KiB info did not export".into());
    }

    // DeriveKeyPair: deterministic, any length up to the limit, InvalidParameter above.
    if S::derive_key_pair(&[1u8; 32]).map_err(|e| e.to_string())? != sk {
        return Err("DeriveKeyPair is not deterministic".into());
    }
    S::derive_key_pair(&[]).map_err(|e| e.to_string())?;
    S::derive_key_pair(&vec![9u8; MAX_IKM_LEN]).map_err(|e| e.to_string())?;
    if S::derive_key_pair(&vec![9u8; MAX_IKM_LEN + 1]).map(|_| ()) != Err(Error::InvalidParameter) {
        return Err("an ikm over the limit was not InvalidParameter".into());
    }
    Ok(())
}

#[test]
fn chacha20poly1305_derive_key_pair_all_modes() -> TestResult {
    derive_key_pair_matches::<DhKemX25519HkdfSha256ChaCha20Poly1305>(0x0003)
}

#[test]
fn aes128gcm_derive_key_pair_all_modes() -> TestResult {
    derive_key_pair_matches::<DhKemX25519HkdfSha256Aes128Gcm>(0x0001)
}

#[test]
fn chacha20poly1305_mode0_spi() -> TestResult {
    mode0_spi::<DhKemX25519HkdfSha256ChaCha20Poly1305>(0x0003)
}

#[test]
fn aes128gcm_mode0_spi() -> TestResult {
    mode0_spi::<DhKemX25519HkdfSha256Aes128Gcm>(0x0001)
}

#[test]
fn chacha20poly1305_spi_rules() -> TestResult {
    spi_rules::<DhKemX25519HkdfSha256ChaCha20Poly1305>()
}

#[test]
fn aes128gcm_spi_rules() -> TestResult {
    spi_rules::<DhKemX25519HkdfSha256Aes128Gcm>()
}

/// The two suites differ only in the AEAD: the same key and Rng give the same `enc` and
/// different ciphertexts, and neither opens the other's.
#[test]
fn the_two_aeads_do_not_cross_open() -> TestResult {
    type C = DhKemX25519HkdfSha256ChaCha20Poly1305;
    type A = DhKemX25519HkdfSha256Aes128Gcm;
    let sk = C::derive_key_pair(&[1u8; 32]).map_err(|e| e.to_string())?;
    let pk = C::encapsulation_key(&sk);
    let (ce, cc) =
        C::seal(&pk, b"i", b"a", b"m", &mut FixedRng::new([1u8; 32])).map_err(|e| e.to_string())?;
    let (ae, ac) =
        A::seal(&pk, b"i", b"a", b"m", &mut FixedRng::new([1u8; 32])).map_err(|e| e.to_string())?;
    if ce != ae || cc == ac {
        return Err("enc should agree and the ciphertexts differ".into());
    }
    if A::open(&sk, &ce, b"i", b"a", &cc).map(|_| ()) != Err(Error::Rejected)
        || C::open(&sk, &ae, b"i", b"a", &ac).map(|_| ()) != Err(Error::Rejected)
    {
        return Err("one suite opened the other's ciphertext".into());
    }
    Ok(())
}
