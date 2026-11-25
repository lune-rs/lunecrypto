//! The HPKE contract suite: the SPI (`HpkeSuite`) and the sealed box v1 over it, for a
//! sealed-box suite (`SealedBoxSuite`).

use lunecrypto_core::hpke_suite::{MAX_INFO_LEN, SealedBoxSuite};
use lunecrypto_core::kem::KemKey;
use lunecrypto_core::sealed_box::{self, HEADER_LEN};
use lunecrypto_core::{Error, PublicKeyBytes};

use super::{ensure, ensure_eq, flipped, pattern};
use crate::rng::{CountingRng, FailingRng, FixedRng};

/// The `info` the SPI cases use (any value works; the label is not lunecrypto's).
const INFO: &[u8] = b"contract suite info";

/// Runs the HPKE contract for `H`. `make_key(b)` builds a decapsulation key from the seed
/// byte `b`; different bytes must give different keys.
///
/// Covers, through the sealed box v1 (`sealed_box::seal` and `open`): round trips for
/// plaintext lengths 0, 1, 64 and 4096 with empty and non-empty AAD; `Rejected` for a
/// single-bit flip of the first, middle and last byte of the header, of `enc` and of the
/// ciphertext, for the wrong AAD, another key, one byte less and one byte more; an
/// invalid encapsulation key (every byte `0xFF`, which fails the ML-KEM modulus check) is
/// `Rejected` from `seal`, from the SPI `seal` and from `export_sender`, with nothing
/// drawn; a failing `Rng` is `Error::Rng`; the same `Rng` seed gives the same box and
/// another seed a different `enc`.
///
/// Covers, through the SPI: `export_sender` and `export_receiver` agree; another context
/// or another `info` gives another key; an empty context works; a modified `enc` of the
/// right length gives a different key and no error; an `enc` of a wrong length is
/// `Rejected`; an `info` of `MAX_INFO_LEN + 1` bytes is `InvalidParameter` from every
/// function, and one of `MAX_INFO_LEN` bytes works.
///
/// # Errors
///
/// A message naming the first failed check.
pub fn sealed<H: SealedBoxSuite>(make_key: fn(u8) -> H::DecapsulationKey) -> Result<(), String> {
    let key = make_key(1);
    let other = make_key(2);
    let pk = H::encapsulation_key(&key);
    let other_pk = H::encapsulation_key(&other);
    ensure!(pk != other_pk, "two seeds gave the same encapsulation key");
    let invalid = H::EncapsulationKey::try_from_slice(&vec![
        0xffu8;
        <H::DecapsulationKey as KemKey>::ENCAPSULATION_KEY_LEN
    ])
    .map_err(|e| format!("building the invalid key: {e}"))?;

    round_trips::<H>(&key, &pk)?;
    box_rejections::<H>(&key, &other, &pk)?;
    invalid_key_and_rng::<H>(&pk, &invalid)?;
    determinism::<H>(&pk)?;
    exports::<H>(&key, &other, &pk)?;
    info_limits::<H>(&key, &pk)?;
    Ok(())
}

fn round_trips<H: SealedBoxSuite>(
    key: &H::DecapsulationKey,
    pk: &H::EncapsulationKey,
) -> Result<(), String> {
    for pt_len in [0usize, 1, 64, 4096] {
        for aad in [Vec::new(), pattern(17, 9)] {
            let pt = pattern(pt_len, 3);
            let boxed = sealed_box::seal::<H>(pk, &pt, &aad, &mut FixedRng::new([7u8; 32]))
                .map_err(|e| format!("seal {pt_len}/{}: {e}", aad.len()))?;
            ensure_eq!(
                boxed.len(),
                pt_len + sealed_box::overhead::<H>(),
                "box length for {pt_len}"
            );
            let opened = sealed_box::open::<H>(key, &boxed, &aad)
                .map_err(|e| format!("open {pt_len}/{}: {e}", aad.len()))?;
            ensure!(
                opened.expose_secret() == pt.as_slice(),
                "round trip differs for {pt_len}/{}",
                aad.len()
            );
        }
    }
    Ok(())
}

fn box_rejections<H: SealedBoxSuite>(
    key: &H::DecapsulationKey,
    other: &H::DecapsulationKey,
    pk: &H::EncapsulationKey,
) -> Result<(), String> {
    let (pt, aad) = (pattern(64, 4), pattern(5, 6));
    let boxed = sealed_box::seal::<H>(pk, &pt, &aad, &mut FixedRng::new([8u8; 32]))
        .map_err(|e| e.to_string())?;
    let enc_start = HEADER_LEN;
    let ct_start = HEADER_LEN + H::ENC_LEN;
    ensure_eq!(
        boxed.len(),
        pt.len() + sealed_box::overhead::<H>(),
        "box layout length"
    );

    let regions = [
        ("header", 0, enc_start),
        ("enc", enc_start, ct_start),
        ("ct", ct_start, boxed.len()),
    ];
    for (name, start, end) in regions {
        let last = end - 1;
        for index in [start, start + (end - start) / 2, last] {
            let tampered = flipped(&boxed, index, 0x01);
            ensure_eq!(
                sealed_box::open::<H>(key, &tampered, &aad).map(|_| ()),
                Err(Error::Rejected),
                "{name} byte {index} flipped"
            );
        }
    }
    ensure_eq!(
        sealed_box::open::<H>(key, &boxed, b"other aad").map(|_| ()),
        Err(Error::Rejected),
        "wrong aad"
    );
    ensure_eq!(
        sealed_box::open::<H>(key, &boxed, b"").map(|_| ()),
        Err(Error::Rejected),
        "missing aad"
    );
    ensure_eq!(
        sealed_box::open::<H>(other, &boxed, &aad).map(|_| ()),
        Err(Error::Rejected),
        "another key"
    );
    let mut shorter = boxed.clone();
    shorter.pop();
    ensure_eq!(
        sealed_box::open::<H>(key, &shorter, &aad).map(|_| ()),
        Err(Error::Rejected),
        "one byte less"
    );
    let mut longer = boxed.clone();
    longer.push(0);
    ensure_eq!(
        sealed_box::open::<H>(key, &longer, &aad).map(|_| ()),
        Err(Error::Rejected),
        "one byte more"
    );
    ensure_eq!(
        sealed_box::open::<H>(key, &[], &aad).map(|_| ()),
        Err(Error::Rejected),
        "empty box"
    );
    // The SPI itself: the right enc and ciphertext open, a wrong-length enc is refused.
    let enc = boxed
        .get(enc_start..ct_start)
        .ok_or("the box is shorter than its header and enc")?;
    let ct = boxed.get(ct_start..).ok_or("the box has no ciphertext")?;
    let mut full_aad = boxed.get(..HEADER_LEN).unwrap_or_default().to_vec();
    full_aad.extend_from_slice(&aad);
    let spi = H::open(key, enc, sealed_box::INFO_V1, &full_aad, ct).map_err(|e| e.to_string())?;
    ensure!(spi.expose_secret() == pt.as_slice(), "SPI open differs");
    for len in [0, H::ENC_LEN - 1, H::ENC_LEN + 1] {
        let wrong = vec![0u8; len];
        ensure_eq!(
            H::open(key, &wrong, sealed_box::INFO_V1, &full_aad, ct).map(|_| ()),
            Err(Error::Rejected),
            "enc of {len} bytes"
        );
    }
    Ok(())
}

fn invalid_key_and_rng<H: SealedBoxSuite>(
    pk: &H::EncapsulationKey,
    invalid: &H::EncapsulationKey,
) -> Result<(), String> {
    let mut rng = CountingRng::new(FixedRng::new([1u8; 32]));
    ensure_eq!(
        sealed_box::seal::<H>(invalid, b"x", b"", &mut rng).map(|_| ()),
        Err(Error::Rejected),
        "box seal to an invalid key"
    );
    ensure_eq!(
        H::seal(invalid, INFO, b"", b"x", &mut rng).map(|_| ()),
        Err(Error::Rejected),
        "SPI seal to an invalid key"
    );
    ensure_eq!(
        H::export_sender(invalid, INFO, b"ctx", &mut rng).map(|_| ()),
        Err(Error::Rejected),
        "export_sender to an invalid key"
    );
    ensure_eq!(rng.delivered(), 0, "bytes drawn for an invalid key");

    // A failing Rng is Error::Rng for a valid key; the key check still comes first.
    ensure_eq!(
        sealed_box::seal::<H>(pk, b"x", b"", &mut FailingRng).map(|_| ()),
        Err(Error::Rng),
        "box seal with a failing Rng"
    );
    ensure_eq!(
        H::seal(pk, INFO, b"", b"x", &mut FailingRng).map(|_| ()),
        Err(Error::Rng),
        "SPI seal with a failing Rng"
    );
    ensure_eq!(
        H::export_sender(pk, INFO, b"ctx", &mut FailingRng).map(|_| ()),
        Err(Error::Rng),
        "export_sender with a failing Rng"
    );
    ensure_eq!(
        H::seal(invalid, INFO, b"", b"x", &mut FailingRng).map(|_| ()),
        Err(Error::Rejected),
        "an invalid key with a failing Rng"
    );
    Ok(())
}

fn determinism<H: SealedBoxSuite>(pk: &H::EncapsulationKey) -> Result<(), String> {
    let seal_with = |seed: u8| {
        sealed_box::seal::<H>(pk, b"same message", b"aad", &mut FixedRng::new([seed; 32]))
            .map_err(|e| e.to_string())
    };
    let (a, b, c) = (seal_with(5)?, seal_with(5)?, seal_with(6)?);
    ensure!(a == b, "the same Rng seed gave a different box");
    let enc = |boxed: &[u8]| {
        boxed
            .get(HEADER_LEN..HEADER_LEN + H::ENC_LEN)
            .map(<[u8]>::to_vec)
    };
    ensure!(enc(&a) != enc(&c), "another Rng seed gave the same enc");
    ensure!(a != c, "another Rng seed gave the same box");
    Ok(())
}

fn exports<H: SealedBoxSuite>(
    key: &H::DecapsulationKey,
    other: &H::DecapsulationKey,
    pk: &H::EncapsulationKey,
) -> Result<(), String> {
    let (enc, secret) = H::export_sender(pk, INFO, b"ctx", &mut FixedRng::new([9u8; 32]))
        .map_err(|e| e.to_string())?;
    ensure_eq!(enc.len(), H::ENC_LEN, "export enc length");
    let again = H::export_receiver(key, &enc, INFO, b"ctx").map_err(|e| e.to_string())?;
    ensure!(again == secret, "export_sender and export_receiver differ");
    let (enc_again, secret_again) =
        H::export_sender(pk, INFO, b"ctx", &mut FixedRng::new([9u8; 32]))
            .map_err(|e| e.to_string())?;
    ensure!(
        enc_again == enc && secret_again == secret,
        "the same Rng seed gave a different export"
    );

    let differs = |label: &str, info: &[u8], context: &[u8]| -> Result<(), String> {
        let got = H::export_receiver(key, &enc, info, context).map_err(|e| e.to_string())?;
        ensure!(got != secret, "{label} gave the same key");
        Ok(())
    };
    differs("another context", INFO, b"ctx2")?;
    differs("an empty context", INFO, b"")?;
    differs("another info", b"other info", b"ctx")?;
    ensure!(
        H::export_receiver(other, &enc, INFO, b"ctx").map_err(|e| e.to_string())? != secret,
        "another key gave the same key"
    );
    let (enc_empty, secret_empty) = H::export_sender(pk, INFO, b"", &mut FixedRng::new([9u8; 32]))
        .map_err(|e| e.to_string())?;
    ensure!(
        H::export_receiver(key, &enc_empty, INFO, b"").map_err(|e| e.to_string())? == secret_empty,
        "an empty context does not agree"
    );

    for index in [0, H::ENC_LEN / 2, H::ENC_LEN - 1] {
        let tampered = flipped(&enc, index, 0x01);
        let got = H::export_receiver(key, &tampered, INFO, b"ctx")
            .map_err(|e| format!("modified enc byte {index}: {e}"))?;
        ensure!(got != secret, "modified enc byte {index} gave the real key");
    }
    for len in [0, H::ENC_LEN - 1, H::ENC_LEN + 1] {
        ensure_eq!(
            H::export_receiver(key, &vec![0u8; len], INFO, b"ctx").map(|_| ()),
            Err(Error::Rejected),
            "export enc of {len} bytes"
        );
    }
    Ok(())
}

fn info_limits<H: SealedBoxSuite>(
    key: &H::DecapsulationKey,
    pk: &H::EncapsulationKey,
) -> Result<(), String> {
    let (enc, _) = H::export_sender(pk, INFO, b"c", &mut FixedRng::new([3u8; 32]))
        .map_err(|e| e.to_string())?;
    let too_long = vec![b'i'; MAX_INFO_LEN + 1];
    let rng = &mut FixedRng::new([3u8; 32]);
    ensure_eq!(
        H::seal(pk, &too_long, b"", b"x", rng).map(|_| ()),
        Err(Error::InvalidParameter),
        "seal with a long info"
    );
    ensure_eq!(
        H::open(key, &enc, &too_long, b"", &[0u8; 16]).map(|_| ()),
        Err(Error::InvalidParameter),
        "open with a long info"
    );
    ensure_eq!(
        H::export_sender(pk, &too_long, b"c", rng).map(|_| ()),
        Err(Error::InvalidParameter),
        "export_sender with a long info"
    );
    ensure_eq!(
        H::export_receiver(key, &enc, &too_long, b"c").map(|_| ()),
        Err(Error::InvalidParameter),
        "export_receiver with a long info"
    );
    let longest = vec![b'i'; MAX_INFO_LEN];
    let (enc, ct) = H::seal(pk, &longest, b"a", b"msg", &mut FixedRng::new([4u8; 32]))
        .map_err(|e| format!("seal with an info of {MAX_INFO_LEN} bytes: {e}"))?;
    let opened = H::open(key, &enc, &longest, b"a", &ct).map_err(|e| e.to_string())?;
    ensure!(
        opened.expose_secret() == b"msg",
        "the longest info does not round-trip"
    );
    Ok(())
}
