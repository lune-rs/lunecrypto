//! The HPKE PSK-mode contract suite: the SPI `PskHpkeSuite` and its `PskExporter`.

use std::fmt;

use lunecrypto_core::hpke_psk::{PskExporter, PskHpkeSuite};
use lunecrypto_core::hpke_suite::MAX_INFO_LEN;
use lunecrypto_core::kem::KemKey;
use lunecrypto_core::{Error, PublicKeyBytes, Rng, Secret};

use super::{ensure, ensure_eq, flipped, pattern};
use crate::rng::{CountingRng, FailingRng, FixedRng};

/// The `info` and `psk_id` the cases use (any value works; the labels are not lunecrypto's).
const INFO: &[u8] = b"contract suite info";
const PSK_ID: &[u8] = b"contract suite psk id";
/// A length no KDF up to SHA-512 can export (RFC 9180 §5.3: at most 255 hash lengths).
const TOO_LONG: usize = 255 * 64 + 1;

fn psk(byte: u8) -> Secret<48> {
    Secret::from_bytes([byte; 48])
}

/// Exports `len` bytes under `context`.
fn export<E: PskExporter>(exporter: &E, context: &[u8], len: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; len];
    exporter
        .export(context, &mut out)
        .map_err(|e| format!("export of {len} bytes: {e}"))?;
    Ok(out)
}

/// One sender setup under the fixed inputs, drawing from `FixedRng` seed `seed`.
fn send<S: PskHpkeSuite>(
    pk: &S::EncapsulationKey,
    seed: u8,
) -> Result<(Vec<u8>, S::Exporter), String> {
    S::setup_psk_sender(pk, INFO, &psk(1), PSK_ID, &mut FixedRng::new([seed; 32]))
        .map_err(|e| format!("setup_psk_sender: {e}"))
}

/// Runs the HPKE PSK-mode contract for `S`. `make_key(b)` builds a decapsulation key from
/// the seed byte `b`; different bytes must give different keys.
///
/// Covers: the two setups export the same bytes, for several contexts and lengths, and an
/// `enc` of `ENC_LEN` bytes; another context or another length gives unrelated bytes; a
/// wrong `psk`, `psk_id`, `info`, a modified `enc` of the right length and another key give
/// another export and no error; an `enc` of a wrong length is `Rejected`; an export longer
/// than any KDF can produce is `Rejected`; an invalid encapsulation key (every byte `0xFF`)
/// is `Rejected` with nothing drawn, also with a failing `Rng`; a failing `Rng` is
/// `Error::Rng`; the same `Rng` seed gives the same `enc` and another seed another one; an
/// empty `psk_id`, and `info` and `psk_id` longer than `MAX_INFO_LEN` together, are
/// `InvalidParameter` from both setups (before anything is drawn), and exactly
/// `MAX_INFO_LEN` works; the exporter's `Debug` says `redacted`.
///
/// # Errors
///
/// A message naming the first failed check.
pub fn hpke_psk<S: PskHpkeSuite>(make_key: fn(u8) -> S::DecapsulationKey) -> Result<(), String>
where
    S::Exporter: fmt::Debug,
{
    let key = make_key(1);
    let other = make_key(2);
    let pk = S::encapsulation_key(&key);
    ensure!(
        pk != S::encapsulation_key(&other),
        "two seeds gave the same encapsulation key"
    );
    let invalid = S::EncapsulationKey::try_from_slice(&vec![
        0xffu8;
        <S::DecapsulationKey as KemKey>::ENCAPSULATION_KEY_LEN
    ])
    .map_err(|e| format!("building the invalid key: {e}"))?;

    agreement::<S>(&key, &pk)?;
    wrong_inputs::<S>(&key, &other, &pk)?;
    invalid_key_and_rng::<S>(&pk, &invalid)?;
    input_bounds::<S>(&key, &pk)?;
    Ok(())
}

fn agreement<S: PskHpkeSuite>(
    key: &S::DecapsulationKey,
    pk: &S::EncapsulationKey,
) -> Result<(), String>
where
    S::Exporter: fmt::Debug,
{
    let (enc, sender) = send::<S>(pk, 9)?;
    ensure_eq!(enc.len(), S::ENC_LEN, "enc length");
    let receiver = S::setup_psk_receiver(key, &enc, INFO, &psk(1), PSK_ID)
        .map_err(|e| format!("setup_psk_receiver: {e}"))?;
    for context in [Vec::new(), pattern(17, 3), pattern(300, 5)] {
        for len in [1, 32, 48, 200] {
            ensure!(
                export(&sender, &context, len)? == export(&receiver, &context, len)?,
                "the two sides differ for a context of {} and {len} bytes",
                context.len()
            );
        }
    }
    let base = export(&sender, b"ctx", 32)?;
    ensure!(
        export(&sender, b"ctx", 32)? == base,
        "an export is not stable"
    );
    ensure!(
        export(&sender, b"ctx2", 32)? != base,
        "another context gave the same bytes"
    );
    ensure!(
        export(&sender, b"ctx", 48)?.get(..32) != Some(base.as_slice()),
        "another length gave a prefix of the same bytes"
    );
    let mut long = vec![0u8; TOO_LONG];
    ensure_eq!(
        sender.export(b"ctx", &mut long),
        Err(Error::Rejected),
        "an export of {TOO_LONG} bytes"
    );
    for exporter in [&sender, &receiver] {
        ensure!(
            format!("{exporter:?}").contains("redacted"),
            "the exporter's Debug is not redacted"
        );
    }

    let (enc_again, again) = send::<S>(pk, 9)?;
    ensure!(
        enc_again == enc && export(&again, b"ctx", 32)? == base,
        "the same Rng seed gave a different result"
    );
    let (enc_other, _) = send::<S>(pk, 10)?;
    ensure!(enc_other != enc, "another Rng seed gave the same enc");
    Ok(())
}

fn wrong_inputs<S: PskHpkeSuite>(
    key: &S::DecapsulationKey,
    other: &S::DecapsulationKey,
    pk: &S::EncapsulationKey,
) -> Result<(), String> {
    let (enc, sender) = send::<S>(pk, 11)?;
    let base = export(&sender, b"ctx", 32)?;
    let differs = |label: &str,
                   sk: &S::DecapsulationKey,
                   enc: &[u8],
                   info: &[u8],
                   secret: u8,
                   psk_id: &[u8]|
     -> Result<(), String> {
        let receiver = S::setup_psk_receiver(sk, enc, info, &psk(secret), psk_id)
            .map_err(|e| format!("{label}: {e}"))?;
        ensure!(
            export(&receiver, b"ctx", 32)? != base,
            "{label} gave the same export"
        );
        Ok(())
    };
    differs("a wrong psk", key, &enc, INFO, 2, PSK_ID)?;
    differs("a wrong psk_id", key, &enc, INFO, 1, b"other psk id")?;
    differs("a wrong info", key, &enc, b"other info", 1, PSK_ID)?;
    differs("an empty info", key, &enc, b"", 1, PSK_ID)?;
    for index in [0, S::ENC_LEN / 2, S::ENC_LEN - 1] {
        differs(
            "a modified enc",
            key,
            &flipped(&enc, index, 1),
            INFO,
            1,
            PSK_ID,
        )?;
    }
    differs("another key", other, &enc, INFO, 1, PSK_ID)?;
    for len in [0, S::ENC_LEN - 1, S::ENC_LEN + 1] {
        ensure_eq!(
            S::setup_psk_receiver(key, &vec![0u8; len], INFO, &psk(1), PSK_ID).map(|_| ()),
            Err(Error::Rejected),
            "enc of {len} bytes"
        );
    }
    Ok(())
}

fn invalid_key_and_rng<S: PskHpkeSuite>(
    pk: &S::EncapsulationKey,
    invalid: &S::EncapsulationKey,
) -> Result<(), String> {
    let setup = |pk: &S::EncapsulationKey, rng: &mut dyn Rng| {
        S::setup_psk_sender(pk, INFO, &psk(1), PSK_ID, rng).map(|_| ())
    };
    let mut rng = CountingRng::new(FixedRng::new([1u8; 32]));
    ensure_eq!(
        setup(invalid, &mut rng),
        Err(Error::Rejected),
        "a setup to an invalid key"
    );
    ensure_eq!(rng.delivered(), 0, "bytes drawn for an invalid key");
    ensure_eq!(
        setup(pk, &mut FailingRng),
        Err(Error::Rng),
        "a setup with a failing Rng"
    );
    ensure_eq!(
        setup(invalid, &mut FailingRng),
        Err(Error::Rejected),
        "an invalid key with a failing Rng"
    );
    Ok(())
}

fn input_bounds<S: PskHpkeSuite>(
    key: &S::DecapsulationKey,
    pk: &S::EncapsulationKey,
) -> Result<(), String> {
    let (enc, _) = send::<S>(pk, 12)?;
    let at_limit = vec![0x61u8; MAX_INFO_LEN - PSK_ID.len()];
    let over = vec![0x61u8; MAX_INFO_LEN - PSK_ID.len() + 1];
    let (enc_limit, sender) = S::setup_psk_sender(
        pk,
        &at_limit,
        &psk(1),
        PSK_ID,
        &mut FixedRng::new([2u8; 32]),
    )
    .map_err(|e| format!("setup_psk_sender at the info limit: {e}"))?;
    let receiver = S::setup_psk_receiver(key, &enc_limit, &at_limit, &psk(1), PSK_ID)
        .map_err(|e| format!("setup_psk_receiver at the info limit: {e}"))?;
    ensure!(
        export(&sender, b"ctx", 32)? == export(&receiver, b"ctx", 32)?,
        "the two sides differ at the info limit"
    );
    let cases: [(&str, &[u8], &[u8]); 3] = [
        ("an empty psk_id", INFO, b""),
        ("info and psk_id over the limit", &over, PSK_ID),
        ("an empty psk_id and an empty info", b"", b""),
    ];
    for (label, info, psk_id) in cases {
        let mut rng = CountingRng::new(FixedRng::new([3u8; 32]));
        ensure_eq!(
            S::setup_psk_sender(pk, info, &psk(1), psk_id, &mut rng).map(|_| ()),
            Err(Error::InvalidParameter),
            "sender: {label}"
        );
        ensure_eq!(rng.delivered(), 0, "bytes drawn for {label}");
        ensure_eq!(
            S::setup_psk_receiver(key, &enc, info, &psk(1), psk_id).map(|_| ()),
            Err(Error::InvalidParameter),
            "receiver: {label}"
        );
    }
    Ok(())
}
