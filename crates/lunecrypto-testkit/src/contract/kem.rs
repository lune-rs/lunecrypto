//! The KEM contract suite.

use lunecrypto_core::kem::{Kem, KemKey};
use lunecrypto_core::{Error, PublicKeyBytes};

use super::{ensure, ensure_eq, flipped};
use crate::rng::{FailingRng, FixedRng};

/// Runs the KEM contract for `K`. `make_key(b)` builds a decapsulation key from the seed
/// byte `b`; different bytes must give different keys.
///
/// Covers: encapsulate then decapsulate gives the same secret, with the ciphertext and
/// encapsulation-key lengths from the key facts; a ciphertext of every length
/// `0..=CIPHERTEXT_LEN + 1` but the right one is `Rejected`; a flipped ciphertext bit
/// (first, middle, last byte) decapsulates to a different secret (implicit rejection);
/// another key decapsulates to a different secret; a failing `Rng` is `Error::Rng` from
/// `encapsulate`; the same `Rng` seed gives the same ciphertext and secret, another seed
/// a different ciphertext; encapsulation-key bytes of a wrong length are `Rejected` at
/// `try_from_slice` and the right ones round-trip.
///
/// # Errors
///
/// A message naming the first failed check.
pub fn kem<K: Kem>(make_key: fn(u8) -> K::DecapsulationKey) -> Result<(), String> {
    let key = make_key(1);
    let other = make_key(2);
    let ct_len = <K::DecapsulationKey as KemKey>::CIPHERTEXT_LEN;
    let ek_len = <K::DecapsulationKey as KemKey>::ENCAPSULATION_KEY_LEN;
    let ek = K::encapsulation_key(&key);
    ensure_eq!(ek.as_bytes().len(), ek_len, "encapsulation key length");
    ensure!(
        ek != K::encapsulation_key(&other),
        "two seeds gave the same encapsulation key"
    );

    let (ct, secret) =
        K::encapsulate(&ek, &mut FixedRng::new([5u8; 32])).map_err(|e| e.to_string())?;
    ensure_eq!(ct.len(), ct_len, "ciphertext length");
    let opened = K::decapsulate(&key, &ct).map_err(|e| e.to_string())?;
    ensure!(opened == secret, "round trip gave a different secret");
    let wrong_key = K::decapsulate(&other, &ct).map_err(|e| e.to_string())?;
    ensure!(
        wrong_key != secret,
        "another key decapsulated the same secret"
    );

    for len in (0..=ct_len + 1).filter(|len| *len != ct_len) {
        let mut candidate = ct.clone();
        candidate.resize(len, 0);
        ensure_eq!(
            K::decapsulate(&key, &candidate).map(|_| ()),
            Err(Error::Rejected),
            "ciphertext of {len} bytes"
        );
    }
    for index in [0, ct_len / 2, ct_len.saturating_sub(1)] {
        let tampered = flipped(&ct, index, 0x01);
        let implicit =
            K::decapsulate(&key, &tampered).map_err(|e| format!("flipped byte {index}: {e}"))?;
        ensure!(
            implicit != secret,
            "flipped ciphertext byte {index} gave the real secret"
        );
    }

    ensure_eq!(
        K::encapsulate(&ek, &mut FailingRng).map(|_| ()),
        Err(Error::Rng),
        "failing Rng"
    );
    let (ct_again, secret_again) =
        K::encapsulate(&ek, &mut FixedRng::new([5u8; 32])).map_err(|e| e.to_string())?;
    ensure!(
        ct_again == ct && secret_again == secret,
        "same Rng seed gave a different output"
    );
    let (ct_other, _) =
        K::encapsulate(&ek, &mut FixedRng::new([6u8; 32])).map_err(|e| e.to_string())?;
    ensure!(ct_other != ct, "another Rng seed gave the same ciphertext");

    for len in (0..=ek_len + 1).filter(|len| *len != ek_len) {
        let mut bytes = ek.as_bytes().to_vec();
        bytes.resize(len, 0);
        ensure_eq!(
            K::EncapsulationKey::try_from_slice(&bytes).map(|_| ()),
            Err(Error::Rejected),
            "encapsulation key of {len} bytes"
        );
    }
    let parsed = K::EncapsulationKey::try_from_slice(ek.as_bytes()).map_err(|e| e.to_string())?;
    ensure!(parsed == ek, "encapsulation key does not round-trip");
    Ok(())
}
