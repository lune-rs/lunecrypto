//! Runner over the vendored X-Wing test vectors (`xwing/test-vectors.json`, the `x-wing`
//! crate repository's copy of the draft's vectors; see `vectors/manifest.toml`; D49).
//!
//! Each vector has `seed` (the 32-byte secret key), `eseed` (64 bytes of encapsulation
//! randomness), and the resulting `pk`, `ct` and `ss`. The SPI runner derives the key from
//! `seed`, compares the public key, and decapsulates `ct`. Encapsulation with fixed `eseed`
//! needs the vendor's deterministic entry point and runs in the adapter's `#[cfg(test)]`
//! module, which reads the same vectors through [`xwing_vectors`].

use lunecrypto_core::kem::Kem;
use lunecrypto_core::{Error, PublicKeyBytes};
use serde::Deserialize;

/// One X-Wing vector, decoded.
#[derive(Debug, Clone)]
pub struct XWingVector {
    /// The 32-byte seed, which is the secret key.
    pub seed: Vec<u8>,
    /// The 64-byte encapsulation randomness.
    pub eseed: Vec<u8>,
    /// The expected shared secret.
    pub ss: Vec<u8>,
    /// The secret key as the file states it (it equals `seed`).
    pub sk: Vec<u8>,
    /// The 1216-byte encapsulation key.
    pub pk: Vec<u8>,
    /// The 1120-byte ciphertext.
    pub ct: Vec<u8>,
}

#[derive(Deserialize)]
struct Raw {
    seed: String,
    eseed: String,
    ss: String,
    sk: String,
    pk: String,
    ct: String,
}

fn decode(label: &str, text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|e| format!("{label}: not hex: {e}"))
}

/// Parses the vector file.
///
/// # Errors
///
/// A message naming the problem.
pub fn xwing_vectors(json: &str) -> Result<Vec<XWingVector>, String> {
    let raw: Vec<Raw> =
        serde_json::from_str(json).map_err(|e| format!("cannot parse the vector file: {e}"))?;
    raw.iter()
        .map(|case| {
            Ok(XWingVector {
                seed: decode("seed", &case.seed)?,
                eseed: decode("eseed", &case.eseed)?,
                ss: decode("ss", &case.ss)?,
                sk: decode("sk", &case.sk)?,
                pk: decode("pk", &case.pk)?,
                ct: decode("ct", &case.ct)?,
            })
        })
        .collect()
}

/// What [`run_xwing`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct XWingTotals {
    /// Every vector of the file.
    pub cases: usize,
    /// Vectors whose public key matched.
    pub pk_matched: usize,
    /// Vectors whose decapsulated secret matched.
    pub ss_matched: usize,
}

/// Runs the X-Wing vectors against `K` through the SPI: the key built from `seed` has the
/// public key `pk` (and `sk` equals `seed`), and `decapsulate(ct)` gives `ss`.
///
/// # Errors
///
/// A message naming the first failing vector, or the disagreeing totals.
pub fn run_xwing<K: Kem>(
    json: &str,
    make_key: fn(&[u8]) -> Result<K::DecapsulationKey, Error>,
) -> Result<XWingTotals, String> {
    let vectors = xwing_vectors(json)?;
    let mut totals = XWingTotals::default();
    for (index, vector) in vectors.iter().enumerate() {
        if vector.sk != vector.seed {
            return Err(format!("vector {index}: sk differs from seed"));
        }
        let key =
            make_key(&vector.seed).map_err(|e| format!("vector {index}: seed refused: {e}"))?;
        if K::encapsulation_key(&key).as_bytes() != vector.pk.as_slice() {
            return Err(format!("vector {index}: the public key differs from pk"));
        }
        totals.pk_matched += 1;
        let secret = K::decapsulate(&key, &vector.ct)
            .map_err(|e| format!("vector {index}: decapsulate: {e}"))?;
        if secret.expose_secret().as_slice() != vector.ss.as_slice() {
            return Err(format!("vector {index}: the secret differs from ss"));
        }
        totals.ss_matched += 1;
        totals.cases += 1;
    }
    if totals.cases == 0 {
        return Err("the file has no vectors".into());
    }
    Ok(totals)
}
