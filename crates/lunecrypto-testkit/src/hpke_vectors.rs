//! Parser for the vendored HPKE test-vector files (`hpke-pq/test-vectors.json`, the
//! hpke-pq draft's vectors, and `hpke-rfc9180/test-vectors.json`, RFC 9180's; see
//! `vectors/manifest.toml`; D55).
//!
//! Both files are one JSON array of entries, each a full HPKE run: the suite ids, the
//! `info`, the receiver's key, the encapsulated key `enc`, a list of encryptions (in
//! sequence order) and a list of exports. This module only parses and selects. The runners
//! live in the backend adapter's `#[cfg(test)]` module, because they must call the
//! adapter's inner functions; this module names no vendor.

use serde::Deserialize;

/// One encryption of an entry: the `n`-th message of the context, `n` being its index.
#[derive(Debug, Clone)]
pub struct HpkeEncryption {
    /// The associated data.
    pub aad: Vec<u8>,
    /// The ciphertext with its tag.
    pub ct: Vec<u8>,
    /// The plaintext.
    pub pt: Vec<u8>,
}

/// One export of an entry.
#[derive(Debug, Clone)]
pub struct HpkeExport {
    /// The exporter context.
    pub context: Vec<u8>,
    /// The output length `L`.
    pub length: usize,
    /// The expected exported value.
    pub value: Vec<u8>,
}

/// One entry of a vector file, decoded.
#[derive(Debug, Clone)]
pub struct HpkeVector {
    /// The HPKE mode (0 = base).
    pub mode: u8,
    /// The KEM id.
    pub kem_id: u16,
    /// The KDF id.
    pub kdf_id: u16,
    /// The AEAD id.
    pub aead_id: u16,
    /// The `info` string.
    pub info: Vec<u8>,
    /// The sender's encapsulation input keying material (for X-Wing, the 64 bytes the
    /// encapsulation draws).
    pub ikm_e: Vec<u8>,
    /// The receiver's key-derivation input keying material (`DeriveKeyPair(ikmR)` gives
    /// `skRm`/`pkRm`).
    pub ikm_r: Vec<u8>,
    /// The sender's ephemeral secret key encoding, where the file has one (RFC 9180's
    /// DHKEM entries; absent in the hpke-pq file).
    pub sk_em: Option<Vec<u8>>,
    /// The sender's ephemeral public key encoding, where the file has one.
    pub pk_em: Option<Vec<u8>>,
    /// The pre-shared key, in the PSK modes (1 and 3).
    pub psk: Option<Vec<u8>>,
    /// The pre-shared key's id, in the PSK modes (1 and 3).
    pub psk_id: Option<Vec<u8>>,
    /// The receiver's secret key encoding.
    pub sk_rm: Vec<u8>,
    /// The receiver's public key encoding.
    pub pk_rm: Vec<u8>,
    /// The encapsulated key.
    pub enc: Vec<u8>,
    /// The encryptions, in sequence order.
    pub encryptions: Vec<HpkeEncryption>,
    /// The exports.
    pub exports: Vec<HpkeExport>,
}

#[derive(Deserialize)]
struct RawEncryption {
    aad: String,
    ct: String,
    pt: String,
}

#[derive(Deserialize)]
struct RawExport {
    exporter_context: String,
    #[serde(rename = "L")]
    length: usize,
    exported_value: String,
}

#[derive(Deserialize)]
struct Raw {
    mode: u8,
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    info: String,
    #[serde(rename = "ikmE")]
    ikm_e: String,
    #[serde(rename = "ikmR")]
    ikm_r: String,
    #[serde(rename = "skEm")]
    sk_em: Option<String>,
    #[serde(rename = "pkEm")]
    pk_em: Option<String>,
    psk: Option<String>,
    psk_id: Option<String>,
    #[serde(rename = "skRm")]
    sk_rm: String,
    #[serde(rename = "pkRm")]
    pk_rm: String,
    enc: String,
    encryptions: Vec<RawEncryption>,
    exports: Vec<RawExport>,
}

fn decode(label: &str, text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|e| format!("{label}: not hex: {e}"))
}

/// Parses a vector file.
///
/// # Errors
///
/// A message naming the problem: the file is not the expected JSON, or a field is not hex.
pub fn hpke_vectors(json: &str) -> Result<Vec<HpkeVector>, String> {
    let raw: Vec<Raw> =
        serde_json::from_str(json).map_err(|e| format!("cannot parse the vector file: {e}"))?;
    raw.iter()
        .enumerate()
        .map(|(index, case)| {
            let at = |label: &str| format!("entry {index} {label}");
            let encryptions = case
                .encryptions
                .iter()
                .map(|e| {
                    Ok(HpkeEncryption {
                        aad: decode(&at("aad"), &e.aad)?,
                        ct: decode(&at("ct"), &e.ct)?,
                        pt: decode(&at("pt"), &e.pt)?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let exports = case
                .exports
                .iter()
                .map(|e| {
                    Ok(HpkeExport {
                        context: decode(&at("exporter_context"), &e.exporter_context)?,
                        length: e.length,
                        value: decode(&at("exported_value"), &e.exported_value)?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            Ok(HpkeVector {
                mode: case.mode,
                kem_id: case.kem_id,
                kdf_id: case.kdf_id,
                aead_id: case.aead_id,
                info: decode(&at("info"), &case.info)?,
                ikm_e: decode(&at("ikmE"), &case.ikm_e)?,
                ikm_r: decode(&at("ikmR"), &case.ikm_r)?,
                sk_em: case
                    .sk_em
                    .as_deref()
                    .map(|t| decode(&at("skEm"), t))
                    .transpose()?,
                pk_em: case
                    .pk_em
                    .as_deref()
                    .map(|t| decode(&at("pkEm"), t))
                    .transpose()?,
                psk: case
                    .psk
                    .as_deref()
                    .map(|t| decode(&at("psk"), t))
                    .transpose()?,
                psk_id: case
                    .psk_id
                    .as_deref()
                    .map(|t| decode(&at("psk_id"), t))
                    .transpose()?,
                sk_rm: decode(&at("skRm"), &case.sk_rm)?,
                pk_rm: decode(&at("pkRm"), &case.pk_rm)?,
                enc: decode(&at("enc"), &case.enc)?,
                encryptions,
                exports,
            })
        })
        .collect()
}

/// The entries with exactly these suite ids and mode.
#[must_use]
pub fn select(
    vectors: &[HpkeVector],
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    mode: u8,
) -> Vec<&HpkeVector> {
    vectors
        .iter()
        .filter(|v| (v.kem_id, v.kdf_id, v.aead_id, v.mode) == (kem_id, kdf_id, aead_id, mode))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{hpke_vectors, select};
    use crate::vectors;

    /// Entry counts of the two files, counted with an independent script (Python `json`).
    #[test]
    fn both_files_parse_with_the_counted_totals() -> Result<(), String> {
        let pq = hpke_vectors(&vectors::read("hpke-pq/test-vectors.json")?)?;
        let rfc = hpke_vectors(&vectors::read("hpke-rfc9180/test-vectors.json")?)?;
        assert_eq!((pq.len(), rfc.len()), (13, 128));
        assert_eq!(select(&pq, 0x647a, 1, 3, 0).len(), 1);
        assert_eq!(select(&rfc, 32, 1, 3, 0).len(), 1);
        Ok(())
    }
}
