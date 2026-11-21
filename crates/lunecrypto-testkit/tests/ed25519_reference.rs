//! Ed25519 seed -> public key and signing known answers from libsodium (RFC 8032 §5.1.5,
//! §5.1.6). Verification is pinned by Wycheproof (`wycheproof_ed25519` in the backend);
//! this pins the other half against an outside producer.
//!
//! `reference/ed25519_sign.py` writes `reference/ed25519_sign.out.json` through PyNaCl
//! (`crypto_sign_seed_keypair`, `crypto_sign`); see `reference/README.md`. The file is
//! never regenerated to make this test pass: a mismatch means the library no longer
//! interoperates.

use lunecrypto::sign::ed25519;
use serde::Deserialize;

type TestResult = Result<(), String>;

#[derive(Deserialize)]
struct OutFile {
    format: String,
    reference: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    seed: String,
    public_key: String,
    msg: String,
    signature: String,
}

fn bytes(label: &str, text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|e| format!("{label}: {e}"))
}

/// The seeds and messages of `ed25519_sign.py`, rebuilt from the same formulas, in its
/// order, so the file cannot drift to other inputs unnoticed.
fn expected_inputs() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let mut seeds: Vec<(String, Vec<u8>)> = vec![
        ("zero".into(), vec![0u8; 32]),
        ("ff".into(), vec![0xffu8; 32]),
    ];
    for i in 0..3u8 {
        let seed = (0..32u8)
            .map(|j| {
                31u8.wrapping_mul(i)
                    .wrapping_add(7u8.wrapping_mul(j))
                    .wrapping_add(0x11)
            })
            .collect();
        seeds.push((format!("formula-{i}"), seed));
    }
    let messages: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("abc", b"abc".to_vec()),
        ("one-byte-ff", vec![0xff]),
        (
            "pattern-1000",
            (0..1000u16)
                .map(|k| 3u8.wrapping_mul(k.to_le_bytes()[0]).wrapping_add(1))
                .collect(),
        ),
    ];
    let mut out = Vec::new();
    for (seed_name, seed) in &seeds {
        for (msg_name, msg) in &messages {
            out.push((format!("{seed_name}/{msg_name}"), seed.clone(), msg.clone()));
        }
    }
    out
}

#[test]
fn seeds_and_signatures_equal_libsodium() -> TestResult {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("reference/ed25519_sign.out.json");
    let reference: OutFile = serde_json::from_str(
        &std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?,
    )
    .map_err(|e| format!("reference output: {e}"))?;
    assert_eq!(reference.format, "ed25519_sign_v1");
    assert_eq!(reference.reference, "ed25519_sign.py");

    let inputs = expected_inputs();
    assert_eq!(reference.cases.len(), inputs.len());
    assert_eq!(reference.cases.len(), 20);
    for (case, (id, seed, msg)) in reference.cases.iter().zip(&inputs) {
        assert_eq!(&case.id, id);
        assert_eq!(&bytes("seed", &case.seed)?, seed, "{id}: seed");
        assert_eq!(&bytes("msg", &case.msg)?, msg, "{id}: msg");

        let key = ed25519::SigningKey::try_from_slice(seed).map_err(|e| format!("{id}: {e:?}"))?;
        let public_key = ed25519::verifying_key(&key);
        assert_eq!(
            public_key.as_bytes().as_slice(),
            bytes("public_key", &case.public_key)?.as_slice(),
            "{id}: public key"
        );
        let signature = ed25519::sign(&key, msg).map_err(|e| format!("{id}: {e:?}"))?;
        let expected = bytes("signature", &case.signature)?;
        assert_eq!(signature, expected, "{id}: signature");
        // libsodium's signature verifies under the library's derived key.
        assert_eq!(ed25519::verify(&public_key, msg, &expected), Ok(()), "{id}");
    }
    Ok(())
}
