//! The AEAD box v1 goldens (D31, D37) and the password PHC v1 goldens (D50).
//!
//! AEAD: library output = goldens file = independent Python reference output, for every
//! case. Password: library output = goldens file; libsodium verified every golden (the
//! reference's `goldens_verified`, which records each verified id, password and string),
//! and the library accepts every libsodium-made string.
//! The goldens files are frozen: a failure here means the format changed, which needs a
//! version bump (hard rule 9). It is never fixed by regenerating the file.

use lunecrypto::Error;
use lunecrypto::aead::{aes256gcm, xchacha20poly1305};
use lunecrypto::password;
use lunecrypto_core::Rng;
use lunecrypto_testkit::goldens::{self, Case, File, PasswordFile};
use lunecrypto_testkit::rng::FixedRng;
use serde::Deserialize;

type TestResult = Result<(), String>;

#[derive(Deserialize)]
struct Reference {
    format: String,
    cases: Vec<ReferenceCase>,
}

#[derive(Deserialize)]
struct ReferenceCase {
    id: String,
    #[serde(rename = "box")]
    sealed: String,
}

fn load_goldens() -> Result<(String, File), String> {
    let path = goldens::path();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file = serde_json::from_str(&text).map_err(|e| format!("goldens: {e}"))?;
    Ok((text, file))
}

fn bytes(label: &str, text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|e| format!("{label}: {e}"))
}

fn open(suite: u16, key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    match suite {
        1 => {
            let key = xchacha20poly1305::Key::try_from_slice(key)?;
            xchacha20poly1305::open(&key, sealed, aad).map(|p| p.expose_secret().to_vec())
        }
        2 => {
            let key = aes256gcm::Key::try_from_slice(key)?;
            aes256gcm::open(&key, sealed, aad).map(|p| p.expose_secret().to_vec())
        }
        _ => Err(Error::Rejected),
    }
}

#[test]
fn the_file_is_what_the_library_writes() -> TestResult {
    let (text, file) = load_goldens()?;
    let regenerated = goldens::generate().map_err(|e| e.to_string())?;
    assert_eq!(
        regenerated, file,
        "the library no longer produces the goldens"
    );
    assert_eq!(
        goldens::to_text(&regenerated)?,
        text,
        "the file text is not what write-goldens writes"
    );
    // 2 suites x 4 plaintext sizes x 2 aad sizes.
    assert_eq!(file.cases.len(), 16);
    assert_eq!(file.format, "aead_box_v1");
    Ok(())
}

#[test]
fn library_goldens_and_reference_agree() -> TestResult {
    let (_, file) = load_goldens()?;
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("reference/aead_box_v1.out.json");
    let reference: Reference = serde_json::from_str(
        &std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?,
    )
    .map_err(|e| format!("reference output: {e}"))?;
    assert_eq!(reference.format, "aead_box_v1");
    assert_eq!(reference.cases.len(), file.cases.len());
    for (case, expected) in file.cases.iter().zip(&reference.cases) {
        assert_eq!(case.id, expected.id);
        // Reference = goldens, byte for byte.
        assert_eq!(
            case.sealed, expected.sealed,
            "{}: goldens differ from the reference",
            case.id
        );
        // Library = goldens: re-seal from the recorded seed and inputs.
        let (plaintext, aad) = (
            bytes("plaintext", &case.plaintext)?,
            bytes("aad", &case.aad)?,
        );
        let mut rng = FixedRng::new(
            bytes("seed", &case.seed)?
                .try_into()
                .map_err(|_| format!("{}: the seed is not 32 bytes", case.id))?,
        );
        let sealed = match case.suite {
            1 => {
                let key = xchacha20poly1305::generate_key_with_rng(&mut rng)
                    .map_err(|e| e.to_string())?;
                assert_eq!(
                    key.expose_secret().as_slice(),
                    bytes("key", &case.key)?.as_slice(),
                    "{}",
                    case.id
                );
                xchacha20poly1305::seal_with_rng(&mut rng, &key, &plaintext, &aad)
            }
            2 => {
                let key = aes256gcm::generate_key_with_rng(&mut rng).map_err(|e| e.to_string())?;
                assert_eq!(
                    key.expose_secret().as_slice(),
                    bytes("key", &case.key)?.as_slice(),
                    "{}",
                    case.id
                );
                aes256gcm::seal_with_rng(&mut rng, &key, &plaintext, &aad)
            }
            other => return Err(format!("{}: unknown suite {other}", case.id)),
        }
        .map_err(|e| e.to_string())?;
        assert_eq!(
            hex::encode(&sealed),
            case.sealed,
            "{}: the library differs from the goldens",
            case.id
        );
    }
    Ok(())
}

#[test]
fn nonces_are_the_stream_after_the_key() -> TestResult {
    // The recorded key and nonce are the first 32 and the next 24 or 12 bytes of
    // `FixedRng(seed)`, read straight from the Rng and not through the library.
    let (_, file) = load_goldens()?;
    for case in &file.cases {
        let nonce_len = if case.suite == 1 { 24 } else { 12 };
        let mut rng = FixedRng::new(
            bytes("seed", &case.seed)?
                .try_into()
                .map_err(|_| format!("{}: the seed is not 32 bytes", case.id))?,
        );
        let mut stream = vec![0u8; 32 + nonce_len];
        rng.try_fill_bytes(&mut stream).map_err(|e| e.to_string())?;
        assert_eq!(
            hex::encode(stream.get(..32).unwrap_or_default()),
            case.key,
            "{}",
            case.id
        );
        assert_eq!(
            hex::encode(stream.get(32..).unwrap_or_default()),
            case.nonce,
            "{}",
            case.id
        );
        let sealed = bytes("box", &case.sealed)?;
        assert_eq!(
            sealed.get(3..3 + nonce_len),
            Some(stream.get(32..).unwrap_or_default()),
            "{}",
            case.id
        );
    }
    Ok(())
}

#[test]
fn every_golden_opens_to_its_plaintext() -> TestResult {
    let (_, file) = load_goldens()?;
    for case in &file.cases {
        let opened = open(
            case.suite,
            &bytes("key", &case.key)?,
            &bytes("box", &case.sealed)?,
            &bytes("aad", &case.aad)?,
        )
        .map_err(|e| format!("{}: {e}", case.id))?;
        assert_eq!(hex::encode(opened), case.plaintext, "{}", case.id);
    }
    Ok(())
}

/// Every mutation of a golden box derived from it, with a label.
fn mutations(case: &Case) -> Result<Vec<(String, Vec<u8>)>, String> {
    let sealed = bytes("box", &case.sealed)?;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for index in 0..sealed.len() {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut copy = sealed.clone();
            if let Some(byte) = copy.get_mut(index) {
                *byte ^= mask;
            }
            out.push((format!("byte {index} xor {mask:#04x}"), copy));
        }
    }
    for len in 0..sealed.len() {
        out.push((
            format!("truncated to {len}"),
            sealed.get(..len).unwrap_or_default().to_vec(),
        ));
    }
    let mut appended = sealed.clone();
    appended.push(0);
    out.push(("one byte appended".to_string(), appended));
    let other_suite: u16 = if case.suite == 1 { 2 } else { 1 };
    let with = |version: u8, suite: u16| {
        let mut copy = sealed.clone();
        for (slot, value) in
            copy.iter_mut()
                .zip([version, suite.to_be_bytes()[0], suite.to_be_bytes()[1]])
        {
            *slot = value;
        }
        copy
    };
    for version in [0x00u8, 0x02] {
        out.push((format!("version {version:#04x}"), with(version, case.suite)));
    }
    for suite in [0x0000u16, 0x0003, 0xffff, other_suite] {
        out.push((format!("suite {suite:#06x}"), with(0x01, suite)));
    }
    Ok(out)
}

#[test]
fn every_mutation_of_every_golden_is_rejected() -> TestResult {
    let (_, file) = load_goldens()?;
    let mut checked = 0usize;
    for case in &file.cases {
        let (key, aad) = (bytes("key", &case.key)?, bytes("aad", &case.aad)?);
        for (label, mutated) in mutations(case)? {
            let result = open(case.suite, &key, &mutated, &aad);
            assert_eq!(result, Err(Error::Rejected), "{}: {label}", case.id);
            checked += 1;
        }
        // Control: the unmodified box opens (the checks above are not vacuous).
        assert!(
            open(case.suite, &key, &bytes("box", &case.sealed)?, &aad).is_ok(),
            "{}",
            case.id
        );
    }
    assert!(checked > 10_000, "only {checked} mutations ran");
    Ok(())
}

#[derive(Deserialize)]
struct PasswordReference {
    format: String,
    reference: String,
    goldens_verified: Vec<PasswordReferenceCase>,
    cases: Vec<PasswordReferenceCase>,
}

#[derive(Deserialize)]
struct PasswordReferenceCase {
    id: String,
    password: String,
    phc: String,
}

fn load_password_goldens() -> Result<(String, PasswordFile), String> {
    let path = goldens::password_path();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file = serde_json::from_str(&text).map_err(|e| format!("password goldens: {e}"))?;
    Ok((text, file))
}

#[test]
fn the_password_file_is_what_the_library_writes() -> TestResult {
    let (text, file) = load_password_goldens()?;
    let regenerated = goldens::generate_password().map_err(|e| e.to_string())?;
    assert_eq!(
        regenerated, file,
        "the library no longer produces the password goldens"
    );
    assert_eq!(
        goldens::password_to_text(&regenerated)?,
        text,
        "the password file text is not what write-goldens writes"
    );
    assert_eq!(file.format, "password_phc_v1");
    assert_eq!(file.cases.len(), 4);
    for case in &file.cases {
        let password = bytes("password", &case.password)?;
        // The salt is the first 16 bytes of `FixedRng(seed)`, read from the Rng directly.
        let mut rng = FixedRng::new(
            bytes("seed", &case.seed)?
                .try_into()
                .map_err(|_| format!("{}: the seed is not 32 bytes", case.id))?,
        );
        let mut salt = [0u8; 16];
        rng.try_fill_bytes(&mut salt).map_err(|e| e.to_string())?;
        let salt_b64 = case.phc.split('$').nth(4).ok_or("no salt field")?;
        assert_eq!(
            b64_decode(salt_b64).as_deref(),
            Some(&salt[..]),
            "{}: salt",
            case.id
        );
        assert!(
            case.phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{}",
            case.id
        );
        assert_eq!(
            password::verify(&password, &case.phc),
            Ok(()),
            "{}",
            case.id
        );
        let mut wrong = password.clone();
        wrong.push(b'x');
        assert_eq!(
            password::verify(&wrong, &case.phc),
            Err(Error::Rejected),
            "{}",
            case.id
        );
    }
    Ok(())
}

#[test]
fn libsodium_verified_the_goldens_and_the_library_accepts_libsodium() -> TestResult {
    let (_, file) = load_password_goldens()?;
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("reference/password_phc.out.json");
    let reference: PasswordReference = serde_json::from_str(
        &std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?,
    )
    .map_err(|e| format!("reference output: {e}"))?;
    assert_eq!(reference.format, "password_phc_v1");
    assert_eq!(reference.reference, "password_phc.py");
    // The strings libsodium verified are the strings in the goldens file, in order: the
    // reference output records each golden's id, password and PHC string, not a count.
    let verified: Vec<(&str, &str, &str)> = reference
        .goldens_verified
        .iter()
        .map(|c| (c.id.as_str(), c.password.as_str(), c.phc.as_str()))
        .collect();
    let goldens: Vec<(&str, &str, &str)> = file
        .cases
        .iter()
        .map(|c| (c.id.as_str(), c.password.as_str(), c.phc.as_str()))
        .collect();
    assert_eq!(
        verified, goldens,
        "libsodium verified different strings than the goldens file holds"
    );
    assert!(!goldens.is_empty());
    // 4 passwords at 32 bytes, and the ascii password at 16 and 48.
    assert_eq!(reference.cases.len(), 6);
    for case in &reference.cases {
        let password = bytes("password", &case.password)?;
        assert_eq!(
            password::verify(&password, &case.phc),
            Ok(()),
            "{}",
            case.id
        );
        let mut wrong = password.clone();
        wrong.push(b'x');
        assert_eq!(
            password::verify(&wrong, &case.phc),
            Err(Error::Rejected),
            "{}",
            case.id
        );
    }
    Ok(())
}

/// Decodes unpadded standard base64 (the PHC salt field); `None` outside the alphabet.
fn b64_decode(text: &str) -> Option<Vec<u8>> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let value = B64.iter().position(|b| *b == c)?;
        acc = (acc << 6) | u32::try_from(value).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}
