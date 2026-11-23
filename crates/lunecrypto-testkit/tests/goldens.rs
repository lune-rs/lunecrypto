//! The AEAD box v1 goldens (D31, D37), the password PHC v1 goldens (D50), and the sealed box
//! v1 and kex v1 goldens (D52, D53, D56).
//!
//! Sealed box and kex: library output = goldens file; every golden opens or reproduces; every
//! mutation of a sealed golden is `Rejected`; the Go reference (`reference/oneshot_v1`,
//! standard-library `crypto/hpke`) verified exactly the goldens in the file (its
//! `sealed_verified` and `kex_verified` record each golden's id and bytes), and the library
//! accepts every box and kex pair Go made.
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
use lunecrypto::{kex, sealed};
use lunecrypto_core::Rng;
use lunecrypto_testkit::goldens::{self, Case, File, KexFile, PasswordFile, SealedFile};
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

// ---- Sealed box v1 and kex v1 (D52, D53, D56) ----

fn load_sealed() -> Result<(String, SealedFile), String> {
    let path = goldens::sealed_path();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file = serde_json::from_str(&text).map_err(|e| format!("sealed goldens: {e}"))?;
    Ok((text, file))
}

fn load_kex() -> Result<(String, KexFile), String> {
    let path = goldens::kex_path();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file = serde_json::from_str(&text).map_err(|e| format!("kex goldens: {e}"))?;
    Ok((text, file))
}

fn seed_of(id: &str, text: &str) -> Result<[u8; 32], String> {
    bytes("seed", text)?
        .try_into()
        .map_err(|_| format!("{id}: the seed is not 32 bytes"))
}

/// The key is the first 32 bytes of `FixedRng(seed)`, read straight from the Rng and not
/// through the library.
fn assert_key_is_the_stream_start(id: &str, seed: &str, key: &str) -> TestResult {
    let mut rng = FixedRng::new(seed_of(id, seed)?);
    let mut stream = [0u8; 32];
    rng.try_fill_bytes(&mut stream).map_err(|e| e.to_string())?;
    assert_eq!(hex::encode(stream), key, "{id}: key");
    Ok(())
}

#[test]
fn the_sealed_file_is_what_the_library_writes() -> TestResult {
    let (text, file) = load_sealed()?;
    let regenerated = goldens::generate_sealed().map_err(|e| e.to_string())?;
    assert_eq!(
        regenerated, file,
        "the library no longer produces the sealed box goldens"
    );
    assert_eq!(
        goldens::sealed_to_text(&regenerated)?,
        text,
        "the sealed box file text is not what write-goldens writes"
    );
    assert_eq!(file.format, "sealed_box_v1");
    assert!(file.cases.len() >= 4);
    Ok(())
}

#[test]
fn every_sealed_golden_opens_to_its_plaintext() -> TestResult {
    let (_, file) = load_sealed()?;
    for case in &file.cases {
        assert_key_is_the_stream_start(&case.id, &case.seed, &case.key)?;
        let key = sealed::SecretKey::try_from_slice(&bytes("key", &case.key)?)
            .map_err(|e| e.to_string())?;
        assert_eq!(
            hex::encode(sealed::public_key(&key).as_bytes()),
            case.public_key,
            "{}: public key",
            case.id
        );
        let boxed = bytes("box", &case.sealed)?;
        let (plaintext, aad) = (
            bytes("plaintext", &case.plaintext)?,
            bytes("aad", &case.aad)?,
        );
        // The header is exactly 01 00 03 and the length is 1139 + plaintext.
        assert_eq!(boxed.get(..3), Some(&[0x01, 0x00, 0x03][..]), "{}", case.id);
        assert_eq!(boxed.len(), 1139 + plaintext.len(), "{}", case.id);
        let opened = sealed::open(&key, &boxed, &aad).map_err(|e| format!("{}: {e}", case.id))?;
        assert_eq!(opened.expose_secret(), plaintext.as_slice(), "{}", case.id);
    }
    Ok(())
}

#[test]
fn every_mutation_of_every_sealed_golden_is_rejected() -> TestResult {
    let (_, file) = load_sealed()?;
    let mut checked = 0usize;
    for case in &file.cases {
        let key = sealed::SecretKey::try_from_slice(&bytes("key", &case.key)?)
            .map_err(|e| e.to_string())?;
        let (boxed, aad) = (bytes("box", &case.sealed)?, bytes("aad", &case.aad)?);
        // Control: the unmodified box opens, so the checks below are not vacuous.
        assert!(sealed::open(&key, &boxed, &aad).is_ok(), "{}", case.id);
        // Every byte position, one bit flipped.
        for index in 0..boxed.len() {
            let mut copy = boxed.clone();
            if let Some(byte) = copy.get_mut(index) {
                *byte ^= 0x01;
            }
            assert_eq!(
                sealed::open(&key, &copy, &aad).map(|_| ()),
                Err(Error::Rejected),
                "{}: byte {index} flipped",
                case.id
            );
            checked += 1;
        }
        // Every truncation, from empty to one byte short.
        for len in 0..boxed.len() {
            assert_eq!(
                sealed::open(&key, boxed.get(..len).unwrap_or_default(), &aad).map(|_| ()),
                Err(Error::Rejected),
                "{}: truncated to {len}",
                case.id
            );
            checked += 1;
        }
        // One appended byte, another header (version and suite), the wrong AAD, another key.
        let mut appended = boxed.clone();
        appended.push(0);
        assert_eq!(
            sealed::open(&key, &appended, &aad).map(|_| ()),
            Err(Error::Rejected),
            "{}: appended",
            case.id
        );
        for header in [
            [0x00u8, 0x00, 0x03],
            [0x02, 0x00, 0x03],
            [0x01, 0x00, 0x00],
            [0x01, 0x00, 0x01],
            [0x01, 0x00, 0x02],
            [0x01, 0x00, 0x04],
            [0x01, 0xff, 0xff],
        ] {
            let mut copy = boxed.clone();
            for (slot, value) in copy.iter_mut().zip(header) {
                *slot = value;
            }
            assert_eq!(
                sealed::open(&key, &copy, &aad).map(|_| ()),
                Err(Error::Rejected),
                "{}: header {header:02x?}",
                case.id
            );
        }
        let mut wrong_aad = aad.clone();
        wrong_aad.push(b'x');
        assert_eq!(
            sealed::open(&key, &boxed, &wrong_aad).map(|_| ()),
            Err(Error::Rejected),
            "{}: wrong aad",
            case.id
        );
        let other = sealed::generate_key().map_err(|e| e.to_string())?;
        assert_eq!(
            sealed::open(&other, &boxed, &aad).map(|_| ()),
            Err(Error::Rejected),
            "{}: another key",
            case.id
        );
        checked += 10;
    }
    assert!(checked > 5_000, "only {checked} mutations ran");
    Ok(())
}

#[test]
fn the_kex_file_is_what_the_library_writes() -> TestResult {
    let (text, file) = load_kex()?;
    let regenerated = goldens::generate_kex().map_err(|e| e.to_string())?;
    assert_eq!(
        regenerated, file,
        "the library no longer produces the kex goldens"
    );
    assert_eq!(
        goldens::kex_to_text(&regenerated)?,
        text,
        "the kex file text is not what write-goldens writes"
    );
    assert_eq!(file.format, "kex_v1");
    assert!(file.cases.len() >= 3);
    Ok(())
}

#[test]
fn every_kex_golden_reproduces_and_its_mutations_change_the_key() -> TestResult {
    let (_, file) = load_kex()?;
    for case in &file.cases {
        assert_key_is_the_stream_start(&case.id, &case.seed, &case.key)?;
        let key =
            kex::SecretKey::try_from_slice(&bytes("key", &case.key)?).map_err(|e| e.to_string())?;
        assert_eq!(
            hex::encode(kex::public_key(&key).as_bytes()),
            case.public_key,
            "{}: public key",
            case.id
        );
        let (message, context) = (
            bytes("message", &case.message)?,
            bytes("context", &case.context)?,
        );
        assert_eq!(message.len(), 1120, "{}", case.id);
        let derived = kex::respond(&key, &message, &context).map_err(|e| e.to_string())?;
        assert_eq!(
            hex::encode(derived.expose_secret()),
            case.shared_key,
            "{}",
            case.id
        );

        // A modified message gives a different key and no error (first, middle, last byte).
        for index in [0, message.len() / 2, message.len() - 1] {
            let mut copy = message.clone();
            if let Some(byte) = copy.get_mut(index) {
                *byte ^= 0x01;
            }
            let other = kex::respond(&key, &copy, &context)
                .map_err(|e| format!("{}: byte {index}: {e}", case.id))?;
            assert_ne!(other, derived, "{}: byte {index} flipped", case.id);
        }
        // Wrong lengths are Rejected.
        for len in [1119usize, 1121] {
            let mut copy = message.clone();
            copy.resize(len, 0);
            assert_eq!(
                kex::respond(&key, &copy, &context).map(|_| ()),
                Err(Error::Rejected),
                "{}: {len} bytes",
                case.id
            );
        }
        // A context that differs in one byte (or one appended) gives a different key.
        let mut changed = context.clone();
        match changed.first_mut() {
            Some(byte) => *byte ^= 0x01,
            None => changed.push(0),
        }
        let other = kex::respond(&key, &message, &changed).map_err(|e| e.to_string())?;
        assert_ne!(other, derived, "{}: another context", case.id);
    }
    Ok(())
}

#[derive(Deserialize)]
struct VerifiedBox {
    id: String,
    public_key: String,
    aad: String,
    plaintext: String,
    #[serde(rename = "box")]
    sealed: String,
}

#[derive(Deserialize)]
struct VerifiedKex {
    id: String,
    public_key: String,
    context: String,
    message: String,
    shared_key: String,
}

#[derive(Deserialize)]
struct GoBox {
    key_seed: String,
    public_key: String,
    aad: String,
    plaintext: String,
    #[serde(rename = "box")]
    sealed: String,
}

#[derive(Deserialize)]
struct GoKex {
    key_seed: String,
    public_key: String,
    context: String,
    message: String,
    shared_key: String,
}

#[derive(Deserialize)]
struct OneshotReference {
    format: String,
    sealed_verified: Vec<VerifiedBox>,
    kex_verified: Vec<VerifiedKex>,
    go_boxes: Vec<GoBox>,
    go_kex: Vec<GoKex>,
}

fn load_oneshot() -> Result<OneshotReference, String> {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("reference/oneshot_v1.out.json");
    serde_json::from_str(
        &std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?,
    )
    .map_err(|e| format!("reference output: {e}"))
}

#[test]
fn go_verified_exactly_the_goldens() -> TestResult {
    let reference = load_oneshot()?;
    assert_eq!(reference.format, "oneshot_v1");
    // The goldens Go verified are the goldens in the files, in order, with identical bytes:
    // the output records each golden's id and bytes, not a count. A golden missing from Go's
    // list fails here.
    let (_, sealed_file) = load_sealed()?;
    let verified: Vec<_> = reference
        .sealed_verified
        .iter()
        .map(|c| (&c.id, &c.public_key, &c.aad, &c.plaintext, &c.sealed))
        .collect();
    let goldens: Vec<_> = sealed_file
        .cases
        .iter()
        .map(|c| (&c.id, &c.public_key, &c.aad, &c.plaintext, &c.sealed))
        .collect();
    assert_eq!(
        verified, goldens,
        "Go verified different boxes than the goldens file holds"
    );
    assert!(!goldens.is_empty());

    let (_, kex_file) = load_kex()?;
    let verified: Vec<_> = reference
        .kex_verified
        .iter()
        .map(|c| (&c.id, &c.public_key, &c.context, &c.message, &c.shared_key))
        .collect();
    let goldens: Vec<_> = kex_file
        .cases
        .iter()
        .map(|c| (&c.id, &c.public_key, &c.context, &c.message, &c.shared_key))
        .collect();
    assert_eq!(
        verified, goldens,
        "Go verified different kex pairs than the goldens file holds"
    );
    assert!(!goldens.is_empty());
    Ok(())
}

#[test]
fn the_library_accepts_what_go_made() -> TestResult {
    let reference = load_oneshot()?;
    let mut seeds = std::collections::BTreeSet::new();
    assert!(reference.go_boxes.len() >= 3, "Go wrote too few boxes");
    assert!(reference.go_kex.len() >= 3, "Go wrote too few kex pairs");
    for (index, case) in reference.go_boxes.iter().enumerate() {
        seeds.insert(case.key_seed.clone());
        let key = sealed::SecretKey::try_from_slice(&bytes("key_seed", &case.key_seed)?)
            .map_err(|e| e.to_string())?;
        // Go's public key for the seed is the library's.
        assert_eq!(
            hex::encode(sealed::public_key(&key).as_bytes()),
            case.public_key,
            "go box {index}: public key"
        );
        let opened = sealed::open(
            &key,
            &bytes("box", &case.sealed)?,
            &bytes("aad", &case.aad)?,
        )
        .map_err(|e| format!("go box {index}: {e}"))?;
        assert_eq!(
            hex::encode(opened.expose_secret()),
            case.plaintext,
            "go box {index}"
        );
    }
    assert!(seeds.len() >= 2, "Go's boxes use {} key seeds", seeds.len());
    let mut seeds = std::collections::BTreeSet::new();
    for (index, case) in reference.go_kex.iter().enumerate() {
        seeds.insert(case.key_seed.clone());
        let key = kex::SecretKey::try_from_slice(&bytes("key_seed", &case.key_seed)?)
            .map_err(|e| e.to_string())?;
        assert_eq!(
            hex::encode(kex::public_key(&key).as_bytes()),
            case.public_key,
            "go kex {index}: public key"
        );
        let derived = kex::respond(
            &key,
            &bytes("message", &case.message)?,
            &bytes("context", &case.context)?,
        )
        .map_err(|e| format!("go kex {index}: {e}"))?;
        assert_eq!(
            hex::encode(derived.expose_secret()),
            case.shared_key,
            "go kex {index}"
        );
    }
    assert!(
        seeds.len() >= 2,
        "Go's kex pairs use {} key seeds",
        seeds.len()
    );
    Ok(())
}
