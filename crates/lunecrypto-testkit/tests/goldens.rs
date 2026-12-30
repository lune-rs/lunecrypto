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

// ---- Session v1 (M5) and the ratchet fixture (D80) -----------------------------------------

mod session {
    use std::path::Path;

    use lunecrypto::aead;
    use lunecrypto::session::{
        Account, Bundle, IdentityKey, Session, identity_fingerprint, message_session_id,
    };
    use lunecrypto::{Error, kem, kex};
    use lunecrypto_testkit::goldens::{self, RatchetFixture, SessionFile, SessionScenario};

    type TestResult = Result<(), String>;

    fn hex_of(label: &str, text: &str) -> Result<Vec<u8>, String> {
        hex::decode(text).map_err(|e| format!("{label}: {e}"))
    }

    fn load() -> Result<(String, SessionFile), String> {
        let path = goldens::session_path();
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = serde_json::from_str(&text).map_err(|e| format!("session goldens: {e}"))?;
        Ok((text, file))
    }

    fn key_of(file: &SessionFile) -> Result<aead::Key, String> {
        aead::Key::try_from_slice(&hex_of("store_key", &file.store_key)?).map_err(|e| e.to_string())
    }

    fn rejected<T>(result: Result<T, Error>, what: &str) {
        assert_eq!(result.map(|_| ()), Err(Error::Rejected), "{what}");
    }

    #[test]
    fn the_session_file_is_what_the_library_writes() -> TestResult {
        let (text, file) = load()?;
        let regenerated = goldens::generate_session().map_err(|e| e.to_string())?;
        assert_eq!(
            regenerated, file,
            "the library no longer produces the session goldens (a format change, hard rule 9: bump the version; before M5 merges D81 applies)"
        );
        assert_eq!(
            goldens::session_to_text(&regenerated)?,
            text,
            "the file text is not what write-goldens writes"
        );
        // Two runs are byte-equal: every object of the file is a function of the seeds.
        let again = goldens::generate_session().map_err(|e| e.to_string())?;
        assert_eq!(
            goldens::session_to_text(&again)?,
            text,
            "two runs of the producer differ"
        );
        assert_eq!(file.format, "session_v1");
        let ids: Vec<&str> = file.scenarios.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["one-time", "last-resort"]);
        Ok(())
    }

    /// Imports Bob's account envelope `envelope` and accepts `message` with it.
    fn accept(
        key: &aead::Key,
        envelope: &str,
        message: &str,
    ) -> Result<lunecrypto::session::Accepted, Error> {
        let mut bob = Account::import(key, &hex::decode(envelope).map_err(|_| Error::Rejected)?)?;
        bob.accept(&hex::decode(message).map_err(|_| Error::Rejected)?)
    }

    fn check_scenario(key: &aead::Key, s: &SessionScenario) -> TestResult {
        let id = &s.id;
        let (m1, m2) = (
            hex_of("m1", &s.initial_message_1)?,
            hex_of("m2", &s.initial_message_2)?,
        );
        let (p1, p2) = (hex_of("p1", &s.plaintext_1)?, hex_of("p2", &s.plaintext_2)?);
        let bundle_bytes = hex_of("bundle", &s.bundle)?;
        let expected_len = if s.id == "one-time" { 1909 } else { 1872 };
        assert_eq!(bundle_bytes.len(), expected_len, "{id}: bundle length");
        let bundle = Bundle::parse(&bundle_bytes).map_err(|e| format!("{id}: bundle: {e}"))?;
        let bob_identity = IdentityKey::from_bytes(&hex_of("bob ik", &s.bob_identity_key)?)
            .map_err(|e| e.to_string())?;
        let alice_identity = IdentityKey::from_bytes(&hex_of("alice ik", &s.alice_identity_key)?)
            .map_err(|e| e.to_string())?;
        assert_eq!(bundle.identity_key(), &bob_identity, "{id}");
        assert_eq!(
            hex::encode(identity_fingerprint(&bob_identity)),
            s.bob_fingerprint,
            "{id}"
        );
        assert_eq!(
            hex::encode(identity_fingerprint(&alice_identity)),
            s.alice_fingerprint,
            "{id}"
        );
        for m in [&m1, &m2] {
            assert_eq!(
                hex::encode(message_session_id(m).map_err(|e| e.to_string())?),
                s.session_id,
                "{id}: the id of an initial message"
            );
        }

        // Bob accepts the first message from the committed envelope; the committed envelopes
        // after it are what the library writes (checked above), and they behave.
        let accepted = accept(key, &s.bob_account_envelope_before, &s.initial_message_1)
            .map_err(|e| format!("{id}: accept: {e}"))?;
        assert_eq!(accepted.plaintext.expose_secret(), p1.as_slice(), "{id}");
        assert_eq!(accepted.peer, alice_identity, "{id}");
        assert_eq!(hex::encode(accepted.session.session_id()), s.session_id);
        // A second initial message of the same session accepted as a first one also works
        // (a late first message), and decrypts to its own plaintext.
        let late = accept(key, &s.bob_account_envelope_before, &s.initial_message_2)
            .map_err(|e| format!("{id}: accept m2: {e}"))?;
        assert_eq!(late.plaintext.expose_secret(), p2.as_slice(), "{id}");

        // After the accept: the one-time keys are gone (or the EK_A is recorded), so the same
        // message is refused, and so is the sibling message.
        for message in [&s.initial_message_1, &s.initial_message_2] {
            rejected(
                accept(key, &s.bob_account_envelope_after_accept, message),
                &format!("{id}: a message after its accept"),
            );
        }

        // Bob's session after the accept decrypts the second message, exactly once.
        let session = |envelope: &str| -> Result<Session, String> {
            Session::import(key, &hex_of("session envelope", envelope)?).map_err(|e| e.to_string())
        };
        let mut bob_session = session(&s.bob_session_envelope_after_accept)?;
        assert_eq!(
            bob_session
                .decrypt(&m2)
                .map_err(|e| e.to_string())?
                .expose_secret(),
            p2.as_slice(),
            "{id}"
        );
        rejected(bob_session.decrypt(&m2), &format!("{id}: m2 twice"));
        rejected(bob_session.decrypt(&m1), &format!("{id}: m1 after accept"));
        let mut after_second = session(&s.bob_session_envelope_after_second)?;
        rejected(after_second.decrypt(&m2), &format!("{id}: m2 after second"));
        assert_eq!(hex::encode(after_second.session_id()), s.session_id);
        assert_eq!(after_second.peer_identity(), &alice_identity);

        // Alice's envelope is her session: right peer and id.
        let alice_session = session(&s.alice_session_envelope_before_receiving)?;
        assert_eq!(hex::encode(alice_session.session_id()), s.session_id);
        assert_eq!(alice_session.peer_identity(), &bob_identity);
        Ok(())
    }

    #[test]
    fn every_session_golden_is_accepted_and_decrypts() -> TestResult {
        let (_, file) = load()?;
        let key = key_of(&file)?;
        for scenario in &file.scenarios {
            check_scenario(&key, scenario)?;
        }
        Ok(())
    }

    #[test]
    fn the_test_only_intermediates_belong_to_the_bundle() -> TestResult {
        let (_, file) = load()?;
        for s in &file.scenarios {
            let id = &s.id;
            let bundle = hex_of("bundle", &s.bundle)?;
            // Bundle: header 4 | IK 65 | sig 64 | spk_id 4 | EC 33 | sig 64 | pq_id 4 | KEM 1569
            // | sig 64 | flag 1 | [opk_id 4 | EC 33].
            let x25519_public = |secret: &str| -> Result<Vec<u8>, String> {
                let key = kex::x25519::SecretKey::try_from_slice(&hex_of("secret", secret)?)
                    .map_err(|e| e.to_string())?;
                Ok(kex::x25519::public_key(&key).as_bytes().to_vec())
            };
            assert_eq!(
                bundle.get(37..69),
                Some(x25519_public(&s.bob_identity_dh)?.as_slice()),
                "{id}: identity DH key"
            );
            assert_eq!(
                bundle.get(138..170),
                Some(x25519_public(&s.bob_spk)?.as_slice()),
                "{id}: signed prekey"
            );
            let pq =
                kem::mlkem1024::DecapsulationKey::try_from_slice(&hex_of("pq", &s.bob_pq_seed)?)
                    .map_err(|e| e.to_string())?;
            assert_eq!(
                bundle.get(239..1807),
                Some(&kem::mlkem1024::encapsulation_key(&pq).as_bytes()[..]),
                "{id}: PQ prekey"
            );
            if s.bob_opk.is_empty() {
                assert_eq!(bundle.get(1871), Some(&0), "{id}");
                assert_eq!(bundle.len(), 1872, "{id}");
            } else {
                assert_eq!(bundle.get(1871), Some(&1), "{id}");
                assert_eq!(
                    bundle.get(1877..1909),
                    Some(x25519_public(&s.bob_opk)?.as_slice()),
                    "{id}: one-time prekey"
                );
            }
            for (name, value, len) in [
                ("sk", &s.sk, 32),
                ("k0", &s.k0, 32),
                ("r", &s.r, 32),
                ("r1", &s.r1, 32),
                ("c1", &s.c1, 32),
            ] {
                assert_eq!(hex_of(name, value)?.len(), len, "{id}: {name}");
            }
            // The five derived values are distinct: no schedule step returned its input.
            let derived = [&s.sk, &s.k0, &s.r, &s.r1, &s.c1];
            for (i, a) in derived.iter().enumerate() {
                for b in derived.iter().skip(i + 1) {
                    assert_ne!(a, b, "{id}: two intermediates are equal");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn every_mutation_of_every_initial_message_is_rejected_by_accept() -> TestResult {
        let (_, file) = load()?;
        let key = key_of(&file)?;
        let mut checked = 0usize;
        for s in &file.scenarios {
            let message = hex_of("m1", &s.initial_message_1)?;
            let envelope = hex_of("envelope", &s.bob_account_envelope_before)?;
            let base = Account::import(&key, &envelope).map_err(|e| e.to_string())?;
            drop(base);
            // Every byte of the header, every 13th byte of the fixed part (identity, ephemeral
            // key, ciphertext, ids, flag) and every 53rd of the rest, and the last 40 bytes
            // (the box's tag); both extreme bits.
            let positions: Vec<usize> = (0..message.len())
                .filter(|i| {
                    *i < 4
                        || (*i < 1750 && i % 13 == 0)
                        || (1750..1760).contains(i)
                        || i % 53 == 0
                        || *i + 40 >= message.len()
                })
                .collect();
            for at in positions {
                for bit in [0x01u8, 0x80] {
                    let mut bad = message.clone();
                    if let Some(byte) = bad.get_mut(at) {
                        *byte ^= bit;
                    }
                    let mut bob = Account::import(&key, &envelope).map_err(|e| e.to_string())?;
                    rejected(bob.accept(&bad), &format!("{} flip {at}/{bit:#x}", s.id));
                    checked += 1;
                }
            }
            for len in [0, 1, 3, 4, 100, 1742, 1743, message.len() - 1] {
                let mut bob = Account::import(&key, &envelope).map_err(|e| e.to_string())?;
                rejected(
                    bob.accept(message.get(..len).unwrap_or_default()),
                    &format!("{} truncated to {len}", s.id),
                );
                checked += 1;
            }
            let mut extended = message.clone();
            extended.push(0);
            let mut bob = Account::import(&key, &envelope).map_err(|e| e.to_string())?;
            rejected(bob.accept(&extended), &format!("{} trailing byte", s.id));
            // A wrong store key and a bit flip in the envelope.
            let wrong = aead::Key::try_from_slice(&[0x55; 32]).map_err(|e| e.to_string())?;
            rejected(Account::import(&wrong, &envelope), "wrong store key");
            let mut flipped = envelope.clone();
            if let Some(byte) = flipped.last_mut() {
                *byte ^= 1;
            }
            rejected(Account::import(&key, &flipped), "flipped envelope");
        }
        assert!(checked > 500, "only {checked} mutations ran");
        Ok(())
    }

    // ---- The independent Python reference (reference/pqxdh_v1.py, D26) --------------------------

    #[derive(serde::Deserialize)]
    struct PqxdhReference {
        format: String,
        reference: String,
        scenarios_verified: Vec<ReferenceScenario>,
        python_initial_messages: Vec<PythonMessage>,
    }

    /// What the reference recomputed from Bob's secrets and the golden messages, one entry
    /// per scenario of `session_v1.json`. A pure function of that file.
    #[derive(serde::Deserialize)]
    struct ReferenceScenario {
        id: String,
        bob_identity_key: String,
        bob_fingerprint: String,
        alice_fingerprint: String,
        session_id: String,
        sk: String,
        k0: String,
        r: String,
        r1: String,
        c1: String,
        plaintext_1: String,
        plaintext_2: String,
    }

    /// An initial message the reference made as a fresh Alice from its own randomness (it
    /// differs on every run of the script, by design).
    #[derive(serde::Deserialize)]
    struct PythonMessage {
        scenario: String,
        alice_identity_key: String,
        message: String,
        plaintext: String,
        session_id: String,
    }

    fn load_reference() -> Result<PqxdhReference, String> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("reference/pqxdh_v1.out.json");
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("pqxdh reference: {e}"))
    }

    /// The reference agrees with the library on every recomputed value, for every golden
    /// scenario: the file in `reference/` was written by `pqxdh_v1.py` from the session
    /// goldens alone, and it carries the values it recomputed (never a copy of the golden).
    #[test]
    fn the_python_reference_agrees_with_every_session_golden() -> TestResult {
        let (_, file) = load()?;
        let reference = load_reference()?;
        assert_eq!(reference.format, "pqxdh_v1_reference");
        assert_eq!(reference.reference, "pqxdh_v1.py");
        let golden_ids: Vec<&str> = file.scenarios.iter().map(|s| s.id.as_str()).collect();
        let verified_ids: Vec<&str> = reference
            .scenarios_verified
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(
            verified_ids, golden_ids,
            "the reference did not verify exactly the golden scenarios"
        );
        for (golden, python) in file.scenarios.iter().zip(&reference.scenarios_verified) {
            let id = &golden.id;
            for (name, python_value, golden_value) in [
                (
                    "bob_identity_key",
                    &python.bob_identity_key,
                    &golden.bob_identity_key,
                ),
                (
                    "bob_fingerprint",
                    &python.bob_fingerprint,
                    &golden.bob_fingerprint,
                ),
                (
                    "alice_fingerprint",
                    &python.alice_fingerprint,
                    &golden.alice_fingerprint,
                ),
                ("session_id", &python.session_id, &golden.session_id),
                ("sk", &python.sk, &golden.sk),
                ("k0", &python.k0, &golden.k0),
                ("r", &python.r, &golden.r),
                ("r1", &python.r1, &golden.r1),
                ("c1", &python.c1, &golden.c1),
                ("plaintext_1", &python.plaintext_1, &golden.plaintext_1),
                ("plaintext_2", &python.plaintext_2, &golden.plaintext_2),
            ] {
                assert_eq!(
                    python_value, golden_value,
                    "{id}: the Python reference and the library disagree on {name}"
                );
            }
        }
        Ok(())
    }

    /// Bob, from the golden account envelope, accepts what Python (a fresh Alice, its own
    /// randomness, its own Olm v1 message) made against the golden bundles: with and without
    /// an `OPK`. Each message is accepted once, and its plaintext is Python's.
    #[test]
    fn bob_accepts_the_initial_messages_python_made() -> TestResult {
        let (_, file) = load()?;
        let key = key_of(&file)?;
        let reference = load_reference()?;
        let ids: Vec<&str> = reference
            .python_initial_messages
            .iter()
            .map(|m| m.scenario.as_str())
            .collect();
        assert_eq!(ids, ["one-time", "last-resort"], "one message per scenario");
        for python in &reference.python_initial_messages {
            let golden = file
                .scenarios
                .iter()
                .find(|s| s.id == python.scenario)
                .ok_or_else(|| format!("no golden scenario {}", python.scenario))?;
            let id = &python.scenario;
            let message = hex_of("message", &python.message)?;
            let plaintext = hex_of("plaintext", &python.plaintext)?;
            let python_alice =
                IdentityKey::from_bytes(&hex_of("alice ik", &python.alice_identity_key)?)
                    .map_err(|e| e.to_string())?;
            assert_ne!(
                hex::encode(python_alice.as_bytes()),
                golden.alice_identity_key,
                "{id}: Python made a new Alice"
            );
            assert_eq!(
                hex::encode(message_session_id(&message).map_err(|e| e.to_string())?),
                python.session_id,
                "{id}: the id of Python's message"
            );
            let bob_envelope = hex_of("bob envelope", &golden.bob_account_envelope_before)?;
            let mut bob = Account::import(&key, &bob_envelope).map_err(|e| e.to_string())?;
            let accepted = bob
                .accept(&message)
                .map_err(|e| format!("{id}: Bob refused Python's message: {e}"))?;
            assert_eq!(accepted.plaintext.expose_secret(), plaintext, "{id}");
            assert_eq!(accepted.peer, python_alice, "{id}");
            assert_eq!(
                hex::encode(accepted.session.session_id()),
                python.session_id,
                "{id}"
            );
            // Once: the one-time keys are consumed, or the last-resort EK_A is recorded.
            rejected(
                bob.accept(&message),
                &format!("{id}: Python's message twice"),
            );
            // A flipped bit anywhere in the box is refused, with the account untouched.
            let mut bad = message.clone();
            if let Some(byte) = bad.last_mut() {
                *byte ^= 1;
            }
            let mut fresh = Account::import(&key, &bob_envelope).map_err(|e| e.to_string())?;
            rejected(fresh.accept(&bad), &format!("{id}: a flipped bit"));
            let again = fresh
                .accept(&message)
                .map_err(|e| format!("{id}: the refusal changed the account: {e}"))?;
            assert_eq!(again.plaintext.expose_secret(), plaintext, "{id}");
        }
        Ok(())
    }

    // ---- The ratchet fixture ---------------------------------------------------------------

    fn load_fixture() -> Result<RatchetFixture, String> {
        let path = goldens::ratchet_fixture_path();
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("ratchet fixture: {e}"))
    }

    /// D80: the fixture is checked by decrypting only. It is never compared with a fresh
    /// producer run: two runs differ, because the ratchet crate draws its ratchet keys from
    /// the operating system.
    #[test]
    fn the_ratchet_fixture_decrypts() -> TestResult {
        let fixture = load_fixture()?;
        assert_eq!(fixture.format, "session_ratchet_fixture_v1");
        let key = aead::Key::try_from_slice(&hex_of("store_key", &fixture.store_key)?)
            .map_err(|e| e.to_string())?;
        let import = |envelope: &str| -> Result<Session, String> {
            Session::import(&key, &hex_of("envelope", envelope)?).map_err(|e| e.to_string())
        };
        let (reply, reply_plain) = (
            hex_of("reply", &fixture.bob_reply)?,
            hex_of("reply plaintext", &fixture.reply_plaintext)?,
        );
        let (next, next_plain) = (
            hex_of("next", &fixture.alice_next)?,
            hex_of("next plaintext", &fixture.next_plaintext)?,
        );
        // The messages are normal messages: header 01 0004 03, no initial header.
        for message in [&reply, &next] {
            assert_eq!(message.get(..4), Some(&[0x01, 0x00, 0x04, 0x03][..]));
            assert!(
                message_session_id(message).is_err(),
                "a normal message has no id"
            );
        }
        // Alice, before receiving, decrypts Bob's reply.
        let mut alice = import(&fixture.alice_envelope_before_receiving)?;
        assert_eq!(
            alice
                .decrypt(&reply)
                .map_err(|e| e.to_string())?
                .expose_secret(),
            reply_plain.as_slice()
        );
        // Bob's envelope decrypts Alice's next message.
        let mut bob = import(&fixture.bob_envelope)?;
        assert_eq!(
            bob.decrypt(&next)
                .map_err(|e| e.to_string())?
                .expose_secret(),
            next_plain.as_slice()
        );
        rejected(bob.decrypt(&next), "next twice");
        // Alice's envelope after the reply continues: what it sends, Bob's envelope decrypts.
        let mut alice_after = import(&fixture.alice_envelope_after_reply)?;
        let again = alice_after
            .encrypt(b"after the reply")
            .map_err(|e| e.to_string())?;
        let mut bob_again = import(&fixture.bob_envelope)?;
        assert_eq!(
            bob_again
                .decrypt(&again)
                .map_err(|e| e.to_string())?
                .expose_secret(),
            b"after the reply"
        );
        // And a modified reply is refused, as is the reply on the wrong envelope.
        let mut bad = reply.clone();
        if let Some(byte) = bad.last_mut() {
            *byte ^= 1;
        }
        rejected(
            import(&fixture.alice_envelope_before_receiving)?.decrypt(&bad),
            "modified reply",
        );
        rejected(
            import(&fixture.bob_envelope)?.decrypt(&reply),
            "the reply on Bob's own envelope",
        );
        Ok(())
    }

    /// The flag refuses to overwrite: it exits non-zero and leaves the file untouched.
    #[test]
    fn record_ratchet_fixture_refuses_an_existing_file() -> TestResult {
        let path = goldens::ratchet_fixture_path();
        assert!(Path::new(&path).exists(), "the fixture is committed");
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_write-goldens"))
            .arg("--record-ratchet-fixture")
            .output()
            .map_err(|e| e.to_string())?;
        assert!(
            !output.status.success(),
            "the flag overwrote an existing fixture"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("recorded once"),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, before);
        Ok(())
    }
}

// ---- MLS v1 (M6) and the MLS fixture (D95 rev 2, D97) ---------------------------------------

mod mls {
    use std::path::Path;

    use lunecrypto::mls::{Client, Group, Processed, member_fingerprint};
    use lunecrypto::{Error, aead};
    use lunecrypto_testkit::goldens::{self, MlsFile, MlsFixture};
    use lunecrypto_testkit::rng::FixedRng;
    use serde::Deserialize;

    type TestResult = Result<(), String>;

    fn hex_of(label: &str, text: &str) -> Result<Vec<u8>, String> {
        hex::decode(text).map_err(|e| format!("{label}: {e}"))
    }

    fn load() -> Result<(String, MlsFile), String> {
        let path = goldens::mls_path();
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = serde_json::from_str(&text).map_err(|e| format!("MLS goldens: {e}"))?;
        Ok((text, file))
    }

    fn fixture() -> Result<MlsFixture, String> {
        goldens::load_mls_fixture()
    }

    fn key_of(fixture: &MlsFixture) -> Result<aead::Key, String> {
        aead::Key::try_from_slice(&hex_of("store_key", &fixture.store_key)?)
            .map_err(|e| e.to_string())
    }

    /// The fixture field `name` as bytes.
    fn field(fixture: &MlsFixture, name: &str) -> Result<Vec<u8>, String> {
        let value = match name {
            "alice_client_envelope" => &fixture.alice_client_envelope,
            "bob_client_envelope" => &fixture.bob_client_envelope,
            "carol_client_envelope" => &fixture.carol_client_envelope,
            "alice_group_envelope" => &fixture.alice_group_envelope,
            "bob_group_envelope" => &fixture.bob_group_envelope,
            "carol_group_envelope" => &fixture.carol_group_envelope,
            "carol_group_envelope_pending_update" => &fixture.carol_group_envelope_pending_update,
            "alice_group_envelope_pending_removal" => &fixture.alice_group_envelope_pending_removal,
            "bob_group_envelope_after_removal" => &fixture.bob_group_envelope_after_removal,
            "bob_key_package" => &fixture.bob_key_package,
            other => return Err(format!("`{other}` is not a fixture field")),
        };
        hex_of(name, value)
    }

    /// D95 rev 2: the goldens file holds only deterministic producers, so the library writes it
    /// byte for byte. (The fixture is an input here, never an output.)
    #[test]
    fn the_mls_file_is_what_the_library_writes() -> TestResult {
        let (text, file) = load()?;
        let regenerated = goldens::generate_mls().map_err(|e| e.to_string())?;
        assert_eq!(
            file, regenerated,
            "the library no longer produces the MLS goldens (a format change, hard rule 9: bump the version)"
        );
        assert_eq!(goldens::mls_to_text(&regenerated)?, text);
        let again = goldens::generate_mls().map_err(|e| e.to_string())?;
        assert_eq!(goldens::mls_to_text(&again)?, text, "two runs differ");
        assert_eq!(file.format, "mls_v1");
        Ok(())
    }

    /// The independent reference (`reference/mls_fingerprint_v1.py`, standard library only)
    /// recomputed every fingerprint and checked every header from the format text alone.
    #[test]
    fn the_python_reference_agrees_with_every_fingerprint_and_header() -> TestResult {
        #[derive(Deserialize)]
        struct Fingerprint {
            id: String,
            fingerprint: String,
        }
        #[derive(Deserialize)]
        struct Header {
            kind: String,
            header: String,
        }
        #[derive(Deserialize)]
        struct FixtureHeader {
            field: String,
            kind: String,
            header: String,
        }
        #[derive(Deserialize)]
        struct Reference {
            format: String,
            fingerprints_verified: Vec<Fingerprint>,
            headers_verified: Vec<Header>,
            fixture_headers_verified: Vec<FixtureHeader>,
        }
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("reference/mls_fingerprint_v1.out.json");
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let reference: Reference =
            serde_json::from_str(&text).map_err(|e| format!("reference: {e}"))?;
        assert_eq!(reference.format, "mls_fingerprint_v1_reference");
        let (_, file) = load()?;
        let golden: Vec<(&str, &str)> = file
            .fingerprints
            .iter()
            .map(|c| (c.id.as_str(), c.fingerprint.as_str()))
            .collect();
        let python: Vec<(&str, &str)> = reference
            .fingerprints_verified
            .iter()
            .map(|c| (c.id.as_str(), c.fingerprint.as_str()))
            .collect();
        assert_eq!(
            python, golden,
            "Python verified exactly the golden fingerprints"
        );
        let golden: Vec<(&str, &str)> = file
            .headers
            .iter()
            .map(|h| (h.kind.as_str(), h.header.as_str()))
            .collect();
        let python: Vec<(&str, &str)> = reference
            .headers_verified
            .iter()
            .map(|h| (h.kind.as_str(), h.header.as_str()))
            .collect();
        assert_eq!(python, golden);
        // Python checked the header of every fixture envelope: the same fields the Rust side
        // lists, with the header of their kind.
        let fixture = fixture()?;
        for entry in &reference.fixture_headers_verified {
            let bytes = field(&fixture, &entry.field)?;
            assert_eq!(
                hex::encode(bytes.get(..4).ok_or("short envelope")?),
                entry.header
            );
            let kind = file
                .headers
                .iter()
                .find(|h| h.kind == entry.kind)
                .ok_or("unknown kind")?;
            assert_eq!(kind.header, entry.header, "{}", entry.field);
        }
        assert_eq!(reference.fixture_headers_verified.len(), 9);
        Ok(())
    }

    /// Every fingerprint case goes through the facade's own function, and a `client` case is
    /// the client generated under its seed.
    #[test]
    fn every_fingerprint_case_agrees_with_the_facade() -> TestResult {
        let (_, file) = load()?;
        assert!(file.fingerprints.len() >= 9);
        for case in &file.fingerprints {
            let identity = hex_of("identity", &case.identity)?;
            let key: [u8; 32] = hex_of("key", &case.signature_key)?
                .as_slice()
                .try_into()
                .map_err(|_| "a public key is 32 bytes".to_string())?;
            let want = hex::encode(member_fingerprint(&identity, &key).map_err(|e| e.to_string())?);
            assert_eq!(want, case.fingerprint, "{}", case.id);
            if case.source == "client" {
                let seed: [u8; 32] = hex_of("seed", &case.seed)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| "a seed is 32 bytes".to_string())?;
                let mut rng = FixedRng::new(seed);
                let client =
                    Client::generate_with_rng(&mut rng, &identity).map_err(|e| e.to_string())?;
                assert_eq!(
                    hex::encode(client.fingerprint().map_err(|e| e.to_string())?),
                    case.fingerprint,
                    "{}",
                    case.id
                );
            }
        }
        // A different identity, or a different key, is a different fingerprint.
        let first = file.fingerprints.first().ok_or("no case")?;
        let identity = hex_of("identity", &first.identity)?;
        let key: [u8; 32] = hex_of("key", &first.signature_key)?
            .as_slice()
            .try_into()
            .map_err(|_| "key".to_string())?;
        let other_identity = [identity.clone(), vec![0]].concat();
        let mut other_key = key;
        other_key[0] ^= 1;
        for fingerprint in [
            member_fingerprint(&other_identity, &key),
            member_fingerprint(&identity, &other_key),
        ] {
            assert_ne!(
                hex::encode(fingerprint.map_err(|e| e.to_string())?),
                first.fingerprint
            );
        }
        Ok(())
    }

    /// The header of a fresh export is the golden's: `01 0005 <kind>`. Only the header is
    /// compared, never the rest of an envelope.
    #[test]
    fn the_headers_are_the_goldens_and_fresh_exports_carry_them() -> TestResult {
        let (_, file) = load()?;
        let key = key_of(&fixture()?)?;
        let mut rng = FixedRng::new([0x5a; 32]);
        let client = Client::generate_with_rng(&mut rng, b"header").map_err(|e| e.to_string())?;
        let group = Group::create_with_rng(&mut rng, &client).map_err(|e| e.to_string())?;
        for (kind, envelope) in [
            ("client", client.export_with_rng(&mut rng, &key)),
            ("group", group.export_with_rng(&mut rng, &key)),
        ] {
            let envelope = envelope.map_err(|e| e.to_string())?;
            let golden = file
                .headers
                .iter()
                .find(|h| h.kind == kind)
                .ok_or("no header")?;
            assert_eq!(
                hex::encode(envelope.get(..4).ok_or("short")?),
                golden.header
            );
        }
        assert_eq!(
            file.headers
                .iter()
                .map(|h| h.header.as_str())
                .collect::<Vec<_>>(),
            ["01000501", "01000502"]
        );
        Ok(())
    }

    /// Every negative case names a mutation of recorded fixture bytes, and its importer
    /// refuses the result with the single `Rejected`. The unmutated source is first imported
    /// by its own importer: a refusal is a finding about the mutation, not about the file.
    #[test]
    fn every_mutated_fixture_envelope_is_rejected() -> TestResult {
        let (_, file) = load()?;
        let fixture = fixture()?;
        let key = key_of(&fixture)?;
        let import = |import_as: &str, bytes: &[u8]| -> Result<(), Error> {
            match import_as {
                "client" => Client::import(&key, bytes).map(|_| ()),
                _ => Group::import(&key, bytes).map(|_| ()),
            }
        };
        assert_eq!(
            file.negatives.len(),
            2 * (goldens::MLS_MUTATIONS.len() + 1),
            "every mutation of both envelopes, and each envelope as the other kind"
        );
        for case in &file.negatives {
            let source = field(&fixture, &case.source)?;
            let own = if case.source.contains("client") {
                "client"
            } else {
                "group"
            };
            assert_eq!(
                import(own, &source),
                Ok(()),
                "{}: the source imports",
                case.id
            );
            let bytes = if case.mutation == "none" {
                source
            } else {
                goldens::mls_mutation(&source, &case.mutation)?
            };
            assert_eq!(case.expect, "ERR:1");
            assert_eq!(
                import(&case.import_as, &bytes),
                Err(Error::Rejected),
                "{}",
                case.id
            );
        }
        // Every mutation really changes the bytes (a no-op would pass the check above for
        // the wrong reason).
        let source = field(&fixture, "alice_group_envelope")?;
        for name in goldens::MLS_MUTATIONS {
            assert_ne!(goldens::mls_mutation(&source, name)?, source, "{name}");
        }
        assert!(goldens::mls_mutation(&source, "no-such-mutation").is_err());
        // A wrong key is the same single error.
        let other = aead::Key::try_from_slice(&[9u8; 32]).map_err(|e| e.to_string())?;
        assert_eq!(
            Group::import(&other, &source).map(|_| ()),
            Err(Error::Rejected)
        );
        Ok(())
    }

    fn application(group: &mut Group, message: &[u8]) -> Result<Vec<u8>, Error> {
        match group.process(message)? {
            Processed::Application { plaintext, .. } => Ok(plaintext.expose_secret().to_vec()),
            Processed::Proposal { .. } | Processed::Commit(_) => Err(Error::Rejected),
        }
    }

    /// Processes and merges a commit that needs no verified fingerprints; returns whether it
    /// removes this member.
    fn merge(group: &mut Group, commit: &[u8]) -> Result<bool, Error> {
        match group.process(commit)? {
            Processed::Commit(view) => {
                let removes_self = view.removes_self();
                group.merge_staged(&[])?;
                Ok(removes_self)
            }
            _ => Err(Error::Rejected),
        }
    }

    fn lib<T>(result: Result<T, Error>) -> Result<T, String> {
        result.map_err(|e| format!("{e:?}"))
    }

    /// D97: the fixture is checked by importing and processing only. It is never compared with
    /// a fresh producer run: two runs differ (openmls's clock, rayon's order).
    #[test]
    #[allow(clippy::too_many_lines)] // one scenario over the recorded states
    fn the_mls_fixture_imports_processes_and_continues() -> TestResult {
        let f = fixture()?;
        assert_eq!(f.format, "mls_fixture_v1");
        assert_eq!(f.suite, 3);
        let key = key_of(&f)?;
        let group = |name: &str| -> Result<Group, String> {
            Group::import(&key, &field(&f, name)?).map_err(|e| format!("{name}: {e:?}"))
        };
        let epoch1 = hex_of("epoch1", &f.epoch1_authenticator)?;
        let fingerprints = [
            &f.alice_fingerprint,
            &f.bob_fingerprint,
            &f.carol_fingerprint,
        ]
        .map(|text| hex_of("fingerprint", text));

        // The client envelopes import, with the identities, fingerprints and key packages left.
        for (name, identity, fingerprint, left) in [
            (
                "alice_client_envelope",
                &f.alice_identity,
                &f.alice_fingerprint,
                0,
            ),
            (
                "bob_client_envelope",
                &f.bob_identity,
                &f.bob_fingerprint,
                f.bob_key_packages_left,
            ),
            (
                "carol_client_envelope",
                &f.carol_identity,
                &f.carol_fingerprint,
                f.carol_key_packages_left,
            ),
        ] {
            let client =
                Client::import(&key, &field(&f, name)?).map_err(|e| format!("{name}: {e:?}"))?;
            assert_eq!(client.identity(), hex_of("identity", identity)?.as_slice());
            assert_eq!(hex::encode(lib(client.fingerprint())?), *fingerprint);
            assert_eq!(client.key_package_count(), left, "{name}");
        }
        assert_eq!((f.bob_key_packages_left, f.carol_key_packages_left), (1, 0));

        // The three group envelopes: one group, epoch 1, three members, one authenticator.
        let (mut alice, mut bob, mut carol) = (
            group("alice_group_envelope")?,
            group("bob_group_envelope")?,
            group("carol_group_envelope")?,
        );
        for g in [&alice, &bob, &carol] {
            assert_eq!(hex::encode(g.group_id()), f.group_id);
            assert_eq!((g.epoch(), g.suite().id(), g.is_active()), (1, 3, true));
            assert_eq!(g.epoch_authenticator(), epoch1);
            assert!(!g.has_pending_commit() && !g.has_staged_commit());
            let mut found: Vec<String> = lib(g.members())?
                .iter()
                .map(|m| hex::encode(m.fingerprint()))
                .collect();
            found.sort();
            let mut want: Vec<String> = fingerprints
                .iter()
                .map(|r| r.clone().map(hex::encode))
                .collect::<Result<_, _>>()?;
            want.sort();
            assert_eq!(found, want);
        }
        assert_eq!(carol.leaf_index(), f.carol_leaf_index);

        // The recorded messages, read by the other members and refused by their sender.
        let (alice_msg, alice_plain) = (
            hex_of("alice message", &f.alice_message)?,
            hex_of("alice plaintext", &f.alice_message_plaintext)?,
        );
        let (carol_msg, carol_plain) = (
            hex_of("carol message", &f.carol_message)?,
            hex_of("carol plaintext", &f.carol_message_plaintext)?,
        );
        assert_eq!(lib(application(&mut bob, &alice_msg))?, alice_plain);
        assert_eq!(lib(application(&mut carol, &alice_msg))?, alice_plain);
        assert_eq!(lib(application(&mut alice, &carol_msg))?, carol_plain);
        let mut bob = group("bob_group_envelope")?;
        assert_eq!(lib(application(&mut bob, &carol_msg))?, carol_plain);
        let mut alice_again = group("alice_group_envelope")?;
        assert_eq!(
            application(&mut alice_again, &alice_msg),
            Err(Error::Rejected)
        );

        // Branch A: Carol's update. Alice and Bob merge it; Carol, restored from her envelope
        // with the commit pending, confirms it. All three reach one epoch and one authenticator.
        let update = hex_of("update", &f.update_commit)?;
        let update_auth = hex_of("update authenticator", &f.update_authenticator)?;
        let (mut alice, mut bob) = (group("alice_group_envelope")?, group("bob_group_envelope")?);
        assert!(!lib(merge(&mut alice, &update))?);
        assert!(!lib(merge(&mut bob, &update))?);
        let mut carol = group("carol_group_envelope_pending_update")?;
        assert!(
            carol.has_pending_commit(),
            "the pending commit survives the export"
        );
        lib(carol.confirm_commit())?;
        for g in [&alice, &bob, &carol] {
            assert_eq!(
                (g.epoch(), g.epoch_authenticator()),
                (2, update_auth.clone())
            );
        }
        // ... and the group continues, by messages both ways between restored members.
        for (sender, receivers) in [(&mut carol, [&mut alice, &mut bob])] {
            let message = lib(sender.encrypt(b"after the update"))?;
            for r in receivers {
                assert_eq!(lib(application(r, &message))?, b"after the update");
            }
        }
        let message = lib(alice.encrypt(b"welcome back"))?;
        assert_eq!(lib(application(&mut bob, &message))?, b"welcome back");
        assert_eq!(lib(application(&mut carol, &message))?, b"welcome back");

        // Branch B: Alice's removal of Carol, from the same epoch 1.
        let removal = hex_of("removal", &f.remove_commit)?;
        let removal_auth = hex_of("removal authenticator", &f.removal_authenticator)?;
        let mut bob = group("bob_group_envelope")?;
        assert!(!lib(merge(&mut bob, &removal))?);
        assert_eq!(
            (bob.epoch(), bob.epoch_authenticator()),
            (2, removal_auth.clone())
        );
        let mut alice = group("alice_group_envelope_pending_removal")?;
        assert!(alice.has_pending_commit());
        lib(alice.confirm_commit())?;
        assert_eq!(
            (alice.epoch(), alice.epoch_authenticator()),
            (2, removal_auth.clone())
        );
        assert_eq!(lib(alice.members())?.len(), 2);
        // Bob's envelope exported after merging is the same state.
        let mut after = group("bob_group_envelope_after_removal")?;
        assert_eq!(
            (after.epoch(), after.epoch_authenticator()),
            (2, removal_auth)
        );
        // Carol learns she is out, from her epoch-1 envelope, or after discarding her own
        // pending update that lost to the removal (D88 rev 1: discard, then process the winner).
        let mut carol = group("carol_group_envelope")?;
        assert!(lib(merge(&mut carol, &removal))?);
        assert!(!carol.is_active());
        let mut carol = group("carol_group_envelope_pending_update")?;
        lib(carol.discard_commit())?;
        assert!(lib(merge(&mut carol, &removal))?);
        assert!(!carol.is_active());
        // The restored members continue; Carol's old message and epoch-1 traffic do not read.
        let message = lib(alice.encrypt(b"two members"))?;
        assert_eq!(lib(application(&mut after, &message))?, b"two members");
        assert_eq!(application(&mut after, &carol_msg), Err(Error::Rejected));
        let mut after = group("bob_group_envelope_after_removal")?;
        assert_eq!(application(&mut after, &alice_msg), Err(Error::Rejected));
        Ok(())
    }

    /// The clock does not age the fixture: nothing it exercises reads a lifetime. A key package's
    /// lifetime ends 84 days after the recording, so the fixture's key package is only ever
    /// mutated, and every mutation is refused whether or not the original has expired.
    #[test]
    fn the_fixture_key_package_is_refused_in_every_mutation() -> TestResult {
        let f = fixture()?;
        let package = field(&f, "bob_key_package")?;
        for name in goldens::MLS_MUTATIONS {
            let bytes = goldens::mls_mutation(&package, name)?;
            assert_ne!(bytes, package, "{name}");
            assert_eq!(
                lunecrypto::mls::parse_key_package(&bytes).map(|_| ()),
                Err(Error::Rejected),
                "{name}"
            );
        }
        Ok(())
    }

    /// The flag refuses to overwrite: it exits non-zero and leaves the file untouched.
    #[test]
    fn record_mls_fixture_refuses_an_existing_file() -> TestResult {
        let path = goldens::mls_fixture_path();
        assert!(Path::new(&path).exists(), "the fixture is committed");
        let before = std::fs::read(&path).map_err(|e| e.to_string())?;
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_write-goldens"))
            .arg("--record-mls-fixture")
            .output()
            .map_err(|e| e.to_string())?;
        assert!(
            !output.status.success(),
            "the flag overwrote an existing fixture"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("recorded once"),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, before);
        // The flag takes no other argument.
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_write-goldens"))
            .args(["--record-mls-fixture", "--record-ratchet-fixture"])
            .output()
            .map_err(|e| e.to_string())?;
        assert!(!output.status.success());
        assert_eq!(std::fs::read(&path).map_err(|e| e.to_string())?, before);
        Ok(())
    }
}

// ---- Pairing message v1 ------------------------------------------------------------------

mod pairing_goldens {
    use std::collections::BTreeSet;
    use std::path::Path;

    use lunecrypto::{Error, pairing};
    use lunecrypto_testkit::goldens::{self, PairingCase, PairingFile};
    use serde::Deserialize;

    use super::{TestResult, bytes};

    fn load() -> Result<(String, PairingFile), String> {
        let path = goldens::pairing_path();
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = serde_json::from_str(&text).map_err(|e| format!("pairing goldens: {e}"))?;
        Ok((text, file))
    }

    /// What a reference writes: the goldens it recomputed and exchanges of its own.
    #[derive(Deserialize)]
    struct Reference {
        format: String,
        verified: Vec<PairingCase>,
        exchanges: Vec<PairingCase>,
    }

    fn load_reference(name: &str) -> Result<Reference, String> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("reference")
            .join(name);
        serde_json::from_str(
            &std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?,
        )
        .map_err(|e| format!("{name}: {e}"))
    }

    fn hash(case: &PairingCase) -> Result<[u8; 64], String> {
        <[u8; 64]>::try_from(bytes("transcript_hash", &case.transcript_hash)?)
            .map_err(|_| format!("{}: the transcript hash is not 64 bytes", case.id))
    }

    /// The responder's side of `case` for `message`, up to the confirmed keys.
    fn respond(
        case: &PairingCase,
        message: &[u8],
    ) -> Result<Result<([u8; 32], pairing::Confirmed), Error>, String> {
        let key = lunecrypto::kem::mlkem1024::DecapsulationKey::try_from_slice(&bytes(
            "responder_key_seed",
            &case.responder_key_seed,
        )?)
        .map_err(|e| e.to_string())?;
        let responder = pairing::Responder::from_key(key);
        assert_eq!(
            hex::encode(responder.public_key().as_bytes()),
            case.public_key,
            "{}: public key",
            case.id
        );
        let psk = bytes("psk", &case.psk)?;
        let psk_id = bytes("psk_id", &case.psk_id)?;
        let context = bytes("context", &case.context)?;
        let exchange = match case.kind {
            1 => {
                let secret =
                    pairing::OneTimeSecret::try_from_slice(&psk).map_err(|e| e.to_string())?;
                responder.respond(message, &secret, &psk_id, &context)
            }
            2 => {
                let saved = pairing::SavedKey::try_from_slice(&psk).map_err(|e| e.to_string())?;
                responder.respond_reconnect(message, &saved, &psk_id, &context)
            }
            other => return Err(format!("{}: kind {other}", case.id)),
        };
        let hash = hash(case)?;
        let peer_tag = bytes("initiator_tag", &case.initiator_tag)?;
        Ok(exchange
            .and_then(|exchange| exchange.bind_transcript(&hash))
            .and_then(|unconfirmed| {
                let own = unconfirmed.confirmation_tag();
                unconfirmed
                    .confirm(&peer_tag)
                    .map(|confirmed| (own, confirmed))
            }))
    }

    /// The library, as the responder, accepts `case` and derives every value in it.
    fn accepts(case: &PairingCase) -> TestResult {
        let message = bytes("message", &case.message)?;
        let (own_tag, confirmed) =
            respond(case, &message)?.map_err(|e| format!("{}: {e}", case.id))?;
        let got = [
            hex::encode(own_tag),
            hex::encode(confirmed.receive_key().expose_secret()),
            hex::encode(confirmed.send_key().expose_secret()),
            hex::encode(confirmed.comparison_secret().expose_secret()),
            hex::encode(confirmed.saved_key().expose_secret()),
        ];
        let want = [
            &case.responder_tag,
            &case.initiator_key,
            &case.responder_key,
            &case.comparison_secret,
            &case.saved_key,
        ];
        assert_eq!(got.iter().collect::<Vec<_>>(), want, "{}", case.id);
        Ok(())
    }

    #[test]
    fn the_pairing_file_is_what_the_library_writes() -> TestResult {
        let (text, file) = load()?;
        let regenerated = goldens::generate_pairing().map_err(|e| e.to_string())?;
        assert!(
            regenerated == file,
            "the library no longer produces the pairing goldens (a format change, hard rule 9)"
        );
        assert!(
            goldens::pairing_to_text(&regenerated)? == text,
            "the pairing file text is not what write-goldens writes"
        );
        assert_eq!(file.format, "pairing_v1");
        Ok(())
    }

    #[test]
    fn the_pairing_goldens_cover_both_kinds_and_the_reuse_of_a_saved_key() -> TestResult {
        let (_, file) = load()?;
        let cases = &file.cases;
        assert!(cases.len() >= 6, "only {} cases", cases.len());
        let ids: BTreeSet<&str> = cases.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids.len(), cases.len(), "a case id appears twice");
        let kinds: BTreeSet<u8> = cases.iter().map(|c| c.kind).collect();
        assert_eq!(kinds, BTreeSet::from([1, 2]));
        for len in [1, 255] {
            assert!(
                cases.iter().any(|c| c.psk_id.len() == 2 * len),
                "no psk_id of {len} bytes"
            );
        }
        assert!(
            cases.iter().any(|c| c.context.is_empty()),
            "no empty context"
        );
        assert!(
            cases.iter().any(|c| c.context.len() >= 2 * 1000),
            "no long context"
        );
        // Two reconnects use one earlier case's saved key; their keys and outputs differ.
        let shared = cases.iter().enumerate().any(|(index, earlier)| {
            let later: Vec<&PairingCase> = cases
                .iter()
                .skip(index + 1)
                .filter(|c| c.kind == 2 && c.psk == earlier.saved_key)
                .collect();
            later.len() >= 2
                && later.iter().enumerate().all(|(i, a)| {
                    later.iter().skip(i + 1).all(|b| {
                        a.responder_key_seed != b.responder_key_seed
                            && a.message != b.message
                            && a.initiator_key != b.initiator_key
                            && a.responder_key != b.responder_key
                            && a.initiator_tag != b.initiator_tag
                            && a.responder_tag != b.responder_tag
                            && a.comparison_secret != b.comparison_secret
                            && a.saved_key != b.saved_key
                    })
                })
        });
        assert!(shared, "no saved key is used by two reconnects");
        Ok(())
    }

    #[test]
    fn every_pairing_golden_is_accepted_and_a_changed_message_is_refused() -> TestResult {
        let (_, file) = load()?;
        for case in &file.cases {
            accepts(case)?;
            let message = bytes("message", &case.message)?;
            assert_eq!(message.len(), 1572, "{}", case.id);
            for index in [0, 1, 2, 3, 4, message.len() / 2, message.len() - 1] {
                let mut changed = message.clone();
                if let Some(byte) = changed.get_mut(index) {
                    *byte ^= 1;
                }
                assert_eq!(
                    respond(case, &changed)?.map(|_| ()),
                    Err(Error::Rejected),
                    "{}: byte {index} changed",
                    case.id
                );
            }
        }
        Ok(())
    }

    /// The goldens a reference recomputed are the goldens in the file, in order, value for
    /// value; a golden it did not verify fails here.
    fn verified_exactly_the_goldens(name: &str) -> TestResult {
        let reference = load_reference(name)?;
        assert_eq!(reference.format, "pairing_v1", "{name}");
        let (_, file) = load()?;
        assert!(!file.cases.is_empty());
        assert!(
            reference.verified == file.cases,
            "{name} verified different values than the goldens file holds"
        );
        Ok(())
    }

    /// The library, as the responder, accepts every exchange a reference made itself.
    fn accepts_the_exchanges_of(name: &str) -> TestResult {
        let reference = load_reference(name)?;
        let (_, file) = load()?;
        let kinds: BTreeSet<u8> = reference.exchanges.iter().map(|c| c.kind).collect();
        assert_eq!(
            kinds,
            BTreeSet::from([1, 2]),
            "{name}: one exchange per kind"
        );
        for case in &reference.exchanges {
            assert!(
                file.cases.iter().all(|g| g.message != case.message),
                "{name}: {} copies a golden",
                case.id
            );
            accepts(case)?;
        }
        Ok(())
    }

    #[test]
    fn go_verified_exactly_the_pairing_goldens() -> TestResult {
        verified_exactly_the_goldens("pairing_v1.out.json")
    }

    #[test]
    fn hpke_js_verified_exactly_the_pairing_goldens() -> TestResult {
        verified_exactly_the_goldens("pairing_v1_hpkejs.out.json")
    }

    #[test]
    fn the_library_accepts_the_pairings_go_made() -> TestResult {
        accepts_the_exchanges_of("pairing_v1.out.json")
    }

    #[test]
    fn the_library_accepts_the_pairings_hpke_js_made() -> TestResult {
        accepts_the_exchanges_of("pairing_v1_hpkejs.out.json")
    }
}
