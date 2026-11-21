//! Runners over the vendored Wycheproof files (D32).
//!
//! Every case of a file is consumed. In-scope cases are known answers: `valid` must match
//! exactly and `invalid` must be refused. Out-of-scope cases (AES-128/192 keys, non-96-bit
//! GCM IVs, wrong XChaCha nonce sizes) are asserted to be refused by the API, never
//! skipped. Each runner ends by checking its totals against the file's own
//! `numberOfTests`, so a parser that reads zero cases fails.
//!
//! No case is skipped because it fails: a failing upstream case is an `Err` that names
//! it, and the test run stops there (lesson global/2026-11-18).
//!
//! Pattern runner for M2: [`run_aead`] (parse the file's groups, branch on scope, check
//! totals) is the shape every later algorithm's runner copies.

use lunecrypto_core::aead::{Aead, AeadKey};
use lunecrypto_core::kdf::{Hkdf, HkdfPrk};
use lunecrypto_core::mac::{Mac, MacKey};
use lunecrypto_core::{Error, SecretVec};
use serde::Deserialize;

/// What a runner did, for the integration test to assert against the file's numbers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Totals {
    /// Every case of the file.
    pub cases: usize,
    /// In-scope `valid` cases whose output matched exactly.
    pub valid_matched: usize,
    /// In-scope `invalid` cases that the API refused.
    pub invalid_refused: usize,
    /// Out-of-scope cases that the API refused (key size, IV size).
    pub out_of_scope_refused: usize,
}

/// The parameters one AEAD suite supports.
#[derive(Debug, Clone, Copy)]
pub struct AeadScope {
    /// The only key size in bits.
    pub key_bits: usize,
    /// The only IV (nonce) size in bits.
    pub iv_bits: usize,
    /// Whether an out-of-scope IV size may be `valid` upstream. XChaCha: no, a `valid`
    /// one is a stop-and-report. AES-GCM: yes (non-96-bit IVs are valid GCM, refused here).
    pub out_of_scope_iv_may_be_valid: bool,
}

/// XChaCha20-Poly1305: 256-bit key, 192-bit nonce.
pub const XCHACHA20_POLY1305: AeadScope = AeadScope {
    key_bits: 256,
    iv_bits: 192,
    out_of_scope_iv_may_be_valid: false,
};

/// AES-256-GCM: 256-bit key, 96-bit nonce.
pub const AES_256_GCM: AeadScope = AeadScope {
    key_bits: 256,
    iv_bits: 96,
    out_of_scope_iv_may_be_valid: true,
};

#[derive(Deserialize)]
struct File<G> {
    #[serde(rename = "numberOfTests")]
    number_of_tests: usize,
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

#[derive(Deserialize)]
struct AeadGroup {
    #[serde(rename = "ivSize")]
    iv_size: usize,
    #[serde(rename = "keySize")]
    key_size: usize,
    #[serde(rename = "tagSize")]
    tag_size: usize,
    tests: Vec<AeadCase>,
}

#[derive(Deserialize)]
struct AeadCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    comment: String,
    key: String,
    iv: String,
    aad: String,
    msg: String,
    ct: String,
    tag: String,
    result: String,
}

#[derive(Deserialize)]
struct MacGroup {
    #[serde(rename = "keySize")]
    key_size: usize,
    #[serde(rename = "tagSize")]
    tag_size: usize,
    tests: Vec<MacCase>,
}

#[derive(Deserialize)]
struct MacCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    comment: String,
    key: String,
    msg: String,
    tag: String,
    result: String,
}

#[derive(Deserialize)]
struct HkdfGroup {
    tests: Vec<HkdfCase>,
}

#[derive(Deserialize)]
struct HkdfCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    comment: String,
    ikm: String,
    salt: String,
    info: String,
    size: usize,
    okm: String,
    result: String,
}

/// Whether a case must verify (`valid`) or be refused (`invalid`). Anything else
/// (`acceptable`) is an error: the runner has no rule for it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Valid,
    Invalid,
}

fn verdict(result: &str) -> Result<Verdict, String> {
    match result {
        "valid" => Ok(Verdict::Valid),
        "invalid" => Ok(Verdict::Invalid),
        other => Err(format!("unexpected result `{other}`; no rule for it")),
    }
}

fn decode(label: &str, text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text).map_err(|e| format!("{label}: not hex: {e}"))
}

fn parse<G: for<'de> Deserialize<'de>>(json: &str) -> Result<File<G>, String> {
    serde_json::from_str(json).map_err(|e| format!("cannot parse the vector file: {e}"))
}

/// Checks the runner's case count against the file's own `numberOfTests` and against the
/// number of cases found in its groups.
fn check_total(declared: usize, in_groups: usize, run: usize) -> Result<(), String> {
    if declared == 0 || declared != in_groups || declared != run {
        return Err(format!(
            "totals disagree: the file declares {declared} tests, its groups hold {in_groups}, \
             the runner ran {run}"
        ));
    }
    Ok(())
}

fn at(tc_id: u64, comment: &str, message: &str) -> String {
    format!("tcId {tc_id} ({comment}): {message}")
}

/// Runs an AEAD Wycheproof file (`aead_test_schema_v1`) against `A`.
///
/// `make_key` builds `A`'s key type from bytes (for example
/// `XChaCha20Poly1305Key::try_from_slice`); it must refuse every key size but `scope`'s.
///
/// - In-scope `valid`: `encrypt` returns exactly `ct ‖ tag` and `decrypt` returns `msg`.
/// - In-scope `invalid`: `decrypt` returns `Rejected`.
/// - Key size out of scope: `make_key` returns `Rejected`.
/// - IV size out of scope: `encrypt` returns `InvalidParameter` and `decrypt` returns
///   `Rejected`; if upstream calls it `valid` and `scope` does not allow that, the run
///   stops with an error.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_aead<A: Aead>(
    json: &str,
    scope: &AeadScope,
    make_key: fn(&[u8]) -> Result<A::Key, Error>,
) -> Result<Totals, String> {
    let file: File<AeadGroup> = parse(json)?;
    let in_groups: usize = file.test_groups.iter().map(|g| g.tests.len()).sum();
    let mut totals = Totals::default();
    for group in &file.test_groups {
        if group.tag_size != 128 || <A::Key as AeadKey>::TAG_LEN * 8 != group.tag_size {
            return Err(format!("unexpected tagSize {} bits", group.tag_size));
        }
        for case in &group.tests {
            run_aead_case::<A>(group, case, scope, make_key, &mut totals)
                .map_err(|m| at(case.tc_id, &case.comment, &m))?;
            totals.cases += 1;
        }
    }
    check_total(file.number_of_tests, in_groups, totals.cases)?;
    Ok(totals)
}

fn run_aead_case<A: Aead>(
    group: &AeadGroup,
    case: &AeadCase,
    scope: &AeadScope,
    make_key: fn(&[u8]) -> Result<A::Key, Error>,
    totals: &mut Totals,
) -> Result<(), String> {
    let verdict = verdict(&case.result)?;
    let key_bytes = decode("key", &case.key)?;
    let iv = decode("iv", &case.iv)?;
    let aad = decode("aad", &case.aad)?;
    let msg = decode("msg", &case.msg)?;
    let mut sealed = decode("ct", &case.ct)?;
    sealed.extend_from_slice(&decode("tag", &case.tag)?);
    if key_bytes.len() * 8 != group.key_size || iv.len() * 8 != group.iv_size {
        return Err("key or iv length disagrees with the group's keySize/ivSize".into());
    }

    if group.key_size != scope.key_bits {
        return match make_key(&key_bytes) {
            Err(Error::Rejected) => {
                totals.out_of_scope_refused += 1;
                Ok(())
            }
            other => Err(format!(
                "a {}-bit key must be Rejected, got {:?}",
                group.key_size,
                other.map(|_| ())
            )),
        };
    }
    let key = make_key(&key_bytes).map_err(|e| format!("a valid-size key was refused: {e}"))?;

    if group.iv_size != scope.iv_bits {
        if verdict == Verdict::Valid && !scope.out_of_scope_iv_may_be_valid {
            return Err(format!(
                "a `valid` case with a {}-bit iv: stop and report, do not filter",
                group.iv_size
            ));
        }
        let encrypted = A::encrypt(&key, &iv, &aad, &msg);
        if encrypted.as_ref().err() != Some(&Error::InvalidParameter) {
            return Err(format!(
                "encrypt with a {}-bit iv must be InvalidParameter, got {:?}",
                group.iv_size,
                encrypted.map(|_| ())
            ));
        }
        let decrypted = A::decrypt(&key, &iv, &aad, &sealed);
        if decrypted.as_ref().err() != Some(&Error::Rejected) {
            return Err(format!(
                "decrypt with a {}-bit iv must be Rejected, got {:?}",
                group.iv_size,
                decrypted.map(|_| ())
            ));
        }
        totals.out_of_scope_refused += 1;
        return Ok(());
    }

    match verdict {
        Verdict::Valid => {
            let encrypted =
                A::encrypt(&key, &iv, &aad, &msg).map_err(|e| format!("encrypt: {e}"))?;
            if encrypted != sealed {
                return Err("encrypt output differs from the expected ct ‖ tag".into());
            }
            let decrypted =
                A::decrypt(&key, &iv, &aad, &sealed).map_err(|e| format!("decrypt: {e}"))?;
            if decrypted.expose_secret() != msg.as_slice() {
                return Err("decrypt output differs from msg".into());
            }
            totals.valid_matched += 1;
        }
        Verdict::Invalid => {
            let decrypted = A::decrypt(&key, &iv, &aad, &sealed);
            if decrypted.as_ref().err() != Some(&Error::Rejected) {
                return Err(format!(
                    "an invalid case must be Rejected, got {:?}",
                    decrypted.map(|_| ())
                ));
            }
            totals.invalid_refused += 1;
        }
    }
    Ok(())
}

/// Runs a MAC Wycheproof file (`mac_test_schema_v1`) against `M`.
///
/// Every key size runs. A tag of the full length is compared to `compute` and also run
/// through `verify`. A shorter tag is compared to the prefix of `compute`, and `verify`
/// must refuse it either way (the API takes only full-length tags). An `invalid` case must
/// not match.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mac<M: Mac>(
    json: &str,
    make_key: fn(&[u8]) -> Result<M::Key, Error>,
) -> Result<Totals, String> {
    let file: File<MacGroup> = parse(json)?;
    let in_groups: usize = file.test_groups.iter().map(|g| g.tests.len()).sum();
    let mut totals = Totals::default();
    for group in &file.test_groups {
        for case in &group.tests {
            run_mac_case::<M>(group, case, make_key, &mut totals)
                .map_err(|m| at(case.tc_id, &case.comment, &m))?;
            totals.cases += 1;
        }
    }
    check_total(file.number_of_tests, in_groups, totals.cases)?;
    Ok(totals)
}

fn run_mac_case<M: Mac>(
    group: &MacGroup,
    case: &MacCase,
    make_key: fn(&[u8]) -> Result<M::Key, Error>,
    totals: &mut Totals,
) -> Result<(), String> {
    let verdict = verdict(&case.result)?;
    let key_bytes = decode("key", &case.key)?;
    let msg = decode("msg", &case.msg)?;
    let tag = decode("tag", &case.tag)?;
    if key_bytes.len() * 8 != group.key_size || tag.len() * 8 != group.tag_size {
        return Err("key or tag length disagrees with the group's keySize/tagSize".into());
    }
    let key = make_key(&key_bytes)
        .map_err(|e| format!("a {}-bit key was refused: {e}", group.key_size))?;
    let computed = M::compute(&key, &msg).map_err(|e| format!("compute: {e}"))?;
    let computed = computed.as_ref();
    if computed.len() != <M::Key as MacKey>::TAG_LEN {
        return Err("compute returned a tag of the wrong length".into());
    }
    let full_length = tag.len() == computed.len();
    let matches = computed
        .get(..tag.len())
        .is_some_and(|prefix| prefix == tag.as_slice());
    let verified = M::verify(&key, &msg, &tag);
    match verdict {
        Verdict::Valid => {
            if !matches {
                return Err("the tag (or its prefix) differs from compute".into());
            }
            if full_length {
                verified.map_err(|e| format!("verify of a valid full-length tag: {e}"))?;
            } else if verified != Err(Error::Rejected) {
                return Err(format!(
                    "verify must refuse a {}-bit tag, got {verified:?}",
                    group.tag_size
                ));
            }
            totals.valid_matched += 1;
        }
        Verdict::Invalid => {
            if matches {
                return Err("an invalid tag equals compute".into());
            }
            if verified != Err(Error::Rejected) {
                return Err(format!(
                    "verify of an invalid tag must be Rejected, got {verified:?}"
                ));
            }
            totals.invalid_refused += 1;
        }
    }
    Ok(())
}

/// Runs an HKDF Wycheproof file (`hkdf_test_schema_v1`) against `K`.
///
/// `valid`: `derive` returns exactly `okm`, and `expand(extract(..))` agrees. `invalid`:
/// the requested `size` exceeds `K::Prk::MAX_OUTPUT_LEN` and `derive` returns
/// `InvalidParameter`.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_hkdf<K: Hkdf>(json: &str) -> Result<Totals, String> {
    let file: File<HkdfGroup> = parse(json)?;
    let in_groups: usize = file.test_groups.iter().map(|g| g.tests.len()).sum();
    let mut totals = Totals::default();
    for group in &file.test_groups {
        for case in &group.tests {
            run_hkdf_case::<K>(case, &mut totals).map_err(|m| at(case.tc_id, &case.comment, &m))?;
            totals.cases += 1;
        }
    }
    check_total(file.number_of_tests, in_groups, totals.cases)?;
    Ok(totals)
}

fn run_hkdf_case<K: Hkdf>(case: &HkdfCase, totals: &mut Totals) -> Result<(), String> {
    let verdict = verdict(&case.result)?;
    let ikm = decode("ikm", &case.ikm)?;
    let salt = decode("salt", &case.salt)?;
    let info = decode("info", &case.info)?;
    let okm = decode("okm", &case.okm)?;
    let derived = K::derive(&salt, &ikm, &info, case.size);
    match verdict {
        Verdict::Valid => {
            let derived = derived.map_err(|e| format!("derive: {e}"))?;
            if derived != SecretVec::from_slice(&okm) || derived.len() != case.size {
                return Err("derive output differs from okm".into());
            }
            let expanded = K::expand(&K::extract(&salt, &ikm), &info, case.size)
                .map_err(|e| format!("expand: {e}"))?;
            if expanded != derived {
                return Err("expand(extract(..)) differs from derive".into());
            }
            totals.valid_matched += 1;
        }
        Verdict::Invalid => {
            if case.size <= <K::Prk as HkdfPrk>::MAX_OUTPUT_LEN {
                return Err(format!(
                    "an invalid case with size {} within the limit {}: no rule for it",
                    case.size,
                    <K::Prk as HkdfPrk>::MAX_OUTPUT_LEN
                ));
            }
            if derived.as_ref().err() != Some(&Error::InvalidParameter) {
                return Err(format!(
                    "an over-long output must be InvalidParameter, got {:?}",
                    derived.map(|_| ())
                ));
            }
            totals.invalid_refused += 1;
        }
    }
    Ok(())
}
