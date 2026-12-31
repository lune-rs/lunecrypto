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
//! `acceptable` cases (EdDSA small-order and mixed-order keys, X25519 low-order and twist
//! inputs) are never skipped either: the caller states a policy for each (a per-flag table
//! for EdDSA, a rule on the expected shared secret for XDH), and a case the policy does not
//! cover is an error ([`run_eddsa_verify`], [`run_xdh`]).
//!
//! Pattern runner for M2: [`run_aead`] (parse the file's groups, branch on scope, check
//! totals) is the shape every later algorithm's runner copies.

use lunecrypto_core::aead::{Aead, AeadKey};
use lunecrypto_core::ecdsa_p256::{EcdsaP256Scheme, EcdsaP256VerifyingKey};
use lunecrypto_core::kdf::{Hkdf, HkdfPrk};
use lunecrypto_core::kem::{Kem, KemKey};
use lunecrypto_core::kex::KeyAgreement;
use lunecrypto_core::mac::{Mac, MacKey};
use lunecrypto_core::sign::SignatureScheme;
use lunecrypto_core::{Error, PublicKeyBytes, SecretVec};
use serde::Deserialize;

use crate::rng::{CountingRng, FixedRng};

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

/// What a runner did with a file that has `acceptable` cases.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AcceptableTotals {
    /// Every case of the file.
    pub cases: usize,
    /// `valid` cases that matched (verified, or the expected shared secret).
    pub valid_matched: usize,
    /// `invalid` cases that were refused.
    pub invalid_refused: usize,
    /// `acceptable` cases that the policy says must be accepted, and were.
    pub acceptable_accepted: usize,
    /// `acceptable` cases that the policy says must be refused, and were.
    pub acceptable_refused: usize,
}

/// What the implementation under test must do with an `acceptable` case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The case must be accepted.
    Accepted,
    /// The case must be refused with [`Error::Rejected`].
    Refused,
}

/// The policy for one flag that occurs on `acceptable` cases: what the implementation must
/// do, and why (a reason that cites the implementation's own check).
#[derive(Debug, Clone, Copy)]
pub struct FlagRule {
    /// The Wycheproof flag, as written in the file.
    pub flag: &'static str,
    /// What the implementation must do with a case that carries it.
    pub outcome: Outcome,
    /// Why, citing the vendor source or the decision.
    pub reason: &'static str,
}

#[derive(Deserialize)]
struct EddsaGroup {
    #[serde(rename = "publicKey")]
    public_key: EddsaKey,
    tests: Vec<EddsaCase>,
}

#[derive(Deserialize)]
struct EddsaKey {
    #[serde(rename = "type")]
    kind: String,
    pk: String,
}

#[derive(Deserialize)]
struct EddsaCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    comment: String,
    flags: Vec<String>,
    msg: String,
    sig: String,
    result: String,
}

/// Runs an EdDSA verification file (`eddsa_verify_schema_v1`) against `S`, with the empty
/// context.
///
/// - `valid`: `verify` returns `Ok`.
/// - `invalid`: `verify` returns `Rejected`.
/// - `acceptable`: every flag of the case must have a rule in `rules`, and the rules of a
///   case must agree; the case must then end as the rule says. A flag without a rule, or
///   rules that disagree, is an error naming the case.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_eddsa_verify<S: SignatureScheme>(
    json: &str,
    rules: &[FlagRule],
) -> Result<AcceptableTotals, String> {
    let file: File<EddsaGroup> = parse(json)?;
    let in_groups: usize = file.test_groups.iter().map(|g| g.tests.len()).sum();
    let mut totals = AcceptableTotals::default();
    for group in &file.test_groups {
        if group.public_key.kind != "EDDSAPublicKey" {
            return Err(format!("unexpected key type {}", group.public_key.kind));
        }
        let pk = decode("pk", &group.public_key.pk)?;
        let key = <S::VerifyingKey as PublicKeyBytes>::try_from_slice(&pk)
            .map_err(|e| format!("a public key of {} bytes was refused: {e}", pk.len()))?;
        for case in &group.tests {
            run_eddsa_case::<S>(&key, case, rules, &mut totals)
                .map_err(|m| at(case.tc_id, &case.comment, &m))?;
            totals.cases += 1;
        }
    }
    check_total(file.number_of_tests, in_groups, totals.cases)?;
    Ok(totals)
}

fn run_eddsa_case<S: SignatureScheme>(
    key: &S::VerifyingKey,
    case: &EddsaCase,
    rules: &[FlagRule],
    totals: &mut AcceptableTotals,
) -> Result<(), String> {
    let msg = decode("msg", &case.msg)?;
    let sig = decode("sig", &case.sig)?;
    let verified = S::verify(key, &msg, b"", &sig);
    match case.result.as_str() {
        "valid" => {
            verified.map_err(|e| format!("a valid signature was refused: {e}"))?;
            totals.valid_matched += 1;
        }
        "invalid" => {
            if verified != Err(Error::Rejected) {
                return Err(format!(
                    "an invalid signature must be Rejected, got {verified:?}"
                ));
            }
            totals.invalid_refused += 1;
        }
        "acceptable" => match acceptable_outcome(&case.flags, rules)? {
            Outcome::Accepted => {
                verified.map_err(|e| format!("policy says accept, got {e}"))?;
                totals.acceptable_accepted += 1;
            }
            Outcome::Refused => {
                if verified != Err(Error::Rejected) {
                    return Err(format!("policy says refuse, got {verified:?}"));
                }
                totals.acceptable_refused += 1;
            }
        },
        other => return Err(format!("unexpected result `{other}`; no rule for it")),
    }
    Ok(())
}

#[derive(Deserialize)]
struct EcdsaGroup {
    #[serde(rename = "publicKey")]
    public_key: EcdsaPublicKey,
    sha: String,
    tests: Vec<EcdsaCase>,
}

#[derive(Deserialize)]
struct EcdsaPublicKey {
    curve: String,
    uncompressed: String,
}

#[derive(Deserialize)]
struct EcdsaCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    comment: String,
    msg: String,
    sig: String,
    result: String,
}

/// Runs an ECDSA verification file (`ecdsa_verify_schema_v1`, secp256r1 with SHA-256, DER
/// signatures) against `S`.
///
/// - `valid`: the signature verifies (high `s` included).
/// - `invalid`: `verify` returns `Rejected`.
///
/// Any other `result` is an error.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_ecdsa_p256<S: EcdsaP256Scheme>(json: &str) -> Result<Totals, String> {
    let file: File<EcdsaGroup> = parse(json)?;
    let in_groups: usize = file.test_groups.iter().map(|g| g.tests.len()).sum();
    let mut totals = Totals::default();
    for group in &file.test_groups {
        if group.public_key.curve != "secp256r1" || group.sha != "SHA-256" {
            return Err(format!(
                "unexpected group: {} with {}",
                group.public_key.curve, group.sha
            ));
        }
        let pk = decode("publicKey", &group.public_key.uncompressed)?;
        let key = EcdsaP256VerifyingKey::<S>::try_from_slice(&pk)
            .map_err(|e| format!("a public key of {} bytes was refused: {e}", pk.len()))?;
        for case in &group.tests {
            let msg = decode("msg", &case.msg)?;
            let sig = decode("sig", &case.sig)?;
            let verified = S::verify(&key, &msg, &sig);
            let checked = match verdict(&case.result)? {
                Verdict::Valid => verified
                    .map(|()| totals.valid_matched += 1)
                    .map_err(|e| format!("a valid signature was refused: {e}")),
                Verdict::Invalid if verified == Err(Error::Rejected) => {
                    totals.invalid_refused += 1;
                    Ok(())
                }
                Verdict::Invalid => Err(format!(
                    "an invalid signature must be Rejected, got {verified:?}"
                )),
            };
            checked.map_err(|m| at(case.tc_id, &case.comment, &m))?;
            totals.cases += 1;
        }
    }
    check_total(file.number_of_tests, in_groups, totals.cases)?;
    Ok(totals)
}

/// The outcome the rules prescribe for a case with these flags.
fn acceptable_outcome(flags: &[String], rules: &[FlagRule]) -> Result<Outcome, String> {
    let mut outcome: Option<Outcome> = None;
    for flag in flags {
        let rule = rules
            .iter()
            .find(|rule| rule.flag == flag)
            .ok_or_else(|| format!("an `acceptable` case with flag `{flag}`: no rule for it"))?;
        match outcome {
            Some(previous) if previous != rule.outcome => {
                return Err(format!("the rules for flags {flags:?} disagree"));
            }
            _ => outcome = Some(rule.outcome),
        }
    }
    outcome.ok_or_else(|| "an `acceptable` case without flags: no rule for it".into())
}

#[derive(Deserialize)]
struct XdhGroup {
    curve: String,
    tests: Vec<XdhCase>,
}

#[derive(Deserialize)]
struct XdhCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    comment: String,
    public: String,
    private: String,
    shared: String,
    result: String,
}

/// Runs an XDH file (`xdh_comp_schema_v1`, curve25519) against `X`.
///
/// `make_secret` builds `X`'s secret key from the 32 private bytes.
///
/// - `valid`: `agree` returns exactly `shared`, which is not all zero.
/// - `invalid`: `agree` returns `Rejected` (the file has none today; the caller asserts
///   the count).
/// - `acceptable`: the file allows the implementation either to return the shared secret
///   or to refuse. The rule here follows D46: a case whose expected `shared` is all zero
///   (a low-order public key) must be `Rejected`; any other must return exactly `shared`.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_xdh<X: KeyAgreement>(
    json: &str,
    make_secret: fn(&[u8]) -> Result<X::SecretKey, Error>,
) -> Result<AcceptableTotals, String> {
    let file: File<XdhGroup> = parse(json)?;
    let in_groups: usize = file.test_groups.iter().map(|g| g.tests.len()).sum();
    let mut totals = AcceptableTotals::default();
    for group in &file.test_groups {
        if group.curve != "curve25519" {
            return Err(format!("unexpected curve {}", group.curve));
        }
        for case in &group.tests {
            run_xdh_case::<X>(case, make_secret, &mut totals)
                .map_err(|m| at(case.tc_id, &case.comment, &m))?;
            totals.cases += 1;
        }
    }
    check_total(file.number_of_tests, in_groups, totals.cases)?;
    Ok(totals)
}

fn run_xdh_case<X: KeyAgreement>(
    case: &XdhCase,
    make_secret: fn(&[u8]) -> Result<X::SecretKey, Error>,
    totals: &mut AcceptableTotals,
) -> Result<(), String> {
    let key = make_secret(&decode("private", &case.private)?)
        .map_err(|e| format!("a private key was refused: {e}"))?;
    let peer = <X::PublicKey as PublicKeyBytes>::try_from_slice(&decode("public", &case.public)?)
        .map_err(|e| format!("a public key was refused: {e}"))?;
    let shared = decode("shared", &case.shared)?;
    let all_zero = shared.iter().all(|byte| *byte == 0);
    let agreed = X::agree(&key, &peer);
    let exact = |agreed: &Result<_, Error>| match agreed {
        Ok(secret) => secret_matches(secret, &shared),
        Err(_) => false,
    };
    match case.result.as_str() {
        "valid" => {
            if all_zero {
                return Err("a `valid` case with an all-zero shared secret: no rule for it".into());
            }
            if !exact(&agreed) {
                return Err(format!(
                    "the shared secret differs from `shared` ({:?})",
                    agreed.as_ref().map(|_| ())
                ));
            }
            totals.valid_matched += 1;
        }
        "invalid" => {
            if agreed.as_ref().err() != Some(&Error::Rejected) {
                return Err("an invalid case must be Rejected".into());
            }
            totals.invalid_refused += 1;
        }
        "acceptable" if all_zero => {
            if agreed.as_ref().err() != Some(&Error::Rejected) {
                return Err("a low-order public key (all-zero secret) must be Rejected".into());
            }
            totals.acceptable_refused += 1;
        }
        "acceptable" => {
            if !exact(&agreed) {
                return Err(format!(
                    "an acceptable case with a non-zero secret must return exactly `shared` ({:?})",
                    agreed.as_ref().map(|_| ())
                ));
            }
            totals.acceptable_accepted += 1;
        }
        other => return Err(format!("unexpected result `{other}`; no rule for it")),
    }
    Ok(())
}

fn secret_matches(secret: &lunecrypto_core::Secret<32>, expected: &[u8]) -> bool {
    secret.expose_secret().as_slice() == expected
}

// ---- ML-KEM (FIPS 203) -----------------------------------------------------------------
//
// Five files per parameter set. The parsers return plain byte structs so that the adapter's
// `#[cfg(test)]` module can run the cases that need the vendor's own entry points (expanded
// keys, caller-chosen encapsulation randomness) without a JSON dependency; the runners here
// push every case that fits the SPI through it.

#[derive(Deserialize)]
struct MlKemGroup<C> {
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    tests: Vec<C>,
}

fn mlkem_groups<C: for<'de> Deserialize<'de>>(
    json: &str,
    param_set: &str,
) -> Result<Vec<C>, String> {
    let file: File<MlKemGroup<C>> = parse(json)?;
    let in_groups: usize = file.test_groups.iter().map(|g| g.tests.len()).sum();
    check_total(file.number_of_tests, in_groups, in_groups)?;
    let mut cases = Vec::new();
    for group in file.test_groups {
        if group.parameter_set != param_set {
            return Err(format!(
                "a group is for {}, expected {param_set}",
                group.parameter_set
            ));
        }
        cases.extend(group.tests);
    }
    Ok(cases)
}

#[derive(Deserialize)]
struct MlKemCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(default)]
    comment: String,
    seed: String,
    #[serde(default)]
    ek: Option<String>,
    c: String,
    #[serde(rename = "K")]
    k: String,
    result: String,
}

/// What [`run_mlkem`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlKemTotals {
    /// Every case of the file.
    pub cases: usize,
    /// `valid` cases: the encapsulation key derived from `seed` and the decapsulated `K`
    /// both matched.
    pub valid_matched: usize,
    /// `invalid` cases refused when the key is built (a seed of the wrong length).
    pub invalid_refused_at_key: usize,
    /// `invalid` cases refused when the ciphertext is decapsulated (the wrong length).
    pub invalid_refused_at_ciphertext: usize,
}

/// Runs an ML-KEM Wycheproof file (`mlkem_test_schema`) against `K` through the SPI.
///
/// `make_key` builds `K`'s decapsulation key from a seed (for example
/// `MlKem768DecapsulationKey::try_from_slice`).
///
/// - `valid`: the encapsulation key of the key built from `seed` equals `ek`, and
///   `decapsulate(c)` equals `K` (for a modified ciphertext, the implicit-rejection secret).
/// - `invalid`: the file's comment names the stage. `Private key too short/long` (a seed of
///   the wrong length) must be refused by `make_key`; `Ciphertext too short/long` must be
///   refused by `decapsulate`, with the key built. Any other comment is an error.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mlkem<K: Kem>(
    json: &str,
    param_set: &str,
    make_key: fn(&[u8]) -> Result<K::DecapsulationKey, Error>,
) -> Result<MlKemTotals, String> {
    let cases: Vec<MlKemCase> = mlkem_groups(json, param_set)?;
    let mut totals = MlKemTotals::default();
    for case in &cases {
        run_mlkem_case::<K>(case, make_key, &mut totals)
            .map_err(|m| at(case.tc_id, &case.comment, &m))?;
        totals.cases += 1;
    }
    if totals.cases == 0 {
        return Err("the file has no cases".into());
    }
    Ok(totals)
}

fn run_mlkem_case<K: Kem>(
    case: &MlKemCase,
    make_key: fn(&[u8]) -> Result<K::DecapsulationKey, Error>,
    totals: &mut MlKemTotals,
) -> Result<(), String> {
    let seed = decode("seed", &case.seed)?;
    let ct = decode("c", &case.c)?;
    match case.result.as_str() {
        "valid" => {
            let key = make_key(&seed).map_err(|e| format!("a valid seed was refused: {e}"))?;
            let expected_ek = decode("ek", case.ek.as_deref().ok_or("a valid case without ek")?)?;
            if K::encapsulation_key(&key).as_bytes() != expected_ek.as_slice() {
                return Err("the encapsulation key differs from ek".into());
            }
            let secret = K::decapsulate(&key, &ct).map_err(|e| format!("decapsulate: {e}"))?;
            if secret.expose_secret().as_slice() != decode("K", &case.k)?.as_slice() {
                return Err("the decapsulated secret differs from K".into());
            }
            totals.valid_matched += 1;
        }
        "invalid" if case.comment.starts_with("Private key too") => {
            if make_key(&seed).err() != Some(Error::Rejected) {
                return Err("a seed of the wrong length must be Rejected".into());
            }
            totals.invalid_refused_at_key += 1;
        }
        "invalid" if case.comment.starts_with("Ciphertext too") => {
            let key = make_key(&seed).map_err(|e| format!("the seed was refused: {e}"))?;
            if K::decapsulate(&key, &ct).err() != Some(Error::Rejected) {
                return Err("a ciphertext of the wrong length must be Rejected".into());
            }
            totals.invalid_refused_at_ciphertext += 1;
        }
        other => {
            return Err(format!(
                "result `{other}` with comment `{}`: no rule for it",
                case.comment
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct MlKemKeygenCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(default)]
    comment: String,
    seed: String,
    ek: String,
    dk: String,
    result: String,
}

/// One case of an ML-KEM key-generation file: the 64-byte seed `d ‖ z`, the encapsulation key
/// and the expanded decapsulation key it must produce.
#[derive(Debug, Clone)]
pub struct MlKemKeygenVector {
    /// The 64-byte seed `d ‖ z`.
    pub seed: Vec<u8>,
    /// The encapsulation key.
    pub ek: Vec<u8>,
    /// The expanded (FIPS 203) decapsulation key. lunecrypto stores seeds only: this one is
    /// compared by the adapter's `#[cfg(test)]` module through the vendor.
    pub dk: Vec<u8>,
}

/// Parses `mlkem_*_keygen_seed_test.json` (every case must be `valid`).
///
/// # Errors
///
/// A message naming the problem.
pub fn mlkem_keygen_vectors(json: &str, param_set: &str) -> Result<Vec<MlKemKeygenVector>, String> {
    let cases: Vec<MlKemKeygenCase> = mlkem_groups(json, param_set)?;
    cases
        .iter()
        .map(|case| {
            if case.result != "valid" {
                return Err(at(
                    case.tc_id,
                    &case.comment,
                    "a keygen case that is not valid",
                ));
            }
            Ok(MlKemKeygenVector {
                seed: decode("seed", &case.seed)?,
                ek: decode("ek", &case.ek)?,
                dk: decode("dk", &case.dk)?,
            })
        })
        .collect()
}

/// What [`run_mlkem_keygen`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlKemKeygenTotals {
    /// Every case of the file.
    pub cases: usize,
    /// Cases whose encapsulation key matched.
    pub ek_matched: usize,
}

/// Runs an ML-KEM key-generation file against `K` through the SPI: the encapsulation key
/// derived from `seed` must equal `ek`. The expanded `dk` is left to the adapter's
/// `#[cfg(test)]` module.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mlkem_keygen<K: Kem>(
    json: &str,
    param_set: &str,
    make_key: fn(&[u8]) -> Result<K::DecapsulationKey, Error>,
) -> Result<MlKemKeygenTotals, String> {
    let vectors = mlkem_keygen_vectors(json, param_set)?;
    let mut totals = MlKemKeygenTotals::default();
    for (index, vector) in vectors.iter().enumerate() {
        let key = make_key(&vector.seed).map_err(|e| format!("case {index}: seed refused: {e}"))?;
        if K::encapsulation_key(&key).as_bytes() != vector.ek.as_slice() {
            return Err(format!(
                "case {index}: the encapsulation key differs from ek"
            ));
        }
        totals.ek_matched += 1;
        totals.cases += 1;
    }
    if totals.cases == 0 {
        return Err("the file has no cases".into());
    }
    Ok(totals)
}

#[derive(Deserialize)]
struct MlKemEncapsCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(default)]
    comment: String,
    m: String,
    ek: String,
    c: String,
    #[serde(rename = "K")]
    k: String,
    result: String,
}

/// A `valid` case of an ML-KEM encapsulation file: encapsulating under `ek` with the message
/// `m` must give `c` and `k`.
#[derive(Debug, Clone)]
pub struct MlKemEncapsVector {
    /// The 32-byte message (the encapsulation randomness).
    pub m: Vec<u8>,
    /// The encapsulation key.
    pub ek: Vec<u8>,
    /// The ciphertext.
    pub c: Vec<u8>,
    /// The shared secret.
    pub k: Vec<u8>,
}

/// An `invalid` case of an ML-KEM encapsulation file: `ek` must be refused.
#[derive(Debug, Clone)]
pub struct MlKemInvalidEncaps {
    /// The bad encapsulation key bytes (too long, too short, or not reduced).
    pub ek: Vec<u8>,
}

/// The parsed `mlkem_*_encaps_test.json`.
#[derive(Debug, Clone, Default)]
pub struct MlKemEncapsVectors {
    /// `valid` cases: run through the vendor's deterministic entry point by the adapter.
    pub valid: Vec<MlKemEncapsVector>,
    /// `invalid` cases: run through the SPI by [`run_mlkem_encaps`].
    pub invalid: Vec<MlKemInvalidEncaps>,
}

/// Parses `mlkem_*_encaps_test.json`.
///
/// # Errors
///
/// A message naming the problem.
pub fn mlkem_encaps_vectors(json: &str, param_set: &str) -> Result<MlKemEncapsVectors, String> {
    let cases: Vec<MlKemEncapsCase> = mlkem_groups(json, param_set)?;
    let mut vectors = MlKemEncapsVectors::default();
    for case in &cases {
        match case.result.as_str() {
            "valid" => vectors.valid.push(MlKemEncapsVector {
                m: decode("m", &case.m)?,
                ek: decode("ek", &case.ek)?,
                c: decode("c", &case.c)?,
                k: decode("K", &case.k)?,
            }),
            "invalid" => vectors.invalid.push(MlKemInvalidEncaps {
                ek: decode("ek", &case.ek)?,
            }),
            other => {
                return Err(at(
                    case.tc_id,
                    &case.comment,
                    &format!("result `{other}`: no rule for it"),
                ));
            }
        }
    }
    Ok(vectors)
}

/// What [`run_mlkem_encaps`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlKemEncapsTotals {
    /// Every case of the file.
    pub cases: usize,
    /// `invalid` cases of the wrong length, refused when the key is built.
    pub invalid_refused_at_parse: usize,
    /// `invalid` cases of the right length (not reduced, `ModulusOverflow`), refused by
    /// `encapsulate` before it drew any randomness.
    pub invalid_refused_at_check: usize,
    /// `valid` cases that `encapsulate` accepted (their known answers need the vendor's
    /// deterministic entry point and run in the adapter).
    pub valid_accepted: usize,
}

/// Runs an ML-KEM encapsulation file against `K` through the SPI.
///
/// - `invalid`: an encapsulation key of the wrong length is `Rejected` when built; one of
///   the right length is `Rejected` by `encapsulate`, which must not draw any randomness.
/// - `valid`: `encapsulate` accepts the key and returns a ciphertext of `CIPHERTEXT_LEN`
///   bytes. The file's `c` and `K` are checked by the adapter's `#[cfg(test)]` module.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mlkem_encaps<K: Kem>(json: &str, param_set: &str) -> Result<MlKemEncapsTotals, String> {
    let vectors = mlkem_encaps_vectors(json, param_set)?;
    let ek_len = <K::DecapsulationKey as KemKey>::ENCAPSULATION_KEY_LEN;
    let ct_len = <K::DecapsulationKey as KemKey>::CIPHERTEXT_LEN;
    let mut totals = MlKemEncapsTotals::default();
    for (index, vector) in vectors.invalid.iter().enumerate() {
        let parsed = <K::EncapsulationKey as PublicKeyBytes>::try_from_slice(&vector.ek);
        if vector.ek.len() == ek_len {
            let key = parsed.map_err(|e| format!("invalid {index}: length refused: {e}"))?;
            let mut rng = CountingRng::new(FixedRng::new([7u8; 32]));
            if K::encapsulate(&key, &mut rng).err() != Some(Error::Rejected) {
                return Err(format!("invalid {index}: encapsulate must be Rejected"));
            }
            if rng.delivered() != 0 {
                return Err(format!(
                    "invalid {index}: encapsulate drew randomness before the key check"
                ));
            }
            totals.invalid_refused_at_check += 1;
        } else {
            if parsed.err() != Some(Error::Rejected) {
                return Err(format!(
                    "invalid {index}: a key of {} bytes must be Rejected",
                    vector.ek.len()
                ));
            }
            totals.invalid_refused_at_parse += 1;
        }
        totals.cases += 1;
    }
    for (index, vector) in vectors.valid.iter().enumerate() {
        let key = <K::EncapsulationKey as PublicKeyBytes>::try_from_slice(&vector.ek)
            .map_err(|e| format!("valid {index}: key refused: {e}"))?;
        let (ct, _) = K::encapsulate(&key, &mut FixedRng::new([9u8; 32]))
            .map_err(|e| format!("valid {index}: encapsulate: {e}"))?;
        if ct.len() != ct_len {
            return Err(format!("valid {index}: ciphertext of {} bytes", ct.len()));
        }
        totals.valid_accepted += 1;
        totals.cases += 1;
    }
    if totals.cases == 0 {
        return Err("the file has no cases".into());
    }
    Ok(totals)
}

#[derive(Deserialize)]
struct MlKemSemiCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    flags: Vec<String>,
    dk: String,
    c: String,
    #[serde(default, rename = "K")]
    k: String,
    result: String,
}

/// One case of an ML-KEM semi-expanded decapsulation file: an expanded (FIPS 203)
/// decapsulation key, a ciphertext, and the expected shared secret for a `valid` case.
#[derive(Debug, Clone)]
pub struct MlKemSemiExpandedVector {
    /// The expanded decapsulation key (2400 or 3168 bytes when well-formed).
    pub dk: Vec<u8>,
    /// The ciphertext.
    pub c: Vec<u8>,
    /// The expected secret of a `valid` case.
    pub k: Option<Vec<u8>>,
    /// The Wycheproof flags (`IncorrectCiphertextLength`, `IncorrectDecapsulationKeyLength`,
    /// `InvalidDecapsulationKey`, `MalleableCiphertext`).
    pub flags: Vec<String>,
}

/// Parses `mlkem_*_semi_expanded_decaps_test.json`.
///
/// # Errors
///
/// A message naming the problem.
pub fn mlkem_semi_expanded_vectors(
    json: &str,
    param_set: &str,
) -> Result<Vec<MlKemSemiExpandedVector>, String> {
    let cases: Vec<MlKemSemiCase> = mlkem_groups(json, param_set)?;
    cases
        .iter()
        .map(|case| {
            let k = match case.result.as_str() {
                "valid" => Some(decode("K", &case.k)?),
                "invalid" => None,
                other => {
                    return Err(at(
                        case.tc_id,
                        &case.comment,
                        &format!("result `{other}`: no rule for it"),
                    ));
                }
            };
            Ok(MlKemSemiExpandedVector {
                dk: decode("dk", &case.dk)?,
                c: decode("c", &case.c)?,
                k,
                flags: case.flags.clone(),
            })
        })
        .collect()
}

/// What [`run_mlkem_semi_expanded`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlKemSemiExpandedTotals {
    /// Every case of the file.
    pub cases: usize,
    /// Cases whose expanded `dk` was refused: lunecrypto takes no expanded key (out of
    /// scope), so every case is.
    pub refused: usize,
}

/// Runs an ML-KEM semi-expanded file against `K`: lunecrypto holds seeds only, so every
/// expanded `dk` (valid or not) must be refused by `make_key`. The adapter's `#[cfg(test)]`
/// module runs the same cases through the vendor's expanded-key entry points.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mlkem_semi_expanded<K: Kem>(
    json: &str,
    param_set: &str,
    make_key: fn(&[u8]) -> Result<K::DecapsulationKey, Error>,
) -> Result<MlKemSemiExpandedTotals, String> {
    let vectors = mlkem_semi_expanded_vectors(json, param_set)?;
    let mut totals = MlKemSemiExpandedTotals::default();
    for (index, vector) in vectors.iter().enumerate() {
        if make_key(&vector.dk).err() != Some(Error::Rejected) {
            return Err(format!("case {index}: an expanded key must be Rejected"));
        }
        totals.refused += 1;
        totals.cases += 1;
    }
    if totals.cases == 0 {
        return Err("the file has no cases".into());
    }
    Ok(totals)
}

// ---- ML-DSA (FIPS 204) -----------------------------------------------------------------
//
// Three files per parameter set: `verify` (every case runs through the SPI, with the
// context), `sign_seed` and `sign_noseed`. The parsers return plain byte structs so that the
// adapter's `#[cfg(test)]` module can run the signing cases that need the vendor's own entry
// points (the file's `rnd`, a precomputed `mu`, an expanded private key).

#[derive(Deserialize)]
struct MlDsaFile<G> {
    algorithm: String,
    #[serde(rename = "numberOfTests")]
    number_of_tests: usize,
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

#[derive(Deserialize)]
struct MlDsaRawGroup {
    #[serde(default, rename = "publicKey")]
    public_key: Option<String>,
    #[serde(default, rename = "privateSeed")]
    private_seed: Option<String>,
    #[serde(default, rename = "privateKey")]
    private_key: Option<String>,
    tests: Vec<MlDsaRawCase>,
}

#[derive(Deserialize)]
struct MlDsaRawCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    msg: Option<String>,
    #[serde(default)]
    mu: Option<String>,
    #[serde(default)]
    ctx: Option<String>,
    #[serde(default)]
    rnd: Option<String>,
    sig: String,
    result: String,
}

/// One case of an ML-DSA Wycheproof file.
#[derive(Debug, Clone)]
pub struct MlDsaCase {
    /// The message, absent in a case that gives only `mu` (for `Sign_internal`).
    pub msg: Option<Vec<u8>>,
    /// The precomputed `mu`, when the file gives one.
    pub mu: Option<Vec<u8>>,
    /// The context string (empty when the file gives none; may exceed 255 bytes).
    pub ctx: Vec<u8>,
    /// The 32-byte randomness of a hedged signature (absent: the deterministic variant).
    pub rnd: Option<Vec<u8>>,
    /// The signature.
    pub sig: Vec<u8>,
    /// Whether the file calls the case `valid` (otherwise `invalid`).
    pub valid: bool,
    /// The Wycheproof flags.
    pub flags: Vec<String>,
    /// The case's id and comment, for messages.
    pub label: String,
}

impl MlDsaCase {
    /// Whether the case carries the flag.
    #[must_use]
    pub fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }
}

/// One group of an ML-DSA Wycheproof file: a key and the cases under it.
#[derive(Debug, Clone)]
pub struct MlDsaGroup {
    /// `verify` files: the verifying key. `sign_seed`: the private seed. `sign_noseed`: the
    /// expanded private key. Possibly of the wrong length: the file tests that too.
    pub key: Vec<u8>,
    /// The verifying key that goes with a signing key, when the file gives one.
    pub public_key: Option<Vec<u8>>,
    /// The cases.
    pub cases: Vec<MlDsaCase>,
}

fn mldsa_groups(
    json: &str,
    param_set: &str,
    key_of: fn(&MlDsaRawGroup) -> Option<&String>,
) -> Result<Vec<MlDsaGroup>, String> {
    let file: MlDsaFile<MlDsaRawGroup> =
        serde_json::from_str(json).map_err(|e| format!("cannot parse the vector file: {e}"))?;
    if file.algorithm != param_set {
        return Err(format!(
            "the file is for {}, expected {param_set}",
            file.algorithm
        ));
    }
    let in_groups: usize = file.test_groups.iter().map(|g| g.tests.len()).sum();
    check_total(file.number_of_tests, in_groups, in_groups)?;
    let optional = |text: &Option<String>, label: &str| -> Result<Option<Vec<u8>>, String> {
        text.as_ref().map(|t| decode(label, t)).transpose()
    };
    file.test_groups
        .iter()
        .map(|group| {
            let key = key_of(group).ok_or("a group without its key")?;
            let cases = group
                .tests
                .iter()
                .map(|case| {
                    let valid = match case.result.as_str() {
                        "valid" => true,
                        "invalid" => false,
                        other => {
                            return Err(at(
                                case.tc_id,
                                &case.comment,
                                &format!("result `{other}`: no rule for it"),
                            ));
                        }
                    };
                    Ok(MlDsaCase {
                        msg: optional(&case.msg, "msg")?,
                        mu: optional(&case.mu, "mu")?,
                        ctx: optional(&case.ctx, "ctx")?.unwrap_or_default(),
                        rnd: optional(&case.rnd, "rnd")?,
                        sig: decode("sig", &case.sig)?,
                        valid,
                        flags: case.flags.clone(),
                        label: format!("tcId {} ({})", case.tc_id, case.comment),
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            Ok(MlDsaGroup {
                key: decode("key", key)?,
                public_key: optional(&group.public_key, "publicKey")?,
                cases,
            })
        })
        .collect()
}

/// Parses `mldsa_*_verify_test.json`.
///
/// # Errors
///
/// A message naming the problem.
pub fn mldsa_verify_groups(json: &str, param_set: &str) -> Result<Vec<MlDsaGroup>, String> {
    mldsa_groups(json, param_set, |g| g.public_key.as_ref())
}

/// Parses `mldsa_*_sign_seed_test.json`.
///
/// # Errors
///
/// A message naming the problem.
pub fn mldsa_sign_seed_groups(json: &str, param_set: &str) -> Result<Vec<MlDsaGroup>, String> {
    mldsa_groups(json, param_set, |g| g.private_seed.as_ref())
}

/// Parses `mldsa_*_sign_noseed_test.json`.
///
/// # Errors
///
/// A message naming the problem.
pub fn mldsa_sign_noseed_groups(json: &str, param_set: &str) -> Result<Vec<MlDsaGroup>, String> {
    mldsa_groups(json, param_set, |g| g.private_key.as_ref())
}

/// What [`run_mldsa_verify`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaVerifyTotals {
    /// Every case of the file.
    pub cases: usize,
    /// `valid` cases that verified.
    pub valid_matched: usize,
    /// `invalid` cases that were refused by `verify`.
    pub invalid_refused: usize,
    /// `invalid` cases whose verifying key has the wrong length, refused when the key is
    /// built.
    pub invalid_refused_at_key: usize,
}

/// Runs an ML-DSA verification file against `S` through the SPI, with the file's context.
///
/// - `valid`: `verify` returns `Ok`.
/// - `invalid`: `verify` returns `Rejected`; a verifying key of the wrong length (flag
///   `IncorrectPublicKeyLength`) must be `Rejected` when built.
///
/// A case that the SPI accepts but the file calls `invalid`, or the reverse, is an error that
/// stops the run: it is never filtered.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mldsa_verify<S: SignatureScheme>(
    json: &str,
    param_set: &str,
) -> Result<MlDsaVerifyTotals, String> {
    let groups = mldsa_verify_groups(json, param_set)?;
    let mut totals = MlDsaVerifyTotals::default();
    for group in &groups {
        let key = <S::VerifyingKey as PublicKeyBytes>::try_from_slice(&group.key);
        for case in &group.cases {
            let msg = case
                .msg
                .as_deref()
                .ok_or_else(|| format!("{}: no msg", case.label))?;
            match (&key, case.valid) {
                (Err(error), false) if case.has("IncorrectPublicKeyLength") => {
                    if *error != Error::Rejected {
                        return Err(format!(
                            "{}: a key of the wrong length gave {error:?}",
                            case.label
                        ));
                    }
                    totals.invalid_refused_at_key += 1;
                }
                (Err(error), _) => {
                    return Err(format!(
                        "{}: the verifying key of {} bytes was refused ({error:?}) without the flag",
                        case.label,
                        group.key.len()
                    ));
                }
                (Ok(key), true) => {
                    S::verify(key, msg, &case.ctx, &case.sig).map_err(|e| {
                        format!("{}: a valid signature was refused: {e}", case.label)
                    })?;
                    totals.valid_matched += 1;
                }
                (Ok(key), false) => {
                    let verified = S::verify(key, msg, &case.ctx, &case.sig);
                    if verified != Err(Error::Rejected) {
                        return Err(format!(
                            "{}: an invalid signature must be Rejected, got {verified:?}",
                            case.label
                        ));
                    }
                    totals.invalid_refused += 1;
                }
            }
            totals.cases += 1;
        }
    }
    if totals.cases == 0 {
        return Err("the file has no cases".into());
    }
    Ok(totals)
}

/// What [`run_mldsa_sign_seed`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaSignSeedTotals {
    /// Every case of the file.
    pub cases: usize,
    /// Groups whose seed has the wrong length, refused when the key is built.
    pub groups_refused_at_key: usize,
    /// Cases under such a group (`IncorrectPrivateKeyLength`).
    pub cases_refused_at_key: usize,
    /// Groups whose verifying key, derived from the seed, matched `publicKey`.
    pub verifying_keys_matched: usize,
    /// `valid` cases with a message, whose signature verifies through the SPI.
    pub verified: usize,
    /// `valid` cases with only a `mu` (for `Sign_internal`): left to the adapter.
    pub mu_only: usize,
    /// `invalid` cases with a context over 255 bytes: `sign` is `InvalidParameter` and
    /// `verify` is `Rejected`.
    pub invalid_context: usize,
}

/// Runs an ML-DSA `sign_seed` file against `S` through the SPI.
///
/// The key built from `privateSeed` has the verifying key `publicKey`. A seed of the wrong
/// length is `Rejected` by `make_key`. Every `valid` case with a message has a signature that
/// `verify` accepts (with the case's context); the exact signature bytes need the vendor's
/// deterministic or fixed-randomness entry points and are compared by the adapter's
/// `#[cfg(test)]` module. A context over 255 bytes is `InvalidParameter` when signing.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mldsa_sign_seed<S: SignatureScheme>(
    json: &str,
    param_set: &str,
    make_key: fn(&[u8]) -> Result<S::SigningKey, Error>,
) -> Result<MlDsaSignSeedTotals, String> {
    let groups = mldsa_sign_seed_groups(json, param_set)?;
    let mut totals = MlDsaSignSeedTotals::default();
    for group in &groups {
        let key = match make_key(&group.key) {
            Ok(key) => key,
            Err(Error::Rejected) => {
                for case in &group.cases {
                    if case.valid || !case.has("IncorrectPrivateKeyLength") {
                        return Err(format!(
                            "{}: a seed of {} bytes was refused",
                            case.label,
                            group.key.len()
                        ));
                    }
                    totals.cases_refused_at_key += 1;
                    totals.cases += 1;
                }
                totals.groups_refused_at_key += 1;
                continue;
            }
            Err(other) => return Err(format!("a seed was refused with {other:?}")),
        };
        let verifying_key = S::verifying_key(&key);
        if let Some(expected) = &group.public_key {
            if verifying_key.as_bytes() != expected.as_slice() {
                return Err(
                    "the verifying key derived from the seed differs from publicKey".into(),
                );
            }
            totals.verifying_keys_matched += 1;
        }
        for case in &group.cases {
            match (case.valid, &case.msg) {
                (true, Some(msg)) => {
                    S::verify(&verifying_key, msg, &case.ctx, &case.sig).map_err(|e| {
                        format!("{}: the file's signature was refused: {e}", case.label)
                    })?;
                    totals.verified += 1;
                }
                (true, None) if case.mu.is_some() => totals.mu_only += 1,
                (false, Some(msg)) if case.has("InvalidContext") => {
                    let mut rng = FixedRng::new([1u8; 32]);
                    if S::sign(&key, msg, &case.ctx, &mut rng) != Err(Error::InvalidParameter) {
                        return Err(format!(
                            "{}: an over-long context must be InvalidParameter",
                            case.label
                        ));
                    }
                    if S::verify(&verifying_key, msg, &case.ctx, &case.sig) != Err(Error::Rejected)
                    {
                        return Err(format!(
                            "{}: an over-long context must be Rejected",
                            case.label
                        ));
                    }
                    totals.invalid_context += 1;
                }
                _ => return Err(format!("{}: no rule for this case", case.label)),
            }
            totals.cases += 1;
        }
    }
    if totals.cases == 0 {
        return Err("the file has no cases".into());
    }
    Ok(totals)
}

/// What [`run_mldsa_sign_noseed`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaSignNoseedTotals {
    /// Every case of the file.
    pub cases: usize,
    /// Groups whose expanded private key was refused: lunecrypto holds seeds only, so every
    /// expanded key is out of scope.
    pub groups_refused: usize,
    /// `valid` cases with a message and the group's verifying key, whose signature verifies
    /// through the SPI.
    pub verified: usize,
    /// Other `valid` cases (a `mu` only, or no verifying key): left to the adapter.
    pub valid_left_to_the_adapter: usize,
    /// `invalid` cases (a key of the wrong length, an out-of-range key, an over-long
    /// context): about expanded keys or contexts, counted.
    pub invalid_counted: usize,
}

/// Runs an ML-DSA `sign_noseed` file (expanded private keys) against `S` through the SPI.
///
/// lunecrypto takes a seed only, so each group's expanded key must be refused by `make_key`
/// (out of scope, counted). The signatures themselves are real: each `valid` case with a
/// message and a verifying key must verify through the SPI. The adapter's `#[cfg(test)]`
/// module signs with the vendor's expanded-key constructor.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mldsa_sign_noseed<S: SignatureScheme>(
    json: &str,
    param_set: &str,
    make_key: fn(&[u8]) -> Result<S::SigningKey, Error>,
) -> Result<MlDsaSignNoseedTotals, String> {
    let groups = mldsa_sign_noseed_groups(json, param_set)?;
    let mut totals = MlDsaSignNoseedTotals::default();
    for group in &groups {
        if make_key(&group.key).err() != Some(Error::Rejected) {
            return Err(format!(
                "an expanded key of {} bytes must be Rejected",
                group.key.len()
            ));
        }
        totals.groups_refused += 1;
        let verifying_key = group
            .public_key
            .as_deref()
            .map(<S::VerifyingKey as PublicKeyBytes>::try_from_slice)
            .transpose()
            .map_err(|e| format!("publicKey refused: {e}"))?;
        for case in &group.cases {
            match (case.valid, &case.msg, &verifying_key) {
                (true, Some(msg), Some(key)) => {
                    S::verify(key, msg, &case.ctx, &case.sig).map_err(|e| {
                        format!("{}: the file's signature was refused: {e}", case.label)
                    })?;
                    totals.verified += 1;
                }
                (true, _, _) => totals.valid_left_to_the_adapter += 1,
                (false, _, _) => totals.invalid_counted += 1,
            }
            totals.cases += 1;
        }
    }
    if totals.cases == 0 {
        return Err("the file has no cases".into());
    }
    Ok(totals)
}
