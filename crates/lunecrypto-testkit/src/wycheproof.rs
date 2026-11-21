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
use lunecrypto_core::kdf::{Hkdf, HkdfPrk};
use lunecrypto_core::kex::KeyAgreement;
use lunecrypto_core::mac::{Mac, MacKey};
use lunecrypto_core::sign::SignatureScheme;
use lunecrypto_core::{Error, PublicKeyBytes, SecretVec};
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
