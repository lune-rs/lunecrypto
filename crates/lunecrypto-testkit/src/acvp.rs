//! Runner over the vendored ACVP-Server SHA-2 files (`SHA2-256-1.0`, `SHA2-512-1.0`,
//! `internalProjection.json`; D32).
//!
//! - **AFT** (functional): every message is hashed and compared to `md`.
//! - **MCT** (Monte Carlo): the chained 100 × 1000 algorithm of the ACVP SHA specification
//!   (usnistgov/ACVP `src/sha/sections/04-testtypes.adoc`, "SHA-1 and SHA-2 Standard /
//!   Alternate Monte Carlo Test"), for the group's `mctVersion`. All 100 outputs are
//!   compared to `resultsArray`.
//! - **LDT** (large data, 8 to 64 GiB messages): M1 has no streaming hash, so these are
//!   counted, their structure is checked, and the count is asserted against the file. They
//!   become runnable when a streaming hash lands.
//!
//! The runner ends by checking the group and case counts, so a parser that reads zero cases
//! fails.
//!
//! [`run_sha3_256`] does the same for the `SHA3-256-2.0` file (usnistgov/ACVP
//! `src/sha3/sections/04-testtypes.adoc`, "SHA-3 Standard Monte Carlo Test"). SHA-3 AFT
//! messages are bit strings: those whose `len` is not a multiple of 8 cannot be passed to
//! the byte-oriented `Hash` SPI and are counted, with their structure checked.

use lunecrypto_core::hash::Hash;
use lunecrypto_core::kem::{Kem, KemKey};
use lunecrypto_core::sign::SignatureScheme;
use lunecrypto_core::{Error, PublicKeyBytes};
use serde::Deserialize;
use serde_json::Value;

use crate::rng::{CountingRng, FixedRng};

/// What the runner did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ShaTotals {
    /// AFT messages hashed and matched.
    pub aft: usize,
    /// MCT test cases run (each checks 100 chained outputs).
    pub mct_tests: usize,
    /// MCT outputs compared (100 per test case).
    pub mct_outputs: usize,
    /// LDT cases counted but not run.
    pub ldt_counted: usize,
}

#[derive(Deserialize)]
struct File {
    algorithm: String,
    #[serde(rename = "testGroups")]
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    #[serde(rename = "digestSize")]
    digest_size: String,
    #[serde(rename = "mctVersion")]
    mct_version: String,
    #[serde(rename = "testType")]
    test_type: String,
    tests: Vec<Value>,
}

/// A JSON field that ACVP writes as a number in some places and as a string in others.
fn number(case: &Value, field: &str) -> Result<u64, String> {
    match case.get(field) {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| format!("{field}: not an unsigned integer")),
        Some(Value::String(s)) => s
            .parse()
            .map_err(|_| format!("{field}: `{s}` is not an integer")),
        _ => Err(format!("{field}: missing")),
    }
}

fn text<'a>(case: &'a Value, field: &str) -> Result<&'a str, String> {
    case.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{field}: missing or not a string"))
}

fn bytes(case: &Value, field: &str) -> Result<Vec<u8>, String> {
    hex::decode(text(case, field)?).map_err(|e| format!("{field}: not hex: {e}"))
}

fn tc_id(case: &Value) -> u64 {
    number(case, "tcId").unwrap_or(0)
}

/// Runs a SHA-2 ACVP file against `H`; `digest_bits` is 256 or 512.
///
/// # Errors
///
/// A message naming the failing case, or the disagreeing totals.
pub fn run_sha2<H: Hash>(
    json: &str,
    algorithm: &str,
    digest_bits: usize,
) -> Result<ShaTotals, String> {
    let file: File =
        serde_json::from_str(json).map_err(|e| format!("cannot parse the vector file: {e}"))?;
    if file.algorithm != algorithm {
        return Err(format!(
            "expected algorithm {algorithm}, the file says {}",
            file.algorithm
        ));
    }
    let mut totals = ShaTotals::default();
    let mut in_groups = 0usize;
    for group in &file.test_groups {
        if group.digest_size != digest_bits.to_string() {
            return Err(format!(
                "group digestSize {} is not {digest_bits}",
                group.digest_size
            ));
        }
        in_groups += group.tests.len();
        for case in &group.tests {
            let result = match group.test_type.as_str() {
                "AFT" => run_aft::<H>(case, digest_bits).map(|()| totals.aft += 1),
                "MCT" => run_mct::<H>(case, &group.mct_version, digest_bits).map(|outputs| {
                    totals.mct_tests += 1;
                    totals.mct_outputs += outputs;
                }),
                "LDT" => check_ldt(case, digest_bits).map(|()| totals.ldt_counted += 1),
                other => Err(format!("unknown testType `{other}`: no rule for it")),
            };
            result.map_err(|m| format!("tcId {} ({}): {m}", tc_id(case), group.test_type))?;
        }
    }
    let run = totals.aft + totals.mct_tests + totals.ldt_counted;
    if in_groups == 0 || run != in_groups {
        return Err(format!(
            "totals disagree: the file holds {in_groups} cases, the runner handled {run}"
        ));
    }
    Ok(totals)
}

fn run_aft<H: Hash>(case: &Value, digest_bits: usize) -> Result<(), String> {
    let msg = bytes(case, "msg")?;
    let len = number(case, "len")?;
    if len % 8 != 0 || usize::try_from(len / 8) != Ok(msg.len()) {
        return Err(format!(
            "len {len} bits does not match a whole-byte message of {} bytes",
            msg.len()
        ));
    }
    let expected = bytes(case, "md")?;
    if expected.len() * 8 != digest_bits {
        return Err("md has the wrong length".into());
    }
    if H::digest(&msg).as_ref() != expected.as_slice() {
        return Err("digest differs from md".into());
    }
    Ok(())
}

/// The ACVP Monte Carlo test. Returns the number of outputs compared (100).
fn run_mct<H: Hash>(case: &Value, version: &str, digest_bits: usize) -> Result<usize, String> {
    let alternate = match version {
        "standard" => false,
        "alternate" => true,
        other => return Err(format!("unknown mctVersion `{other}`")),
    };
    let mut seed = bytes(case, "msg")?;
    if u64::try_from(seed.len() * 8) != Ok(number(case, "len")?) {
        return Err("len does not match msg".into());
    }
    let initial_len = seed.len();
    let results = case
        .get("resultsArray")
        .and_then(Value::as_array)
        .ok_or("resultsArray: missing")?;
    if results.len() != 100 {
        return Err(format!(
            "resultsArray has {} entries, expected 100",
            results.len()
        ));
    }
    for (j, expected) in results.iter().enumerate() {
        let (mut a, mut b, mut c) = (seed.clone(), seed.clone(), seed.clone());
        let mut md = Vec::new();
        for _ in 0..1000 {
            let mut message = Vec::with_capacity(a.len() + b.len() + c.len());
            message.extend_from_slice(&a);
            message.extend_from_slice(&b);
            message.extend_from_slice(&c);
            if alternate {
                // Keep the leftmost INITIAL_SEED_LENGTH bits, or pad with zero bits.
                message.resize(initial_len, 0);
            }
            md = H::digest(&message).as_ref().to_vec();
            a = std::mem::take(&mut b);
            b = std::mem::take(&mut c);
            c.clone_from(&md);
        }
        if bytes(expected, "md")? != md {
            return Err(format!("MCT output {j} differs from md"));
        }
        if number(expected, "outLen")? != u64::try_from(digest_bits).map_err(|e| e.to_string())? {
            return Err(format!("MCT output {j}: outLen is not {digest_bits}"));
        }
        seed = md;
    }
    Ok(results.len())
}

/// Checks the structure of a large-data case. The message itself (8 to 64 GiB) is not
/// hashed: M1 has no streaming hash.
fn check_ldt(case: &Value, digest_bits: usize) -> Result<(), String> {
    let large = case.get("largeMsg").ok_or("largeMsg: missing")?;
    let content = bytes(large, "content")?;
    let content_bits = number(large, "contentLength")?;
    let full_bits = number(large, "fullLength")?;
    if u64::try_from(content.len() * 8) != Ok(content_bits) || content_bits == 0 {
        return Err("content does not match contentLength".into());
    }
    if text(large, "expansionTechnique")? != "repeating" || full_bits % content_bits != 0 {
        return Err(
            "unknown expansionTechnique, or fullLength is not a multiple of contentLength".into(),
        );
    }
    if bytes(case, "md")?.len() * 8 != digest_bits {
        return Err("md has the wrong length".into());
    }
    Ok(())
}

/// What [`run_sha3_256`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Sha3Totals {
    /// AFT messages of a whole number of bytes, hashed and matched.
    pub aft_run: usize,
    /// AFT messages whose bit length is not a multiple of 8: structure checked, not hashed
    /// (the SPI takes bytes).
    pub aft_bits_counted: usize,
    /// MCT test cases run (each checks 100 chained outputs).
    pub mct_tests: usize,
    /// MCT outputs compared (100 per test case).
    pub mct_outputs: usize,
    /// LDT cases counted but not run (no streaming hash).
    pub ldt_counted: usize,
}

#[derive(Deserialize)]
struct Sha3File {
    algorithm: String,
    #[serde(rename = "testGroups")]
    test_groups: Vec<Sha3Group>,
}

#[derive(Deserialize)]
struct Sha3Group {
    #[serde(rename = "mctVersion")]
    mct_version: String,
    #[serde(rename = "testType")]
    test_type: String,
    tests: Vec<Value>,
}

/// Runs the ACVP `SHA3-256` file against `H` (a 256-bit hash).
///
/// # Errors
///
/// A message naming the failing case, or the disagreeing totals.
pub fn run_sha3_256<H: Hash>(json: &str) -> Result<Sha3Totals, String> {
    const DIGEST_BITS: usize = 256;
    let file: Sha3File =
        serde_json::from_str(json).map_err(|e| format!("cannot parse the vector file: {e}"))?;
    if file.algorithm != "SHA3-256" {
        return Err(format!(
            "expected algorithm SHA3-256, the file says {}",
            file.algorithm
        ));
    }
    let mut totals = Sha3Totals::default();
    let mut in_groups = 0usize;
    for group in &file.test_groups {
        in_groups += group.tests.len();
        for case in &group.tests {
            let result = match group.test_type.as_str() {
                "AFT" => run_sha3_aft::<H>(case, &mut totals),
                "MCT" => run_sha3_mct::<H>(case, &group.mct_version, DIGEST_BITS).map(|outputs| {
                    totals.mct_tests += 1;
                    totals.mct_outputs += outputs;
                }),
                "LDT" => check_ldt(case, DIGEST_BITS).map(|()| totals.ldt_counted += 1),
                other => Err(format!("unknown testType `{other}`: no rule for it")),
            };
            result.map_err(|m| format!("tcId {} ({}): {m}", tc_id(case), group.test_type))?;
        }
    }
    let run = totals.aft_run + totals.aft_bits_counted + totals.mct_tests + totals.ldt_counted;
    if in_groups == 0 || run != in_groups {
        return Err(format!(
            "totals disagree: the file holds {in_groups} cases, the runner handled {run}"
        ));
    }
    Ok(totals)
}

fn run_sha3_aft<H: Hash>(case: &Value, totals: &mut Sha3Totals) -> Result<(), String> {
    let msg = bytes(case, "msg")?;
    let len = number(case, "len")?;
    let len_usize = usize::try_from(len).map_err(|e| e.to_string())?;
    // The message carries ceil(len / 8) bytes; the unused low bits of the last byte are
    // padding.
    if msg.len() != len_usize.div_ceil(8) {
        return Err(format!(
            "len {len} bits does not match a message of {} bytes",
            msg.len()
        ));
    }
    let expected = bytes(case, "md")?;
    if expected.len() != 32 {
        return Err("md has the wrong length".into());
    }
    if len % 8 != 0 {
        totals.aft_bits_counted += 1;
        return Ok(());
    }
    if H::digest(&msg).as_ref() != expected.as_slice() {
        return Err("digest differs from md".into());
    }
    totals.aft_run += 1;
    Ok(())
}

/// The ACVP SHA-3 standard Monte Carlo test: `MD[i] = SHA3(MD[i-1])` for 1000 steps per
/// output, the last of which seeds the next output. Returns the number of outputs
/// compared (100). Only the `standard` version has a rule here; the file uses nothing else.
fn run_sha3_mct<H: Hash>(case: &Value, version: &str, digest_bits: usize) -> Result<usize, String> {
    if version != "standard" {
        return Err(format!("mctVersion `{version}`: no rule for it"));
    }
    let mut seed = bytes(case, "msg")?;
    if u64::try_from(seed.len() * 8) != Ok(number(case, "len")?) {
        return Err("len does not match msg".into());
    }
    let results = case
        .get("resultsArray")
        .and_then(Value::as_array)
        .ok_or("resultsArray: missing")?;
    if results.len() != 100 {
        return Err(format!(
            "resultsArray has {} entries, expected 100",
            results.len()
        ));
    }
    for (j, expected) in results.iter().enumerate() {
        let mut md = seed;
        for _ in 0..1000 {
            md = H::digest(&md).as_ref().to_vec();
        }
        if bytes(expected, "md")? != md {
            return Err(format!("MCT output {j} differs from md"));
        }
        if number(expected, "outLen")? != u64::try_from(digest_bits).map_err(|e| e.to_string())? {
            return Err(format!("MCT output {j}: outLen is not {digest_bits}"));
        }
        seed = md;
    }
    Ok(results.len())
}

// ---- ML-KEM (FIPS 203) -----------------------------------------------------------------
//
// `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`, each with groups for ML-KEM-512,
// -768 and -1024. A runner takes one parameter set; the groups of ML-KEM-512 (not offered)
// and of the other offered set are counted, so that every group of the file is accounted for
// and the totals can be checked against the file's case count.

/// How the cases of an ML-KEM ACVP file split for one parameter set.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlKemAcvpScope {
    /// Cases of the requested parameter set.
    pub in_set: usize,
    /// Cases of ML-KEM-512, which lunecrypto does not offer: counted, not run.
    pub out_of_scope: usize,
    /// Cases of the other offered parameter set: run by that set's own test.
    pub other_set: usize,
}

impl MlKemAcvpScope {
    fn add(&mut self, group_set: &str, requested: &str, cases: usize) -> Result<(), String> {
        match group_set {
            set if set == requested => self.in_set += cases,
            "ML-KEM-512" => self.out_of_scope += cases,
            "ML-KEM-768" | "ML-KEM-1024" => self.other_set += cases,
            other => return Err(format!("unknown parameterSet `{other}`")),
        }
        Ok(())
    }

    /// Every case of the file, whatever its parameter set.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.in_set + self.out_of_scope + self.other_set
    }
}

#[derive(Deserialize)]
struct MlKemFile {
    algorithm: String,
    mode: String,
    #[serde(rename = "testGroups")]
    test_groups: Vec<MlKemGroup>,
}

#[derive(Deserialize)]
struct MlKemGroup {
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "testType")]
    test_type: String,
    #[serde(default)]
    function: String,
    tests: Vec<Value>,
}

fn mlkem_file(json: &str, mode: &str) -> Result<MlKemFile, String> {
    let file: MlKemFile =
        serde_json::from_str(json).map_err(|e| format!("cannot parse the vector file: {e}"))?;
    if file.algorithm != "ML-KEM" || file.mode != mode {
        return Err(format!(
            "expected ML-KEM {mode}, the file says {} {}",
            file.algorithm, file.mode
        ));
    }
    Ok(file)
}

/// A key-generation case: the seed `d ‖ z` (64 bytes), the encapsulation key and the expanded
/// decapsulation key it must produce.
#[derive(Debug, Clone)]
pub struct MlKemAcvpKeygen {
    /// `d ‖ z`.
    pub seed: Vec<u8>,
    /// The encapsulation key.
    pub ek: Vec<u8>,
    /// The expanded decapsulation key (compared by the adapter through the vendor).
    pub dk: Vec<u8>,
}

/// Parses `ML-KEM-keyGen-FIPS203` for one parameter set.
///
/// # Errors
///
/// A message naming the problem.
pub fn mlkem_keygen_cases(
    json: &str,
    param_set: &str,
) -> Result<(Vec<MlKemAcvpKeygen>, MlKemAcvpScope), String> {
    let file = mlkem_file(json, "keyGen")?;
    let mut scope = MlKemAcvpScope::default();
    let mut cases = Vec::new();
    for group in &file.test_groups {
        if group.test_type != "AFT" {
            return Err(format!(
                "unknown testType `{}`: no rule for it",
                group.test_type
            ));
        }
        scope.add(&group.parameter_set, param_set, group.tests.len())?;
        if group.parameter_set != param_set {
            continue;
        }
        for case in &group.tests {
            let mut seed = bytes(case, "d")?;
            seed.extend_from_slice(&bytes(case, "z")?);
            cases.push(MlKemAcvpKeygen {
                seed,
                ek: bytes(case, "ek")?,
                dk: bytes(case, "dk")?,
            });
        }
    }
    Ok((cases, scope))
}

/// What [`run_mlkem_keygen_acvp`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlKemKeygenAcvpTotals {
    /// Where the file's cases went.
    pub scope: MlKemAcvpScope,
    /// Cases whose encapsulation key matched through the SPI.
    pub ek_matched: usize,
}

/// Runs `ML-KEM-keyGen-FIPS203` for one parameter set through the SPI: the encapsulation key
/// derived from `d ‖ z` must equal `ek`. The expanded `dk` is left to the adapter.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mlkem_keygen_acvp<K: Kem>(
    json: &str,
    param_set: &str,
    make_key: fn(&[u8]) -> Result<K::DecapsulationKey, Error>,
) -> Result<MlKemKeygenAcvpTotals, String> {
    let (cases, scope) = mlkem_keygen_cases(json, param_set)?;
    let mut totals = MlKemKeygenAcvpTotals {
        scope,
        ek_matched: 0,
    };
    for (index, case) in cases.iter().enumerate() {
        let key = make_key(&case.seed).map_err(|e| format!("case {index}: seed refused: {e}"))?;
        if K::encapsulation_key(&key).as_bytes() != case.ek.as_slice() {
            return Err(format!(
                "case {index}: the encapsulation key differs from ek"
            ));
        }
        totals.ek_matched += 1;
    }
    if scope.in_set == 0 || totals.ek_matched != scope.in_set {
        return Err(format!(
            "totals disagree: {} cases for {param_set}, {} matched",
            scope.in_set, totals.ek_matched
        ));
    }
    Ok(totals)
}

/// An encapsulation case: encapsulating under `ek` with `m` gives `c` and `k`.
#[derive(Debug, Clone)]
pub struct MlKemAcvpEncaps {
    /// The encapsulation key.
    pub ek: Vec<u8>,
    /// The 32-byte message.
    pub m: Vec<u8>,
    /// The ciphertext.
    pub c: Vec<u8>,
    /// The shared secret.
    pub k: Vec<u8>,
}

/// A decapsulation case under an expanded key.
#[derive(Debug, Clone)]
pub struct MlKemAcvpDecaps {
    /// The expanded decapsulation key.
    pub dk: Vec<u8>,
    /// The ciphertext.
    pub c: Vec<u8>,
    /// The expected shared secret (the implicit-rejection secret for a modified ciphertext).
    pub k: Vec<u8>,
}

/// A decapsulation-key check: does the expanded key pass FIPS 203 section 7.3?
#[derive(Debug, Clone)]
pub struct MlKemAcvpDkCheck {
    /// The expanded decapsulation key.
    pub dk: Vec<u8>,
    /// The file's verdict.
    pub test_passed: bool,
}

/// An encapsulation-key check: does the key pass FIPS 203 section 7.2?
#[derive(Debug, Clone)]
pub struct MlKemAcvpEkCheck {
    /// The encapsulation key.
    pub ek: Vec<u8>,
    /// The file's verdict.
    pub test_passed: bool,
}

/// The parsed `ML-KEM-encapDecap-FIPS203` cases of one parameter set.
#[derive(Debug, Clone, Default)]
pub struct MlKemAcvpEncapDecap {
    /// Where the file's cases went.
    pub scope: MlKemAcvpScope,
    /// `encapsulation` cases: run by the adapter with the vendor's deterministic entry point.
    pub encaps: Vec<MlKemAcvpEncaps>,
    /// `decapsulation` cases: run by the adapter through the vendor's expanded constructor.
    pub decaps: Vec<MlKemAcvpDecaps>,
    /// `decapsulationKeyCheck` cases: run by the adapter through the same constructor.
    pub dk_checks: Vec<MlKemAcvpDkCheck>,
    /// `encapsulationKeyCheck` cases: run through the SPI by [`run_mlkem_encap_decap_acvp`].
    pub ek_checks: Vec<MlKemAcvpEkCheck>,
}

fn test_passed(case: &Value) -> Result<bool, String> {
    case.get("testPassed")
        .and_then(Value::as_bool)
        .ok_or_else(|| "testPassed: missing or not a boolean".into())
}

/// Parses `ML-KEM-encapDecap-FIPS203` for one parameter set.
///
/// # Errors
///
/// A message naming the problem.
pub fn mlkem_encap_decap_cases(json: &str, param_set: &str) -> Result<MlKemAcvpEncapDecap, String> {
    let file = mlkem_file(json, "encapDecap")?;
    let mut out = MlKemAcvpEncapDecap::default();
    for group in &file.test_groups {
        out.scope
            .add(&group.parameter_set, param_set, group.tests.len())?;
        if group.parameter_set != param_set {
            continue;
        }
        for case in &group.tests {
            let tc = tc_id(case);
            let parsed: Result<(), String> =
                match (group.test_type.as_str(), group.function.as_str()) {
                    ("AFT", "encapsulation") => bytes(case, "ek").and_then(|ek| {
                        out.encaps.push(MlKemAcvpEncaps {
                            ek,
                            m: bytes(case, "m")?,
                            c: bytes(case, "c")?,
                            k: bytes(case, "k")?,
                        });
                        Ok(())
                    }),
                    ("VAL", "decapsulation") => bytes(case, "dk").and_then(|dk| {
                        out.decaps.push(MlKemAcvpDecaps {
                            dk,
                            c: bytes(case, "c")?,
                            k: bytes(case, "k")?,
                        });
                        Ok(())
                    }),
                    ("VAL", "decapsulationKeyCheck") => bytes(case, "dk").and_then(|dk| {
                        out.dk_checks.push(MlKemAcvpDkCheck {
                            dk,
                            test_passed: test_passed(case)?,
                        });
                        Ok(())
                    }),
                    ("VAL", "encapsulationKeyCheck") => bytes(case, "ek").and_then(|ek| {
                        out.ek_checks.push(MlKemAcvpEkCheck {
                            ek,
                            test_passed: test_passed(case)?,
                        });
                        Ok(())
                    }),
                    (kind, function) => Err(format!(
                        "testType {kind} function `{function}`: no rule for it"
                    )),
                };
            parsed.map_err(|m| format!("tcId {tc}: {m}"))?;
        }
    }
    Ok(out)
}

/// What [`run_mlkem_encap_decap_acvp`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlKemEncapDecapAcvpTotals {
    /// Where the file's cases went.
    pub scope: MlKemAcvpScope,
    /// `encapsulationKeyCheck` cases with `testPassed` true that `encapsulate` accepted.
    pub ek_check_accepted: usize,
    /// `encapsulationKeyCheck` cases with `testPassed` false that were refused, without any
    /// randomness drawn.
    pub ek_check_refused: usize,
    /// `encapsulation`, `decapsulation` and `decapsulationKeyCheck` cases: they need the
    /// vendor's own entry points and run in the adapter's `#[cfg(test)]` module.
    pub left_to_the_adapter: usize,
}

/// Runs `ML-KEM-encapDecap-FIPS203` for one parameter set through the SPI: each
/// `encapsulationKeyCheck` is `Ok` from `encapsulate` exactly when `testPassed`, and `Rejected`
/// (with no randomness drawn, even for a key of the wrong length) otherwise. The other
/// functions need an expanded key or fixed encapsulation randomness: they are counted here and
/// run by the adapter.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mlkem_encap_decap_acvp<K: Kem>(
    json: &str,
    param_set: &str,
) -> Result<MlKemEncapDecapAcvpTotals, String> {
    let cases = mlkem_encap_decap_cases(json, param_set)?;
    let ek_len = <K::DecapsulationKey as KemKey>::ENCAPSULATION_KEY_LEN;
    let mut totals = MlKemEncapDecapAcvpTotals {
        scope: cases.scope,
        ..MlKemEncapDecapAcvpTotals::default()
    };
    for (index, case) in cases.ek_checks.iter().enumerate() {
        let parsed = <K::EncapsulationKey as PublicKeyBytes>::try_from_slice(&case.ek);
        let mut rng = CountingRng::new(FixedRng::new([3u8; 32]));
        let outcome = parsed.and_then(|key| K::encapsulate(&key, &mut rng));
        match (case.test_passed, outcome) {
            (true, Ok(_)) if case.ek.len() == ek_len => totals.ek_check_accepted += 1,
            (false, Err(Error::Rejected)) if rng.delivered() == 0 => totals.ek_check_refused += 1,
            (expected, other) => {
                return Err(format!(
                    "ek check {index}: testPassed {expected}, encapsulate gave {:?} after {} bytes drawn",
                    other.map(|_| ()),
                    rng.delivered()
                ));
            }
        }
    }
    totals.left_to_the_adapter = cases.encaps.len() + cases.decaps.len() + cases.dk_checks.len();
    let run = totals.ek_check_accepted + totals.ek_check_refused + totals.left_to_the_adapter;
    if cases.scope.in_set == 0 || run != cases.scope.in_set {
        return Err(format!(
            "totals disagree: {} cases for {param_set}, the runner handled {run}",
            cases.scope.in_set
        ));
    }
    Ok(totals)
}

// ---- ML-DSA (FIPS 204) -----------------------------------------------------------------
//
// `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204` and `ML-DSA-sigVer-FIPS204`, with groups
// for ML-DSA-44, -65 and -87. A runner takes one parameter set. The groups of the other sets
// are counted, and so are the HashML-DSA (`preHash`) groups: lunecrypto offers the pure
// signature only. Every group is accounted for, and the totals are checked against the file.

/// How the cases of an ML-DSA ACVP file split for one parameter set.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaAcvpScope {
    /// Cases of the requested parameter set (pure, internal and external-mu interfaces).
    pub in_set: usize,
    /// HashML-DSA (`preHash`) cases of the requested set: not offered, counted.
    pub prehash_counted: usize,
    /// Cases of ML-DSA-44 when ML-DSA-65 or -87 is requested: counted here, run by the
    /// ML-DSA-44 tests. Zero when ML-DSA-44 is requested.
    pub out_of_scope: usize,
    /// Cases of the other parameter sets (ML-DSA-65 or -87): run by those sets' own tests.
    pub other_set: usize,
}

impl MlDsaAcvpScope {
    fn add(
        &mut self,
        group_set: &str,
        requested: &str,
        prehash: bool,
        cases: usize,
    ) -> Result<bool, String> {
        match group_set {
            set if set == requested && prehash => self.prehash_counted += cases,
            set if set == requested => {
                self.in_set += cases;
                return Ok(true);
            }
            "ML-DSA-44" => self.out_of_scope += cases,
            "ML-DSA-65" | "ML-DSA-87" => self.other_set += cases,
            other => return Err(format!("unknown parameterSet `{other}`")),
        }
        Ok(false)
    }

    /// Every case of the file, whatever its parameter set.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.in_set + self.prehash_counted + self.out_of_scope + self.other_set
    }
}

#[derive(Deserialize)]
struct MlDsaFile {
    algorithm: String,
    mode: String,
    #[serde(rename = "testGroups")]
    test_groups: Vec<MlDsaAcvpGroup>,
}

#[derive(Deserialize)]
struct MlDsaAcvpGroup {
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(default, rename = "preHash")]
    pre_hash: String,
    #[serde(default, rename = "signatureInterface")]
    interface: String,
    #[serde(default, rename = "externalMu")]
    external_mu: bool,
    #[serde(default)]
    deterministic: bool,
    tests: Vec<Value>,
}

fn mldsa_file(json: &str, mode: &str) -> Result<MlDsaFile, String> {
    let file: MlDsaFile =
        serde_json::from_str(json).map_err(|e| format!("cannot parse the vector file: {e}"))?;
    if file.algorithm != "ML-DSA" || file.mode != mode {
        return Err(format!(
            "expected ML-DSA {mode}, the file says {} {}",
            file.algorithm, file.mode
        ));
    }
    Ok(file)
}

fn optional_bytes(case: &Value, field: &str) -> Result<Option<Vec<u8>>, String> {
    match case.get(field) {
        None => Ok(None),
        Some(_) => bytes(case, field).map(Some),
    }
}

/// A key-generation case: the 32-byte seed, the verifying key and the expanded signing key.
#[derive(Debug, Clone)]
pub struct MlDsaAcvpKeygen {
    /// The seed `ξ`.
    pub seed: Vec<u8>,
    /// The verifying key.
    pub pk: Vec<u8>,
    /// The expanded signing key (compared by the adapter through the vendor).
    pub sk: Vec<u8>,
}

/// Parses `ML-DSA-keyGen-FIPS204` for one parameter set.
///
/// # Errors
///
/// A message naming the problem.
pub fn mldsa_keygen_cases(
    json: &str,
    param_set: &str,
) -> Result<(Vec<MlDsaAcvpKeygen>, MlDsaAcvpScope), String> {
    let file = mldsa_file(json, "keyGen")?;
    let mut scope = MlDsaAcvpScope::default();
    let mut cases = Vec::new();
    for group in &file.test_groups {
        if !scope.add(&group.parameter_set, param_set, false, group.tests.len())? {
            continue;
        }
        for case in &group.tests {
            cases.push(MlDsaAcvpKeygen {
                seed: bytes(case, "seed")?,
                pk: bytes(case, "pk")?,
                sk: bytes(case, "sk")?,
            });
        }
    }
    Ok((cases, scope))
}

/// What [`run_mldsa_keygen_acvp`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaKeygenAcvpTotals {
    /// Where the file's cases went.
    pub scope: MlDsaAcvpScope,
    /// Cases whose verifying key matched through the SPI.
    pub pk_matched: usize,
}

/// Runs `ML-DSA-keyGen-FIPS204` for one parameter set through the SPI: the verifying key
/// derived from the seed must equal `pk`. The expanded `sk` is left to the adapter.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mldsa_keygen_acvp<S: SignatureScheme>(
    json: &str,
    param_set: &str,
    make_key: fn(&[u8]) -> Result<S::SigningKey, Error>,
) -> Result<MlDsaKeygenAcvpTotals, String> {
    let (cases, scope) = mldsa_keygen_cases(json, param_set)?;
    let mut totals = MlDsaKeygenAcvpTotals {
        scope,
        pk_matched: 0,
    };
    for (index, case) in cases.iter().enumerate() {
        let key = make_key(&case.seed).map_err(|e| format!("case {index}: seed refused: {e}"))?;
        if S::verifying_key(&key).as_bytes() != case.pk.as_slice() {
            return Err(format!("case {index}: the verifying key differs from pk"));
        }
        totals.pk_matched += 1;
    }
    if scope.in_set == 0 || totals.pk_matched != scope.in_set || scope.total() != 75 {
        return Err(format!(
            "totals disagree: {} cases for {param_set} of {}, {} matched",
            scope.in_set,
            scope.total(),
            totals.pk_matched
        ));
    }
    Ok(totals)
}

/// How a case frames its message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaInterface {
    /// FIPS 204 `ML-DSA.Sign`/`Verify` (pure, with a context string).
    External,
    /// `Sign_internal`/`Verify_internal` over the message as given (no framing).
    Internal,
    /// The signature is over a precomputed `mu` (`externalMu`).
    ExternalMu,
}

/// A signature-generation case: the (expanded) signing key, the inputs and the signature the
/// reference implementation made.
#[derive(Debug, Clone)]
pub struct MlDsaAcvpSigGen {
    /// How the message is framed.
    pub interface: MlDsaInterface,
    /// Whether the reference signed deterministically (`rnd` all zero, absent from the case).
    pub deterministic: bool,
    /// The verifying key.
    pub pk: Vec<u8>,
    /// The expanded signing key.
    pub sk: Vec<u8>,
    /// The message (absent for `ExternalMu`).
    pub message: Option<Vec<u8>>,
    /// The precomputed `mu` (`ExternalMu` only).
    pub mu: Option<Vec<u8>>,
    /// The context string (`External` only; empty otherwise).
    pub context: Vec<u8>,
    /// The 32-byte randomness of a hedged signature.
    pub rnd: Option<Vec<u8>>,
    /// The signature.
    pub signature: Vec<u8>,
}

fn interface_of(group: &MlDsaAcvpGroup) -> Result<MlDsaInterface, String> {
    match (group.interface.as_str(), group.external_mu) {
        ("external", false) => Ok(MlDsaInterface::External),
        ("internal", false) => Ok(MlDsaInterface::Internal),
        ("internal", true) => Ok(MlDsaInterface::ExternalMu),
        (other, mu) => Err(format!(
            "signatureInterface `{other}`, externalMu {mu}: no rule for it"
        )),
    }
}

/// The parsed `ML-DSA-sigGen-FIPS204` cases of one parameter set.
#[derive(Debug, Clone, Default)]
pub struct MlDsaAcvpSigGens {
    /// Where the file's cases went.
    pub scope: MlDsaAcvpScope,
    /// The cases of the requested set that lunecrypto's interfaces cover.
    pub cases: Vec<MlDsaAcvpSigGen>,
}

/// Parses `ML-DSA-sigGen-FIPS204` for one parameter set.
///
/// # Errors
///
/// A message naming the problem.
pub fn mldsa_siggen_cases(json: &str, param_set: &str) -> Result<MlDsaAcvpSigGens, String> {
    let file = mldsa_file(json, "sigGen")?;
    let mut out = MlDsaAcvpSigGens::default();
    for group in &file.test_groups {
        let prehash = match group.pre_hash.as_str() {
            "preHash" => true,
            "pure" | "none" => false,
            other => return Err(format!("preHash `{other}`: no rule for it")),
        };
        if !out
            .scope
            .add(&group.parameter_set, param_set, prehash, group.tests.len())?
        {
            continue;
        }
        let interface = interface_of(group)?;
        for case in &group.tests {
            let tc = tc_id(case);
            let parsed = (|| {
                Ok::<_, String>(MlDsaAcvpSigGen {
                    interface,
                    deterministic: group.deterministic,
                    pk: bytes(case, "pk")?,
                    sk: bytes(case, "sk")?,
                    message: optional_bytes(case, "message")?,
                    mu: optional_bytes(case, "mu")?,
                    context: optional_bytes(case, "context")?.unwrap_or_default(),
                    rnd: optional_bytes(case, "rnd")?,
                    signature: bytes(case, "signature")?,
                })
            })()
            .map_err(|m| format!("tcId {tc}: {m}"))?;
            if parsed.deterministic == parsed.rnd.is_some() {
                return Err(format!(
                    "tcId {tc}: `rnd` disagrees with the group's deterministic flag"
                ));
            }
            out.cases.push(parsed);
        }
    }
    Ok(out)
}

/// What [`run_mldsa_siggen_acvp`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaSigGenAcvpTotals {
    /// Where the file's cases went.
    pub scope: MlDsaAcvpScope,
    /// Pure (`external`) cases whose signature verified through the SPI with its context.
    pub external_verified: usize,
    /// `internal` and `externalMu` cases: they need the vendor's internal entry points and
    /// run in the adapter's `#[cfg(test)]` module.
    pub internal_left_to_the_adapter: usize,
}

/// Runs `ML-DSA-sigGen-FIPS204` for one parameter set through the SPI: the signature the
/// reference made for a pure case must verify under `pk` with the case's context. The
/// signing itself (an expanded key, the file's `rnd`) runs in the adapter.
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mldsa_siggen_acvp<S: SignatureScheme>(
    json: &str,
    param_set: &str,
) -> Result<MlDsaSigGenAcvpTotals, String> {
    let parsed = mldsa_siggen_cases(json, param_set)?;
    let mut totals = MlDsaSigGenAcvpTotals {
        scope: parsed.scope,
        ..MlDsaSigGenAcvpTotals::default()
    };
    for (index, case) in parsed.cases.iter().enumerate() {
        match (case.interface, &case.message) {
            (MlDsaInterface::External, Some(message)) => {
                let key = <S::VerifyingKey as PublicKeyBytes>::try_from_slice(&case.pk)
                    .map_err(|e| format!("case {index}: pk refused: {e}"))?;
                S::verify(&key, message, &case.context, &case.signature).map_err(|e| {
                    format!("case {index}: the reference signature was refused: {e}")
                })?;
                totals.external_verified += 1;
            }
            (MlDsaInterface::External, None) => {
                return Err(format!("case {index}: a pure case without a message"));
            }
            _ => totals.internal_left_to_the_adapter += 1,
        }
    }
    if totals.scope.in_set == 0
        || totals.external_verified + totals.internal_left_to_the_adapter != totals.scope.in_set
        || totals.scope.total() != 360
    {
        return Err(format!(
            "totals disagree: {} cases for {param_set} of {}, the runner handled {}",
            totals.scope.in_set,
            totals.scope.total(),
            totals.external_verified + totals.internal_left_to_the_adapter
        ));
    }
    Ok(totals)
}

/// A signature-verification case.
#[derive(Debug, Clone)]
pub struct MlDsaAcvpSigVer {
    /// How the message is framed.
    pub interface: MlDsaInterface,
    /// The file's verdict.
    pub test_passed: bool,
    /// The verifying key.
    pub pk: Vec<u8>,
    /// The message (absent for `ExternalMu`).
    pub message: Option<Vec<u8>>,
    /// The precomputed `mu` (`ExternalMu` only).
    pub mu: Option<Vec<u8>>,
    /// The context string (`External` only; empty otherwise).
    pub context: Vec<u8>,
    /// The signature.
    pub signature: Vec<u8>,
}

/// The parsed `ML-DSA-sigVer-FIPS204` cases of one parameter set.
#[derive(Debug, Clone, Default)]
pub struct MlDsaAcvpSigVers {
    /// Where the file's cases went.
    pub scope: MlDsaAcvpScope,
    /// The cases of the requested set that lunecrypto's interfaces cover.
    pub cases: Vec<MlDsaAcvpSigVer>,
}

/// Parses `ML-DSA-sigVer-FIPS204` for one parameter set.
///
/// # Errors
///
/// A message naming the problem.
pub fn mldsa_sigver_cases(json: &str, param_set: &str) -> Result<MlDsaAcvpSigVers, String> {
    let file = mldsa_file(json, "sigVer")?;
    let mut out = MlDsaAcvpSigVers::default();
    for group in &file.test_groups {
        let prehash = match group.pre_hash.as_str() {
            "preHash" => true,
            "pure" | "none" => false,
            other => return Err(format!("preHash `{other}`: no rule for it")),
        };
        if !out
            .scope
            .add(&group.parameter_set, param_set, prehash, group.tests.len())?
        {
            continue;
        }
        let interface = interface_of(group)?;
        for case in &group.tests {
            let tc = tc_id(case);
            let parsed = (|| {
                Ok::<_, String>(MlDsaAcvpSigVer {
                    interface,
                    test_passed: test_passed(case)?,
                    pk: bytes(case, "pk")?,
                    message: optional_bytes(case, "message")?,
                    mu: optional_bytes(case, "mu")?,
                    context: optional_bytes(case, "context")?.unwrap_or_default(),
                    signature: bytes(case, "signature")?,
                })
            })()
            .map_err(|m| format!("tcId {tc}: {m}"))?;
            out.cases.push(parsed);
        }
    }
    Ok(out)
}

/// What [`run_mldsa_sigver_acvp`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaSigVerAcvpTotals {
    /// Where the file's cases went.
    pub scope: MlDsaAcvpScope,
    /// Pure cases with `testPassed` true that `verify` accepted.
    pub external_accepted: usize,
    /// Pure cases with `testPassed` false that `verify` refused.
    pub external_refused: usize,
    /// `internal` and `externalMu` cases: they run in the adapter's `#[cfg(test)]` module.
    pub internal_left_to_the_adapter: usize,
}

/// Runs `ML-DSA-sigVer-FIPS204` for one parameter set through the SPI: a pure case verifies
/// exactly when `testPassed`, and is `Rejected` otherwise (a key or a signature of the wrong
/// length included).
///
/// # Errors
///
/// A message naming the first failing case, or the disagreeing totals.
pub fn run_mldsa_sigver_acvp<S: SignatureScheme>(
    json: &str,
    param_set: &str,
) -> Result<MlDsaSigVerAcvpTotals, String> {
    let parsed = mldsa_sigver_cases(json, param_set)?;
    let mut totals = MlDsaSigVerAcvpTotals {
        scope: parsed.scope,
        ..MlDsaSigVerAcvpTotals::default()
    };
    for (index, case) in parsed.cases.iter().enumerate() {
        if case.interface != MlDsaInterface::External {
            totals.internal_left_to_the_adapter += 1;
            continue;
        }
        let message = case
            .message
            .as_deref()
            .ok_or_else(|| format!("case {index}: a pure case without a message"))?;
        let outcome = <S::VerifyingKey as PublicKeyBytes>::try_from_slice(&case.pk)
            .and_then(|key| S::verify(&key, message, &case.context, &case.signature));
        match (case.test_passed, outcome) {
            (true, Ok(())) => totals.external_accepted += 1,
            (false, Err(Error::Rejected)) => totals.external_refused += 1,
            (expected, other) => {
                return Err(format!(
                    "case {index}: testPassed {expected}, verify gave {other:?}"
                ));
            }
        }
    }
    let run =
        totals.external_accepted + totals.external_refused + totals.internal_left_to_the_adapter;
    if totals.scope.in_set == 0 || run != totals.scope.in_set || totals.scope.total() != 180 {
        return Err(format!(
            "totals disagree: {} cases for {param_set} of {}, the runner handled {run}",
            totals.scope.in_set,
            totals.scope.total()
        ));
    }
    Ok(totals)
}
