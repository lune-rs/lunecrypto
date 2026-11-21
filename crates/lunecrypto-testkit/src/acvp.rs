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

use lunecrypto_core::hash::Hash;
use serde::Deserialize;
use serde_json::Value;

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
