//! The vendored X-Wing KAT file: its shape and case count are pinned here so a changed
//! file cannot silently shrink the set the KEM adapter's runner consumes (plan D49).
//! The file is the x-wing 0.1.1 crate's copy of the draft's vectors (see manifest.toml).

use lunecrypto_testkit::vectors;
use serde_json::Value;

type TestResult = Result<(), String>;

#[test]
fn the_xwing_file_has_three_complete_vectors() -> TestResult {
    let json: Value = serde_json::from_str(&vectors::read("xwing/test-vectors.json")?)
        .map_err(|e| e.to_string())?;
    let cases = json.as_array().ok_or("the file is not a JSON array")?;
    if cases.len() != 3 {
        return Err(format!("expected 3 vectors, found {}", cases.len()));
    }
    for (index, case) in cases.iter().enumerate() {
        for field in ["seed", "eseed", "ss", "sk", "pk", "ct"] {
            let text = case
                .get(field)
                .and_then(Value::as_str)
                .ok_or(format!("vector {index}: no string field `{field}`"))?;
            let decoded = hex::decode(text)
                .map_err(|e| format!("vector {index}: `{field}` is not hex: {e}"))?;
            let expected = match field {
                "seed" | "sk" | "ss" => 32,
                "eseed" => 64,
                "pk" => 1216,
                _ => 1120,
            };
            if decoded.len() != expected {
                return Err(format!(
                    "vector {index}: `{field}` is {} bytes, expected {expected}",
                    decoded.len()
                ));
            }
        }
    }
    Ok(())
}
