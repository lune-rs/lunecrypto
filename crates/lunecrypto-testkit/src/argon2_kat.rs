//! Parser for the vendored phc-winner-argon2 known-answer file `kats/argon2id` (D49).
//!
//! The file is the reference implementation's trace for one Argon2id computation (version
//! 0x13, the inputs of RFC 9106 §5.3): a header with the cost parameters and the inputs,
//! every memory block after every pass, and the final `Tag:` line. Only the header fields
//! and the tag are read; the block trace lines are counted and skipped. Every other line
//! is an error, so a changed file fails loudly instead of being half read.

/// The inputs and the expected tag of the known answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Argon2Kat {
    /// The Argon2 version number (`19` = 0x13).
    pub version: u32,
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Number of passes.
    pub t: u32,
    /// Parallelism (lanes).
    pub p: u32,
    /// Output length in bytes, as the header states it.
    pub tag_len: usize,
    /// The password.
    pub password: Vec<u8>,
    /// The salt.
    pub salt: Vec<u8>,
    /// The secret key (pepper).
    pub secret: Vec<u8>,
    /// The associated data.
    pub ad: Vec<u8>,
    /// The expected tag.
    pub tag: Vec<u8>,
    /// Block trace lines skipped (`Block …` and `After pass …`).
    pub trace_lines: usize,
}

/// Space-separated hex bytes, with a declared count.
fn hex_bytes(field: &str, declared: usize, text: &str) -> Result<Vec<u8>, String> {
    let bytes = text
        .split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).map_err(|e| format!("{field}: {byte}: {e}")))
        .collect::<Result<Vec<u8>, String>>()?;
    if bytes.len() != declared {
        return Err(format!(
            "{field}: {} bytes, the header says {declared}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// `Name[len]: hex…` → the bytes, if the line starts with `Name[`.
fn sized_field(line: &str, name: &str) -> Option<Result<Vec<u8>, String>> {
    let rest = line.strip_prefix(name)?.strip_prefix('[')?;
    Some((|| {
        let (len, bytes) = rest
            .split_once("]:")
            .ok_or_else(|| format!("{name}: no `]:`"))?;
        let len = len
            .parse::<usize>()
            .map_err(|e| format!("{name} length: {e}"))?;
        hex_bytes(name, len, bytes)
    })())
}

/// `Memory: 32 KiB, Iterations: 3, Parallelism: 4 lanes, Tag length: 32 bytes`.
fn cost_line(line: &str) -> Result<(u32, u32, u32, usize), String> {
    let number = |part: Option<&str>, prefix: &str, suffix: &str| -> Result<u64, String> {
        let part = part.ok_or_else(|| format!("cost line: no `{prefix}`"))?;
        part.trim()
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(suffix))
            .ok_or_else(|| format!("cost line: `{part}`"))?
            .trim()
            .parse::<u64>()
            .map_err(|e| format!("cost line `{part}`: {e}"))
    };
    let mut parts = line.split(',');
    let m = number(parts.next(), "Memory:", "KiB")?;
    let t = number(parts.next(), "Iterations:", "")?;
    let p = number(parts.next(), "Parallelism:", "lanes")?;
    let tag_len = number(parts.next(), "Tag length:", "bytes")?;
    if parts.next().is_some() {
        return Err("cost line: extra fields".into());
    }
    let small = |v: u64| u32::try_from(v).map_err(|e| e.to_string());
    Ok((
        small(m)?,
        small(t)?,
        small(p)?,
        usize::try_from(tag_len).map_err(|e| e.to_string())?,
    ))
}

/// Parses the text of `kats/argon2id`.
///
/// # Errors
///
/// A message naming the first line or field that does not fit the format, a missing or
/// repeated field, or a tag whose length differs from the header's.
pub fn parse(text: &str) -> Result<Argon2Kat, String> {
    let mut version = None;
    let mut cost = None;
    let (mut password, mut salt, mut secret, mut ad, mut tag) = (None, None, None, None, None);
    let mut trace_lines = 0usize;
    let set = |slot: &mut Option<Vec<u8>>, value: Vec<u8>, name: &str| {
        if slot.replace(value).is_some() {
            return Err(format!("{name} appears twice"));
        }
        Ok(())
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.chars().all(|c| c == '=') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Argon2id version number ") {
            let value = rest.parse::<u32>().map_err(|e| format!("version: {e}"))?;
            if version.replace(value).is_some() {
                return Err("version appears twice".into());
            }
        } else if trimmed.starts_with("Memory:") {
            if cost.replace(cost_line(trimmed)?).is_some() {
                return Err("cost line appears twice".into());
            }
        } else if let Some(bytes) = sized_field(trimmed, "Password") {
            set(&mut password, bytes?, "Password")?;
        } else if let Some(bytes) = sized_field(trimmed, "Salt") {
            set(&mut salt, bytes?, "Salt")?;
        } else if let Some(bytes) = sized_field(trimmed, "Secret") {
            set(&mut secret, bytes?, "Secret")?;
        } else if let Some(bytes) = sized_field(trimmed, "Associated data") {
            set(&mut ad, bytes?, "Associated data")?;
        } else if let Some(rest) = trimmed.strip_prefix("Tag:") {
            let bytes = rest
                .split_whitespace()
                .map(|b| u8::from_str_radix(b, 16).map_err(|e| format!("Tag: {b}: {e}")))
                .collect::<Result<Vec<u8>, String>>()?;
            set(&mut tag, bytes, "Tag")?;
        } else if trimmed.starts_with("Pre-hashing digest:")
            || trimmed.starts_with("Block ")
            || trimmed.starts_with("After pass ")
        {
            trace_lines += 1;
        } else {
            return Err(format!("unexpected line: {trimmed}"));
        }
    }
    let (m_kib, t, p, tag_len) = cost.ok_or("no cost line")?;
    let tag = tag.ok_or("no Tag line")?;
    if tag.len() != tag_len {
        return Err(format!(
            "tag of {} bytes, the header says {tag_len}",
            tag.len()
        ));
    }
    Ok(Argon2Kat {
        version: version.ok_or("no version line")?,
        m_kib,
        t,
        p,
        tag_len,
        password: password.ok_or("no Password")?,
        salt: salt.ok_or("no Salt")?,
        secret: secret.ok_or("no Secret")?,
        ad: ad.ok_or("no Associated data")?,
        tag,
        trace_lines,
    })
}

#[cfg(test)]
mod tests {
    use super::parse;
    use crate::vectors;

    #[test]
    fn the_vendored_file_parses_with_the_rfc_9106_inputs() -> Result<(), String> {
        let kat = parse(&vectors::read("phc-winner-argon2/kats/argon2id")?)?;
        // RFC 9106 §5.3 inputs, which the file states in its header.
        assert_eq!((kat.version, kat.m_kib, kat.t, kat.p), (19, 32, 3, 4));
        assert_eq!(kat.password, vec![0x01; 32]);
        assert_eq!(kat.salt, vec![0x02; 16]);
        assert_eq!(kat.secret, vec![0x03; 8]);
        assert_eq!(kat.ad, vec![0x04; 12]);
        assert_eq!(kat.tag.len(), 32);
        // One pre-hashing digest, 3 passes x (1 header + 32 blocks x 128 words).
        assert_eq!(kat.trace_lines, 1 + 3 * (1 + 32 * 128));
        Ok(())
    }

    #[test]
    fn malformed_text_is_refused() {
        assert!(parse("").is_err());
        assert!(parse("Something else\n").is_err());
        let base = "Argon2id version number 19\nMemory: 32 KiB, Iterations: 3, Parallelism: 4 lanes, Tag length: 2 bytes\nPassword[1]: 01\nSalt[1]: 02\nSecret[1]: 03\nAssociated data[1]: 04\n";
        assert!(parse(&format!("{base}Tag: 0d 64\n")).is_ok());
        assert!(parse(&format!("{base}Tag: 0d\n")).is_err());
        assert!(parse(&format!("{base}Tag: 0d 64\nTag: 0d 64\n")).is_err());
        assert!(parse(&base.replace("Password[1]", "Password[2]")).is_err());
    }
}
