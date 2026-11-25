//! Files, hex and the error shape shared by the scenarios.

use std::path::Path;

/// The result of a subcommand: the message of the step that failed.
pub(crate) type Outcome = Result<(), String>;

/// Names a failed library call without printing anything it may hold.
pub(crate) fn lib(step: &str) -> impl Fn(lunecrypto::Error) -> String + '_ {
    move |e| format!("{step}: {e}")
}

/// Reads a file.
pub(crate) fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))
}

/// Writes a file through a temporary file in the same directory, so that a failure leaves no
/// partial output and a crash leaves the old content.
pub(crate) fn write(path: &str, bytes: &[u8]) -> Outcome {
    let target = Path::new(path);
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| format!("{path}: no file name"))?;
    let temporary = target.with_file_name(format!(".{name}.tmp"));
    std::fs::write(&temporary, bytes).map_err(|e| format!("cannot write {path}: {e}"))?;
    std::fs::rename(&temporary, target).map_err(|e| {
        let _ = std::fs::remove_file(&temporary);
        format!("cannot write {path}: {e}")
    })
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Parses 64 hex digits into 32 bytes.
pub(crate) fn fingerprint(text: &str) -> Result<[u8; 32], String> {
    let text = text.trim();
    let bytes = hex::decode(text).map_err(|_| "not a hex fingerprint".to_string())?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "a fingerprint is 32 bytes".to_string())
}

/// The arguments of a subcommand, exactly `n` of them.
pub(crate) fn args<const N: usize>(rest: &[String]) -> Result<[&str; N], String> {
    if rest.len() != N {
        return Err(format!("expected {N} arguments, got {}", rest.len()));
    }
    let mut out = [""; N];
    for (slot, value) in out.iter_mut().zip(rest) {
        *slot = value.as_str();
    }
    Ok(out)
}

/// An AEAD key from a 32-byte file.
pub(crate) fn aead_key(path: &str) -> Result<lunecrypto::aead::Key, String> {
    let bytes = read(path)?;
    lunecrypto::aead::Key::try_from_slice(&bytes).map_err(lib("key file"))
}

/// An unknown subcommand.
pub(crate) fn unknown(sub: &str) -> Outcome {
    Err(format!("unknown subcommand `{sub}`"))
}
