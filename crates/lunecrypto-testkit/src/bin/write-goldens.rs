//! Writes `goldens/aead_box_v1.json` (D37), `goldens/password_phc_v1.json` (D50),
//! `goldens/sealed_box_v1.json` and `goldens/kex_v1.json` (D56) and
//! `goldens/session_v1.json` (M5), `goldens/mls_v1.json` (M6) and `goldens/pairing_v1.json`
//! from the library.
//!
//! `cargo run -p lunecrypto-testkit --bin write-goldens`. The output is frozen: running
//! this must leave `git diff` empty. If it does not, the format changed: bump the version
//! (hard rule 9), do not commit the new file as a fix.
//!
//! `--record-ratchet-fixture` records `goldens/session_ratchet_fixture_v1.json` (D80) and
//! nothing else. The fixture holds objects that depend on randomness the ratchet crate draws
//! from the operating system, so it is recorded once: the flag exits non-zero, writing
//! nothing, when the file exists. It is never regenerated.
//!
//! `--record-mls-fixture` records `goldens/mls_fixture_v1.json` (D97) the same way and nothing
//! else: openmls's clock and rayon's scheduling make its objects differ on every run, so it is
//! recorded once and refused when the file exists.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use lunecrypto_testkit::goldens;

fn write(path: &PathBuf, text: Result<String, String>) -> Result<(), String> {
    std::fs::write(path, text?).map_err(|e| format!("{}: {e}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

/// Writes `text` to `path` only if the file does not exist (a recorded-once fixture).
fn record_once(path: &Path, what: &str, text: Result<String, String>) -> Result<(), String> {
    if path.exists() {
        return Err(format!(
            "{} exists: the {what} is recorded once and never regenerated (hard rule 9)",
            path.display()
        ));
    }
    let text = text?;
    // `create_new` refuses a file that appeared since the check above.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    std::io::Write::write_all(&mut file, text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    println!("recorded {}", path.display());
    Ok(())
}

/// Records the ratchet fixture at `path` unless it exists.
fn record_ratchet_fixture(path: &Path) -> Result<(), String> {
    record_once(
        path,
        "ratchet fixture",
        goldens::record_ratchet_fixture()
            .map_err(|e| format!("the library failed: {e}"))
            .and_then(|file| goldens::ratchet_fixture_to_text(&file)),
    )
}

/// Records the MLS fixture at `path` unless it exists.
fn record_mls_fixture(path: &Path) -> Result<(), String> {
    record_once(
        path,
        "MLS fixture",
        goldens::record_mls_fixture()
            .map_err(|e| format!("the library failed: {e}"))
            .and_then(|file| goldens::mls_fixture_to_text(&file)),
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    for (flag, record) in [
        (
            "--record-ratchet-fixture",
            record_ratchet_fixture as fn(&Path) -> Result<(), String>,
        ),
        ("--record-mls-fixture", record_mls_fixture),
    ] {
        if args.iter().any(|a| a == flag) {
            if args.len() != 1 {
                eprintln!("write-goldens: {flag} takes no other argument");
                return ExitCode::FAILURE;
            }
            let path = if flag == "--record-mls-fixture" {
                goldens::mls_fixture_path()
            } else {
                goldens::ratchet_fixture_path()
            };
            return match record(&path) {
                Ok(()) => ExitCode::SUCCESS,
                Err(message) => {
                    eprintln!("write-goldens: {message}");
                    ExitCode::FAILURE
                }
            };
        }
    }
    if !args.is_empty() {
        eprintln!(
            "write-goldens: unknown argument (the only ones are --record-ratchet-fixture and --record-mls-fixture)"
        );
        return ExitCode::FAILURE;
    }
    let aead = goldens::generate()
        .map_err(|e| format!("the library failed: {e}"))
        .and_then(|file| goldens::to_text(&file));
    let password = goldens::generate_password()
        .map_err(|e| format!("the library failed: {e}"))
        .and_then(|file| goldens::password_to_text(&file));
    let sealed = goldens::generate_sealed()
        .map_err(|e| format!("the library failed: {e}"))
        .and_then(|file| goldens::sealed_to_text(&file));
    let kex = goldens::generate_kex()
        .map_err(|e| format!("the library failed: {e}"))
        .and_then(|file| goldens::kex_to_text(&file));
    let session = goldens::generate_session()
        .map_err(|e| format!("the library failed: {e}"))
        .and_then(|file| goldens::session_to_text(&file));
    let mls = goldens::generate_mls()
        .map_err(|e| format!("the library failed: {e}"))
        .and_then(|file| goldens::mls_to_text(&file));
    let pairing = goldens::generate_pairing()
        .map_err(|e| format!("the library failed: {e}"))
        .and_then(|file| goldens::pairing_to_text(&file));
    let outcome = write(&goldens::path(), aead)
        .and_then(|()| write(&goldens::password_path(), password))
        .and_then(|()| write(&goldens::sealed_path(), sealed))
        .and_then(|()| write(&goldens::kex_path(), kex))
        .and_then(|()| write(&goldens::session_path(), session))
        .and_then(|()| write(&goldens::mls_path(), mls))
        .and_then(|()| write(&goldens::pairing_path(), pairing));
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("write-goldens: {message}");
            ExitCode::FAILURE
        }
    }
}
