//! Writes `goldens/aead_box_v1.json` (D37), `goldens/password_phc_v1.json` (D50),
//! `goldens/sealed_box_v1.json` and `goldens/kex_v1.json` (D56) and
//! `goldens/session_v1.json` (M5) from the library.
//!
//! `cargo run -p lunecrypto-testkit --bin write-goldens`. The output is frozen: running
//! this must leave `git diff` empty. If it does not, the format changed: bump the version
//! (hard rule 9), do not commit the new file as a fix.
//!
//! `--record-ratchet-fixture` records `goldens/session_ratchet_fixture_v1.json` (D80) and
//! nothing else. The fixture holds objects that depend on randomness the ratchet crate draws
//! from the operating system, so it is recorded once: the flag exits non-zero, writing
//! nothing, when the file exists. It is never regenerated.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use lunecrypto_testkit::goldens;

fn write(path: &PathBuf, text: Result<String, String>) -> Result<(), String> {
    std::fs::write(path, text?).map_err(|e| format!("{}: {e}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

/// Records the ratchet fixture at `path` unless it exists.
fn record_ratchet_fixture(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!(
            "{} exists: the ratchet fixture is recorded once and never regenerated (hard rule 9)",
            path.display()
        ));
    }
    let text = goldens::record_ratchet_fixture()
        .map_err(|e| format!("the library failed: {e}"))
        .and_then(|file| goldens::ratchet_fixture_to_text(&file))?;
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--record-ratchet-fixture") {
        if args.len() != 1 {
            eprintln!("write-goldens: --record-ratchet-fixture takes no other argument");
            return ExitCode::FAILURE;
        }
        return match record_ratchet_fixture(&goldens::ratchet_fixture_path()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("write-goldens: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if !args.is_empty() {
        eprintln!("write-goldens: unknown argument (the only one is --record-ratchet-fixture)");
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
    let outcome = write(&goldens::path(), aead)
        .and_then(|()| write(&goldens::password_path(), password))
        .and_then(|()| write(&goldens::sealed_path(), sealed))
        .and_then(|()| write(&goldens::kex_path(), kex))
        .and_then(|()| write(&goldens::session_path(), session));
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("write-goldens: {message}");
            ExitCode::FAILURE
        }
    }
}
