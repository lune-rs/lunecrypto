//! Writes `goldens/aead_box_v1.json` (D37), `goldens/password_phc_v1.json` (D50),
//! `goldens/sealed_box_v1.json` and `goldens/kex_v1.json` (D56) from the library.
//!
//! `cargo run -p lunecrypto-testkit --bin write-goldens`. The output is frozen: running
//! this must leave `git diff` empty. If it does not, the format changed: bump the version
//! (hard rule 9), do not commit the new file as a fix.

use std::path::PathBuf;
use std::process::ExitCode;

use lunecrypto_testkit::goldens;

fn write(path: &PathBuf, text: Result<String, String>) -> Result<(), String> {
    std::fs::write(path, text?).map_err(|e| format!("{}: {e}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

fn main() -> ExitCode {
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
    let outcome = write(&goldens::path(), aead)
        .and_then(|()| write(&goldens::password_path(), password))
        .and_then(|()| write(&goldens::sealed_path(), sealed))
        .and_then(|()| write(&goldens::kex_path(), kex));
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("write-goldens: {message}");
            ExitCode::FAILURE
        }
    }
}
