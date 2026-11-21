//! Writes `goldens/aead_box_v1.json` from the library (D37).
//!
//! `cargo run -p lunecrypto-testkit --bin write-goldens`. The output is frozen: running
//! this must leave `git diff` empty. If it does not, the format changed: bump the version
//! (hard rule 9), do not commit the new file as a fix.

use std::process::ExitCode;

use lunecrypto_testkit::goldens;

fn main() -> ExitCode {
    let outcome = goldens::generate()
        .map_err(|e| format!("the library failed: {e}"))
        .and_then(|file| goldens::to_text(&file))
        .and_then(|text| {
            let path = goldens::path();
            std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
        });
    match outcome {
        Ok(()) => {
            println!("wrote {}", goldens::path().display());
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("write-goldens: {message}");
            ExitCode::FAILURE
        }
    }
}
