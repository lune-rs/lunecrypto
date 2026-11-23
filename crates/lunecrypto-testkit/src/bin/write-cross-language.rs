//! Writes `goldens/cross_language_v1.txt` (D63) from the library.
//!
//! `cargo run -p lunecrypto-testkit --bin write-cross-language`. The output is frozen: running
//! this must leave `git diff` empty. If it does not, library behaviour changed: that is a
//! format change (hard rule 9), not a file to commit as a fix.

use std::process::ExitCode;

use lunecrypto_testkit::cross_language;

fn main() -> ExitCode {
    let path = cross_language::path();
    let outcome = cross_language::generate().and_then(|text| {
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    });
    match outcome {
        Ok(()) => {
            println!("wrote {}", path.display());
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("write-cross-language: {message}");
            ExitCode::FAILURE
        }
    }
}
