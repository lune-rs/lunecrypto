//! Writes `goldens/cross_language_v1.txt` (D63), `goldens/session_cross_language_v1.txt` (D78),
//! `goldens/mls_cross_language_v1.txt` (D97), `goldens/pairing_cross_language_v1.txt` and
//! `goldens/sign_mac_cross_language_v1.txt` from the library (the last one also from the Go
//! reference's committed output, `reference/sign_mac_v1.out.json`).
//!
//! `cargo run -p lunecrypto-testkit --bin write-cross-language`. The output is frozen: running
//! this must leave `git diff` empty. If it does not, library behaviour changed: that is a
//! format change (hard rule 9), not a file to commit as a fix. The session file reads the
//! committed `goldens/session_ratchet_fixture_v1.json` (record it first with
//! `write-goldens --record-ratchet-fixture` if it does not exist yet); the MLS file reads the
//! committed `goldens/mls_fixture_v1.json` (`write-goldens --record-mls-fixture`).

use std::path::PathBuf;
use std::process::ExitCode;

use lunecrypto_testkit::cross_language;

fn write(path: &PathBuf, text: Result<String, String>) -> Result<(), String> {
    std::fs::write(path, text?).map_err(|e| format!("{}: {e}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

fn main() -> ExitCode {
    let outcome = write(&cross_language::path(), cross_language::generate())
        .and_then(|()| {
            write(
                &cross_language::session_path(),
                cross_language::generate_session(),
            )
        })
        .and_then(|()| write(&cross_language::mls_path(), cross_language::generate_mls()))
        .and_then(|()| {
            write(
                &cross_language::pairing_path(),
                cross_language::generate_pairing(),
            )
        })
        .and_then(|()| {
            write(
                &cross_language::sign_mac_path(),
                cross_language::generate_sign_mac(),
            )
        });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("write-cross-language: {message}");
            ExitCode::FAILURE
        }
    }
}
