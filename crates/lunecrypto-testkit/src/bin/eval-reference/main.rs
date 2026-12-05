//! The reference application of the cold-read evaluation (`eval/`, plan D106): it implements the
//! command-line contract of each of the eight scenarios with the public facade only, plays the
//! other party against a candidate, and is itself graded by the self-test (`eval/selftest.sh`).
//!
//! `eval-reference <scenario> <subcommand> <arguments>`, scenario `s1` to `s8`. Every secret and
//! input is a file, never an argument. A subcommand exits 0 on success and 1 on any failure, and
//! on failure leaves no output file behind (outputs are written last, through a temporary file).
//! The scenario texts in `eval/scenarios/` are the contract; nothing is documented twice.

mod common;
mod s1;
mod s2;
mod s3;
mod s4;
mod s5;
mod s6;
mod s7;
mod s8;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((scenario, rest)) = args.split_first() else {
        eprintln!("usage: eval-reference <s1..s8> <subcommand> <arguments>");
        return ExitCode::from(2);
    };
    let Some((sub, rest)) = rest.split_first() else {
        eprintln!("eval-reference: no subcommand");
        return ExitCode::from(2);
    };
    let outcome = match scenario.as_str() {
        "s1" => s1::run(sub, rest),
        "s2" => s2::run(sub, rest),
        "s3" => s3::run(sub, rest),
        "s4" => s4::run(sub, rest),
        "s5" => s5::run(sub, rest),
        "s6" => s6::run(sub, rest),
        "s7" => s7::run(sub, rest),
        "s8" => s8::run(sub, rest),
        other => Err(format!("unknown scenario `{other}`")),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // A message names the step that failed, never a key or a plaintext.
            eprintln!("eval-reference: {message}");
            ExitCode::FAILURE
        }
    }
}
