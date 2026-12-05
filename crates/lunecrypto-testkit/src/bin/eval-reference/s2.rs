//! S2, passwords: `hash <password-file> <out>` writes the PHC string (no trailing newline);
//! `verify <password-file> <hash-file>` exits 0 only for a match (one trailing newline of the hash
//! file is ignored).

use lunecrypto::password;

use crate::common::{Outcome, args, lib, read, unknown, write};

pub(crate) fn run(sub: &str, rest: &[String]) -> Outcome {
    match sub {
        "hash" => {
            let [password_file, output] = args(rest)?;
            let stored = password::hash(&read(password_file)?).map_err(lib("hash"))?;
            write(output, stored.as_bytes())
        }
        "verify" => {
            let [password_file, hash_file] = args(rest)?;
            let stored = String::from_utf8(read(hash_file)?).map_err(|_| "hash file: not text")?;
            let stored = stored.strip_suffix('\n').unwrap_or(&stored);
            password::verify(&read(password_file)?, stored).map_err(lib("verify"))
        }
        other => unknown(other),
    }
}
