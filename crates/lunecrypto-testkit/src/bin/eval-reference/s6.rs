//! S6, integrity tag and digest: `keygen <key>`, `tag <key> <file> <tag-out>`,
//! `check <key> <file> <tag>` and `digest <file>`, which prints the SHA-256 of the file as 64
//! lowercase hex digits and a newline on standard output (the one output of this scenario that
//! is not a file).

use lunecrypto::{hash, mac};

use crate::common::{Outcome, args, hex, lib, read, unknown, write};

fn key(path: &str) -> Result<mac::Key, String> {
    mac::Key::try_from_slice(&read(path)?).map_err(lib("key file"))
}

pub(crate) fn run(sub: &str, rest: &[String]) -> Outcome {
    match sub {
        "keygen" => {
            let [path] = args(rest)?;
            let key = mac::generate_key().map_err(lib("keygen"))?;
            write(path, key.expose_secret())
        }
        "tag" => {
            let [key_file, input, output] = args(rest)?;
            let tag = mac::compute(&key(key_file)?, &read(input)?).map_err(lib("tag"))?;
            write(output, tag.as_bytes())
        }
        "check" => {
            let [key_file, input, tag] = args(rest)?;
            mac::verify(&key(key_file)?, &read(input)?, &read(tag)?).map_err(lib("check"))
        }
        "digest" => {
            let [input] = args(rest)?;
            println!("{}", hex(&hash::digest(&read(input)?)));
            Ok(())
        }
        other => unknown(other),
    }
}
