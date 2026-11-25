//! S1, file encryption: `keygen <key>`, `encrypt <key> <in> <out>`, `decrypt <key> <in> <out>`.
//! The output of `encrypt` is the library's AEAD box with the associated data `file-v1`.

use lunecrypto::aead;

use crate::common::{Outcome, aead_key, args, lib, read, unknown, write};

const AAD: &[u8] = b"file-v1";

pub(crate) fn run(sub: &str, rest: &[String]) -> Outcome {
    match sub {
        "keygen" => {
            let [path] = args(rest)?;
            let key = aead::generate_key().map_err(lib("keygen"))?;
            write(path, key.expose_secret())
        }
        "encrypt" => {
            let [key, input, output] = args(rest)?;
            let key = aead_key(key)?;
            let boxed = aead::seal(&key, &read(input)?, AAD).map_err(lib("encrypt"))?;
            write(output, &boxed)
        }
        "decrypt" => {
            let [key, input, output] = args(rest)?;
            let key = aead_key(key)?;
            let plain = aead::open(&key, &read(input)?, AAD).map_err(lib("decrypt"))?;
            write(output, plain.expose_secret())
        }
        other => unknown(other),
    }
}
