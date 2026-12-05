//! S4, a message to a public key: `keygen <secret-key> <public-key>`,
//! `seal <public-key> <in> <out>`, `open <secret-key> <in> <out>`, with the associated data
//! `report-v1`.

use lunecrypto::sealed;

use crate::common::{Outcome, args, lib, read, unknown, write};

const AAD: &[u8] = b"report-v1";

pub(crate) fn run(sub: &str, rest: &[String]) -> Outcome {
    match sub {
        "keygen" => {
            let [secret, public] = args(rest)?;
            let key = sealed::generate_key().map_err(lib("keygen"))?;
            write(public, sealed::public_key(&key).as_bytes())?;
            write(secret, key.expose_secret())
        }
        "seal" => {
            let [public, input, output] = args(rest)?;
            let key =
                sealed::PublicKey::try_from_slice(&read(public)?).map_err(lib("public key"))?;
            let boxed = sealed::seal(&key, &read(input)?, AAD).map_err(lib("seal"))?;
            write(output, &boxed)
        }
        "open" => {
            let [secret, input, output] = args(rest)?;
            let key =
                sealed::SecretKey::try_from_slice(&read(secret)?).map_err(lib("secret key"))?;
            let plain = sealed::open(&key, &read(input)?, AAD).map_err(lib("open"))?;
            write(output, plain.expose_secret())
        }
        other => unknown(other),
    }
}
