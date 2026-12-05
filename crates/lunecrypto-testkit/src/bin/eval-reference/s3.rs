//! S3, signed release: `keygen <signing-key> <verifying-key>`, `sign <signing-key> <file> <sig>`,
//! `verify <verifying-key> <file> <sig>`. Keys and signatures are the default signature scheme's
//! byte encodings, one value per file.

use lunecrypto::sign;

use crate::common::{Outcome, args, lib, read, unknown, write};

pub(crate) fn run(sub: &str, rest: &[String]) -> Outcome {
    match sub {
        "keygen" => {
            let [signing, verifying] = args(rest)?;
            let key = sign::generate_key().map_err(lib("keygen"))?;
            let public = sign::verifying_key(&key);
            write(verifying, public.as_bytes())?;
            write(signing, key.expose_secret())
        }
        "sign" => {
            let [signing, input, output] = args(rest)?;
            let key =
                sign::SigningKey::try_from_slice(&read(signing)?).map_err(lib("signing key"))?;
            let signature = sign::sign(&key, &read(input)?).map_err(lib("sign"))?;
            write(output, &signature)
        }
        "verify" => {
            let [verifying, input, signature] = args(rest)?;
            let key = sign::VerifyingKey::try_from_slice(&read(verifying)?)
                .map_err(lib("verifying key"))?;
            sign::verify(&key, &read(input)?, &read(signature)?).map_err(lib("verify"))
        }
        other => unknown(other),
    }
}
