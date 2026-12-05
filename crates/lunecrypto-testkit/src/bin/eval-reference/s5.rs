//! S5, key agreement with two derived keys: `keygen <secret-key> <public-key>`,
//! `initiate <public-key> <context-file> <message-out> <keys-out>` and
//! `respond <secret-key> <message> <context-file> <keys-out>`. `keys-out` is 64 bytes: the first
//! key then the second, each 32 bytes of HKDF-SHA-256 over the agreed key with an empty salt and
//! the context followed by the byte 0x01 (first) or 0x02 (second) as the info.

use lunecrypto::{kdf, kex};

use crate::common::{Outcome, args, lib, read, unknown, write};

fn derive(shared: &[u8], context: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    for label in [1u8, 2u8] {
        let mut info = context.to_vec();
        info.push(label);
        let key = kdf::derive(shared, b"", &info, 32).map_err(lib("derive"))?;
        out.extend_from_slice(key.expose_secret());
    }
    Ok(out)
}

pub(crate) fn run(sub: &str, rest: &[String]) -> Outcome {
    match sub {
        "keygen" => {
            let [secret, public] = args(rest)?;
            let key = kex::generate_key().map_err(lib("keygen"))?;
            write(public, kex::public_key(&key).as_bytes())?;
            write(secret, key.expose_secret())
        }
        "initiate" => {
            let [public, context, message_out, keys_out] = args(rest)?;
            let peer = kex::PublicKey::try_from_slice(&read(public)?).map_err(lib("public key"))?;
            let context = read(context)?;
            let (message, shared) = kex::initiate(&peer, &context).map_err(lib("initiate"))?;
            let keys = derive(shared.expose_secret(), &context)?;
            write(message_out, &message)?;
            write(keys_out, &keys)
        }
        "respond" => {
            let [secret, message, context, keys_out] = args(rest)?;
            let key = kex::SecretKey::try_from_slice(&read(secret)?).map_err(lib("secret key"))?;
            let context = read(context)?;
            let shared = kex::respond(&key, &read(message)?, &context).map_err(lib("respond"))?;
            write(keys_out, &derive(shared.expose_secret(), &context)?)
        }
        other => unknown(other),
    }
}
