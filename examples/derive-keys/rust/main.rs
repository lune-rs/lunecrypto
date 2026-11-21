//! Task `derive-keys`: turn one secret into several independent keys.

use lunecrypto::{Error, kdf};

fn main() -> Result<(), Error> {
    let secret = b"a high-entropy input secret";
    // One `info` string per purpose: equal `info` would give equal keys.
    let encryption_key = kdf::derive(secret, b"salt", b"example v1 encryption", 32)?;
    let mac_key = kdf::derive(secret, b"salt", b"example v1 mac", 32)?;
    assert_ne!(encryption_key, mac_key);

    // Two steps, when one secret yields many outputs.
    let prk = kdf::hkdf_sha256::extract(secret, b"salt");
    let first = kdf::hkdf_sha256::expand(&prk, b"example v1 encryption", 32)?;
    assert_eq!(first, encryption_key);

    // The output is at most 8160 bytes.
    assert_eq!(
        kdf::derive(secret, b"salt", b"info", 8161).map(|_| ()),
        Err(Error::InvalidParameter)
    );
    println!("derive-keys: ok");
    Ok(())
}
