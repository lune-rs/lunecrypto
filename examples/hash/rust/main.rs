//! Task `hash`: a fingerprint of data.

use lunecrypto::{Error, hash};

fn main() -> Result<(), Error> {
    let digest = hash::digest(b"abc");
    assert_eq!(digest.len(), 32);
    assert_eq!(digest, hash::sha256::digest(b"abc"));
    assert_ne!(digest, hash::digest(b"abd"));
    let wide = hash::sha512::digest(b"abc");
    assert_eq!(wide.len(), 64);
    let sha3 = hash::sha3_256::digest(b"abc");
    assert_eq!(sha3.len(), 32);
    assert_ne!(sha3, digest);
    let blake3 = hash::blake3::digest(b"abc");
    assert_eq!(blake3.len(), 32);
    assert_ne!(blake3, digest);
    assert_ne!(blake3, sha3);
    // A prefix of a digest, for display: the first four bytes.
    let short = digest.get(..4).ok_or(Error::Rejected)?;
    println!("hash: sha-256 starts with {short:02x?}");
    println!("hash: ok");
    Ok(())
}
