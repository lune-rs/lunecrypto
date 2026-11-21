//! Task `encrypt-aes-gcm`: AES-256-GCM, for protocols that name it.
//!
//! One key must seal at most 2^32 messages (random 96-bit nonces): retire it before then.

use lunecrypto::{Error, aead::aes256gcm};

fn main() -> Result<(), Error> {
    let key = aes256gcm::generate_key()?;
    let sealed = aes256gcm::seal(&key, b"attack at dawn", b"example record 1")?;
    let opened = aes256gcm::open(&key, &sealed, b"example record 1")?;
    assert_eq!(opened.expose_secret(), b"attack at dawn");

    // A box sealed with the default suite is refused: the suite id is in the header.
    let default_key = lunecrypto::aead::generate_key()?;
    let other = lunecrypto::aead::seal(&default_key, b"attack at dawn", b"example record 1")?;
    assert_eq!(
        aes256gcm::open(&key, &other, b"example record 1").map(|_| ()),
        Err(Error::Rejected)
    );
    println!("encrypt-aes-gcm: ok");
    Ok(())
}
