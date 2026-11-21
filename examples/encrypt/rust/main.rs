//! Task `encrypt`: encrypt and authenticate data with the default suite.
//!
//! PATTERN FOR M2: every later task example copies this shape: generate a key, call the
//! one safe function, check the round trip, return `Result` so a failure exits non-zero.
//! It is the `encrypt` row of `docs/api-index.toml`, and `cargo xtask examples` runs it.

use lunecrypto::{Error, aead};

fn main() -> Result<(), Error> {
    // A fresh random key. Keep it somewhere protected; never log it.
    let key = aead::generate_key()?;

    // The aad is authenticated but not stored: `open` needs the same value.
    let sealed = aead::seal(&key, b"attack at dawn", b"example record 1")?;

    // `open` returns the plaintext as a `SecretVec`, zeroized on drop.
    let opened = aead::open(&key, &sealed, b"example record 1")?;
    assert_eq!(opened.expose_secret(), b"attack at dawn");

    // Any change (wrong key, wrong aad, damaged box) is `Rejected` and nothing more.
    assert_eq!(
        aead::open(&key, &sealed, b"example record 2").map(|_| ()),
        Err(Error::Rejected)
    );
    println!("encrypt: ok ({} byte box)", sealed.len());
    Ok(())
}
