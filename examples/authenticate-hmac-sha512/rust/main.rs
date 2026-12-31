//! Task `authenticate-hmac-sha512`: authenticate a message with HMAC-SHA-512.

use lunecrypto::{Error, mac::hmac_sha512};

fn main() -> Result<(), Error> {
    let key = hmac_sha512::generate_key()?;
    let tag = hmac_sha512::compute(&key, b"message")?;

    // Check a received tag with `verify`: constant time, and a truncated tag is refused.
    hmac_sha512::verify(&key, b"message", tag.as_bytes())?;
    assert_eq!(
        hmac_sha512::verify(&key, b"other", tag.as_bytes()),
        Err(Error::Rejected)
    );
    assert_eq!(
        hmac_sha512::verify(
            &key,
            b"message",
            tag.as_bytes().get(..16).unwrap_or_default()
        ),
        Err(Error::Rejected)
    );

    // `Tag` equality is constant time as well.
    assert_eq!(tag, hmac_sha512::compute(&key, b"message")?);
    println!("authenticate-hmac-sha512: ok");
    Ok(())
}
