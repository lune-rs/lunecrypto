//! Task `authenticate-message`: prove a message came from a holder of a shared key.

use lunecrypto::{Error, mac};

fn main() -> Result<(), Error> {
    let key = mac::generate_key()?;
    let tag = mac::compute(&key, b"message")?;

    // Check a received tag with `verify`: constant time, and a truncated tag is refused.
    mac::verify(&key, b"message", tag.as_bytes())?;
    assert_eq!(
        mac::verify(&key, b"other", tag.as_bytes()),
        Err(Error::Rejected)
    );
    assert_eq!(
        mac::verify(
            &key,
            b"message",
            tag.as_bytes().get(..16).unwrap_or_default()
        ),
        Err(Error::Rejected)
    );

    // `Tag` equality is constant time as well.
    assert_eq!(tag, mac::compute(&key, b"message")?);
    println!("authenticate-message: ok");
    Ok(())
}
