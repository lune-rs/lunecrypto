//! Task `seal-to-public-key`: encrypt one message to someone's public key (HPKE, X-Wing).

use lunecrypto::{Error, sealed};

fn main() -> Result<(), Error> {
    // The recipient generates a key pair and publishes the public key (1216 bytes).
    let secret = sealed::generate_key()?;
    let public = sealed::public_key(&secret);
    assert_eq!(public.as_bytes().len(), 1216);

    // The sender gets the public key as bytes and seals a message to it. `aad` is bound to the
    // box but not stored: the recipient must supply the same one.
    let received = sealed::PublicKey::try_from_slice(public.as_bytes())?;
    let boxed = sealed::seal(&received, b"attack at dawn", b"report v1")?;
    // The box is 1139 bytes longer than the plaintext: the plaintext length is not hidden.
    assert_eq!(boxed.len(), 14 + 1139);

    // The recipient opens it, offline, whenever it likes.
    let opened = sealed::open(&secret, &boxed, b"report v1")?;
    assert_eq!(opened.expose_secret(), b"attack at dawn");

    // Anyone with the public key can seal, so a box does not say who made it.
    // A wrong key, a wrong `aad` or any modified byte gives `Rejected` and nothing more.
    let other = sealed::generate_key()?;
    assert_eq!(
        sealed::open(&other, &boxed, b"report v1").map(|_| ()),
        Err(Error::Rejected)
    );
    assert_eq!(
        sealed::open(&secret, &boxed, b"report v2").map(|_| ()),
        Err(Error::Rejected)
    );
    let mut modified = boxed;
    if let Some(byte) = modified.last_mut() {
        *byte ^= 1;
    }
    assert_eq!(
        sealed::open(&secret, &modified, b"report v1").map(|_| ()),
        Err(Error::Rejected)
    );
    println!("seal-to-public-key: ok");
    Ok(())
}
