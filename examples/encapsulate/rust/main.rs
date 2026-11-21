//! Task `encapsulate`: send a fresh shared secret to the holder of a public key (X-Wing).

use lunecrypto::{Error, aead, kdf, kem};

fn main() -> Result<(), Error> {
    // The receiver generates a key pair and publishes the encapsulation key (1216 bytes).
    let key = kem::generate_key()?;
    let public = kem::encapsulation_key(&key);
    assert_eq!(public.as_bytes().len(), 1216);

    // The sender gets the public key as bytes, creates a secret and a ciphertext (1120 bytes)
    // for it, and sends the ciphertext.
    let received = kem::EncapsulationKey::try_from_slice(public.as_bytes())?;
    let (ciphertext, sender_secret) = kem::encapsulate(&received)?;
    assert_eq!(ciphertext.len(), 1120);

    // The receiver recovers the same secret.
    let receiver_secret = kem::decapsulate(&key, &ciphertext)?;
    assert_eq!(receiver_secret, sender_secret);

    // The secret is not a key for one use: derive one, then protect data with it.
    let aead_key = kdf::derive(
        sender_secret.expose_secret(),
        b"salt",
        b"example v1 aead",
        32,
    )?;
    let aead_key = aead::Key::try_from_slice(aead_key.expose_secret())?;
    let sealed = aead::seal(&aead_key, b"hello", b"")?;
    let receiver_key = kdf::derive(
        receiver_secret.expose_secret(),
        b"salt",
        b"example v1 aead",
        32,
    )?;
    let receiver_key = aead::Key::try_from_slice(receiver_key.expose_secret())?;
    assert_eq!(
        aead::open(&receiver_key, &sealed, b"")?.expose_secret(),
        b"hello"
    );

    // A modified ciphertext is not an error here: it gives a different secret, and the
    // mismatch shows up where the secret is used (`open` is `Rejected`).
    let mut modified = ciphertext;
    if let Some(byte) = modified.first_mut() {
        *byte ^= 1;
    }
    let other = kem::decapsulate(&key, &modified)?;
    assert_ne!(other, sender_secret);
    let other_key = kdf::derive(other.expose_secret(), b"salt", b"example v1 aead", 32)?;
    let other_key = aead::Key::try_from_slice(other_key.expose_secret())?;
    assert_eq!(
        aead::open(&other_key, &sealed, b"").map(|_| ()),
        Err(Error::Rejected)
    );

    // A ciphertext of the wrong length is refused.
    assert_eq!(
        kem::decapsulate(&key, &[0u8; 5]).map(|_| ()),
        Err(Error::Rejected)
    );
    println!("encapsulate: ok");
    Ok(())
}
