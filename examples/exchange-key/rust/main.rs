//! Task `exchange-key`: two parties agree on a 32-byte key with one message (HPKE, X-Wing).

use lunecrypto::{Error, aead, kex};

fn main() -> Result<(), Error> {
    // The responder generates a key pair and publishes the public key.
    let secret = kex::generate_key()?;
    let public = kex::public_key(&secret);

    // The context names the protocol, its version and both parties; it is bound into the key.
    let context = b"example protocol v1 | alice -> bob";

    // The initiator derives a key and a message (1120 bytes) and sends the message.
    let (message, initiator_key) = kex::initiate(&public, context)?;
    assert_eq!(message.len(), 1120);

    // The responder derives the same key from the message and the same context.
    let responder_key = kex::respond(&secret, &message, context)?;
    assert_eq!(responder_key, initiator_key);

    // The key is for one use: protect data with it. Neither side is authenticated and nothing
    // confirms the key, so the first use is what proves both sides agree.
    let aead_key = aead::Key::try_from_slice(initiator_key.expose_secret())?;
    let sealed = aead::seal(&aead_key, b"hello", b"")?;
    let responder_aead = aead::Key::try_from_slice(responder_key.expose_secret())?;
    assert_eq!(
        aead::open(&responder_aead, &sealed, b"")?.expose_secret(),
        b"hello"
    );

    // A different context, or a modified message, is not an error here: it gives a different
    // key, and the mismatch shows up where the key is used (`open` is `Rejected`).
    let other = kex::respond(&secret, &message, b"example protocol v2")?;
    assert_ne!(other, initiator_key);
    let other_aead = aead::Key::try_from_slice(other.expose_secret())?;
    assert_eq!(
        aead::open(&other_aead, &sealed, b"").map(|_| ()),
        Err(Error::Rejected)
    );

    // A message of the wrong length is refused.
    let truncated = message.get(..1119).unwrap_or_default();
    assert_eq!(
        kex::respond(&secret, truncated, context).map(|_| ()),
        Err(Error::Rejected)
    );
    println!("exchange-key: ok");
    Ok(())
}
