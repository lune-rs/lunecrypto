//! Task `sign-ed25519`: sign a message with Ed25519 and verify it. NIST deprecated Ed25519 on
//! 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement.

use lunecrypto::Error;
use lunecrypto::sign::ed25519;

fn main() -> Result<(), Error> {
    // The signer keeps the signing key; the verifier needs only the verifying key.
    let key = ed25519::generate_key()?;
    let verifying_key = ed25519::verifying_key(&key);

    let message = b"release v1.2.3";
    let signature = ed25519::sign(&key, message)?;
    // An Ed25519 signature is 64 bytes and a verifying key 32.
    assert_eq!(signature.len(), 64);
    assert_eq!(verifying_key.as_bytes().len(), 32);
    ed25519::verify(&verifying_key, message, &signature)?;

    // A changed message, a changed signature or another key is refused, with no detail.
    assert_eq!(
        ed25519::verify(&verifying_key, b"release v1.2.4", &signature),
        Err(Error::Rejected)
    );
    let other = ed25519::verifying_key(&ed25519::generate_key()?);
    assert_eq!(
        ed25519::verify(&other, message, &signature),
        Err(Error::Rejected)
    );

    // Keys travel as bytes: rebuild the verifying key on the other side.
    let received = ed25519::VerifyingKey::try_from_slice(verifying_key.as_bytes())?;
    ed25519::verify(&received, message, &signature)?;

    println!("sign-ed25519: ok");
    Ok(())
}
