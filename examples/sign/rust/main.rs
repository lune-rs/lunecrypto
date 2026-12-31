//! Task `sign`: sign a message with the default post-quantum signature (ML-DSA-65).

use lunecrypto::Error;
use lunecrypto::sign::{self, mldsa65};

fn main() -> Result<(), Error> {
    // The signer keeps the signing key; the verifier needs only the verifying key.
    let key = sign::generate_key()?;
    let verifying_key = sign::verifying_key(&key);

    let message = b"release v1.2.3";
    let signature = sign::sign(&key, message)?;
    // An ML-DSA-65 signature is 3309 bytes and a verifying key 1952, against 64 and 32 for
    // Ed25519 (task sign-ed25519). NIST deprecated Ed25519 on 2026-12-30 and disallows new
    // signatures with it after 2027; ML-DSA is the replacement.
    assert_eq!(signature.len(), 3309);
    assert_eq!(verifying_key.as_bytes().len(), 1952);
    sign::verify(&verifying_key, message, &signature)?;

    // Signing is hedged: a second signature of the same message differs, and verifies too.
    let second = sign::sign(&key, message)?;
    assert_ne!(signature, second);
    sign::verify(&verifying_key, message, &second)?;

    // A changed message, a changed signature or another key is refused, with no detail.
    assert_eq!(
        sign::verify(&verifying_key, b"release v1.2.4", &signature),
        Err(Error::Rejected)
    );
    let other = sign::verifying_key(&sign::generate_key()?);
    assert_eq!(
        sign::verify(&other, message, &signature),
        Err(Error::Rejected)
    );

    // The default is exactly `sign::mldsa65`: the two interoperate.
    mldsa65::verify(&verifying_key, message, &signature)?;
    sign::verify(&verifying_key, message, &mldsa65::sign(&key, message)?)?;

    // Keys travel as bytes: rebuild the verifying key on the other side.
    let received = sign::VerifyingKey::try_from_slice(verifying_key.as_bytes())?;
    sign::verify(&received, message, &signature)?;
    println!("sign: ok");
    Ok(())
}
