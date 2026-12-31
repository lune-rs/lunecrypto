//! Task `sign-ecdsa-p256`: sign with ES256 (ECDSA over P-256 with SHA-256), only for a protocol
//! that requires it, such as a passkey (COSE algorithm -7). NIST deprecated P-256 on 2026-12-30
//! and disallows new signatures with it after 2027: for anything new use ML-DSA (task `sign`).

use lunecrypto::Error;
use lunecrypto::sign::ecdsa_p256;

fn main() -> Result<(), Error> {
    let key = ecdsa_p256::generate_key()?;
    let verifying_key = ecdsa_p256::verifying_key(&key)?;

    let message = b"authenticator data and client data hash";
    let signature = ecdsa_p256::sign(&key, message)?;
    // A DER signature of at most 72 bytes; a public key is the point 04 || x || y.
    assert!(signature.len() <= ecdsa_p256::MAX_SIGNATURE_LEN);
    assert_eq!(verifying_key.as_bytes().len(), 65);
    ecdsa_p256::verify(&verifying_key, message, &signature)?;

    // A COSE EC2 key holds x and y; build the public key back from them.
    let rebuilt =
        ecdsa_p256::VerifyingKey::from_coordinates(&verifying_key.x(), &verifying_key.y())?;
    assert_eq!(rebuilt, verifying_key);

    // Signing is hedged: a second signature differs, and verifies too.
    let second = ecdsa_p256::sign(&key, message)?;
    assert_ne!(signature, second);
    ecdsa_p256::verify(&verifying_key, message, &second)?;

    // A changed message is refused, with no detail.
    assert_eq!(
        ecdsa_p256::verify(&verifying_key, b"another message", &signature),
        Err(Error::Rejected)
    );
    println!("sign-ecdsa-p256: ok");
    Ok(())
}
