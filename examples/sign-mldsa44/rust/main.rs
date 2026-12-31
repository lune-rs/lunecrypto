//! Task `sign-mldsa44`: sign a message with ML-DSA-44, for a protocol that names it, such as a
//! passkey with COSE algorithm -48. It is the smallest and weakest ML-DSA parameter set.

use lunecrypto::Error;
use lunecrypto::sign::mldsa44;

fn main() -> Result<(), Error> {
    let key = mldsa44::generate_key()?;
    let verifying_key = mldsa44::verifying_key(&key);

    let message = b"release v1.2.3";
    let signature = mldsa44::sign(&key, message)?;
    // An ML-DSA-44 signature is 2420 bytes and a verifying key 1312.
    assert_eq!(signature.len(), 2420);
    assert_eq!(verifying_key.as_bytes().len(), 1312);
    mldsa44::verify(&verifying_key, message, &signature)?;

    // Signing is hedged: a second signature differs, and verifies too.
    let second = mldsa44::sign(&key, message)?;
    assert_ne!(signature, second);
    mldsa44::verify(&verifying_key, message, &second)?;

    // A changed message is refused, with no detail.
    assert_eq!(
        mldsa44::verify(&verifying_key, b"release v1.2.4", &signature),
        Err(Error::Rejected)
    );
    println!("sign-mldsa44: ok");
    Ok(())
}
