//! Task `sign-mldsa87`: sign a message with ML-DSA-87, for a policy that demands security
//! category 5 or a protocol that names it.

use lunecrypto::Error;
use lunecrypto::sign::mldsa87;

fn main() -> Result<(), Error> {
    let key = mldsa87::generate_key()?;
    let verifying_key = mldsa87::verifying_key(&key);

    let message = b"release v1.2.3";
    let signature = mldsa87::sign(&key, message)?;
    // An ML-DSA-87 signature is 4627 bytes and a verifying key 2592.
    assert_eq!(signature.len(), 4627);
    assert_eq!(verifying_key.as_bytes().len(), 2592);
    mldsa87::verify(&verifying_key, message, &signature)?;

    // Signing is hedged: a second signature differs, and verifies too.
    let second = mldsa87::sign(&key, message)?;
    assert_ne!(signature, second);
    mldsa87::verify(&verifying_key, message, &second)?;

    // A changed message is refused, with no detail.
    assert_eq!(
        mldsa87::verify(&verifying_key, b"release v1.2.4", &signature),
        Err(Error::Rejected)
    );
    println!("sign-mldsa87: ok");
    Ok(())
}
