//! Task `secrets-and-errors`: handle secrets and the error type.

use lunecrypto::{Error, Secret, SecretVec, aead};

fn main() -> Result<(), Error> {
    // `Debug` never prints the bytes.
    let secret = Secret::from_bytes([7u8; 32]);
    assert_eq!(format!("{secret:?}"), "[redacted]");
    let plaintext = SecretVec::from_slice(b"top secret");
    assert_eq!(format!("{plaintext:?}"), "[redacted]");

    // Errors have fixed numeric codes (for the C ABI) and fixed messages.
    let key = aead::generate_key()?;
    let sealed = aead::seal(&key, b"hello", b"")?;
    let error = aead::open(&key, &sealed, b"other aad")
        .map(|_| ())
        .err()
        .ok_or(Error::Rejected)?;
    assert_eq!(error, Error::Rejected);
    assert_eq!(error.code(), 1);
    assert_eq!(error.to_string(), "rejected");
    assert_eq!(Error::from_code(2), Some(Error::Rng));
    println!("secrets-and-errors: ok");
    Ok(())
}
