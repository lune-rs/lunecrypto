//! Task `encapsulate-mlkem`: key encapsulation with plain ML-KEM, for a protocol that names it.

use lunecrypto::Error;
use lunecrypto::kem::{mlkem768, mlkem1024};

fn main() -> Result<(), Error> {
    // ML-KEM-768: 1184-byte encapsulation key, 1088-byte ciphertext.
    let key = mlkem768::generate_key()?;
    let public = mlkem768::encapsulation_key(&key);
    assert_eq!(public.as_bytes().len(), 1184);
    let (ciphertext, secret) = mlkem768::encapsulate(&public)?;
    assert_eq!(ciphertext.len(), 1088);
    assert_eq!(mlkem768::decapsulate(&key, &ciphertext)?, secret);

    // ML-KEM-1024: 1568-byte encapsulation key, 1568-byte ciphertext.
    let key = mlkem1024::generate_key()?;
    let public = mlkem1024::encapsulation_key(&key);
    assert_eq!(public.as_bytes().len(), 1568);
    let (ciphertext, secret) = mlkem1024::encapsulate(&public)?;
    assert_eq!(ciphertext.len(), 1568);
    assert_eq!(mlkem1024::decapsulate(&key, &ciphertext)?, secret);

    // A key that is not valid is refused before anything is drawn.
    let bad = mlkem1024::EncapsulationKey::from_bytes([0xff; 1568]);
    assert_eq!(
        mlkem1024::encapsulate(&bad).map(|_| ()),
        Err(Error::Rejected)
    );

    // A modified ciphertext gives a different secret, not an error (implicit rejection).
    let mut modified = ciphertext;
    if let Some(byte) = modified.first_mut() {
        *byte ^= 1;
    }
    assert_ne!(mlkem1024::decapsulate(&key, &modified)?, secret);
    println!("encapsulate-mlkem: ok");
    Ok(())
}
