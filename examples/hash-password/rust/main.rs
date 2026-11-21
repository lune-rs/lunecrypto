//! Task `hash-password`: store a password, then check login attempts against it.

use lunecrypto::{Error, password};

fn main() -> Result<(), Error> {
    // At sign-up: hash, and store the returned string (ASCII) with the user record.
    let stored = password::hash(b"correct horse battery staple")?;
    assert!(stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));

    // At login: verify the attempt against the stored string.
    password::verify(b"correct horse battery staple", &stored)?;
    assert_eq!(
        password::verify(b"Correct horse battery staple", &stored),
        Err(Error::Rejected)
    );

    // A stored string that is malformed, another algorithm or too costly is refused the
    // same way, before any hashing.
    let argon2i = stored.replacen("$argon2id$", "$argon2i$", 1);
    assert_eq!(
        password::verify(b"correct horse battery staple", &argon2i),
        Err(Error::Rejected)
    );
    println!("hash-password: ok");
    Ok(())
}
