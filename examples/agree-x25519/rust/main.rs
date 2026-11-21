//! Task `agree-x25519`: two parties compute the same X25519 shared secret.

use lunecrypto::kex::x25519;
use lunecrypto::{Error, kdf};

fn main() -> Result<(), Error> {
    // Each side keeps its secret key and sends its public key to the other.
    let alice = x25519::generate_key()?;
    let bob = x25519::generate_key()?;
    let alice_public = x25519::public_key(&alice);
    let bob_public = x25519::public_key(&bob);

    let alice_shared = x25519::diffie_hellman(&alice, &bob_public)?;
    let bob_shared = x25519::diffie_hellman(&bob, &alice_public)?;
    assert_eq!(alice_shared, bob_shared);

    // The raw secret is not a key: derive one, binding both public keys.
    let mut info = b"example v1 session ".to_vec();
    info.extend_from_slice(alice_public.as_bytes());
    info.extend_from_slice(bob_public.as_bytes());
    let session_key = kdf::derive(alice_shared.expose_secret(), b"salt", &info, 32)?;
    assert_eq!(session_key.len(), 32);

    // A public key of small order is refused, with no detail.
    let weak = x25519::PublicKey::from_bytes([0u8; 32]);
    assert_eq!(
        x25519::diffie_hellman(&alice, &weak).map(|_| ()),
        Err(Error::Rejected)
    );
    println!("agree-x25519: ok");
    Ok(())
}
