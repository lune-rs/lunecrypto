//! The key-agreement contract suite.

use lunecrypto_core::kex::{KexKey, KeyAgreement};
use lunecrypto_core::{Error, PublicKeyBytes};

use super::{ensure, ensure_eq};

/// Runs the key-agreement contract for `X`. `make_key(b)` builds a secret key from the
/// seed byte `b`; different bytes must give different keys.
///
/// Covers: both sides compute the same secret, a third key a different one; the public
/// key has `PUBLIC_KEY_LEN` bytes and round-trips through `try_from_slice`; an all-zero
/// peer key is `Rejected` (non-contributory, D46); public-key bytes of a wrong length are
/// `Rejected` at `try_from_slice`.
///
/// # Errors
///
/// A message naming the first failed check.
pub fn kex<X: KeyAgreement>(make_key: fn(u8) -> X::SecretKey) -> Result<(), String> {
    let alice = make_key(1);
    let bob = make_key(2);
    let carol = make_key(3);
    let pk_len = <X::SecretKey as KexKey>::PUBLIC_KEY_LEN;
    let (alice_pk, bob_pk) = (X::public_key(&alice), X::public_key(&bob));
    ensure_eq!(alice_pk.as_bytes().len(), pk_len, "public key length");
    ensure!(alice_pk != bob_pk, "two seeds gave the same public key");

    let ab = X::agree(&alice, &bob_pk).map_err(|e| e.to_string())?;
    let ba = X::agree(&bob, &alice_pk).map_err(|e| e.to_string())?;
    ensure!(ab == ba, "the two sides disagree");
    let cb = X::agree(&carol, &bob_pk).map_err(|e| e.to_string())?;
    ensure!(cb != ab, "a third key gave the same secret");

    let zero = X::PublicKey::try_from_slice(&vec![0u8; pk_len]).map_err(|e| e.to_string())?;
    ensure_eq!(
        X::agree(&alice, &zero).map(|_| ()),
        Err(Error::Rejected),
        "all-zero peer key"
    );

    for len in (0..=pk_len + 1).filter(|len| *len != pk_len) {
        let mut bytes = bob_pk.as_bytes().to_vec();
        bytes.resize(len, 0);
        ensure_eq!(
            X::PublicKey::try_from_slice(&bytes).map(|_| ()),
            Err(Error::Rejected),
            "public key of {len} bytes"
        );
    }
    let parsed = X::PublicKey::try_from_slice(bob_pk.as_bytes()).map_err(|e| e.to_string())?;
    ensure!(parsed == bob_pk, "public key does not round-trip");
    Ok(())
}
