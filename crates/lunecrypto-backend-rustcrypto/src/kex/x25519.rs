//! X25519 over the `x25519-dalek` crate. The only module that names it.
//!
//! The secret key is the 32-byte RFC 7748 encoding (D40): the vendor `StaticSecret` is
//! rebuilt from it for every call and dropped (the vendor zeroizes it on drop, and so the
//! vendor shared secret). An all-zero shared secret, which a low-order peer key produces,
//! is refused (D46).

use lunecrypto_core::kex::{KeyAgreement, X25519PublicKey, X25519SecretKey};
use lunecrypto_core::{Error, Secret};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize as _;

/// X25519 (RFC 7748): 32-byte secret key, 32-byte public key, 32-byte shared secret.
///
/// Implements the core [`KeyAgreement`] SPI. `agree` returns [`Error::Rejected`] when the
/// shared secret is all zero (a low-order peer key, D46).
///
/// # Security
///
/// Takes key material and returns a secret: feed the shared secret through a KDF before
/// using it as a key.
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::X25519;
/// use lunecrypto_core::Error;
/// use lunecrypto_core::kex::{KeyAgreement, X25519SecretKey};
///
/// # fn main() -> Result<(), Error> {
/// let alice = X25519SecretKey::generate(&mut OsRng)?;
/// let bob = X25519SecretKey::generate(&mut OsRng)?;
/// let ab = X25519::agree(&alice, &X25519::public_key(&bob))?;
/// let ba = X25519::agree(&bob, &X25519::public_key(&alice))?;
/// assert_eq!(ab, ba);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct X25519;

/// Rebuilds the vendor secret from the seed, wiping the stack copy.
fn vendor_secret(key: &X25519SecretKey) -> StaticSecret {
    let mut seed = *key.expose_secret();
    let secret = StaticSecret::from(seed);
    seed.zeroize();
    secret
}

impl KeyAgreement for X25519 {
    type SecretKey = X25519SecretKey;
    type PublicKey = X25519PublicKey;

    fn public_key(key: &Self::SecretKey) -> Self::PublicKey {
        let secret = vendor_secret(key);
        X25519PublicKey::from_bytes(PublicKey::from(&secret).to_bytes())
    }

    fn agree(key: &Self::SecretKey, peer: &Self::PublicKey) -> Result<Secret<32>, Error> {
        let secret = vendor_secret(key);
        let shared = secret.diffie_hellman(&PublicKey::from(*peer.as_bytes()));
        if !shared.was_contributory() {
            return Err(Error::Rejected);
        }
        let mut out = Secret::from_bytes([0u8; 32]);
        out.expose_secret_mut().clone_from(shared.as_bytes());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::X25519;
    use lunecrypto_core::Error;
    use lunecrypto_core::kex::{KeyAgreement as _, X25519PublicKey, X25519SecretKey};

    // Known answers come from the vendored Wycheproof vectors (`tests/wycheproof_x25519.rs`);
    // these are property tests that need no labelled output.
    #[test]
    fn both_sides_agree_and_a_low_order_peer_is_refused() {
        let alice = X25519SecretKey::from_bytes([1u8; 32]);
        let bob = X25519SecretKey::from_bytes([2u8; 32]);
        assert_eq!(
            X25519::agree(&alice, &X25519::public_key(&bob)),
            X25519::agree(&bob, &X25519::public_key(&alice))
        );
        let zero = X25519PublicKey::from_bytes([0u8; 32]);
        assert_eq!(X25519::agree(&alice, &zero), Err(Error::Rejected));
    }
}
