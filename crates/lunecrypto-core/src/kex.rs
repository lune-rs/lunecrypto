//! Key-agreement keys and the key-agreement backend trait (SPI).
//!
//! A secret key is its standard 32-byte encoding (RFC 7748 for X25519, D40); a public
//! key is its standard encoding, checked for length only. The algorithm facts are
//! associated consts of the secret key type, behind the sealed [`KexKey`] trait (D30).
//! Backends implement [`KeyAgreement`] on a unit struct.
//!
//! The default key exchange, kex v1 (D53), is HPKE secret export over an injected
//! [`HpkeSuite`]: [`hpke_initiate`] runs `SetupBaseS(peer, info = KEX_INFO_V1)` then
//! `Export(context, 32)`, and [`hpke_respond`] runs `SetupBaseR` and the same export.
//! The whole key schedule is RFC 9180's (HKDF-SHA256 with the caller's context); the
//! message is the bare KEM ciphertext.
//!
//! Version note: "v1" is carried only by the function and its info label
//! ([`KEX_INFO_V1`]). The message has no header and does not say which kex produced
//! it, so a peer on a different kex variant, or one that calls the wrong function,
//! derives a different key without an error. The mismatch shows only when the key is
//! first used.
//!
//! # When to use
//!
//! To read the facts of a key-agreement key type ([`KexKey`]), to write a backend
//! adapter that implements [`KeyAgreement`], or in a core-only crate that runs kex v1
//! over an injected [`HpkeSuite`].
//!
//! # When not to use
//!
//! Applications do not call [`KeyAgreement`]: use `lunecrypto::kex`. Core examples read
//! the key facts only, because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::kex::{KexKey, X25519SecretKey};
//!
//! assert_eq!(X25519SecretKey::PUBLIC_KEY_LEN, 32);
//! ```

use alloc::vec::Vec;

use crate::hpke_suite::HpkeSuite;
use crate::secret::{fixed_key, public_key};
use crate::{Error, PublicKeyBytes, Rng, Secret, sealed};

/// The facts of one key-agreement algorithm, carried by its secret key type. Sealed:
/// only core defines key-agreement key types.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::kex::{KexKey, X25519SecretKey};
///
/// assert_eq!(X25519SecretKey::SEED_LEN, 32);
/// ```
pub trait KexKey: sealed::Sealed {
    /// Length in bytes of the secret key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kex::{KexKey, X25519SecretKey};
    ///
    /// assert_eq!(X25519SecretKey::SEED_LEN, 32);
    /// ```
    const SEED_LEN: usize;
    /// Length in bytes of the public key's encoding.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kex::{KexKey, X25519SecretKey};
    ///
    /// assert_eq!(X25519SecretKey::PUBLIC_KEY_LEN, 32);
    /// ```
    const PUBLIC_KEY_LEN: usize;

    /// The raw secret key bytes, `SEED_LEN` long.
    ///
    /// # Security
    ///
    /// Exports the raw secret key. Meant for backends; do not log it or store it
    /// unprotected.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kex::{KexKey, X25519SecretKey};
    ///
    /// let key = X25519SecretKey::from_bytes([1u8; 32]);
    /// assert_eq!(KexKey::expose_secret(&key).len(), X25519SecretKey::SEED_LEN);
    /// ```
    fn expose_secret(&self) -> &[u8];
}

/// One key-agreement algorithm implemented by a backend (SPI). Associated functions
/// only: a backend holds no state.
///
/// # Examples
///
/// ```
/// // Applications agree through `lunecrypto::kex`; the SPI fixes the sizes.
/// use lunecrypto_core::kex::{KexKey, X25519SecretKey};
///
/// assert_eq!(X25519SecretKey::PUBLIC_KEY_LEN, 32);
/// ```
pub trait KeyAgreement {
    /// The core secret key type, which fixes the algorithm.
    type SecretKey: KexKey;
    /// The core public key type of the same algorithm.
    type PublicKey: PublicKeyBytes;

    /// The public key of `key`.
    ///
    /// Infallible: the vendor derivation is infallible (D41).
    ///
    /// # Security
    ///
    /// Takes key material; returns public data.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kex::{KexKey, X25519PublicKey, X25519SecretKey};
    ///
    /// let encoding = X25519PublicKey::from_bytes([9u8; 32]);
    /// assert_eq!(encoding.as_bytes().len(), X25519SecretKey::PUBLIC_KEY_LEN);
    /// ```
    fn public_key(key: &Self::SecretKey) -> Self::PublicKey;

    /// Computes the 32-byte shared secret of `key` and the peer's public key `peer`.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if `peer` does not decode, or if the result is not
    /// contributory (an all-zero shared secret from a low-order peer key, D46).
    ///
    /// # Security
    ///
    /// Takes key material and a public key from outside; returns a secret. Feed the
    /// result through a KDF before using it as a key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto_core::kex::X25519PublicKey;
    ///
    /// // An all-zero peer key gives an all-zero secret, which is refused.
    /// let peer = X25519PublicKey::try_from_slice(&[0u8; 32])?;
    /// assert_eq!(peer.as_bytes(), &[0u8; 32]);
    /// # Ok::<(), Error>(())
    /// ```
    fn agree(key: &Self::SecretKey, peer: &Self::PublicKey) -> Result<Secret<32>, Error>;
}

fixed_key! {
    /// An X25519 secret key: its 32-byte encoding (RFC 7748).
    X25519SecretKey, 32, "lunecrypto::kex::x25519::SecretKey"
}

public_key! {
    /// An X25519 public key: its 32-byte encoding (RFC 7748).
    X25519PublicKey, 32, "lunecrypto::kex::x25519::PublicKey"
}

impl sealed::Sealed for X25519SecretKey {}

impl KexKey for X25519SecretKey {
    const SEED_LEN: usize = 32;
    const PUBLIC_KEY_LEN: usize = 32;

    fn expose_secret(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

/// The HPKE `info` of kex v1: ASCII `lunecrypto kex v1`. Distinct from the sealed box's
/// label, so the two never derive the same key from one `enc`.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::kex::KEX_INFO_V1;
///
/// assert_eq!(KEX_INFO_V1, b"lunecrypto kex v1");
/// ```
pub const KEX_INFO_V1: &[u8] = b"lunecrypto kex v1";

/// Starts kex v1 to the peer's public key: returns `(message, key)`. Send `message` (the
/// bare [`HpkeSuite::ENC_LEN`]-byte KEM ciphertext, no header) to the peer, who calls
/// [`hpke_respond`] with the same `context` to derive the same 32-byte `key`.
///
/// This is `H::export_sender(peer, KEX_INFO_V1, context, rng)`: RFC 9180
/// `SetupBaseS` then `Export(context, 32)`. `context` is any byte string, empty
/// allowed; put the protocol name and both parties' identities in it.
///
/// Version note: the message does not carry the kex version. A peer that responds with
/// another kex variant derives a different key, without an error.
///
/// # Errors
///
/// - [`Error::Rejected`] if `peer` fails the KEM's checks; nothing is drawn then.
/// - [`Error::Rng`] if `rng` failed.
///
/// # Security
///
/// Takes a public key from outside; returns a secret. Neither side is authenticated
/// and nothing confirms the key: anyone can send a message to the peer's public key,
/// and a modified message gives the responder a different key, not an error. Use the
/// key as a key only (derive more keys from it with a KDF). `rng` must be the backend's
/// `OsRng` outside tests.
///
/// # Examples
///
/// ```
/// // The facade's `initiate_with_rng` is this function over the backend's HPKE suite.
/// use lunecrypto::kex;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = kex::generate_key()?;
/// let (message, key) = kex::initiate_with_rng(&mut OsRng, &kex::public_key(&secret), b"ctx")?;
/// assert_eq!(message.len(), 1120);
/// assert_eq!(kex::respond(&secret, &message, b"ctx")?, key);
/// # Ok(())
/// # }
/// ```
pub fn hpke_initiate<H: HpkeSuite>(
    peer: &H::EncapsulationKey,
    context: &[u8],
    rng: &mut dyn Rng,
) -> Result<(Vec<u8>, Secret<32>), Error> {
    H::export_sender(peer, KEX_INFO_V1, context, rng)
}

/// Completes kex v1 on the recipient's side: derives the 32-byte key from the
/// initiator's `message` and the same `context`.
///
/// This is `H::export_receiver(sk, message, KEX_INFO_V1, context)`: RFC 9180
/// `SetupBaseR` then `Export(context, 32)`.
///
/// # Errors
///
/// [`Error::Rejected`] if `message` is not exactly [`HpkeSuite::ENC_LEN`] bytes, or for
/// any failure of the suite. A modified message of the right length gives a different
/// key, not an error (implicit rejection); so does a different `context`, the wrong
/// key, or a message from another kex variant.
///
/// # Security
///
/// Takes key material; `message` comes from outside and may be hostile. The key is not
/// authenticated and not confirmed: the first use of it is what detects a mismatch.
///
/// # Examples
///
/// ```
/// // The facade's `respond` is this function over the backend's HPKE suite.
/// use lunecrypto::{Error, kex};
///
/// # fn main() -> Result<(), Error> {
/// let secret = kex::generate_key()?;
/// let (message, key) = kex::initiate(&kex::public_key(&secret), b"ctx")?;
/// assert_eq!(kex::respond(&secret, &message, b"ctx")?, key);
/// // A message of another length is `Rejected`; another context gives another key.
/// assert_eq!(kex::respond(&secret, &message[..1119], b"ctx").map(|_| ()), Err(Error::Rejected));
/// assert_ne!(kex::respond(&secret, &message, b"other")?, key);
/// # Ok(())
/// # }
/// ```
pub fn hpke_respond<H: HpkeSuite>(
    sk: &H::DecapsulationKey,
    message: &[u8],
    context: &[u8],
) -> Result<Secret<32>, Error> {
    if message.len() != H::ENC_LEN {
        return Err(Error::Rejected);
    }
    H::export_receiver(sk, message, KEX_INFO_V1, context).map_err(|_| Error::Rejected)
}

#[cfg(test)]
mod tests {
    //! kex v1 over the fake suite (no real cryptography here).

    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::{KEX_INFO_V1, hpke_initiate, hpke_respond};
    use crate::Error;
    use crate::hpke_suite::HpkeSuite;
    use crate::hpke_suite::fake::{
        DRAW_LEN, FailRng, Fake, Hooks, SeqRng, enc_of, exported, key, public_of, seq_draw,
    };
    use crate::sealed_box::INFO_V1;

    macro_rules! hooks {
        ($name:ident $(, $fail:expr)?) => {
            struct $name;
            impl Hooks for $name {
                fn calls() -> &'static AtomicUsize {
                    static CALLS: AtomicUsize = AtomicUsize::new(0);
                    &CALLS
                }
                $(const FAIL: Option<Error> = Some($fail);)?
            }
        };
    }

    hooks!(Plain);
    type F = Fake<Plain>;

    #[test]
    fn label_bytes() {
        assert_eq!(KEX_INFO_V1, b"lunecrypto kex v1");
        assert_eq!(KEX_INFO_V1.len(), 17);
        assert!(KEX_INFO_V1.is_ascii());
        assert_ne!(KEX_INFO_V1, INFO_V1);
    }

    #[test]
    fn initiate_passes_label_and_context() {
        let pk = public_of(&key(5));
        let mut rng = SeqRng::new();
        let got = hpke_initiate::<F>(&pk, b"ctx", &mut rng);
        assert_eq!(rng.drawn, DRAW_LEN);
        let enc = enc_of(&seq_draw());
        let want = exported(&pk, &enc, KEX_INFO_V1, b"ctx");
        assert_ne!(want, exported(&pk, &enc, INFO_V1, b"ctx"));
        let (message, k) = got.unwrap_or_default_pair();
        assert_eq!(message, enc);
        assert_eq!(k, Some(want));
    }

    #[test]
    fn initiate_and_respond_agree_and_contexts_separate() {
        let sk = key(5);
        let pk = <F as HpkeSuite>::encapsulation_key(&sk);
        for ctx in [&b""[..], b"app v1 alice bob"] {
            let (message, k1) =
                hpke_initiate::<F>(&pk, ctx, &mut SeqRng::new()).unwrap_or_default_pair();
            let k2 = hpke_respond::<F>(&sk, &message, ctx).map(|k| *k.expose_secret());
            assert_eq!(k1, k2.ok());
            assert_eq!(
                k2,
                Ok(exported(&public_of(&sk), &message, KEX_INFO_V1, ctx))
            );
            let other = hpke_respond::<F>(&sk, &message, b"other").map(|k| *k.expose_secret());
            assert_ne!(other, k2);
            assert!(other.is_ok());
        }
    }

    #[test]
    fn initiate_errors() {
        let pk = public_of(&key(5));
        for err in [Error::Rng, Error::Rejected, Error::InvalidParameter] {
            let got = hpke_initiate::<F>(&pk, b"", &mut FailRng(err)).map(|_| ());
            assert_eq!(got, Err(Error::Rng));
        }
        let mut bytes = [5u8; 1216];
        if let Some(b) = bytes.first_mut() {
            *b = 0xff;
        }
        let bad = crate::kem::XWingEncapsulationKey::from_bytes(bytes);
        let mut rng = SeqRng::new();
        let got = hpke_initiate::<F>(&bad, b"", &mut rng).map(|_| ());
        assert_eq!(got, Err(Error::Rejected));
        assert_eq!(rng.drawn, 0);
    }

    #[test]
    fn respond_rejects_wrong_lengths_without_calling_the_suite() {
        hooks!(Counted);
        type C = Fake<Counted>;
        for len in [0usize, 1119, 1121] {
            let message = alloc::vec![0u8; len];
            let got = hpke_respond::<C>(&key(5), &message, b"ctx").map(|_| ());
            assert_eq!(got, Err(Error::Rejected), "len {len}");
        }
        assert_eq!(Counted::calls().load(Ordering::SeqCst), 0);
        let ok = hpke_respond::<C>(&key(5), &enc_of(&[1u8; DRAW_LEN]), b"").map(|_| ());
        assert_eq!(ok, Ok(()));
        assert_eq!(Counted::calls().load(Ordering::SeqCst), 1);
    }

    #[test]
    fn respond_modified_message_gives_a_different_key() {
        let sk = key(5);
        let pk = public_of(&sk);
        let (message, k1) =
            hpke_initiate::<F>(&pk, b"ctx", &mut SeqRng::new()).unwrap_or_default_pair();
        let mut modified = message.clone();
        if let Some(b) = modified.get_mut(100) {
            *b ^= 0x01;
        }
        let k2 = hpke_respond::<F>(&sk, &modified, b"ctx").map(|k| *k.expose_secret());
        assert!(k2.is_ok());
        assert_ne!(k2.ok(), k1);
    }

    #[test]
    fn every_suite_error_is_rejected() {
        hooks!(FailParam, Error::InvalidParameter);
        hooks!(FailWithRng, Error::Rng);
        let message = enc_of(&[1u8; DRAW_LEN]);
        let p = hpke_respond::<Fake<FailParam>>(&key(5), &message, b"").map(|_| ());
        assert_eq!(p, Err(Error::Rejected));
        let g = hpke_respond::<Fake<FailWithRng>>(&key(5), &message, b"").map(|_| ());
        assert_eq!(g, Err(Error::Rejected));
    }

    /// Splits an initiate result into the message and the key bytes, for assertions.
    trait PairExt {
        fn unwrap_or_default_pair(self) -> (alloc::vec::Vec<u8>, Option<[u8; 32]>);
    }

    impl PairExt for Result<(alloc::vec::Vec<u8>, crate::Secret<32>), Error> {
        fn unwrap_or_default_pair(self) -> (alloc::vec::Vec<u8>, Option<[u8; 32]>) {
            match self {
                Ok((m, k)) => (m, Some(*k.expose_secret())),
                Err(_) => (alloc::vec::Vec::new(), None),
            }
        }
    }
}
