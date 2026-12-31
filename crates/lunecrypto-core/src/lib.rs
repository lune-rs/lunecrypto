//! lunecrypto-core — the contract every lunecrypto backend and facade builds on.
//!
//! Owns the error type, secret containers, the randomness trait, typed keys, the
//! algorithm-family traits (the SPI) and the wire formats. It depends on no other
//! lunecrypto crate and names no vendor cryptography crate.
//!
//! # When to use
//!
//! When writing a backend adapter (implement the SPI traits) or a core-only crate that
//! takes an injected backend.
//!
//! # When not to use
//!
//! Applications import `lunecrypto`, not this crate: its types are re-exported there, and
//! its SPI traits are not for application code. Core examples run through the facade
//! because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::Error;
//!
//! assert_eq!(Error::from_code(Error::Rejected.code()), Some(Error::Rejected));
//! ```
#![no_std]
extern crate alloc;

mod error;
mod rng;
mod secret;

pub mod aead;
pub mod aead_box;
pub mod ecdsa_p256;
pub mod hash;
pub mod hpke_psk;
pub mod hpke_suite;
pub mod kdf;
pub mod kem;
pub mod kex;
pub mod mac;
pub mod mls_primitives;
pub mod pairing;
pub mod password;
pub mod sealed_box;
pub mod sign;
pub mod wire;

pub use error::Error;
pub use mls_primitives::MlsPrimitives;
pub use rng::Rng;
pub use secret::{Secret, SecretVec};

/// A public key held as its standard byte encoding: a verifying key, an encapsulation
/// key or a key-agreement public key. Sealed: only core defines public key types.
///
/// Only the length is checked when one is built. The backend validates the key fully
/// when it is used and refuses an invalid one with [`Error::Rejected`] (D40).
///
/// # Security
///
/// Public data, not a secret: safe to share, store and log. Not validated beyond its
/// length until it is used.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::PublicKeyBytes;
/// use lunecrypto_core::kex::X25519PublicKey;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = <X25519PublicKey as PublicKeyBytes>::try_from_slice(&[9u8; 32])?;
/// assert_eq!(PublicKeyBytes::as_bytes(&key), &[9u8; 32]);
/// # Ok(())
/// # }
/// ```
pub trait PublicKeyBytes: sealed::Sealed + Sized + Clone + Eq + core::fmt::Debug {
    /// Copies a public key from its byte encoding.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the slice does not have the key type's length.
    ///
    /// # Security
    ///
    /// Checks the length only; full validation happens at use.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto_core::PublicKeyBytes;
    /// use lunecrypto_core::sign::Ed25519VerifyingKey;
    ///
    /// let short = <Ed25519VerifyingKey as PublicKeyBytes>::try_from_slice(&[1u8; 31]);
    /// assert_eq!(short.map(|_| ()), Err(Error::Rejected));
    /// ```
    fn try_from_slice(bytes: &[u8]) -> Result<Self, Error>;

    /// The key's byte encoding.
    ///
    /// # Security
    ///
    /// Public data; safe to share.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::PublicKeyBytes;
    /// use lunecrypto_core::kem::XWingEncapsulationKey;
    ///
    /// let key = XWingEncapsulationKey::from_bytes([2u8; 1216]);
    /// assert_eq!(PublicKeyBytes::as_bytes(&key).len(), 1216);
    /// ```
    fn as_bytes(&self) -> &[u8];
}

/// Seals the key-type traits, so that only core defines algorithm facts (D30).
mod sealed {
    /// Implemented only by core key types.
    pub trait Sealed {}
}

#[cfg(test)]
mod tests {
    //! Type-level contract of the secret and key types (hard rule 5, D28).

    use alloc::format;
    use alloc::string::String;

    use zeroize::ZeroizeOnDrop;

    use crate::aead::{Aes128GcmKey, Aes256GcmKey, ChaCha20Poly1305Key, XChaCha20Poly1305Key};
    use crate::kdf::HkdfSha256Prk;
    use crate::kem::{
        MlKem768DecapsulationKey, MlKem768EncapsulationKey, MlKem1024DecapsulationKey,
        MlKem1024EncapsulationKey, XWingDecapsulationKey, XWingEncapsulationKey,
    };
    use crate::kex::{X25519PublicKey, X25519SecretKey};
    use crate::mac::{HmacSha256Key, HmacSha512Key, LegacyHmacSha1Key};
    use crate::sign::{
        Ed25519SigningKey, Ed25519VerifyingKey, MlDsa44SigningKey, MlDsa44VerifyingKey,
        MlDsa65SigningKey, MlDsa65VerifyingKey, MlDsa87SigningKey, MlDsa87VerifyingKey,
    };
    use crate::{Error, PublicKeyBytes, Rng, Secret, SecretVec};

    /// Every M2 secret key type, and the later signing keys, built from bytes that start
    /// with the sentinel.
    fn m2_secret_debugs() -> [String; 8] {
        let s32 = sentinel32();
        let mut s64 = [0u8; 64];
        for (d, s) in s64.iter_mut().zip(SENTINEL) {
            *d = *s;
        }
        [
            format!("{:?}", Ed25519SigningKey::from_bytes(s32)),
            format!("{:?}", MlDsa44SigningKey::from_bytes(s32)),
            format!("{:?}", MlDsa65SigningKey::from_bytes(s32)),
            format!("{:?}", MlDsa87SigningKey::from_bytes(s32)),
            format!("{:#?}", X25519SecretKey::from_bytes(s32)),
            format!("{:?}", XWingDecapsulationKey::from_bytes(s32)),
            format!("{:?}", MlKem768DecapsulationKey::from_bytes(s64)),
            format!("{:?}", MlKem1024DecapsulationKey::from_bytes(s64)),
        ]
    }

    const SENTINEL: &[u8; 18] = b"LUNE-SENTINEL-7f3a";

    fn sentinel32() -> [u8; 32] {
        let mut out = [0u8; 32];
        for (d, s) in out.iter_mut().zip(SENTINEL) {
            *d = *s;
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        for b in bytes {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    fn assert_redacted(debug: &str) {
        let lower = hex(SENTINEL);
        let upper = lower.to_uppercase();
        assert!(!debug.contains("LUNE-SENTINEL-7f3a"), "{debug}");
        assert!(!debug.contains(&lower), "{debug}");
        assert!(!debug.contains(&upper), "{debug}");
        assert!(!debug.contains("76, 85, 78, 69"), "{debug}"); // `[u8]` Debug form
        assert!(debug.contains("[redacted]"), "{debug}");
    }

    #[test]
    fn debug_is_redacted() {
        assert_redacted(&format!("{:?}", Secret::from_bytes(*SENTINEL)));
        assert_redacted(&format!("{:#?}", Secret::from_bytes(*SENTINEL)));
        assert_redacted(&format!("{:?}", SecretVec::from_slice(SENTINEL)));
        assert_redacted(&format!(
            "{:?}",
            SecretVec::from_slice(hex(SENTINEL).as_bytes())
        ));
        assert_redacted(&format!(
            "{:?}",
            XChaCha20Poly1305Key::from_bytes(sentinel32())
        ));
        assert_redacted(&format!("{:?}", Aes256GcmKey::from_bytes(sentinel32())));
        assert_redacted(&format!(
            "{:?}",
            ChaCha20Poly1305Key::from_bytes(sentinel32())
        ));
        let mut s16 = [0u8; 16];
        for (d, s) in s16.iter_mut().zip(SENTINEL) {
            *d = *s;
        }
        assert_redacted(&format!("{:?}", Aes128GcmKey::from_bytes(s16)));
        assert_redacted(&format!("{:?}", HkdfSha256Prk::from_bytes(sentinel32())));
        let hmac = HmacSha256Key::try_from_slice(SENTINEL);
        assert_redacted(&format!("{hmac:?}"));
        for debug in [
            format!("{:?}", HmacSha512Key::try_from_slice(SENTINEL)),
            format!("{:#?}", LegacyHmacSha1Key::try_from_slice(SENTINEL)),
        ] {
            assert_redacted(&debug);
        }
        for debug in m2_secret_debugs() {
            assert_redacted(&debug);
        }
    }

    #[test]
    fn secrets_zeroize_on_drop() {
        const fn zod<T: ZeroizeOnDrop>() {}
        zod::<Secret<1>>();
        zod::<Secret<32>>();
        zod::<SecretVec>();
        zod::<XChaCha20Poly1305Key>();
        zod::<Aes256GcmKey>();
        zod::<ChaCha20Poly1305Key>();
        zod::<Aes128GcmKey>();
        zod::<HmacSha256Key>();
        zod::<HmacSha512Key>();
        zod::<LegacyHmacSha1Key>();
        zod::<HkdfSha256Prk>();
        zod::<Ed25519SigningKey>();
        zod::<MlDsa44SigningKey>();
        zod::<MlDsa65SigningKey>();
        zod::<MlDsa87SigningKey>();
        zod::<X25519SecretKey>();
        zod::<MlKem768DecapsulationKey>();
        zod::<MlKem1024DecapsulationKey>();
        zod::<XWingDecapsulationKey>();
    }

    /// Compiles only if `$t` implements none of the listed traits: if it implemented
    /// one, the call to `probe` would be ambiguous between two impls.
    macro_rules! assert_not_impl {
        ($t:ty: $($tr:path),+) => {{
            trait Probe<A> {
                fn probe() {}
            }
            impl<T: ?Sized> Probe<()> for T {}
            $({
                struct Marker;
                impl<T: ?Sized + $tr> Probe<Marker> for T {}
            })+
            <$t as Probe<_>>::probe();
        }};
    }

    #[test]
    fn no_clone_copy_or_display() {
        assert_not_impl!(Secret<32>: Clone, Copy, core::fmt::Display);
        assert_not_impl!(SecretVec: Clone, Copy, core::fmt::Display);
        assert_not_impl!(XChaCha20Poly1305Key: Clone, Copy, core::fmt::Display);
        assert_not_impl!(Aes256GcmKey: Clone, Copy, core::fmt::Display);
        assert_not_impl!(ChaCha20Poly1305Key: Clone, Copy, core::fmt::Display);
        assert_not_impl!(Aes128GcmKey: Clone, Copy, core::fmt::Display);
        assert_not_impl!(HmacSha256Key: Clone, Copy, core::fmt::Display);
        assert_not_impl!(HmacSha512Key: Clone, Copy, core::fmt::Display);
        assert_not_impl!(LegacyHmacSha1Key: Clone, Copy, core::fmt::Display);
        assert_not_impl!(HkdfSha256Prk: Clone, Copy, core::fmt::Display);
        assert_not_impl!(Ed25519SigningKey: Clone, Copy, core::fmt::Display);
        assert_not_impl!(MlDsa44SigningKey: Clone, Copy, core::fmt::Display);
        assert_not_impl!(MlDsa65SigningKey: Clone, Copy, core::fmt::Display);
        assert_not_impl!(MlDsa87SigningKey: Clone, Copy, core::fmt::Display);
        assert_not_impl!(X25519SecretKey: Clone, Copy, core::fmt::Display);
        assert_not_impl!(MlKem768DecapsulationKey: Clone, Copy, core::fmt::Display);
        assert_not_impl!(MlKem1024DecapsulationKey: Clone, Copy, core::fmt::Display);
        assert_not_impl!(XWingDecapsulationKey: Clone, Copy, core::fmt::Display);
        // Public keys are public data, never a `Secret`; no `Display` either.
        assert_not_impl!(Ed25519VerifyingKey: Copy, core::fmt::Display, ZeroizeOnDrop);
        assert_not_impl!(X25519PublicKey: Copy, core::fmt::Display, ZeroizeOnDrop);
        assert_not_impl!(XWingEncapsulationKey: Copy, core::fmt::Display, ZeroizeOnDrop);
    }

    #[test]
    fn m2_secret_keys_compare_in_constant_time_and_check_lengths() {
        assert_eq!(
            Ed25519SigningKey::from_bytes([1; 32]),
            Ed25519SigningKey::from_bytes([1; 32])
        );
        assert_ne!(
            MlKem768DecapsulationKey::from_bytes([1; 64]),
            MlKem768DecapsulationKey::from_bytes([2; 64])
        );
        for len in [0usize, 31, 33, 63, 65] {
            let bytes = alloc::vec![0u8; len];
            assert_eq!(
                Ed25519SigningKey::try_from_slice(&bytes),
                Err(Error::Rejected)
            );
            assert_eq!(
                MlDsa44SigningKey::try_from_slice(&bytes),
                Err(Error::Rejected)
            );
            assert_eq!(
                MlDsa65SigningKey::try_from_slice(&bytes),
                Err(Error::Rejected)
            );
            assert_eq!(
                MlDsa87SigningKey::try_from_slice(&bytes),
                Err(Error::Rejected)
            );
            assert_eq!(
                X25519SecretKey::try_from_slice(&bytes),
                Err(Error::Rejected)
            );
            assert_eq!(
                XWingDecapsulationKey::try_from_slice(&bytes),
                Err(Error::Rejected)
            );
            assert_eq!(
                MlKem768DecapsulationKey::try_from_slice(&bytes),
                Err(Error::Rejected)
            );
            assert_eq!(
                MlKem1024DecapsulationKey::try_from_slice(&bytes),
                Err(Error::Rejected)
            );
        }
        assert!(MlKem1024DecapsulationKey::try_from_slice(&[0u8; 64]).is_ok());
    }

    /// Checks one public key type: lengths, round trip through both constructors and the
    /// trait, and a `Debug` that prints the type name and an 8-byte prefix only.
    fn check_public_key<K: PublicKeyBytes>(name: &str, len: usize) {
        let bytes: alloc::vec::Vec<u8> = (0..len)
            .map(|i| u8::try_from(i % 251).unwrap_or(0) ^ 0xa5)
            .collect();
        let key = K::try_from_slice(&bytes).unwrap_or_else(|_| unreachable!());
        assert_eq!(key.as_bytes(), bytes.as_slice(), "{name}");
        assert_eq!(key.clone(), key, "{name}");
        for wrong in [0, 1, len - 1, len + 1] {
            let other = alloc::vec![0u8; wrong];
            assert_eq!(
                K::try_from_slice(&other).map(|_| ()),
                Err(Error::Rejected),
                "{name}"
            );
        }
        let debug = format!("{key:?}");
        let prefix = hex(bytes.get(..8).unwrap_or_default());
        assert_eq!(debug, format!("{name}({prefix}..)"));
        assert!(
            !debug.contains(&hex(bytes.get(..9).unwrap_or_default())),
            "{debug}"
        );
    }

    #[test]
    fn public_keys_check_length_and_print_a_prefix() {
        check_public_key::<Ed25519VerifyingKey>("Ed25519VerifyingKey", 32);
        check_public_key::<MlDsa44VerifyingKey>("MlDsa44VerifyingKey", 1312);
        check_public_key::<MlDsa65VerifyingKey>("MlDsa65VerifyingKey", 1952);
        check_public_key::<MlDsa87VerifyingKey>("MlDsa87VerifyingKey", 2592);
        check_public_key::<X25519PublicKey>("X25519PublicKey", 32);
        check_public_key::<MlKem768EncapsulationKey>("MlKem768EncapsulationKey", 1184);
        check_public_key::<MlKem1024EncapsulationKey>("MlKem1024EncapsulationKey", 1568);
        check_public_key::<XWingEncapsulationKey>("XWingEncapsulationKey", 1216);
        assert_eq!(
            Ed25519VerifyingKey::from_bytes([4; 32]),
            Ed25519VerifyingKey::try_from_slice(&[4; 32]).unwrap_or_else(|_| unreachable!())
        );
    }

    #[test]
    fn equality_and_lengths() {
        assert_eq!(Secret::from_bytes([1u8, 2]), Secret::from_bytes([1u8, 2]));
        assert_ne!(Secret::from_bytes([1u8, 2]), Secret::from_bytes([1u8, 3]));
        assert_eq!(SecretVec::from_slice(b"ab"), SecretVec::from_slice(b"ab"));
        assert_ne!(SecretVec::from_slice(b"ab"), SecretVec::from_slice(b"abc"));
        assert_eq!(
            XChaCha20Poly1305Key::from_bytes([1; 32]),
            XChaCha20Poly1305Key::from_bytes([1; 32])
        );
        assert_ne!(
            Aes256GcmKey::from_bytes([1; 32]),
            Aes256GcmKey::from_bytes([2; 32])
        );
        assert_eq!(
            HmacSha256Key::try_from_slice(b"k"),
            HmacSha256Key::try_from_slice(b"k")
        );

        assert_eq!(Secret::<4>::try_from_slice(&[0; 3]), Err(Error::Rejected));
        assert_eq!(Secret::<4>::try_from_slice(&[0; 5]), Err(Error::Rejected));
        assert_eq!(
            Secret::<4>::try_from_slice(&[5; 4]),
            Ok(Secret::from_bytes([5; 4]))
        );
        for len in [0usize, 16, 31, 33, 64] {
            let bytes = alloc::vec![0u8; len];
            assert_eq!(
                XChaCha20Poly1305Key::try_from_slice(&bytes),
                Err(Error::Rejected)
            );
            assert_eq!(Aes256GcmKey::try_from_slice(&bytes), Err(Error::Rejected));
            assert_eq!(HkdfSha256Prk::try_from_slice(&bytes), Err(Error::Rejected));
        }
        assert_eq!(HmacSha256Key::try_from_slice(&[]), Err(Error::Rejected));
        assert!(HmacSha256Key::try_from_slice(&[0u8; 65]).is_ok());
        assert_eq!(HmacSha512Key::try_from_slice(&[]), Err(Error::Rejected));
        assert!(HmacSha512Key::try_from_slice(&[0u8; 129]).is_ok());
        assert_eq!(LegacyHmacSha1Key::try_from_slice(&[]), Err(Error::Rejected));
        assert!(LegacyHmacSha1Key::try_from_slice(&[0u8; 65]).is_ok());
    }

    /// The MLS AEAD key types (D83): their lengths, and no other length is accepted.
    #[test]
    fn mls_aead_keys_check_lengths() {
        use crate::aead::AeadKey;
        assert_eq!(
            (
                ChaCha20Poly1305Key::KEY_LEN,
                ChaCha20Poly1305Key::NONCE_LEN,
                ChaCha20Poly1305Key::TAG_LEN
            ),
            (32, 12, 16)
        );
        assert_eq!(
            (
                Aes128GcmKey::KEY_LEN,
                Aes128GcmKey::NONCE_LEN,
                Aes128GcmKey::TAG_LEN
            ),
            (16, 12, 16)
        );
        assert_ne!(
            ChaCha20Poly1305Key::from_bytes([1; 32]),
            ChaCha20Poly1305Key::from_bytes([2; 32])
        );
        assert_eq!(
            Aes128GcmKey::from_bytes([1; 16]),
            Aes128GcmKey::from_bytes([1; 16])
        );
        for len in [0usize, 15, 17, 24, 31, 33] {
            let bytes = alloc::vec![0u8; len];
            assert_eq!(
                ChaCha20Poly1305Key::try_from_slice(&bytes),
                Err(Error::Rejected)
            );
            assert_eq!(Aes128GcmKey::try_from_slice(&bytes), Err(Error::Rejected));
        }
        assert_eq!(
            Aes128GcmKey::try_from_slice(&[0u8; 32]),
            Err(Error::Rejected)
        );
        assert!(Aes128GcmKey::try_from_slice(&[0u8; 16]).is_ok());
    }

    struct Ones;
    impl Rng for Ones {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            dest.fill(1);
            Ok(())
        }
    }
    struct Broken;
    impl Rng for Broken {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(Error::Rng)
        }
    }

    #[test]
    fn generate_uses_the_rng() {
        assert_eq!(
            XChaCha20Poly1305Key::generate(&mut Ones),
            Ok(XChaCha20Poly1305Key::from_bytes([1; 32]))
        );
        assert_eq!(
            HmacSha256Key::generate(&mut Ones).map(|k| k.expose_secret().len()),
            Ok(32)
        );
        assert_eq!(Aes256GcmKey::generate(&mut Broken), Err(Error::Rng));
        assert_eq!(HmacSha256Key::generate(&mut Broken), Err(Error::Rng));
        assert_eq!(
            HmacSha512Key::generate(&mut Ones).map(|k| k.expose_secret().len()),
            Ok(64)
        );
        assert_eq!(
            LegacyHmacSha1Key::generate(&mut Ones).map(|k| k.expose_secret().len()),
            Ok(20)
        );
        assert_eq!(HmacSha512Key::generate(&mut Broken), Err(Error::Rng));
        assert_eq!(LegacyHmacSha1Key::generate(&mut Broken), Err(Error::Rng));
        assert_eq!(HkdfSha256Prk::generate(&mut Broken), Err(Error::Rng));
    }

    /// An injected `Rng` that fails with the given error, whichever variant it is.
    struct FailsWith(Error);
    impl Rng for FailsWith {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(self.0)
        }
    }

    /// Invariant: a failed draw reaches the caller as exactly `Error::Rng`, whatever error
    /// the `Rng` returned, from every entry point that draws from an `Rng`.
    #[test]
    fn any_rng_failure_is_error_rng() {
        for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
            let mut rng = FailsWith(error);
            assert_eq!(Secret::<8>::generate(&mut rng), Err(Error::Rng));
            assert_eq!(XChaCha20Poly1305Key::generate(&mut rng), Err(Error::Rng));
            assert_eq!(Aes256GcmKey::generate(&mut rng), Err(Error::Rng));
            assert_eq!(HmacSha256Key::generate(&mut rng), Err(Error::Rng));
            assert_eq!(HmacSha512Key::generate(&mut rng), Err(Error::Rng));
            assert_eq!(LegacyHmacSha1Key::generate(&mut rng), Err(Error::Rng));
            assert_eq!(HkdfSha256Prk::generate(&mut rng), Err(Error::Rng));
            assert_eq!(Ed25519SigningKey::generate(&mut rng), Err(Error::Rng));
            assert_eq!(MlDsa44SigningKey::generate(&mut rng), Err(Error::Rng));
            assert_eq!(MlDsa65SigningKey::generate(&mut rng), Err(Error::Rng));
            assert_eq!(MlDsa87SigningKey::generate(&mut rng), Err(Error::Rng));
            assert_eq!(X25519SecretKey::generate(&mut rng), Err(Error::Rng));
            assert_eq!(
                MlKem768DecapsulationKey::generate(&mut rng),
                Err(Error::Rng)
            );
            assert_eq!(
                MlKem1024DecapsulationKey::generate(&mut rng),
                Err(Error::Rng)
            );
            assert_eq!(XWingDecapsulationKey::generate(&mut rng), Err(Error::Rng));
        }
        assert_eq!(
            MlKem768DecapsulationKey::generate(&mut Ones),
            Ok(MlKem768DecapsulationKey::from_bytes([1; 64]))
        );
    }
}
