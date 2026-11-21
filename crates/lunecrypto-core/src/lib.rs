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
pub mod hash;
pub mod kdf;
pub mod mac;
pub mod wire;

pub use error::Error;
pub use rng::Rng;
pub use secret::{Secret, SecretVec};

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

    use crate::aead::{Aes256GcmKey, XChaCha20Poly1305Key};
    use crate::kdf::HkdfSha256Prk;
    use crate::mac::HmacSha256Key;
    use crate::{Error, Rng, Secret, SecretVec};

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
        assert_redacted(&format!("{:?}", HkdfSha256Prk::from_bytes(sentinel32())));
        let hmac = HmacSha256Key::try_from_slice(SENTINEL);
        assert_redacted(&format!("{hmac:?}"));
    }

    #[test]
    fn secrets_zeroize_on_drop() {
        const fn zod<T: ZeroizeOnDrop>() {}
        zod::<Secret<1>>();
        zod::<Secret<32>>();
        zod::<SecretVec>();
        zod::<XChaCha20Poly1305Key>();
        zod::<Aes256GcmKey>();
        zod::<HmacSha256Key>();
        zod::<HkdfSha256Prk>();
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
        assert_not_impl!(HmacSha256Key: Clone, Copy, core::fmt::Display);
        assert_not_impl!(HkdfSha256Prk: Clone, Copy, core::fmt::Display);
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
            assert_eq!(HkdfSha256Prk::generate(&mut rng), Err(Error::Rng));
        }
    }
}
