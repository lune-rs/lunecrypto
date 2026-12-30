//! The HPKE PSK-mode backend trait (SPI): RFC 9180 `mode_psk`, export only.
//!
//! [`PskHpkeSuite`] is one RFC 9180 HPKE suite in PSK mode. A setup gives the two sides a
//! [`PskExporter`], whose one operation is HPKE's own `Export(context, L)` (§5.3): it does
//! not seal or open. The base-mode trait is [`crate::hpke_suite::HpkeSuite`]; this one is
//! separate because that one is frozen, exports 32 bytes and takes no pre-shared key.
//!
//! # When to use
//!
//! To write a backend adapter that implements [`PskHpkeSuite`], or in a core-only crate
//! that takes an injected suite.
//!
//! # When not to use
//!
//! Applications do not call [`PskHpkeSuite`]. To agree a key to a public key without a
//! pre-shared secret, use `lunecrypto::kex`.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::Secret;
//! use lunecrypto_core::hpke_psk::{PskExporter, PskHpkeSuite};
//!
//! // One side of a key agreement, over any suite: the sender's `enc` and an export.
//! fn send<S: PskHpkeSuite>(
//!     pk: &S::EncapsulationKey,
//!     psk: &Secret<48>,
//!     rng: &mut dyn lunecrypto_core::Rng,
//! ) -> Result<(Vec<u8>, [u8; 32]), lunecrypto_core::Error> {
//!     let (enc, exporter) = S::setup_psk_sender(pk, b"info", psk, b"psk id", rng)?;
//!     let mut key = [0u8; 32];
//!     exporter.export(b"context", &mut key)?;
//!     Ok((enc, key))
//! }
//! ```

use alloc::vec::Vec;

use crate::kem::KemKey;
use crate::{Error, PublicKeyBytes, Rng, Secret};

/// The exporter of one HPKE PSK context (SPI): RFC 9180 `Context.Export` (§5.3).
///
/// A backend's implementation holds secrets: it wipes them on drop as far as its
/// cryptography crate does, and its `Debug` prints `[redacted]`.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::Error;
/// use lunecrypto_core::hpke_psk::PskExporter;
///
/// fn two_keys<E: PskExporter>(exporter: &E) -> Result<([u8; 32], [u8; 32]), Error> {
///     let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
///     exporter.export(b"a", &mut a)?;
///     exporter.export(b"b", &mut b)?;
///     Ok((a, b))
/// }
/// ```
pub trait PskExporter {
    /// `Export(context, out.len())`: fills `out` with the secret for `context`.
    ///
    /// The same context and length give the same bytes; another context, another length or
    /// another HPKE context gives unrelated bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if `out` is longer than the suite's KDF can produce (255 times
    /// its hash length).
    ///
    /// # Security
    ///
    /// Writes a secret to `out`: wipe it when done, and never log it. An export
    /// authenticates neither side by itself: a wrong pre-shared key, `psk_id` or `info`
    /// gives different bytes and no error, so the caller must confirm the two sides match.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::hpke_psk::PskExporter;
    ///
    /// fn key<E: PskExporter>(exporter: &E) -> Result<[u8; 32], Error> {
    ///     let mut out = [0u8; 32];
    ///     exporter.export(b"my label", &mut out)?;
    ///     Ok(out)
    /// }
    /// ```
    fn export(&self, context: &[u8], out: &mut [u8]) -> Result<(), Error>;
}

/// One RFC 9180 HPKE suite in PSK mode, implemented by a backend (SPI). Associated
/// functions only: a backend holds no state.
///
/// Error rules, binding on every implementation:
///
/// - An empty `psk_id`, or `info` and `psk_id` longer than
///   [`MAX_INFO_LEN`](crate::hpke_suite::MAX_INFO_LEN) together, is
///   [`Error::InvalidParameter`], before any other work.
/// - [`setup_psk_sender`](Self::setup_psk_sender): an encapsulation key that fails the
///   KEM's decoding checks is [`Error::Rejected`], before any randomness is drawn; a failed
///   `Rng` is [`Error::Rng`], whatever error it returned; any other vendor error is
///   [`Error::Rejected`] (never a fabricated value and never a panic).
/// - [`setup_psk_receiver`](Self::setup_psk_receiver): an `enc` that is not
///   [`ENC_LEN`](Self::ENC_LEN) bytes is [`Error::Rejected`]. A modified `enc` of the right
///   length, a wrong pre-shared key, `psk_id` or `info` gives different exports, not an
///   error.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::hpke_psk::PskHpkeSuite;
///
/// fn enc_len<S: PskHpkeSuite>() -> usize {
///     S::ENC_LEN
/// }
/// ```
pub trait PskHpkeSuite {
    /// The core decapsulation key type of the suite's KEM.
    type DecapsulationKey: KemKey;
    /// The core encapsulation key type of the same KEM.
    type EncapsulationKey: PublicKeyBytes;
    /// What a setup returns: the context's exporter.
    type Exporter: PskExporter;

    /// Length in bytes of the encapsulated key `enc` (the KEM ciphertext).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kem::{KemKey, MlKem1024DecapsulationKey};
    ///
    /// // An ML-KEM-1024 suite's `enc` is the ciphertext.
    /// assert_eq!(MlKem1024DecapsulationKey::CIPHERTEXT_LEN, 1568);
    /// ```
    const ENC_LEN: usize;

    /// The encapsulation key of `sk`.
    ///
    /// Infallible: it is the backend's infallible KEM derivation from the seed.
    ///
    /// # Security
    ///
    /// Takes key material; returns public data.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::hpke_psk::PskHpkeSuite;
    ///
    /// fn public<S: PskHpkeSuite>(sk: &S::DecapsulationKey) -> S::EncapsulationKey {
    ///     S::encapsulation_key(sk)
    /// }
    /// ```
    fn encapsulation_key(sk: &Self::DecapsulationKey) -> Self::EncapsulationKey;

    /// `SetupPSKS(pk, info, psk, psk_id)` (RFC 9180 §5.1.2), drawing the encapsulation
    /// randomness from `rng`. Returns `(enc, exporter)`: `enc` is
    /// [`ENC_LEN`](Self::ENC_LEN) bytes.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `psk_id` is empty, or `info` and `psk_id` are longer
    ///   than [`MAX_INFO_LEN`](crate::hpke_suite::MAX_INFO_LEN) together.
    /// - [`Error::Rejected`] if `pk` fails the KEM's checks; nothing is drawn then.
    /// - [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// Takes a public key from outside and a pre-shared secret, which must hold at least 32
    /// bytes of entropy and be shared only with the peer (RFC 9180 §5.1.2, §9.5). `rng`
    /// must be the backend's `OsRng` outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::hpke_psk::PskHpkeSuite;
    /// use lunecrypto_core::{Error, Rng, Secret};
    ///
    /// fn enc_of<S: PskHpkeSuite>(
    ///     pk: &S::EncapsulationKey,
    ///     psk: &Secret<48>,
    ///     rng: &mut dyn Rng,
    /// ) -> Result<Vec<u8>, Error> {
    ///     let (enc, _exporter) = S::setup_psk_sender(pk, b"info", psk, b"psk id", rng)?;
    ///     assert_eq!(enc.len(), S::ENC_LEN);
    ///     Ok(enc)
    /// }
    /// ```
    fn setup_psk_sender(
        pk: &Self::EncapsulationKey,
        info: &[u8],
        psk: &Secret<48>,
        psk_id: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Self::Exporter), Error>;

    /// `SetupPSKR(enc, sk, info, psk, psk_id)` (RFC 9180 §5.1.2): the receiver's exporter.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `psk_id` is empty, or `info` and `psk_id` are longer
    ///   than [`MAX_INFO_LEN`](crate::hpke_suite::MAX_INFO_LEN) together.
    /// - [`Error::Rejected`] if `enc` is not [`ENC_LEN`](Self::ENC_LEN) bytes.
    ///
    /// # Security
    ///
    /// Takes key material; `enc` comes from outside and may be hostile. Success proves
    /// nothing about the sender: a wrong `psk` or a modified `enc` gives different exports
    /// and no error, so confirm the two sides match before trusting a key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::hpke_psk::{PskExporter, PskHpkeSuite};
    /// use lunecrypto_core::{Error, Secret};
    ///
    /// fn receive<S: PskHpkeSuite>(
    ///     sk: &S::DecapsulationKey,
    ///     enc: &[u8],
    ///     psk: &Secret<48>,
    /// ) -> Result<[u8; 32], Error> {
    ///     let exporter = S::setup_psk_receiver(sk, enc, b"info", psk, b"psk id")?;
    ///     let mut key = [0u8; 32];
    ///     exporter.export(b"context", &mut key)?;
    ///     Ok(key)
    /// }
    /// ```
    fn setup_psk_receiver(
        sk: &Self::DecapsulationKey,
        enc: &[u8],
        info: &[u8],
        psk: &Secret<48>,
        psk_id: &[u8],
    ) -> Result<Self::Exporter, Error>;
}
