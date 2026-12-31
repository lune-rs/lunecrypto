//! The HPKE backend trait (SPI) behind the sealed box and `kex` (D51, D53).
//!
//! [`HpkeSuite`] is one RFC 9180 HPKE suite in base mode, single-shot: seal and open one
//! message, or export one 32-byte secret. It exports exactly 32 bytes, so it is not a
//! general HPKE trait. PSK and Auth modes are not part of it. Backends implement it on a
//! unit struct; the `kex` functions ([`crate::kex::hpke_initiate`],
//! [`crate::kex::hpke_respond`]) are generic over it, and the sealed box v1 format
//! ([`crate::sealed_box`]) over [`SealedBoxSuite`], the suites with a lunecrypto suite id
//! (X-Wing only).
//!
//! The MLS provider (D83) also uses two DHKEM(X25519, HKDF-SHA256) suites, with
//! AES-128-GCM and with ChaCha20-Poly1305. They implement [`HpkeSuite`] and
//! [`DeriveKeyPair`] but not [`SealedBoxSuite`]: they are not lunecrypto wire formats. Their
//! keys are the X25519 key types of [`crate::kex`] (RFC 9180 §7.1: the DHKEM(X25519)
//! private key is the 32-byte X25519 scalar, the public key its 32-byte encoding).
//!
//! # When to use
//!
//! To write a backend adapter that implements [`HpkeSuite`], or in a core-only crate that
//! takes an injected suite.
//!
//! # When not to use
//!
//! Applications do not call [`HpkeSuite`]: use `lunecrypto::sealed` to encrypt to a public
//! key and `lunecrypto::kex` to agree a key. Core examples read the suite facts only,
//! because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::hpke_suite::MAX_INFO_LEN;
//!
//! // lunecrypto's own info labels are far below the limit.
//! assert!(b"lunecrypto sealed box v1".len() <= MAX_INFO_LEN);
//! ```

use alloc::vec::Vec;

use crate::kem::KemKey;
use crate::kex::X25519SecretKey;
use crate::wire::SuiteId;
use crate::{Error, PublicKeyBytes, Rng, Secret, SecretVec};

/// The longest HPKE `info` the sealed box suite (X-Wing) accepts, and the longest `info`
/// and `psk_id` together that the PSK suite accepts, in bytes.
///
/// Each [`HpkeSuite`] states its own bound and refuses a longer `info` with
/// [`Error::InvalidParameter`] before any vendor call; the DHKEM(X25519) suites MLS uses
/// accept [`MAX_MLS_INFO_LEN`]. RFC 9180 does not set this number: with HKDF-SHA256 it
/// allows `info` of up to 2^61 - 91 bytes (§7.2.1). The `hpke` crate has a 65535-byte
/// limit only on its SHAKE (one-stage) key derivation, which lunecrypto does not use. This
/// bound stays because formats that are already published depend on it (D57, D142).
///
/// # Examples
///
/// ```
/// use lunecrypto_core::hpke_suite::MAX_INFO_LEN;
///
/// assert_eq!(MAX_INFO_LEN, 65530);
/// ```
pub const MAX_INFO_LEN: usize = 65530;

/// The longest HPKE `info` the two DHKEM(X25519) suites of the MLS provider accept, in
/// bytes: 512 KiB (524288).
///
/// MLS puts the whole encrypted group information, ratchet tree included, into `info`
/// (with about 20 bytes of its own framing) when it encrypts a Welcome (RFC 9420
/// §12.4.3.1), so this bound limits how large the group information of an invitation can
/// be, both when a member is added and when one joins. A longer `info` is
/// [`Error::InvalidParameter`] before any other work.
///
/// # Security
///
/// The bound is small on purpose. A joiner decodes the whole ratchet tree before it can
/// check who sent it, and a tree made to be expensive costs a few hundred times its size
/// in memory. Refusing the `info` comes first, so a longer one costs nothing.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::hpke_suite::{MAX_INFO_LEN, MAX_MLS_INFO_LEN};
///
/// assert_eq!(MAX_MLS_INFO_LEN, 512 * 1024);
/// assert!(MAX_MLS_INFO_LEN > MAX_INFO_LEN);
/// ```
pub const MAX_MLS_INFO_LEN: usize = 512 << 10;

/// One RFC 9180 HPKE suite implemented by a backend (SPI): base mode, single-shot.
/// Associated functions only: a backend holds no state.
///
/// Error rules (D57), binding on every implementation:
///
/// - Each suite states its own bound on `info`: [`MAX_INFO_LEN`] for the sealed box suite,
///   [`MAX_MLS_INFO_LEN`] for the DHKEM(X25519) suites. Every function refuses a longer
///   `info` with [`Error::InvalidParameter`], before any other work.
/// - [`seal`](Self::seal) and [`export_sender`](Self::export_sender): an encapsulation key
///   that fails the algorithm's decoding checks (the ML-KEM check) is [`Error::Rejected`],
///   before any randomness is drawn; a failed `Rng` is [`Error::Rng`], whatever error it
///   returned, before any vendor call; any other vendor error is [`Error::Rejected`]
///   (never a fabricated value and never a panic). DHKEM(X25519) decodes every 32-byte
///   key: its only key check is the all-zero shared secret (RFC 9180 §7.1.4), which needs
///   the encapsulation, so a low-order key is [`Error::Rejected`] after the draw.
/// - [`open`](Self::open): every failure (an `enc` of the wrong length, a failed tag, the
///   wrong key, the wrong `aad` or `info`) is [`Error::Rejected`].
/// - [`export_receiver`](Self::export_receiver): an `enc` that is not
///   [`ENC_LEN`](Self::ENC_LEN) bytes is [`Error::Rejected`]. A modified `enc` of the right
///   length gives a different secret, not an error (implicit rejection).
///
/// # Examples
///
/// ```
/// // Applications use `lunecrypto::sealed` and `lunecrypto::kex`; the SPI fixes the
/// // registry id the sealed box writes.
/// use lunecrypto_core::wire::SuiteId;
///
/// assert_eq!(SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305.get(), 0x0003);
/// ```
pub trait HpkeSuite {
    /// The core decapsulation key type of the suite's KEM.
    type DecapsulationKey: KemKey;
    /// The core encapsulation key type of the same KEM.
    type EncapsulationKey: PublicKeyBytes;

    /// Length in bytes of the encapsulated key `enc` (the KEM ciphertext).
    ///
    /// # Examples
    ///
    /// ```
    /// // The sealed-box suite's `enc` is the X-Wing ciphertext (a DHKEM(X25519) `enc` is 32 bytes).
    /// use lunecrypto_core::kem::{KemKey, XWingDecapsulationKey};
    ///
    /// assert_eq!(XWingDecapsulationKey::CIPHERTEXT_LEN, 1120);
    /// ```
    const ENC_LEN: usize;

    /// The encapsulation key of `sk`.
    ///
    /// Infallible: it is the backend's infallible KEM derivation from the seed (D39).
    ///
    /// # Security
    ///
    /// Takes key material; returns public data.
    ///
    /// # Examples
    ///
    /// ```
    /// // The facade's `sealed::public_key` is this function over the backend's suite.
    /// use lunecrypto::{kem, sealed};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = sealed::generate_key()?;
    /// assert_eq!(sealed::public_key(&key), kem::encapsulation_key(&key));
    /// assert_eq!(sealed::public_key(&key).as_bytes().len(), 1216);
    /// # Ok(())
    /// # }
    /// ```
    fn encapsulation_key(sk: &Self::DecapsulationKey) -> Self::EncapsulationKey;

    /// `SealBase` (RFC 9180 §6.1): encrypts `plaintext` to `pk` with `info` and `aad`,
    /// drawing the encapsulation randomness from `rng`. Returns `(enc, ct)`: `enc` is
    /// [`ENC_LEN`](Self::ENC_LEN) bytes, `ct` is the plaintext length plus the 16-byte tag.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `info` is longer than the suite's bound.
    /// - [`Error::Rejected`] if `pk` fails the KEM's checks; nothing is drawn then.
    /// - [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// Takes a public key from outside. Anyone with `pk` can seal: the result does not
    /// authenticate the sender. `rng` must be the backend's `OsRng` outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// // The facade's `sealed::seal` calls this function: the box is `header ‖ enc ‖ ct`.
    /// use lunecrypto::sealed;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = sealed::generate_key()?;
    /// let boxed = sealed::seal(&sealed::public_key(&key), b"hello", b"aad")?;
    /// // enc is 1120 bytes, ct is the plaintext (5) plus the 16-byte tag.
    /// assert_eq!(boxed.len(), 3 + 1120 + (5 + 16));
    /// # Ok(())
    /// # }
    /// ```
    fn seal(
        pk: &Self::EncapsulationKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Vec<u8>), Error>;

    /// `OpenBase` (RFC 9180 §6.1): decrypts `ciphertext` with `sk`, the sender's `enc`,
    /// `info` and `aad`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `info` is longer than the suite's bound;
    /// [`Error::Rejected`] for every other failure, never saying which check failed.
    ///
    /// # Security
    ///
    /// Takes key material; `enc` and `ciphertext` come from outside and may be hostile.
    ///
    /// # Examples
    ///
    /// ```
    /// // The facade's `sealed::open` calls this function; every failure is `Rejected`.
    /// use lunecrypto::{Error, sealed};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let key = sealed::generate_key()?;
    /// let boxed = sealed::seal(&sealed::public_key(&key), b"hello", b"aad")?;
    /// assert_eq!(sealed::open(&key, &boxed, b"aad")?.expose_secret(), b"hello");
    /// assert_eq!(sealed::open(&key, &boxed, b"other").map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    fn open(
        sk: &Self::DecapsulationKey,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, Error>;

    /// `SetupBaseS(pk, info)` then `Export(context, 32)` (RFC 9180 §5.1, §5.3): returns
    /// `(enc, secret)`, `enc` being [`ENC_LEN`](Self::ENC_LEN) bytes.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `info` is longer than the suite's bound.
    /// - [`Error::Rejected`] if `pk` fails the KEM's checks; nothing is drawn then.
    /// - [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// Takes a public key from outside; returns a secret. The export does not
    /// authenticate either side and confirms nothing to the receiver.
    ///
    /// # Examples
    ///
    /// ```
    /// // The facade's `kex::initiate` calls this function with the kex label as `info`.
    /// use lunecrypto::kex;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = kex::generate_key()?;
    /// let (message, secret) = kex::initiate(&kex::public_key(&key), b"ctx")?;
    /// assert_eq!(message.len(), 1120);
    /// assert_eq!(kex::respond(&key, &message, b"ctx")?, secret);
    /// # Ok(())
    /// # }
    /// ```
    fn export_sender(
        pk: &Self::EncapsulationKey,
        info: &[u8],
        context: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Secret<32>), Error>;

    /// `SetupBaseR(enc, sk, info)` then `Export(context, 32)` (RFC 9180 §5.1, §5.3).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `info` is longer than the suite's bound;
    /// [`Error::Rejected`] if `enc` is not [`ENC_LEN`](Self::ENC_LEN) bytes. A modified
    /// `enc` of the right length gives a different secret, not an error.
    ///
    /// # Security
    ///
    /// Takes key material; `enc` comes from outside and may be hostile.
    ///
    /// # Examples
    ///
    /// ```
    /// // The facade's `kex::respond` calls this function with the kex label as `info`.
    /// use lunecrypto::{Error, kex};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let key = kex::generate_key()?;
    /// let (message, secret) = kex::initiate(&kex::public_key(&key), b"ctx")?;
    /// // A modified `enc` of the right length gives a different secret, not an error.
    /// let mut modified = message.clone();
    /// modified[0] ^= 1;
    /// assert_ne!(kex::respond(&key, &modified, b"ctx")?, secret);
    /// // An `enc` of another length is refused.
    /// assert_eq!(kex::respond(&key, &message[1..], b"ctx").map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    fn export_receiver(
        sk: &Self::DecapsulationKey,
        enc: &[u8],
        info: &[u8],
        context: &[u8],
    ) -> Result<Secret<32>, Error>;
}

/// An [`HpkeSuite`] with a lunecrypto suite id, so the sealed box v1
/// ([`crate::sealed_box`]) can carry it. Only X-Wing / HKDF-SHA256 / ChaCha20-Poly1305
/// (`0x0003`) implements it; the DHKEM(X25519) suites of the MLS provider do not.
///
/// # Examples
///
/// ```
/// // The facade's sealed box writes the suite id of the one sealed-box suite.
/// use lunecrypto::sealed;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sealed::generate_key()?;
/// let boxed = sealed::seal(&sealed::public_key(&key), b"hi", b"")?;
/// assert_eq!(boxed.get(..3), Some(&[0x01, 0x00, 0x03][..]));
/// # Ok(())
/// # }
/// ```
pub trait SealedBoxSuite: HpkeSuite {
    /// The suite's id in the lunecrypto registry, written in the sealed box header.
    ///
    /// # Examples
    ///
    /// ```
    /// // The one sealed-box suite (X-Wing, HKDF-SHA256, ChaCha20-Poly1305) is registry id 3.
    /// use lunecrypto_core::wire::SuiteId;
    ///
    /// assert_eq!(SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305.get(), 0x0003);
    /// ```
    const SUITE: SuiteId;
}

/// RFC 9180 `DeriveKeyPair` (§7.1.3) for an [`HpkeSuite`] whose KEM is DHKEM(X25519,
/// HKDF-SHA256): derives the decapsulation key from input keying material. MLS derives
/// every leaf, path and init key this way.
///
/// # Examples
///
/// ```
/// // A function generic over a suite with DeriveKeyPair, as the MLS provider is.
/// use lunecrypto_core::hpke_suite::{DeriveKeyPair, HpkeSuite as _, MAX_IKM_LEN};
/// use lunecrypto_core::{Error, PublicKeyBytes as _};
///
/// fn public_from_ikm<S: DeriveKeyPair>(ikm: &[u8]) -> Result<Vec<u8>, Error> {
///     let key = S::derive_key_pair(ikm)?;
///     Ok(S::encapsulation_key(&key).as_bytes().to_vec())
/// }
/// assert_eq!(MAX_IKM_LEN, 65530);
/// ```
pub trait DeriveKeyPair: HpkeSuite {
    /// `DeriveKeyPair(ikm)` (RFC 9180 §7.1.3): the decapsulation key; its public half is
    /// [`HpkeSuite::encapsulation_key`]. Deterministic.
    ///
    /// The private key is returned in the serialized form of RFC 9180 §7.1.2
    /// (`SerializePrivateKey`, clamped for X25519), which may differ from the unclamped
    /// bytes of the RFC's test vectors; the public key is the same.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `ikm` is longer than [`MAX_IKM_LEN`].
    ///
    /// # Security
    ///
    /// Returns key material. `ikm` must hold at least 32 bytes of secret entropy (RFC 9180
    /// §7.1.3); the key is only as secret as `ikm`.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::hpke_suite::MAX_IKM_LEN;
    ///
    /// // MLS feeds 32-byte secrets, far below the limit.
    /// assert!(32 <= MAX_IKM_LEN);
    /// ```
    fn derive_key_pair(ikm: &[u8]) -> Result<Self::DecapsulationKey, Error>;
}

/// The longest `ikm` [`DeriveKeyPair::derive_key_pair`] accepts, in bytes: the same bound
/// as [`MAX_INFO_LEN`].
///
/// # Examples
///
/// ```
/// use lunecrypto_core::hpke_suite::{MAX_IKM_LEN, MAX_INFO_LEN};
///
/// assert_eq!(MAX_IKM_LEN, MAX_INFO_LEN);
/// ```
pub const MAX_IKM_LEN: usize = MAX_INFO_LEN;

/// DHKEM(X25519, HKDF-SHA256) (RFC 9180 §7.1): the decapsulation key is the 32-byte X25519
/// private key, `enc` the 32-byte ephemeral public key.
impl KemKey for X25519SecretKey {
    const SEED_LEN: usize = 32;
    const ENCAPSULATION_KEY_LEN: usize = 32;
    const CIPHERTEXT_LEN: usize = 32;

    fn expose_secret(&self) -> &[u8] {
        X25519SecretKey::expose_secret(self)
    }
}

/// A fake [`HpkeSuite`] for the unit tests of the formats built on it. No real
/// cryptography: a deterministic, non-cryptographic mix stands in for the KEM, the tag
/// and the exporter, so that the formats' layout, arguments and error mapping can be
/// asserted exactly.
#[cfg(test)]
pub(crate) mod fake {
    use alloc::vec::Vec;
    use core::marker::PhantomData;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::{HpkeSuite, MAX_INFO_LEN, SealedBoxSuite};
    use crate::kem::{KemKey, XWingDecapsulationKey, XWingEncapsulationKey};
    use crate::wire::SuiteId;
    use crate::{Error, Rng, Secret, SecretVec};

    /// Bytes the fake draws from the `Rng` per encapsulation.
    pub(crate) const DRAW_LEN: usize = 32;
    /// The fake's tag length (as ChaCha20-Poly1305's).
    pub(crate) const TAG_LEN: usize = 16;

    /// Per-test behaviour: a call counter of its own and an optional forced error.
    pub(crate) trait Hooks {
        /// Counts every trait call except `encapsulation_key`.
        fn calls() -> &'static AtomicUsize;
        /// If set, `open` and `export_receiver` return this error.
        const FAIL: Option<Error> = None;
    }

    /// The fake suite; `H` gives it its own counter.
    pub(crate) struct Fake<H>(PhantomData<H>);

    /// A deterministic, non-cryptographic mix of length-separated parts.
    pub(crate) fn mix<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
        let mut out = [0u8; N];
        let mut acc: u32 = 0x9e37_79b9;
        let mut i: usize = 0;
        for part in parts {
            let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
            for b in len.to_be_bytes().iter().chain(part.iter()) {
                acc = acc.rotate_left(5) ^ u32::from(*b);
                acc = acc.wrapping_mul(0x0100_0193);
                if let Some(o) = out.get_mut(i % N) {
                    *o ^= acc.to_be_bytes().first().copied().unwrap_or(0);
                }
                i = i.wrapping_add(1);
            }
        }
        // A final pass so that every output byte depends on every input byte.
        for o in &mut out {
            acc = acc.rotate_left(7).wrapping_mul(0x0100_0193);
            *o ^= acc.to_be_bytes().first().copied().unwrap_or(0);
        }
        out
    }

    /// The fake public key of a seed: the seed repeated to 1216 bytes.
    pub(crate) fn public_of(sk: &XWingDecapsulationKey) -> XWingEncapsulationKey {
        let seed = KemKey::expose_secret(sk);
        let mut out = [0u8; 1216];
        for (d, s) in out.iter_mut().zip(seed.iter().cycle()) {
            *d = *s;
        }
        XWingEncapsulationKey::from_bytes(out)
    }

    /// The fake `enc` for drawn bytes: the draw repeated to 1120 bytes.
    pub(crate) fn enc_of(drawn: &[u8]) -> Vec<u8> {
        drawn.iter().copied().cycle().take(1120).collect()
    }

    /// The fake tag over everything the real AEAD and KEM would bind.
    pub(crate) fn tag(
        pk: &XWingEncapsulationKey,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> [u8; TAG_LEN] {
        mix(&[b"tag", pk.as_bytes(), enc, info, aad, pt])
    }

    /// The fake exported secret.
    pub(crate) fn exported(
        pk: &XWingEncapsulationKey,
        enc: &[u8],
        info: &[u8],
        context: &[u8],
    ) -> [u8; 32] {
        mix(&[b"export", pk.as_bytes(), enc, info, context])
    }

    /// A public key the fake refuses (as the ML-KEM check would): first byte `0xff`.
    pub(crate) fn is_bad(pk: &XWingEncapsulationKey) -> bool {
        pk.as_bytes().first() == Some(&0xff)
    }

    fn draw(pk: &XWingEncapsulationKey, info: &[u8], rng: &mut dyn Rng) -> Result<Vec<u8>, Error> {
        if info.len() > MAX_INFO_LEN {
            return Err(Error::InvalidParameter);
        }
        if is_bad(pk) {
            return Err(Error::Rejected);
        }
        let mut drawn = [0u8; DRAW_LEN];
        rng.try_fill_bytes(&mut drawn).map_err(|_| Error::Rng)?;
        Ok(enc_of(&drawn))
    }

    impl<H: Hooks> HpkeSuite for Fake<H> {
        type DecapsulationKey = XWingDecapsulationKey;
        type EncapsulationKey = XWingEncapsulationKey;
        const ENC_LEN: usize = 1120;

        fn encapsulation_key(sk: &XWingDecapsulationKey) -> XWingEncapsulationKey {
            public_of(sk)
        }

        fn seal(
            pk: &XWingEncapsulationKey,
            info: &[u8],
            aad: &[u8],
            plaintext: &[u8],
            rng: &mut dyn Rng,
        ) -> Result<(Vec<u8>, Vec<u8>), Error> {
            H::calls().fetch_add(1, Ordering::SeqCst);
            let enc = draw(pk, info, rng)?;
            let mut ct = plaintext.to_vec();
            ct.extend_from_slice(&tag(pk, &enc, info, aad, plaintext));
            Ok((enc, ct))
        }

        fn open(
            sk: &XWingDecapsulationKey,
            enc: &[u8],
            info: &[u8],
            aad: &[u8],
            ciphertext: &[u8],
        ) -> Result<SecretVec, Error> {
            H::calls().fetch_add(1, Ordering::SeqCst);
            if let Some(err) = H::FAIL {
                return Err(err);
            }
            if info.len() > MAX_INFO_LEN {
                return Err(Error::InvalidParameter);
            }
            if enc.len() != Self::ENC_LEN {
                return Err(Error::Rejected);
            }
            let split = ciphertext
                .len()
                .checked_sub(TAG_LEN)
                .ok_or(Error::Rejected)?;
            let (pt, got) = ciphertext.split_at_checked(split).ok_or(Error::Rejected)?;
            if got != tag(&public_of(sk), enc, info, aad, pt).as_slice() {
                return Err(Error::Rejected);
            }
            Ok(SecretVec::from_slice(pt))
        }

        fn export_sender(
            pk: &XWingEncapsulationKey,
            info: &[u8],
            context: &[u8],
            rng: &mut dyn Rng,
        ) -> Result<(Vec<u8>, Secret<32>), Error> {
            H::calls().fetch_add(1, Ordering::SeqCst);
            let enc = draw(pk, info, rng)?;
            let key = Secret::from_bytes(exported(pk, &enc, info, context));
            Ok((enc, key))
        }

        fn export_receiver(
            sk: &XWingDecapsulationKey,
            enc: &[u8],
            info: &[u8],
            context: &[u8],
        ) -> Result<Secret<32>, Error> {
            H::calls().fetch_add(1, Ordering::SeqCst);
            if let Some(err) = H::FAIL {
                return Err(err);
            }
            if info.len() > MAX_INFO_LEN {
                return Err(Error::InvalidParameter);
            }
            if enc.len() != Self::ENC_LEN {
                return Err(Error::Rejected);
            }
            Ok(Secret::from_bytes(exported(
                &public_of(sk),
                enc,
                info,
                context,
            )))
        }
    }

    impl<H: Hooks> SealedBoxSuite for Fake<H> {
        const SUITE: SuiteId = SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305;
    }

    /// Fills with 1, 2, 3, … and counts the bytes delivered.
    pub(crate) struct SeqRng {
        next: u8,
        pub(crate) drawn: usize,
    }

    impl SeqRng {
        pub(crate) const fn new() -> Self {
            Self { next: 1, drawn: 0 }
        }
    }

    impl Rng for SeqRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            for b in dest.iter_mut() {
                *b = self.next;
                self.next = self.next.wrapping_add(1);
            }
            self.drawn = self.drawn.wrapping_add(dest.len());
            Ok(())
        }
    }

    /// Always fails, with a configurable error.
    pub(crate) struct FailRng(pub(crate) Error);

    impl Rng for FailRng {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(self.0)
        }
    }

    /// The bytes [`SeqRng::new`] draws first, for `DRAW_LEN` bytes.
    pub(crate) fn seq_draw() -> [u8; DRAW_LEN] {
        let mut out = [0u8; DRAW_LEN];
        let mut rng = SeqRng::new();
        let _ = rng.try_fill_bytes(&mut out);
        out
    }

    /// A test key from one byte.
    pub(crate) fn key(b: u8) -> XWingDecapsulationKey {
        XWingDecapsulationKey::from_bytes([b; 32])
    }
}
