//! AEAD box v1: a self-describing, randomly-nonced AEAD ciphertext (D31).
//!
//! ```text
//! box = 0x01 ‖ suite (u16 BE) ‖ nonce ‖ AEAD(key, nonce, aad = header ‖ caller_aad, plaintext)
//! ```
//!
//! The header is the first 3 bytes; the AEAD output is `ciphertext ‖ tag(16)`. The
//! header is authenticated as part of the AAD, so a suite swap fails the tag. The box
//! is generic over [`Aead`], so a crate that sees only core can use it with an
//! injected backend.
//!
//! # When to use
//!
//! In a crate that sees only core (such as a session layer) and needs the box with an
//! injected [`Aead`] backend.
//!
//! # When not to use
//!
//! Applications use `lunecrypto::aead`, which fixes the backend. Core examples run
//! through the facade because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto::aead;
//! use lunecrypto_core::aead_box;
//! use lunecrypto_core::aead::XChaCha20Poly1305Key;
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! let key = aead::generate_key()?;
//! let sealed = aead::seal(&key, b"hello", b"")?;
//! assert_eq!(sealed.get(..aead_box::HEADER_LEN), Some(&aead_box::header::<XChaCha20Poly1305Key>()[..]));
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;

use crate::aead::{Aead, AeadKey, BoxAeadKey};
use crate::wire::FORMAT_V1;
use crate::{Error, Rng, SecretVec};

/// Length of the box header: version byte and suite id.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::aead_box::HEADER_LEN;
///
/// assert_eq!(HEADER_LEN, 3);
/// ```
pub const HEADER_LEN: usize = 3;

/// The box v1 header for key type `K`: `0x01 ‖ suite (u16 BE)`.
///
/// # Security
///
/// Takes no key material: only the key type's suite id. The header is public and is
/// authenticated as part of the AAD.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::aead::{Aes256GcmKey, XChaCha20Poly1305Key};
/// use lunecrypto_core::aead_box::header;
///
/// assert_eq!(header::<XChaCha20Poly1305Key>(), [0x01, 0x00, 0x01]);
/// assert_eq!(header::<Aes256GcmKey>(), [0x01, 0x00, 0x02]);
/// ```
#[must_use]
pub const fn header<K: BoxAeadKey>() -> [u8; HEADER_LEN] {
    let [hi, lo] = K::SUITE.to_be_bytes();
    [FORMAT_V1, hi, lo]
}

/// The AAD passed to the AEAD: `header ‖ caller_aad`. The header has a fixed length,
/// so the split is unambiguous.
fn box_aad(header: [u8; HEADER_LEN], aad: &[u8]) -> Vec<u8> {
    let mut full = Vec::with_capacity(HEADER_LEN.saturating_add(aad.len()));
    full.extend_from_slice(&header);
    full.extend_from_slice(aad);
    full
}

/// Seals `plaintext` into a box v1 under `key`, with a fresh nonce from `rng`.
///
/// Draws exactly `NONCE_LEN` bytes from `rng` before any encryption.
///
/// # Errors
///
/// [`Error::Rng`] if `rng` failed; nothing is encrypted then. Any error of
/// `A::encrypt` is passed through.
///
/// # Security
///
/// Takes key material. Random nonces bound the number of boxes per key (2^32 for
/// AES-256-GCM's 96-bit nonce). The box is not key-committing: a box can be crafted
/// that opens under two different keys, so do not use it where the key itself must be
/// bound to the ciphertext.
///
/// # Examples
///
/// ```
/// // The facade's `seal` is this function over the backend's XChaCha20-Poly1305.
/// use lunecrypto::aead;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = aead::generate_key()?;
/// let sealed = aead::seal_with_rng(&mut OsRng, &key, b"hello", b"aad")?;
/// assert_eq!(sealed.len(), 3 + 24 + 5 + 16);
/// # Ok(())
/// # }
/// ```
pub fn seal<A: Aead>(
    rng: &mut dyn Rng,
    key: &A::Key,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error>
where
    A::Key: BoxAeadKey,
{
    let header = header::<A::Key>();
    let mut nonce = alloc::vec![0u8; <A::Key as AeadKey>::NONCE_LEN];
    rng.try_fill_bytes(&mut nonce).map_err(|_| Error::Rng)?;
    let body = A::encrypt(key, &nonce, &box_aad(header, aad), plaintext)?;
    let mut sealed = Vec::with_capacity(
        HEADER_LEN
            .saturating_add(nonce.len())
            .saturating_add(body.len()),
    );
    sealed.extend_from_slice(&header);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&body);
    Ok(sealed)
}

/// Opens a box v1 sealed under `key` with the same `aad`.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure: a header that is not exactly this key type's
/// (version or suite), a nonce or body that is too short, or a failed tag check.
/// Trailing bytes are part of the ciphertext, so they fail the tag.
///
/// # Security
///
/// Takes key material and untrusted input. The error never says which check failed.
/// The box is not key-committing.
///
/// # Examples
///
/// ```
/// // The facade's `open` is this function over the backend's XChaCha20-Poly1305.
/// use lunecrypto::{Error, aead};
///
/// # fn main() -> Result<(), Error> {
/// let key = aead::generate_key()?;
/// let sealed = aead::seal(&key, b"hello", b"aad")?;
/// assert_eq!(aead::open(&key, &sealed, b"aad")?.expose_secret(), b"hello");
/// // Trailing bytes fail the tag; the box has no length field.
/// let mut extended = sealed.clone();
/// extended.push(0);
/// assert_eq!(aead::open(&key, &extended, b"aad").map(|_| ()), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn open<A: Aead>(key: &A::Key, sealed: &[u8], aad: &[u8]) -> Result<SecretVec, Error>
where
    A::Key: BoxAeadKey,
{
    let expected = header::<A::Key>();
    let (got, rest) = sealed.split_at_checked(HEADER_LEN).ok_or(Error::Rejected)?;
    if got != expected.as_slice() {
        return Err(Error::Rejected);
    }
    let (nonce, body) = rest
        .split_at_checked(<A::Key as AeadKey>::NONCE_LEN)
        .ok_or(Error::Rejected)?;
    if body.len() < <A::Key as AeadKey>::TAG_LEN {
        return Err(Error::Rejected);
    }
    A::decrypt(key, nonce, &box_aad(expected, aad), body).map_err(|_| Error::Rejected)
}

#[cfg(test)]
mod tests {
    //! Parser and layout tests over fake `Aead`s (no real cryptography here; the real
    //! suites are covered by the goldens).

    use alloc::vec::Vec;
    use core::marker::PhantomData;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::{HEADER_LEN, header, open, seal};
    use crate::aead::{Aead, AeadKey, Aes256GcmKey, BoxAeadKey, XChaCha20Poly1305Key};
    use crate::{Error, Rng, SecretVec};

    const FIXED_TAG: [u8; 16] = *b"FAKE-TAG-0123456";

    /// A deterministic, non-cryptographic tag over nonce and aad.
    fn fake_tag(nonce: &[u8], aad: &[u8]) -> [u8; 16] {
        let mut tag = FIXED_TAG;
        let mut acc: u8 = 0x5a;
        for (i, b) in nonce.iter().chain(aad).enumerate() {
            acc = acc.rotate_left(3) ^ *b;
            if let Some(t) = tag.get_mut(i % 16) {
                *t = t.wrapping_add(acc);
            }
        }
        if let Some(t) = tag.get_mut(0) {
            *t ^= u8::try_from(aad.len() % 256).unwrap_or(0);
        }
        tag
    }

    fn fake_encrypt<K: AeadKey>(nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
        if nonce.len() != K::NONCE_LEN {
            return Err(Error::InvalidParameter);
        }
        let mut out = pt.to_vec();
        out.extend_from_slice(&fake_tag(nonce, aad));
        Ok(out)
    }

    fn fake_decrypt<K: AeadKey>(nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<SecretVec, Error> {
        if nonce.len() != K::NONCE_LEN {
            return Err(Error::Rejected);
        }
        let split = ct.len().checked_sub(16).ok_or(Error::Rejected)?;
        let (body, tag) = ct.split_at_checked(split).ok_or(Error::Rejected)?;
        if tag != fake_tag(nonce, aad).as_slice() {
            return Err(Error::Rejected);
        }
        Ok(SecretVec::from_slice(body))
    }

    struct Fake<K>(PhantomData<K>);

    impl<K: AeadKey> Aead for Fake<K> {
        type Key = K;
        fn encrypt(_: &K, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
            fake_encrypt::<K>(nonce, aad, pt)
        }
        fn decrypt(_: &K, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<SecretVec, Error> {
            fake_decrypt::<K>(nonce, aad, ct)
        }
    }

    type FakeX = Fake<XChaCha20Poly1305Key>;
    type FakeA = Fake<Aes256GcmKey>;

    /// Counts every call; used only by `seal_rng_failure_calls_no_aead`.
    static SPY_CALLS: AtomicUsize = AtomicUsize::new(0);
    struct Spy;
    impl Aead for Spy {
        type Key = XChaCha20Poly1305Key; // gitleaks:allow (type name, not a secret)
        fn encrypt(_: &Self::Key, n: &[u8], a: &[u8], p: &[u8]) -> Result<Vec<u8>, Error> {
            SPY_CALLS.fetch_add(1, Ordering::SeqCst);
            fake_encrypt::<Self::Key>(n, a, p)
        }
        fn decrypt(_: &Self::Key, n: &[u8], a: &[u8], c: &[u8]) -> Result<SecretVec, Error> {
            SPY_CALLS.fetch_add(1, Ordering::SeqCst);
            fake_decrypt::<Self::Key>(n, a, c)
        }
    }

    /// A backend whose decrypt fails with a non-`Rejected` error.
    struct WrongError;
    impl Aead for WrongError {
        type Key = XChaCha20Poly1305Key; // gitleaks:allow (type name, not a secret)
        fn encrypt(_: &Self::Key, n: &[u8], a: &[u8], p: &[u8]) -> Result<Vec<u8>, Error> {
            fake_encrypt::<Self::Key>(n, a, p)
        }
        fn decrypt(_: &Self::Key, _: &[u8], _: &[u8], _: &[u8]) -> Result<SecretVec, Error> {
            Err(Error::Rng)
        }
    }

    /// Fills with 1, 2, 3, … and counts the bytes delivered.
    struct SeqRng {
        next: u8,
        drawn: usize,
    }
    impl SeqRng {
        const fn new() -> Self {
            Self { next: 1, drawn: 0 }
        }
    }
    impl Rng for SeqRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            for b in dest.iter_mut() {
                *b = self.next;
                self.next = self.next.wrapping_add(1);
            }
            self.drawn += dest.len();
            Ok(())
        }
    }

    /// Always fails, with a configurable error.
    struct FailRng(Error);
    impl Rng for FailRng {
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(self.0)
        }
    }

    fn xkey() -> XChaCha20Poly1305Key {
        XChaCha20Poly1305Key::from_bytes([7u8; 32])
    }
    fn akey() -> Aes256GcmKey {
        Aes256GcmKey::from_bytes([9u8; 32])
    }

    fn sealed_x(pt: &[u8], aad: &[u8]) -> Vec<u8> {
        seal::<FakeX>(&mut SeqRng::new(), &xkey(), pt, aad).unwrap_or_default()
    }

    fn opens_x(sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        open::<FakeX>(&xkey(), sealed, aad).map(|p| p.expose_secret().to_vec())
    }

    fn check_layout<A: Aead>(key: &A::Key)
    where
        A::Key: BoxAeadKey,
    {
        let nlen = <A::Key as AeadKey>::NONCE_LEN;
        let mut rng = SeqRng::new();
        let pt = b"hello box";
        let aad = b"context";
        let sealed = seal::<A>(&mut rng, key, pt, aad);
        assert!(sealed.is_ok());
        let sealed = sealed.unwrap_or_default();
        assert_eq!(rng.drawn, nlen, "seal draws exactly NONCE_LEN bytes");

        let hdr = header::<A::Key>();
        let suite = <A::Key as BoxAeadKey>::SUITE.to_be_bytes();
        assert_eq!(hdr, [0x01, suite[0], suite[1]]);
        let (got_hdr, rest) = sealed.split_at(HEADER_LEN);
        let (nonce, body) = rest.split_at(nlen);
        assert_eq!(got_hdr, hdr.as_slice());
        let expected_nonce: Vec<u8> = (1..=u8::try_from(nlen).unwrap_or(0)).collect();
        assert_eq!(nonce, expected_nonce.as_slice());
        let mut full_aad = hdr.to_vec();
        full_aad.extend_from_slice(aad);
        assert_eq!(
            Ok(body.to_vec()),
            fake_encrypt::<A::Key>(nonce, &full_aad, pt)
        );
        assert_eq!(sealed.len(), HEADER_LEN + nlen + pt.len() + 16);

        let opened = open::<A>(key, &sealed, aad).map(|p| p.expose_secret().to_vec());
        assert_eq!(opened, Ok(pt.to_vec()));
    }

    #[test]
    fn seal_layout_and_round_trip() {
        check_layout::<FakeX>(&xkey());
        check_layout::<FakeA>(&akey());
        assert_eq!(header::<XChaCha20Poly1305Key>(), [0x01, 0x00, 0x01]);
        assert_eq!(header::<Aes256GcmKey>(), [0x01, 0x00, 0x02]);
    }

    #[test]
    fn seal_empty_inputs_round_trip() {
        let sealed = sealed_x(b"", b"");
        assert_eq!(sealed.len(), HEADER_LEN + 24 + 16);
        assert_eq!(opens_x(&sealed, b""), Ok(Vec::new()));
    }

    #[test]
    fn seal_rng_failure_calls_no_aead() {
        for err in [Error::Rng, Error::Rejected, Error::InvalidParameter] {
            let got = seal::<Spy>(&mut FailRng(err), &xkey(), b"pt", b"aad");
            assert_eq!(got, Err(Error::Rng));
        }
        assert_eq!(SPY_CALLS.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn open_rejects_every_short_length() {
        for (len_x, hdr) in [
            (HEADER_LEN + 24 + 16, header::<XChaCha20Poly1305Key>()),
            (HEADER_LEN + 12 + 16, header::<Aes256GcmKey>()),
        ] {
            for len in 0..=len_x {
                let zeros = alloc::vec![0u8; len];
                let mut with_hdr = zeros.clone();
                for (d, s) in with_hdr.iter_mut().zip(hdr) {
                    *d = s;
                }
                for input in [&zeros, &with_hdr] {
                    assert_eq!(opens_x(input, b""), Err(Error::Rejected), "len {len}");
                    let a = open::<FakeA>(&akey(), input, b"").map(|_| ());
                    assert_eq!(a, Err(Error::Rejected), "len {len}");
                }
            }
        }
        // Every proper prefix of a genuine box.
        let sealed = sealed_x(b"", b"");
        for len in 0..sealed.len() {
            let prefix = sealed.get(..len).unwrap_or_default();
            assert_eq!(opens_x(prefix, b""), Err(Error::Rejected), "prefix {len}");
        }
    }

    #[test]
    fn open_rejects_bad_version() {
        let sealed = sealed_x(b"pt", b"");
        for version in [0x00u8, 0x02, 0xff] {
            let mut bad = sealed.clone();
            if let Some(v) = bad.get_mut(0) {
                *v = version;
            }
            assert_eq!(opens_x(&bad, b""), Err(Error::Rejected));
        }
    }

    #[test]
    fn open_rejects_unknown_and_other_suite() {
        let sealed = sealed_x(b"pt", b"");
        for suite in [0x0000u16, 0x0002, 0x0003, 0x0100, 0xffff] {
            let mut bad = sealed.clone();
            for (d, s) in bad.iter_mut().skip(1).zip(suite.to_be_bytes()) {
                *d = s;
            }
            assert_eq!(
                opens_x(&bad, b""),
                Err(Error::Rejected),
                "suite {suite:#06x}"
            );
        }
        // A genuine AES-GCM box opened as XChaCha, and the reverse.
        let a_box = seal::<FakeA>(&mut SeqRng::new(), &akey(), b"pt", b"").unwrap_or_default();
        assert_eq!(opens_x(&a_box, b""), Err(Error::Rejected));
        let back = open::<FakeA>(&akey(), &sealed, b"").map(|_| ());
        assert_eq!(back, Err(Error::Rejected));
    }

    #[test]
    fn open_rejects_short_body_wrong_aad_and_trailing_bytes() {
        let sealed = sealed_x(b"", b"aad");
        // Body of 15 bytes.
        let short = sealed.get(..sealed.len() - 1).unwrap_or_default();
        assert_eq!(opens_x(short, b"aad"), Err(Error::Rejected));
        assert_eq!(opens_x(&sealed, b"aaD"), Err(Error::Rejected));
        assert_eq!(opens_x(&sealed, b""), Err(Error::Rejected));
        let mut trailing = sealed.clone();
        trailing.push(0);
        assert_eq!(opens_x(&trailing, b"aad"), Err(Error::Rejected));
        assert_eq!(opens_x(&sealed, b"aad"), Ok(Vec::new()));
    }

    #[test]
    fn header_is_part_of_the_aad() {
        // A box whose AEAD aad left out the header must not open.
        let nonce = [3u8; 24];
        let body = fake_encrypt::<XChaCha20Poly1305Key>(&nonce, b"aad", b"pt").unwrap_or_default();
        let mut forged = header::<XChaCha20Poly1305Key>().to_vec();
        forged.extend_from_slice(&nonce);
        forged.extend_from_slice(&body);
        assert_eq!(opens_x(&forged, b"aad"), Err(Error::Rejected));
    }

    #[test]
    fn every_open_failure_is_rejected() {
        let sealed =
            seal::<WrongError>(&mut SeqRng::new(), &xkey(), b"pt", b"").unwrap_or_default();
        let got = open::<WrongError>(&xkey(), &sealed, b"").map(|_| ());
        assert_eq!(got, Err(Error::Rejected));
    }
}
