//! Sealed box v1: a self-describing HPKE ciphertext encrypted to a public key (D52).
//!
//! ```text
//! box = 0x01 ‖ suite (u16 BE) ‖ enc ‖ HPKE ciphertext
//! HPKE: SealBase(pk, info = "lunecrypto sealed box v1", aad = header ‖ caller_aad, plaintext)
//! ```
//!
//! The header is the first 3 bytes; `enc` is the suite's encapsulated key
//! ([`HpkeSuite::ENC_LEN`](crate::hpke_suite::HpkeSuite::ENC_LEN) bytes, 1120 for X-Wing); the HPKE ciphertext is the plaintext
//! plus a 16-byte tag. The header is authenticated as part of the AAD, so a version or
//! suite swap fails the tag. The `info` label is fixed. The box is generic over
//! [`SealedBoxSuite`], so a crate that sees only core can use it with an injected backend.
//!
//! Properties: anyone with the public key can seal, so a box does not authenticate its
//! sender and is not a signature; the plaintext length is visible (the box is
//! [`overhead`] bytes longer); the AAD is not stored in the box.
//!
//! # When to use
//!
//! In a crate that sees only core and needs the sealed box with an injected
//! [`SealedBoxSuite`] backend.
//!
//! # When not to use
//!
//! Applications use `lunecrypto::sealed`, which fixes the backend. Core examples run
//! through the facade because core has no backend of its own.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::sealed_box::{HEADER_LEN, INFO_V1};
//!
//! assert_eq!(HEADER_LEN, 3);
//! assert_eq!(INFO_V1, b"lunecrypto sealed box v1");
//! ```

use alloc::vec::Vec;

use crate::hpke_suite::SealedBoxSuite;
use crate::wire::FORMAT_V1;
use crate::{Error, Rng, SecretVec};

/// Length of the sealed box header: version byte and suite id.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::sealed_box::HEADER_LEN;
///
/// assert_eq!(HEADER_LEN, 3);
/// ```
pub const HEADER_LEN: usize = 3;

/// The HPKE `info` of every sealed box v1: ASCII `lunecrypto sealed box v1`.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::sealed_box::INFO_V1;
///
/// assert_eq!(INFO_V1.len(), 24);
/// ```
pub const INFO_V1: &[u8] = b"lunecrypto sealed box v1";

/// Length of the HPKE AEAD tag (ChaCha20-Poly1305).
const TAG_LEN: usize = 16;

/// The sealed box v1 header for suite `H`: `0x01 ‖ suite (u16 BE)`.
///
/// # Security
///
/// Takes no key material: only the suite's id. The header is public and is
/// authenticated as part of the HPKE AAD.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::wire::{FORMAT_V1, SuiteId};
///
/// // The header of the one sealed-box suite (X-Wing, HKDF-SHA256, ChaCha20-Poly1305).
/// let [hi, lo] = SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305.to_be_bytes();
/// assert_eq!([FORMAT_V1, hi, lo], [0x01, 0x00, 0x03]);
/// ```
#[must_use]
pub const fn header<H: SealedBoxSuite>() -> [u8; HEADER_LEN] {
    let [hi, lo] = H::SUITE.to_be_bytes();
    [FORMAT_V1, hi, lo]
}

/// The bytes a sealed box of suite `H` adds to the plaintext:
/// `HEADER_LEN + ENC_LEN + 16` (1139 for X-Wing).
///
/// # Examples
///
/// ```
/// use lunecrypto_core::kem::{KemKey, XWingDecapsulationKey};
/// use lunecrypto_core::sealed_box::HEADER_LEN;
///
/// // For X-Wing, `enc` is the 1120-byte KEM ciphertext: 3 + 1120 + 16 = 1139.
/// assert_eq!(HEADER_LEN + XWingDecapsulationKey::CIPHERTEXT_LEN + 16, 1139);
/// ```
#[must_use]
pub const fn overhead<H: SealedBoxSuite>() -> usize {
    HEADER_LEN
        .saturating_add(H::ENC_LEN)
        .saturating_add(TAG_LEN)
}

/// The AAD passed to HPKE: `header ‖ caller_aad`. The header has a fixed length, so the
/// split is unambiguous.
fn box_aad(header: [u8; HEADER_LEN], aad: &[u8]) -> Vec<u8> {
    let mut full = Vec::with_capacity(HEADER_LEN.saturating_add(aad.len()));
    full.extend_from_slice(&header);
    full.extend_from_slice(aad);
    full
}

/// Seals `plaintext` into a sealed box v1 to the public key `pk`, with `aad` bound but
/// not stored. Returns `header ‖ enc ‖ ciphertext`, [`overhead`] bytes longer than the
/// plaintext.
///
/// # Errors
///
/// - [`Error::Rejected`] if `pk` fails the KEM's checks; nothing is drawn then.
/// - [`Error::Rng`] if `rng` failed; nothing is returned then.
///
/// Any other error of `H::seal` is passed through (none is reachable with the fixed
/// `info` label).
///
/// # Security
///
/// Takes a public key from outside. Anyone with `pk` can seal, so the box does not
/// authenticate the sender and is not a signature. The plaintext length is visible.
/// `rng` must be the backend's `OsRng` outside tests.
///
/// # Examples
///
/// ```
/// // The facade's `seal` is this function over the backend's HPKE suite.
/// use lunecrypto::rng::OsRng;
/// use lunecrypto::sealed;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let key = sealed::generate_key()?;
/// let boxed = sealed::seal_with_rng(&mut OsRng, &sealed::public_key(&key), b"hello", b"aad")?;
/// // header (3) + enc (1120) + plaintext (5) + tag (16)
/// assert_eq!(boxed.len(), 3 + 1120 + 5 + 16);
/// assert_eq!(boxed.get(..3), Some(&[0x01, 0x00, 0x03][..]));
/// # Ok(())
/// # }
/// ```
pub fn seal<H: SealedBoxSuite>(
    pk: &H::EncapsulationKey,
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut dyn Rng,
) -> Result<Vec<u8>, Error> {
    let header = header::<H>();
    let (enc, ct) = H::seal(pk, INFO_V1, &box_aad(header, aad), plaintext, rng)?;
    let mut sealed = Vec::with_capacity(
        HEADER_LEN
            .saturating_add(enc.len())
            .saturating_add(ct.len()),
    );
    sealed.extend_from_slice(&header);
    sealed.extend_from_slice(&enc);
    sealed.extend_from_slice(&ct);
    Ok(sealed)
}

/// Opens a sealed box v1 with the recipient's secret key `sk` and the same `aad`.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure: a box shorter than [`overhead`], a header that
/// is not exactly suite `H`'s (version or suite), a wrong key, a wrong AAD, a modified
/// box, or any error of `H::open`. Trailing bytes are read as ciphertext and fail the
/// tag.
///
/// # Security
///
/// Takes key material and untrusted input. The error never says which check failed. A
/// box that opens proves only that someone with the public key sealed it.
///
/// # Examples
///
/// ```
/// // The facade's `open` is this function over the backend's HPKE suite.
/// use lunecrypto::{Error, sealed};
///
/// # fn main() -> Result<(), Error> {
/// let key = sealed::generate_key()?;
/// let boxed = sealed::seal(&sealed::public_key(&key), b"hello", b"aad")?;
/// assert_eq!(sealed::open(&key, &boxed, b"aad")?.expose_secret(), b"hello");
/// // Another header (here, a version byte of 2), a wrong key or AAD, or a trailing byte
/// // is `Rejected`, with no further detail.
/// let mut other_version = boxed.clone();
/// other_version[0] = 2;
/// assert_eq!(sealed::open(&key, &other_version, b"aad").map(|_| ()), Err(Error::Rejected));
/// let mut extended = boxed;
/// extended.push(0);
/// assert_eq!(sealed::open(&key, &extended, b"aad").map(|_| ()), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub fn open<H: SealedBoxSuite>(
    sk: &H::DecapsulationKey,
    sealed: &[u8],
    aad: &[u8],
) -> Result<SecretVec, Error> {
    if sealed.len() < overhead::<H>() {
        return Err(Error::Rejected);
    }
    let expected = header::<H>();
    let (got, rest) = sealed.split_at_checked(HEADER_LEN).ok_or(Error::Rejected)?;
    if got != expected.as_slice() {
        return Err(Error::Rejected);
    }
    let (enc, ct) = rest.split_at_checked(H::ENC_LEN).ok_or(Error::Rejected)?;
    H::open(sk, enc, INFO_V1, &box_aad(expected, aad), ct).map_err(|_| Error::Rejected)
}

#[cfg(test)]
mod tests {
    //! Layout, argument and parser tests over the fake suite (no real cryptography here;
    //! the real suite is covered by the upstream vectors and the goldens).

    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::{HEADER_LEN, INFO_V1, header, open, overhead, seal};
    use crate::hpke_suite::fake::{
        DRAW_LEN, FailRng, Fake, Hooks, SeqRng, enc_of, key, public_of, seq_draw, tag,
    };
    use crate::hpke_suite::{HpkeSuite, SealedBoxSuite};
    use crate::kex::KEX_INFO_V1;
    use crate::wire::SuiteId;
    use crate::{Error, PublicKeyBytes};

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
    const ENC_LEN: usize = <F as HpkeSuite>::ENC_LEN;

    fn sealed(pt: &[u8], aad: &[u8]) -> Vec<u8> {
        let pk = public_of(&key(7));
        seal::<F>(&pk, pt, aad, &mut SeqRng::new()).unwrap_or_default()
    }

    fn opens(sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        open::<F>(&key(7), sealed, aad).map(|p| p.expose_secret().to_vec())
    }

    #[test]
    fn constants() {
        assert_eq!(HEADER_LEN, 3);
        assert_eq!(INFO_V1, b"lunecrypto sealed box v1");
        assert_eq!(header::<F>(), [0x01, 0x00, 0x03]);
        assert_eq!(overhead::<F>(), 3 + 1120 + 16);
        assert_eq!(
            <F as SealedBoxSuite>::SUITE,
            SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305
        );
    }

    #[test]
    fn labels_are_distinct_ascii_and_not_prefixes() {
        assert_ne!(INFO_V1, KEX_INFO_V1);
        assert!(!INFO_V1.starts_with(KEX_INFO_V1));
        assert!(!KEX_INFO_V1.starts_with(INFO_V1));
        assert!(INFO_V1.is_ascii());
        assert!(KEX_INFO_V1.is_ascii());
        assert_eq!(
            SuiteId::SEALED_XWING_HKDFSHA256_CHACHA20POLY1305.get(),
            0x0003
        );
    }

    #[test]
    fn seal_layout_info_and_aad() {
        let pk = public_of(&key(7));
        let pt = b"hello sealed box";
        let aad = b"context";
        let mut rng = SeqRng::new();
        let out = seal::<F>(&pk, pt, aad, &mut rng).unwrap_or_default();
        assert_eq!(rng.drawn, DRAW_LEN);
        assert_eq!(out.len(), overhead::<F>() + pt.len());

        let enc = enc_of(&seq_draw());
        let mut full_aad = header::<F>().to_vec();
        full_aad.extend_from_slice(aad);
        // The fake's tag binds the info and aad it was called with: this is the call
        // with `info = INFO_V1` and `aad = header ‖ caller_aad`, and no other.
        let mut expected = header::<F>().to_vec();
        expected.extend_from_slice(&enc);
        expected.extend_from_slice(pt);
        expected.extend_from_slice(&tag(&pk, &enc, INFO_V1, &full_aad, pt));
        assert_eq!(out, expected);
        assert_ne!(
            tag(&pk, &enc, KEX_INFO_V1, &full_aad, pt),
            tag(&pk, &enc, INFO_V1, &full_aad, pt)
        );
        assert_ne!(
            tag(&pk, &enc, INFO_V1, aad, pt),
            tag(&pk, &enc, INFO_V1, &full_aad, pt)
        );
        assert_eq!(opens(&out, aad), Ok(pt.to_vec()));
    }

    #[test]
    fn seal_empty_inputs_round_trip() {
        let out = sealed(b"", b"");
        assert_eq!(out.len(), overhead::<F>());
        assert_eq!(opens(&out, b""), Ok(Vec::new()));
    }

    #[test]
    fn seal_rng_failure_gives_rng_and_no_output() {
        let pk = public_of(&key(7));
        for err in [Error::Rng, Error::Rejected, Error::InvalidParameter] {
            assert_eq!(
                seal::<F>(&pk, b"pt", b"", &mut FailRng(err)),
                Err(Error::Rng)
            );
        }
    }

    #[test]
    fn seal_bad_key_is_rejected_before_any_draw() {
        let mut bytes = [7u8; 1216];
        if let Some(b) = bytes.first_mut() {
            *b = 0xff;
        }
        let pk = crate::kem::XWingEncapsulationKey::from_bytes(bytes);
        let mut rng = SeqRng::new();
        assert_eq!(seal::<F>(&pk, b"pt", b"", &mut rng), Err(Error::Rejected));
        assert_eq!(rng.drawn, 0);
    }

    #[test]
    fn open_rejects_bad_lengths_versions_and_suites_without_calling_the_suite() {
        hooks!(Counted);
        type C = Fake<Counted>;
        let good =
            seal::<C>(&public_of(&key(7)), b"pt", b"", &mut SeqRng::new()).unwrap_or_default();
        Counted::calls().store(0, Ordering::SeqCst);
        let open_c = |bytes: &[u8]| open::<C>(&key(7), bytes, b"").map(|_| ());

        let hdr = header::<C>();
        for len in 0..=(HEADER_LEN + ENC_LEN + 15) {
            let zeros = alloc::vec![0u8; len];
            let mut with_hdr = zeros.clone();
            for (d, s) in with_hdr.iter_mut().zip(hdr) {
                *d = s;
            }
            let prefix = good.get(..len).unwrap_or_default();
            for input in [zeros.as_slice(), with_hdr.as_slice(), prefix] {
                assert_eq!(open_c(input), Err(Error::Rejected), "len {len}");
            }
        }
        for version in [0x00u8, 0x02, 0xff] {
            let mut bad = good.clone();
            if let Some(v) = bad.first_mut() {
                *v = version;
            }
            assert_eq!(open_c(&bad), Err(Error::Rejected), "version {version:#04x}");
        }
        for suite in [0x0000u16, 0x0001, 0x0002, 0x0004, 0xffff] {
            let mut bad = good.clone();
            for (d, s) in bad.iter_mut().skip(1).zip(suite.to_be_bytes()) {
                *d = s;
            }
            assert_eq!(open_c(&bad), Err(Error::Rejected), "suite {suite:#06x}");
        }
        assert_eq!(Counted::calls().load(Ordering::SeqCst), 0);
        // The genuine box does reach the suite.
        assert_eq!(open_c(&good), Ok(()));
        assert_eq!(Counted::calls().load(Ordering::SeqCst), 1);
    }

    #[test]
    fn open_passes_enc_ct_and_aad() {
        // A box built by hand: the fake opens it only if `open` passes exactly
        // `enc = bytes[3..3 + ENC_LEN]`, `ct = rest`, `info = INFO_V1` and
        // `aad = header ‖ caller_aad`.
        let pk = public_of(&key(7));
        let enc = enc_of(&[0xa5; DRAW_LEN]);
        let pt = b"payload";
        let mut full_aad = header::<F>().to_vec();
        full_aad.extend_from_slice(b"aad");
        let mut forged = header::<F>().to_vec();
        forged.extend_from_slice(&enc);
        forged.extend_from_slice(pt);
        forged.extend_from_slice(&tag(&pk, &enc, INFO_V1, &full_aad, pt));
        assert_eq!(opens(&forged, b"aad"), Ok(pt.to_vec()));

        // The same box with the header left out of the aad does not open.
        let mut no_hdr = header::<F>().to_vec();
        no_hdr.extend_from_slice(&enc);
        no_hdr.extend_from_slice(pt);
        no_hdr.extend_from_slice(&tag(&pk, &enc, INFO_V1, b"aad", pt));
        assert_eq!(opens(&no_hdr, b"aad"), Err(Error::Rejected));
    }

    #[test]
    fn open_rejects_wrong_key_aad_modification_and_trailing_bytes() {
        let out = sealed(b"pt", b"aad");
        assert_eq!(opens(&out, b"aad"), Ok(b"pt".to_vec()));
        assert_eq!(opens(&out, b"aaD"), Err(Error::Rejected));
        assert_eq!(opens(&out, b""), Err(Error::Rejected));
        let wrong = open::<F>(&key(8), &out, b"aad").map(|_| ());
        assert_eq!(wrong, Err(Error::Rejected));
        let mut trailing = out.clone();
        trailing.push(0);
        assert_eq!(opens(&trailing, b"aad"), Err(Error::Rejected));
        for i in 0..out.len() {
            let mut bad = out.clone();
            if let Some(b) = bad.get_mut(i) {
                *b ^= 0x01;
            }
            assert_eq!(opens(&bad, b"aad"), Err(Error::Rejected), "byte {i}");
        }
    }

    #[test]
    fn every_suite_error_is_rejected() {
        hooks!(FailRejected, Error::Rejected);
        hooks!(FailParam, Error::InvalidParameter);
        hooks!(FailWithRng, Error::Rng);
        let out = sealed(b"pt", b"");
        let r = open::<Fake<FailRejected>>(&key(7), &out, b"").map(|_| ());
        assert_eq!(r, Err(Error::Rejected));
        let p = open::<Fake<FailParam>>(&key(7), &out, b"").map(|_| ());
        assert_eq!(p, Err(Error::Rejected));
        let g = open::<Fake<FailWithRng>>(&key(7), &out, b"").map(|_| ());
        assert_eq!(g, Err(Error::Rejected));
        assert_eq!(FailParam::calls().load(Ordering::SeqCst), 1);
    }

    #[test]
    fn public_half_comes_through_the_trait() {
        let sk = key(7);
        let pk = <F as HpkeSuite>::encapsulation_key(&sk);
        assert_eq!(PublicKeyBytes::as_bytes(&pk), public_of(&sk).as_bytes());
    }
}
