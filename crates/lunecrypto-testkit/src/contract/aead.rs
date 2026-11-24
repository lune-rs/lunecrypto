//! The AEAD contract suite: the SPI (`Aead`) and the box v1 over it.
//!
//! Pattern suite for M2.

use lunecrypto_core::Error;
use lunecrypto_core::aead::{Aead, AeadKey, BoxAeadKey};
use lunecrypto_core::aead_box;

use super::{ensure, ensure_eq, flipped, pattern};
use crate::rng::{CountingRng, FailingRng, FixedRng};

/// Runs the AEAD contract for `A`. `make_key(b)` builds a key from the seed byte `b`;
/// different bytes must give different keys.
///
/// Covers: round trips for plaintext and aad lengths 0..=64 (empty inputs, no panic);
/// every byte of `ct ‖ tag` flipped is `Rejected`; wrong key, aad or nonce is `Rejected`;
/// nonce lengths other than `NONCE_LEN` are `InvalidParameter` on encrypt and `Rejected`
/// on decrypt; inputs shorter than a tag are `Rejected`; and the box v1 over `A`: round
/// trip, exactly `NONCE_LEN` bytes drawn, a failing Rng is `Rng` before anything is
/// encrypted, and every byte of the box flipped, every truncation and an extension are
/// `Rejected`.
///
/// # Errors
///
/// A message naming the first failed check.
pub fn aead<A: Aead>(make_key: fn(u8) -> A::Key) -> Result<(), String>
where
    A::Key: BoxAeadKey,
{
    aead_spi::<A>(make_key)?;
    box_contract::<A>(&make_key(1), &make_key(2))
}

/// Runs the SPI half of the AEAD contract for `A`, without the box: for key types that
/// have no box suite id (the MLS primitives `ChaCha20Poly1305Key` and `Aes128GcmKey`).
/// `make_key` as in [`aead`].
///
/// Covers everything [`aead`] covers except the box v1.
///
/// # Errors
///
/// A message naming the first failed check.
pub fn aead_spi<A: Aead>(make_key: fn(u8) -> A::Key) -> Result<(), String> {
    let key = make_key(1);
    let other = make_key(2);
    let nonce_len = <A::Key as AeadKey>::NONCE_LEN;
    let tag_len = <A::Key as AeadKey>::TAG_LEN;
    let nonce = pattern(nonce_len, 7);

    // Round trips over small inputs, including empty ones.
    for pt_len in 0..=64usize {
        for aad_len in [0usize, 1, 17, 64] {
            let (pt, aad) = (pattern(pt_len, 3), pattern(aad_len, 5));
            let sealed = A::encrypt(&key, &nonce, &aad, &pt)
                .map_err(|e| format!("encrypt {pt_len}/{aad_len}: {e}"))?;
            ensure_eq!(
                sealed.len(),
                pt_len + tag_len,
                "sealed length for {pt_len}/{aad_len}"
            );
            let opened = A::decrypt(&key, &nonce, &aad, &sealed)
                .map_err(|e| format!("decrypt {pt_len}/{aad_len}: {e}"))?;
            ensure!(
                opened.expose_secret() == pt.as_slice(),
                "round trip differs for {pt_len}/{aad_len}"
            );
        }
    }

    // Every byte of `ct ‖ tag`, both a low and a high bit, is authenticated.
    let sealed = A::encrypt(&key, &nonce, b"aad", b"small plaintext").map_err(|e| e.to_string())?;
    for index in 0..sealed.len() {
        for mask in [0x01u8, 0x80] {
            let tampered = flipped(&sealed, index, mask);
            ensure_eq!(
                A::decrypt(&key, &nonce, b"aad", &tampered).map(|_| ()),
                Err(Error::Rejected),
                "flip {mask:#04x} at byte {index}"
            );
        }
    }
    ensure_eq!(
        A::decrypt(&other, &nonce, b"aad", &sealed).map(|_| ()),
        Err(Error::Rejected),
        "wrong key"
    );
    ensure_eq!(
        A::decrypt(&key, &nonce, b"AAD", &sealed).map(|_| ()),
        Err(Error::Rejected),
        "wrong aad"
    );
    ensure_eq!(
        A::decrypt(&key, &nonce, b"", &sealed).map(|_| ()),
        Err(Error::Rejected),
        "missing aad"
    );
    let wrong_nonce = flipped(&nonce, 0, 1);
    ensure_eq!(
        A::decrypt(&key, &wrong_nonce, b"aad", &sealed).map(|_| ()),
        Err(Error::Rejected),
        "wrong nonce"
    );

    // Nonce lengths other than the suite's.
    for len in (0..=nonce_len + 8).filter(|len| *len != nonce_len) {
        let bad = pattern(len, 9);
        ensure_eq!(
            A::encrypt(&key, &bad, b"", b"x").map(|_| ()),
            Err(Error::InvalidParameter),
            "encrypt with a {len}-byte nonce"
        );
        ensure_eq!(
            A::decrypt(&key, &bad, b"", &sealed).map(|_| ()),
            Err(Error::Rejected),
            "decrypt with a {len}-byte nonce"
        );
    }

    // Garbage of length 0..=64 (shorter than a tag, and tag-sized or longer) never opens.
    for len in 0..=64usize {
        for fill in [0x00u8, 0xff] {
            let garbage = vec![fill; len];
            ensure_eq!(
                A::decrypt(&key, &nonce, b"", &garbage).map(|_| ()),
                Err(Error::Rejected),
                "{len} bytes of {fill:#04x}"
            );
        }
    }
    Ok(())
}

fn box_contract<A: Aead>(key: &A::Key, other: &A::Key) -> Result<(), String>
where
    A::Key: BoxAeadKey,
{
    let nonce_len = <A::Key as AeadKey>::NONCE_LEN;
    let header = aead_box::header::<A::Key>();

    for pt_len in 0..=64usize {
        let (pt, aad) = (pattern(pt_len, 1), pattern(pt_len % 5, 2));
        let mut rng = CountingRng::new(FixedRng::new([u8::try_from(pt_len).unwrap_or(0); 32]));
        let sealed = aead_box::seal::<A>(&mut rng, key, &pt, &aad)
            .map_err(|e| format!("box seal {pt_len}: {e}"))?;
        ensure_eq!(
            rng.delivered(),
            nonce_len,
            "bytes drawn from the Rng for {pt_len}"
        );
        ensure_eq!(
            sealed.len(),
            aead_box::HEADER_LEN + nonce_len + pt_len + <A::Key as AeadKey>::TAG_LEN,
            "box length for {pt_len}"
        );
        ensure!(sealed.starts_with(&header), "box header for {pt_len}");
        let opened = aead_box::open::<A>(key, &sealed, &aad)
            .map_err(|e| format!("box open {pt_len}: {e}"))?;
        ensure!(
            opened.expose_secret() == pt.as_slice(),
            "box round trip for {pt_len}"
        );
    }

    ensure_eq!(
        aead_box::seal::<A>(&mut FailingRng, key, b"x", b"").map(|_| ()),
        Err(Error::Rng),
        "box seal with a failing Rng"
    );

    // The box under a fixed Rng is deterministic, and a different stream gives a different box.
    let mut a = FixedRng::new([1; 32]);
    let mut b = FixedRng::new([1; 32]);
    let mut c = FixedRng::new([2; 32]);
    let first = aead_box::seal::<A>(&mut a, key, b"message", b"aad").map_err(|e| e.to_string())?;
    ensure_eq!(
        aead_box::seal::<A>(&mut b, key, b"message", b"aad").map_err(|e| e.to_string())?,
        first,
        "the same Rng stream"
    );
    ensure!(
        aead_box::seal::<A>(&mut c, key, b"message", b"aad").map_err(|e| e.to_string())? != first,
        "a different Rng stream gave the same box"
    );

    // Every byte of the box (header, nonce, ciphertext, tag) is authenticated or parsed.
    for index in 0..first.len() {
        for mask in [0x01u8, 0x80] {
            ensure_eq!(
                aead_box::open::<A>(key, &flipped(&first, index, mask), b"aad").map(|_| ()),
                Err(Error::Rejected),
                "box: flip {mask:#04x} at byte {index}"
            );
        }
    }
    for len in 0..first.len() {
        ensure_eq!(
            aead_box::open::<A>(key, first.get(..len).unwrap_or_default(), b"aad").map(|_| ()),
            Err(Error::Rejected),
            "box truncated to {len}"
        );
    }
    let mut extended = first.clone();
    extended.push(0);
    ensure_eq!(
        aead_box::open::<A>(key, &extended, b"aad").map(|_| ()),
        Err(Error::Rejected),
        "box extended"
    );
    ensure_eq!(
        aead_box::open::<A>(other, &first, b"aad").map(|_| ()),
        Err(Error::Rejected),
        "box wrong key"
    );
    ensure_eq!(
        aead_box::open::<A>(key, &first, b"AAD").map(|_| ()),
        Err(Error::Rejected),
        "box wrong aad"
    );
    Ok(())
}
