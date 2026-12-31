//! Facade integration tests: the public API as an application sees it.

use lunecrypto::rng::Rng;
use lunecrypto::{Error, SecretVec, aead, kdf, kem, kex, mac, password, sign};

/// A deterministic `Rng`: counts up from `next`, records how many bytes it handed out.
struct Counter {
    next: u8,
    drawn: usize,
}

impl Counter {
    fn new(next: u8) -> Self {
        Self { next, drawn: 0 }
    }
}

impl Rng for Counter {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for byte in dest {
            *byte = self.next;
            self.next = self.next.wrapping_add(1);
            self.drawn += 1;
        }
        Ok(())
    }
}

/// An `Rng` that always fails.
struct Broken;

impl Rng for Broken {
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Rng)
    }
}

/// An `Rng` that fails with the given error, whichever variant it is.
struct FailsWith(Error);

impl Rng for FailsWith {
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(self.0)
    }
}

/// One AEAD suite behind the facade, so that the same tests run over both.
trait Suite {
    type Key;
    const NAME: &'static str;
    const HEADER: [u8; 3];
    const NONCE_LEN: usize;
    fn generate_key() -> Result<Self::Key, Error>;
    fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<Self::Key, Error>;
    fn seal(key: &Self::Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error>;
    fn seal_with_rng(
        rng: &mut dyn Rng,
        key: &Self::Key,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, Error>;
    fn open(key: &Self::Key, sealed: &[u8], aad: &[u8]) -> Result<SecretVec, Error>;
}

macro_rules! suite {
    ($ty:ident, $module:ident, $name:literal, $header:expr, $nonce_len:literal) => {
        struct $ty;
        impl Suite for $ty {
            type Key = lunecrypto::aead::$module::Key;
            const NAME: &'static str = $name;
            const HEADER: [u8; 3] = $header;
            const NONCE_LEN: usize = $nonce_len;
            fn generate_key() -> Result<Self::Key, Error> {
                lunecrypto::aead::$module::generate_key()
            }
            fn generate_key_with_rng(rng: &mut dyn Rng) -> Result<Self::Key, Error> {
                lunecrypto::aead::$module::generate_key_with_rng(rng)
            }
            fn seal(key: &Self::Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
                lunecrypto::aead::$module::seal(key, plaintext, aad)
            }
            fn seal_with_rng(
                rng: &mut dyn Rng,
                key: &Self::Key,
                plaintext: &[u8],
                aad: &[u8],
            ) -> Result<Vec<u8>, Error> {
                lunecrypto::aead::$module::seal_with_rng(rng, key, plaintext, aad)
            }
            fn open(key: &Self::Key, sealed: &[u8], aad: &[u8]) -> Result<SecretVec, Error> {
                lunecrypto::aead::$module::open(key, sealed, aad)
            }
        }
    };
}

suite!(
    XChaCha,
    xchacha20poly1305,
    "xchacha20poly1305",
    [0x01, 0x00, 0x01],
    24
);
suite!(AesGcm, aes256gcm, "aes256gcm", [0x01, 0x00, 0x02], 12);

fn check_round_trips<S: Suite>() -> Result<(), Error> {
    let name = S::NAME;
    let key = S::generate_key()?;
    // Round trips, including empty plaintext and empty aad.
    for (plaintext, aad) in [
        (&b"hello"[..], &b"context"[..]),
        (b"", b"context"),
        (b"hello", b""),
        (b"", b""),
        (&[0xa5u8; 1000][..], b"aad"),
    ] {
        let sealed = S::seal(&key, plaintext, aad)?;
        assert_eq!(
            sealed.len(),
            3 + S::NONCE_LEN + plaintext.len() + 16,
            "{name}"
        );
        assert_eq!(sealed.get(..3), Some(&S::HEADER[..]), "{name}");
        assert_eq!(
            S::open(&key, &sealed, aad)?.expose_secret(),
            plaintext,
            "{name}"
        );
    }
    // Two seals of the same input differ (fresh random nonce).
    assert_ne!(
        S::seal(&key, b"same", b"")?,
        S::seal(&key, b"same", b"")?,
        "{name}"
    );
    Ok(())
}

fn check_wrong_inputs<S: Suite>() -> Result<(), Error> {
    let name = S::NAME;
    let key = S::generate_key()?;
    let other_key = S::generate_key()?;
    let sealed = S::seal(&key, b"hello", b"aad")?;
    for (what, result) in [
        ("wrong key", S::open(&other_key, &sealed, b"aad")),
        ("wrong aad", S::open(&key, &sealed, b"AAD")),
        ("missing aad", S::open(&key, &sealed, b"")),
    ] {
        assert_eq!(result.map(|_| ()), Err(Error::Rejected), "{name}: {what}");
    }
    Ok(())
}

fn check_tampering<S: Suite>() -> Result<(), Error> {
    let name = S::NAME;
    let key = S::generate_key()?;
    let sealed = S::seal(&key, b"hello", b"aad")?;
    // A flipped bit in each region: version, suite, nonce, ciphertext, tag.
    let header_end = 3;
    let nonce_end = header_end + S::NONCE_LEN;
    let tag_start = sealed.len() - 16;
    let regions = [
        ("version", 0),
        ("suite hi", 1),
        ("suite lo", 2),
        ("nonce first", header_end),
        ("nonce last", nonce_end - 1),
        ("ciphertext first", nonce_end),
        ("ciphertext last", tag_start - 1),
        ("tag first", tag_start),
        ("tag last", sealed.len() - 1),
    ];
    for (region, index) in regions {
        for bit in 0..8 {
            let mut tampered = sealed.clone();
            if let Some(byte) = tampered.get_mut(index) {
                *byte ^= 1 << bit;
            }
            assert_eq!(
                S::open(&key, &tampered, b"aad").map(|_| ()),
                Err(Error::Rejected),
                "{name}: {region} bit {bit}"
            );
        }
    }
    // Truncations and extension are refused.
    for len in 0..sealed.len() {
        let truncated = sealed.get(..len).unwrap_or_default();
        assert_eq!(
            S::open(&key, truncated, b"aad").map(|_| ()),
            Err(Error::Rejected),
            "{name}: truncated to {len}"
        );
    }
    let mut extended = sealed;
    extended.push(0);
    assert_eq!(
        S::open(&key, &extended, b"aad").map(|_| ()),
        Err(Error::Rejected),
        "{name}"
    );
    Ok(())
}

fn check_injected_rng<S: Suite>() -> Result<(), Error> {
    let name = S::NAME;
    let key = S::generate_key()?;
    // A failing Rng gives `Error::Rng` from key generation and from seal.
    assert_eq!(
        S::generate_key_with_rng(&mut Broken).map(|_| ()),
        Err(Error::Rng),
        "{name}"
    );
    assert_eq!(
        S::seal_with_rng(&mut Broken, &key, b"hello", b"").map(|_| ()),
        Err(Error::Rng),
        "{name}"
    );
    // The injected Rng supplies exactly the nonce: a fixed stream gives a fixed nonce.
    let mut rng = Counter::new(0x10);
    let sealed = S::seal_with_rng(&mut rng, &key, b"hello", b"")?;
    assert_eq!(rng.drawn, S::NONCE_LEN, "{name}");
    let expected_nonce: Vec<u8> = (0..S::NONCE_LEN)
        .map(|i| 0x10 + u8::try_from(i).unwrap_or(0))
        .collect();
    assert_eq!(
        sealed.get(3..3 + S::NONCE_LEN),
        Some(&expected_nonce[..]),
        "{name}"
    );
    let mut rng = Counter::new(0x10);
    assert_eq!(
        S::seal_with_rng(&mut rng, &key, b"hello", b"")?,
        sealed,
        "{name}: deterministic under a fixed Rng"
    );
    assert_eq!(
        S::open(&key, &sealed, b"")?.expose_secret(),
        b"hello",
        "{name}"
    );
    // Key generation draws 32 bytes from the injected Rng.
    let mut rng = Counter::new(0);
    let _ = S::generate_key_with_rng(&mut rng)?;
    assert_eq!(rng.drawn, 32, "{name}");
    Ok(())
}

/// A failed draw is exactly `Error::Rng`, whatever error the injected `Rng` returned.
fn check_rng_error_mapping<S: Suite>() -> Result<(), Error> {
    let key = S::generate_key()?;
    for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
        let name = S::NAME;
        assert_eq!(
            S::generate_key_with_rng(&mut FailsWith(error)).map(|_| ()),
            Err(Error::Rng),
            "{name}: key, {error:?}"
        );
        assert_eq!(
            S::seal_with_rng(&mut FailsWith(error), &key, b"x", b"").map(|_| ()),
            Err(Error::Rng),
            "{name}: seal, {error:?}"
        );
    }
    Ok(())
}

fn check_suite<S: Suite>() -> Result<(), Error> {
    check_round_trips::<S>()?;
    check_wrong_inputs::<S>()?;
    check_tampering::<S>()?;
    check_injected_rng::<S>()?;
    check_rng_error_mapping::<S>()
}

#[test]
fn xchacha20poly1305_suite() -> Result<(), Error> {
    check_suite::<XChaCha>()
}

#[test]
fn aes256gcm_suite() -> Result<(), Error> {
    check_suite::<AesGcm>()
}

#[test]
fn default_aead_is_xchacha20poly1305() -> Result<(), Error> {
    let key = aead::generate_key()?;
    let sealed = aead::seal(&key, b"hello", b"aad")?;
    assert_eq!(sealed.get(..3), Some(&[0x01, 0x00, 0x01][..]));
    // The default module's open and the explicit module's open agree.
    assert_eq!(
        aead::xchacha20poly1305::open(&key, &sealed, b"aad")?.expose_secret(),
        b"hello"
    );
    assert_eq!(aead::open(&key, &sealed, b"aad")?.expose_secret(), b"hello");
    let mut rng = Counter::new(1);
    let key = aead::generate_key_with_rng(&mut rng)?;
    assert_eq!(key.expose_secret().get(..2), Some(&[1u8, 2][..]));
    let sealed = aead::seal_with_rng(&mut rng, &key, b"x", b"")?;
    assert_eq!(aead::open(&key, &sealed, b"")?.expose_secret(), b"x");
    Ok(())
}

#[test]
fn open_of_the_other_suite_is_rejected() -> Result<(), Error> {
    // The same 32 key bytes under both suites: only the header (authenticated) differs.
    let key_bytes = [0x42u8; 32];
    let x_key = aead::xchacha20poly1305::Key::from_bytes(key_bytes);
    let a_key = aead::aes256gcm::Key::from_bytes(key_bytes);
    let x_box = aead::xchacha20poly1305::seal(&x_key, b"hello", b"aad")?;
    let a_box = aead::aes256gcm::seal(&a_key, b"hello", b"aad")?;
    assert_eq!(
        aead::aes256gcm::open(&a_key, &x_box, b"aad").map(|_| ()),
        Err(Error::Rejected)
    );
    assert_eq!(
        aead::xchacha20poly1305::open(&x_key, &a_box, b"aad").map(|_| ()),
        Err(Error::Rejected)
    );

    // A suite swap that rewrites the header and fixes up the nonce length is still
    // refused: the header is part of the authenticated data.
    let mut forged = a_box.clone();
    if let Some(suite) = forged.get_mut(2) {
        *suite = 0x01;
    }
    assert_eq!(
        aead::xchacha20poly1305::open(&x_key, &forged, b"aad").map(|_| ()),
        Err(Error::Rejected)
    );
    Ok(())
}

#[test]
fn mac_round_trips() -> Result<(), Error> {
    let key = mac::generate_key()?;
    let tag = mac::compute(&key, b"message")?;
    assert_eq!(tag.as_bytes().len(), 32);
    mac::verify(&key, b"message", tag.as_bytes())?;
    assert_eq!(tag, mac::compute(&key, b"message")?);
    assert_ne!(tag, mac::compute(&key, b"other")?);
    assert_eq!(
        mac::verify(&key, b"other", tag.as_bytes()),
        Err(Error::Rejected)
    );
    let other_key = mac::generate_key()?;
    assert_eq!(
        mac::verify(&other_key, b"message", tag.as_bytes()),
        Err(Error::Rejected)
    );

    // The explicit module agrees, and accepts keys of any non-zero length.
    let key = mac::hmac_sha256::Key::try_from_slice(b"k")?;
    let tag = mac::hmac_sha256::compute(&key, b"message")?;
    mac::hmac_sha256::verify(&key, b"message", tag.as_bytes())?;
    assert_eq!(mac::compute(&key, b"message")?, tag);
    assert_eq!(
        mac::hmac_sha256::Key::try_from_slice(b"").map(|_| ()),
        Err(Error::Rejected)
    );

    // Key generation draws 32 bytes from the injected Rng; a failing Rng gives Error::Rng.
    let mut rng = Counter::new(0);
    let _ = mac::generate_key_with_rng(&mut rng)?;
    assert_eq!(rng.drawn, 32);
    assert_eq!(
        mac::generate_key_with_rng(&mut Broken).map(|_| ()),
        Err(Error::Rng)
    );
    Ok(())
}

#[test]
fn mac_key_generation_maps_any_rng_error_to_rng() {
    for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
        assert_eq!(
            mac::generate_key_with_rng(&mut FailsWith(error)).map(|_| ()),
            Err(Error::Rng),
            "{error:?}"
        );
        assert_eq!(
            mac::hmac_sha256::generate_key_with_rng(&mut FailsWith(error)).map(|_| ()),
            Err(Error::Rng),
            "{error:?}"
        );
    }
}

#[test]
fn mac_verify_refuses_truncated_and_extended_tags() -> Result<(), Error> {
    let key = mac::generate_key()?;
    let tag = mac::compute(&key, b"message")?;
    for len in (0..=33usize).filter(|len| *len != 32) {
        let mut candidate = tag.as_bytes().to_vec();
        candidate.resize(len, 0);
        assert_eq!(
            mac::verify(&key, b"message", &candidate),
            Err(Error::Rejected),
            "len {len}"
        );
    }
    for index in 0..32 {
        let mut wrong = *tag.as_bytes();
        if let Some(byte) = wrong.get_mut(index) {
            *byte ^= 1;
        }
        assert_eq!(
            mac::verify(&key, b"message", &wrong),
            Err(Error::Rejected),
            "byte {index}"
        );
    }
    Ok(())
}

macro_rules! hmac_tests {
    ($name:ident, $module:ident, $len:literal, $key_debug:literal) => {
        #[test]
        fn $name() -> Result<(), Error> {
            use mac::$module as hmac;
            let key = hmac::generate_key()?;
            assert_eq!(key.expose_secret().len(), $len);
            let tag = hmac::compute(&key, b"message")?;
            assert_eq!(tag.as_bytes().len(), $len);
            hmac::verify(&key, b"message", tag.as_bytes())?;
            assert_eq!(tag, hmac::compute(&key, b"message")?);
            assert_ne!(tag, hmac::compute(&key, b"other")?);
            // A truncated or extended tag is refused, never compared as a prefix.
            for len in (0..=$len + 1).filter(|len| *len != $len) {
                let mut candidate = tag.as_bytes().to_vec();
                candidate.resize(len, 0);
                assert_eq!(
                    hmac::verify(&key, b"message", &candidate),
                    Err(Error::Rejected),
                    "len {len}"
                );
            }
            // Any key of at least one byte; one longer than the block is hashed.
            for len in [1usize, $len, 65, 129, 200] {
                let key = hmac::Key::try_from_slice(&vec![7u8; len])?;
                let tag = hmac::compute(&key, b"message")?;
                hmac::verify(&key, b"message", tag.as_bytes())?;
            }
            assert_eq!(
                hmac::Key::try_from_slice(b"").map(|_| ()),
                Err(Error::Rejected)
            );
            // Key generation draws the tag length from the injected Rng.
            let mut rng = Counter::new(0);
            let _ = hmac::generate_key_with_rng(&mut rng)?;
            assert_eq!(rng.drawn, $len);
            for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
                assert_eq!(
                    hmac::generate_key_with_rng(&mut FailsWith(error)).map(|_| ()),
                    Err(Error::Rng),
                    "{error:?}"
                );
            }
            // `Debug` names the key type and prints no key byte.
            let secret = b"LUNE-SENTINEL-7f3a";
            let debug = format!("{:?}", hmac::Key::try_from_slice(secret)?);
            assert_eq!(debug, $key_debug);
            Ok(())
        }
    };
}

hmac_tests!(
    hmac_sha512_round_trips,
    hmac_sha512,
    64,
    "HmacSha512Key([redacted])"
);
hmac_tests!(
    legacy_hmac_sha1_round_trips,
    legacy_hmac_sha1,
    20,
    "LegacyHmacSha1Key([redacted])"
);

#[test]
fn kdf_limits_and_shapes() -> Result<(), Error> {
    assert_eq!(
        kdf::derive(b"ikm", b"salt", b"info", 8161).map(|_| ()),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        kdf::derive(b"ikm", b"salt", b"info", usize::MAX).map(|_| ()),
        Err(Error::InvalidParameter)
    );
    assert_eq!(kdf::derive(b"ikm", b"salt", b"info", 8160)?.len(), 8160);
    assert!(kdf::derive(b"ikm", b"salt", b"info", 0)?.is_empty());

    // The one-shot form equals extract then expand, in both argument conventions.
    let prk = kdf::hkdf_sha256::extract(b"ikm", b"salt");
    assert_eq!(
        kdf::hkdf_sha256::expand(&prk, b"info", 42)?,
        kdf::derive(b"ikm", b"salt", b"info", 42)?
    );
    assert_eq!(
        kdf::hkdf_sha256::derive(b"ikm", b"salt", b"info", 42)?,
        kdf::derive(b"ikm", b"salt", b"info", 42)?
    );
    assert_eq!(
        kdf::hkdf_sha256::expand(&prk, b"info", 8161).map(|_| ()),
        Err(Error::InvalidParameter)
    );

    // `ikm` and `salt` are not interchangeable, and `info` separates outputs.
    assert_ne!(
        kdf::derive(b"ikm", b"salt", b"info", 32)?,
        kdf::derive(b"salt", b"ikm", b"info", 32)?
    );
    assert_ne!(
        kdf::derive(b"ikm", b"salt", b"a", 32)?,
        kdf::derive(b"ikm", b"salt", b"b", 32)?
    );
    // An empty salt is "no salt": the same as a salt of 32 zero bytes (RFC 5869).
    assert_eq!(
        kdf::derive(b"ikm", b"", b"info", 32)?,
        kdf::derive(b"ikm", &[0u8; 32], b"info", 32)?
    );
    Ok(())
}

#[test]
fn hash_lengths_and_agreement() {
    use lunecrypto::hash;
    assert_eq!(hash::digest(b"abc"), hash::sha256::digest(b"abc"));
    assert_eq!(hash::sha512::digest(b"abc").len(), 64);
    assert_ne!(hash::digest(b"abc"), hash::digest(b"abd"));
    assert_ne!(hash::sha512::digest(b"abc"), hash::sha512::digest(b"abd"));
}

#[test]
fn error_codes_are_reexported() {
    assert_eq!(Error::Rejected.code(), 1);
    assert_eq!(Error::Rng.code(), 2);
    assert_eq!(Error::InvalidParameter.code(), 3);
}

#[test]
fn ed25519_round_trips_and_is_deterministic() -> Result<(), Error> {
    let key = sign::ed25519::generate_key()?;
    let verifying_key = sign::ed25519::verifying_key(&key);
    for msg in [&b""[..], b"hello", &[0xa5u8; 1000][..]] {
        let signature = sign::ed25519::sign(&key, msg)?;
        assert_eq!(signature.len(), 64);
        assert_eq!(signature, sign::ed25519::sign(&key, msg)?);
        assert_eq!(
            sign::ed25519::verify(&verifying_key, msg, &signature),
            Ok(())
        );
        // Strictness and bounds: nothing but the right signature verifies.
        assert_eq!(
            sign::ed25519::verify(&verifying_key, b"other", &signature),
            Err(Error::Rejected)
        );
        assert_eq!(
            sign::ed25519::verify(&verifying_key, msg, signature.get(..63).unwrap_or_default()),
            Err(Error::Rejected)
        );
    }
    Ok(())
}

#[test]
fn ed25519_key_generation_uses_exactly_the_seed_and_maps_any_rng_error_to_rng() {
    let mut rng = Counter::new(9);
    let key = sign::ed25519::generate_key_with_rng(&mut rng);
    assert_eq!(rng.drawn, 32);
    assert_eq!(
        key.as_ref().map(|key| key.expose_secret().get(..2)),
        Ok(Some(&[9u8, 10][..]))
    );
    for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
        assert_eq!(
            sign::ed25519::generate_key_with_rng(&mut FailsWith(error)).map(|_| ()),
            Err(Error::Rng)
        );
    }
}

#[test]
fn ed25519_refuses_a_malformed_verifying_key() {
    // 32 bytes that are not a point on the curve are refused at use, not at construction.
    let bad = sign::ed25519::VerifyingKey::from_bytes([0xffu8; 32]);
    assert_eq!(
        sign::ed25519::verify(&bad, b"m", &[0u8; 64]),
        Err(Error::Rejected)
    );
    assert_eq!(
        sign::ed25519::VerifyingKey::try_from_slice(&[0u8; 31]).map(|_| ()),
        Err(Error::Rejected)
    );
}

#[test]
fn x25519_agrees_and_refuses_a_low_order_peer() -> Result<(), Error> {
    let alice = kex::x25519::generate_key()?;
    let bob = kex::x25519::generate_key()?;
    let ab = kex::x25519::diffie_hellman(&alice, &kex::x25519::public_key(&bob))?;
    let ba = kex::x25519::diffie_hellman(&bob, &kex::x25519::public_key(&alice))?;
    assert_eq!(ab, ba);
    assert_eq!(ab.expose_secret().len(), 32);
    assert_eq!(
        kex::x25519::diffie_hellman(&alice, &kex::x25519::PublicKey::from_bytes([0u8; 32]))
            .map(|_| ()),
        Err(Error::Rejected)
    );
    Ok(())
}

#[test]
fn x25519_key_generation_uses_exactly_the_seed_and_maps_any_rng_error_to_rng() {
    let mut rng = Counter::new(3);
    let key = kex::x25519::generate_key_with_rng(&mut rng);
    assert_eq!(rng.drawn, 32);
    assert_eq!(
        key.as_ref().map(|key| key.expose_secret().get(..2)),
        Ok(Some(&[3u8, 4][..]))
    );
    for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
        assert_eq!(
            kex::x25519::generate_key_with_rng(&mut FailsWith(error)).map(|_| ()),
            Err(Error::Rng)
        );
    }
}

#[test]
fn signing_and_key_agreement_debug_never_prints_key_bytes() -> Result<(), Error> {
    let signing = sign::ed25519::SigningKey::from_bytes([0xabu8; 32]);
    let secret = kex::x25519::SecretKey::from_bytes([0xabu8; 32]);
    for text in [format!("{signing:?}"), format!("{secret:?}")] {
        assert!(text.contains("[redacted]"), "{text}");
        assert!(!text.contains("abab"), "{text}");
        assert!(!text.contains("171"), "{text}");
    }
    let shared = kex::x25519::diffie_hellman(&secret, &kex::x25519::public_key(&secret))?;
    assert_eq!(format!("{shared:?}"), "[redacted]");
    Ok(())
}

macro_rules! kem_tests {
    ($test:ident, $module:path, $seed:literal, $ek:literal, $ct:literal) => {
        #[test]
        fn $test() -> Result<(), Error> {
            use $module as m;
            let key = m::generate_key()?;
            let public = m::encapsulation_key(&key);
            assert_eq!(public.as_bytes().len(), $ek);
            assert_eq!(key.expose_secret().len(), $seed);

            // Round trip, and the ciphertext length.
            let (ciphertext, secret) = m::encapsulate(&public)?;
            assert_eq!(ciphertext.len(), $ct);
            assert_eq!(m::decapsulate(&key, &ciphertext)?, secret);

            // Implicit rejection: a flipped bit gives another secret, not an error; another
            // key gives another secret too.
            let mut modified = ciphertext.clone();
            if let Some(byte) = modified.last_mut() {
                *byte ^= 0x80;
            }
            assert_ne!(m::decapsulate(&key, &modified)?, secret);
            assert_ne!(m::decapsulate(&m::generate_key()?, &ciphertext)?, secret);

            // Every wrong length is `Rejected`.
            for len in [0, 1, $ct - 1, $ct + 1] {
                let mut candidate = ciphertext.clone();
                candidate.resize(len, 0);
                assert_eq!(
                    m::decapsulate(&key, &candidate).map(|_| ()),
                    Err(Error::Rejected)
                );
            }

            // Injected randomness: the same stream gives the same output, 32 bytes are
            // drawn, after the key check.
            let mut first = Counter::new(1);
            let (c1, s1) = m::encapsulate_with_rng(&mut first, &public)?;
            assert_eq!(first.drawn, 32);
            let (c2, s2) = m::encapsulate_with_rng(&mut Counter::new(1), &public)?;
            assert_eq!((c1, s1), (c2, s2));
            let bad = m::EncapsulationKey::from_bytes([0xff; $ek]);
            let mut untouched = Counter::new(1);
            assert_eq!(
                m::encapsulate_with_rng(&mut untouched, &bad).map(|_| ()),
                Err(Error::Rejected)
            );
            assert_eq!(untouched.drawn, 0);
            assert_eq!(m::encapsulate(&bad).map(|_| ()), Err(Error::Rejected));

            // Any `Rng` failure is `Error::Rng`, from both functions that draw; an invalid
            // key is still `Rejected`.
            for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
                assert_eq!(
                    m::generate_key_with_rng(&mut FailsWith(error)).map(|_| ()),
                    Err(Error::Rng)
                );
                assert_eq!(
                    m::encapsulate_with_rng(&mut FailsWith(error), &public).map(|_| ()),
                    Err(Error::Rng)
                );
                assert_eq!(
                    m::encapsulate_with_rng(&mut FailsWith(error), &bad).map(|_| ()),
                    Err(Error::Rejected)
                );
            }
            let mut rng = Counter::new(5);
            m::generate_key_with_rng(&mut rng)?;
            assert_eq!(rng.drawn, $seed);
            Ok(())
        }
    };
}

kem_tests!(xwing_kem, kem::xwing, 32, 1216, 1120);
kem_tests!(mlkem768_kem, kem::mlkem768, 64, 1184, 1088);
kem_tests!(mlkem1024_kem, kem::mlkem1024, 64, 1568, 1568);
kem_tests!(default_kem_is_xwing_sized, kem, 32, 1216, 1120);

#[test]
fn default_kem_interoperates_with_xwing() -> Result<(), Error> {
    let key = kem::generate_key()?;
    let (ciphertext, secret) = kem::encapsulate(&kem::encapsulation_key(&key))?;
    assert_eq!(kem::xwing::decapsulate(&key, &ciphertext)?, secret);
    // The default and the explicit module derive the same key from the same seed.
    let seed = kem::DecapsulationKey::from_bytes([9u8; 32]);
    assert_eq!(
        kem::encapsulation_key(&seed),
        kem::xwing::encapsulation_key(&seed)
    );
    Ok(())
}

#[test]
fn kem_secret_debug_never_prints_bytes() -> Result<(), Error> {
    let key = kem::mlkem768::DecapsulationKey::from_bytes([0xabu8; 64]);
    assert!(format!("{key:?}").contains("[redacted]"));
    assert!(!format!("{key:?}").contains("abab"));
    let (_, secret) = kem::mlkem768::encapsulate(&kem::mlkem768::encapsulation_key(&key))?;
    assert_eq!(format!("{secret:?}"), "[redacted]");
    Ok(())
}

macro_rules! mldsa_tests {
    ($test:ident, $module:path, $vk:literal, $sig:literal) => {
        #[test]
        fn $test() -> Result<(), Error> {
            use $module as m;
            let key = m::generate_key()?;
            let verifying_key = m::verifying_key(&key);
            assert_eq!(verifying_key.as_bytes().len(), $vk);
            assert_eq!(key.expose_secret().len(), 32);

            // Round trip for an empty and a long message; sizes.
            for msg in [&b""[..], &[0xa5u8; 5000][..]] {
                let signature = m::sign(&key, msg)?;
                assert_eq!(signature.len(), $sig);
                assert_eq!(m::verify(&verifying_key, msg, &signature), Ok(()));
                assert_eq!(
                    m::verify(&verifying_key, b"other", &signature),
                    Err(Error::Rejected)
                );
                // Wrong lengths and a flipped bit are `Rejected`.
                for len in [0, 1, $sig - 1, $sig + 1] {
                    let mut candidate = signature.clone();
                    candidate.resize(len, 0);
                    assert_eq!(
                        m::verify(&verifying_key, msg, &candidate),
                        Err(Error::Rejected)
                    );
                }
                let mut flipped = signature.clone();
                if let Some(byte) = flipped.get_mut(0) {
                    *byte ^= 1;
                }
                assert_eq!(
                    m::verify(&verifying_key, msg, &flipped),
                    Err(Error::Rejected)
                );
            }
            // Another key refuses it.
            let other = m::verifying_key(&m::generate_key()?);
            assert_eq!(
                m::verify(&other, b"x", &m::sign(&key, b"x")?),
                Err(Error::Rejected)
            );

            // Hedged under the operating system: two signatures differ, both verify.
            let first = m::sign(&key, b"hedged")?;
            let second = m::sign(&key, b"hedged")?;
            assert_ne!(first, second);
            assert_eq!(m::verify(&verifying_key, b"hedged", &first), Ok(()));
            assert_eq!(m::verify(&verifying_key, b"hedged", &second), Ok(()));

            // Injected randomness: 32 bytes are drawn; the same stream gives the same signature.
            let mut rng = Counter::new(1);
            let signed = m::sign_with_rng(&mut rng, &key, b"fixed")?;
            assert_eq!(rng.drawn, 32);
            assert_eq!(
                signed,
                m::sign_with_rng(&mut Counter::new(1), &key, b"fixed")?
            );
            assert_ne!(
                signed,
                m::sign_with_rng(&mut Counter::new(2), &key, b"fixed")?
            );
            assert_eq!(m::verify(&verifying_key, b"fixed", &signed), Ok(()));

            // Any `Rng` failure is `Error::Rng`, from both functions that draw.
            for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
                assert_eq!(
                    m::generate_key_with_rng(&mut FailsWith(error)).map(|_| ()),
                    Err(Error::Rng)
                );
                assert_eq!(
                    m::sign_with_rng(&mut FailsWith(error), &key, b"m"),
                    Err(Error::Rng)
                );
            }
            let mut rng = Counter::new(5);
            m::generate_key_with_rng(&mut rng)?;
            assert_eq!(rng.drawn, 32);

            // A verifying key of the wrong length is refused when it is built.
            assert_eq!(
                m::VerifyingKey::try_from_slice(&[0u8; 31]).map(|_| ()),
                Err(Error::Rejected)
            );
            Ok(())
        }
    };
}

mldsa_tests!(mldsa44_signatures, sign::mldsa44, 1312, 2420);
mldsa_tests!(mldsa65_signatures, sign::mldsa65, 1952, 3309);
mldsa_tests!(mldsa87_signatures, sign::mldsa87, 2592, 4627);
mldsa_tests!(default_signature_is_mldsa65_sized, sign, 1952, 3309);

#[test]
fn the_default_signature_is_exactly_mldsa65() -> Result<(), Error> {
    // Same types: a default key is an `mldsa65` key.
    let key: sign::mldsa65::SigningKey = sign::generate_key()?;
    let verifying_key: sign::mldsa65::VerifyingKey = sign::verifying_key(&key);
    assert_eq!(verifying_key, sign::mldsa65::verifying_key(&key));
    // Sign with the default, verify with the explicit module, and the reverse.
    let signature = sign::sign(&key, b"interop")?;
    assert_eq!(
        sign::mldsa65::verify(&verifying_key, b"interop", &signature),
        Ok(())
    );
    let signature = sign::mldsa65::sign(&key, b"interop")?;
    assert_eq!(sign::verify(&verifying_key, b"interop", &signature), Ok(()));
    // The same stream gives the same signature through either path.
    assert_eq!(
        sign::sign_with_rng(&mut Counter::new(7), &key, b"m")?,
        sign::mldsa65::sign_with_rng(&mut Counter::new(7), &key, b"m")?
    );
    // The other sets are different algorithms: a 65 signature is refused by 87 by length.
    let key87 = sign::mldsa87::generate_key()?;
    assert_eq!(
        sign::mldsa87::verify(
            &sign::mldsa87::verifying_key(&key87),
            b"interop",
            &signature
        ),
        Err(Error::Rejected)
    );
    Ok(())
}

#[test]
fn signing_keys_debug_never_prints_seed_bytes() {
    let key = sign::mldsa65::SigningKey::from_bytes([0xabu8; 32]);
    assert!(format!("{key:?}").contains("[redacted]"));
    assert!(!format!("{key:?}").contains("abab"));
}

#[test]
fn password_round_trips_with_the_default_parameters() -> Result<(), Error> {
    let stored = password::hash(b"hunter2")?;
    assert!(
        stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "{stored}"
    );
    assert_eq!(password::verify(b"hunter2", &stored), Ok(()));
    assert_eq!(password::argon2id::verify(b"hunter2", &stored), Ok(()));
    assert_eq!(password::verify(b"hunter3", &stored), Err(Error::Rejected));
    assert_eq!(password::verify(b"", &stored), Err(Error::Rejected));
    // A fresh salt per call.
    assert_ne!(stored, password::hash(b"hunter2")?);
    Ok(())
}

#[test]
fn password_hash_draws_exactly_the_salt_and_maps_any_rng_error_to_rng() -> Result<(), Error> {
    let mut rng = Counter::new(0);
    let stored = password::hash_with_rng(&mut rng, b"pw")?;
    assert_eq!(rng.drawn, 16);
    // Bytes 0..16 in unpadded standard base64.
    assert_eq!(stored.split('$').nth(4), Some("AAECAwQFBgcICQoLDA0ODw"));
    let mut again = Counter::new(0);
    assert_eq!(
        password::argon2id::hash_with_rng(&mut again, b"pw")?,
        stored
    );
    for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
        assert_eq!(
            password::hash_with_rng(&mut FailsWith(error), b"pw"),
            Err(Error::Rng),
            "{error:?}"
        );
        assert_eq!(
            password::argon2id::hash_with_rng(&mut FailsWith(error), b"pw"),
            Err(Error::Rng),
            "{error:?}"
        );
    }
    Ok(())
}

#[test]
fn password_verify_refuses_other_algorithms_and_hostile_costs() -> Result<(), Error> {
    let stored = password::hash(b"pw")?;
    let salt_and_hash = stored.splitn(5, '$').nth(4).unwrap_or_default().to_owned();
    for hostile in [
        stored.replacen("$argon2id$", "$argon2i$", 1),
        stored.replacen("$argon2id$", "$argon2d$", 1),
        stored.replacen("$v=19$", "$", 1),
        format!("$argon2id$v=19$m=4294967295,t=2,p=1${salt_and_hash}"),
        format!("$argon2id$v=19$m=19456,t=4294967295,p=1${salt_and_hash}"),
        "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW".to_owned(),
        String::new(),
    ] {
        assert_eq!(
            password::verify(b"pw", &hostile),
            Err(Error::Rejected),
            "{hostile}"
        );
    }
    Ok(())
}
