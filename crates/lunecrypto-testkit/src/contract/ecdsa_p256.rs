//! The ES256 (ECDSA P-256 with SHA-256) contract suite.

use hex::FromHex as _;
use lunecrypto_core::ecdsa_p256::{
    EcdsaP256Scheme, EcdsaP256SigningKey, EcdsaP256VerifyingKey, MAX_SIGNATURE_LEN,
};
use lunecrypto_core::{Error, Rng};

use super::{ensure, ensure_eq, flipped, pattern};
use crate::rng::{FailingRng, FixedRng};

/// The order `n` of the P-256 group.
const ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
/// `n / 2`, rounded down: a low `s` is at most this.
const HALF_ORDER: &str = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8";
/// The field prime `p`.
const PRIME: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
/// The base point `G`, which is the public key of the private key 1.
const BASE_X: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
const BASE_Y: &str = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

/// How many signatures the signing check makes.
const SIGNATURES: u32 = 1000;

/// An `Rng` that fills every request with one byte and counts the requests.
struct Repeat {
    byte: u8,
    calls: usize,
}

impl Rng for Repeat {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.calls = self.calls.saturating_add(1);
        dest.fill(self.byte);
        Ok(())
    }
}

/// An `Rng` whose first request is all zeros (an invalid key) and whose later ones are `0x11`.
struct ZeroFirst {
    calls: usize,
}

impl Rng for ZeroFirst {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        dest.fill(if self.calls == 0 { 0 } else { 0x11 });
        self.calls = self.calls.saturating_add(1);
        Ok(())
    }
}

fn bytes32(text: &str) -> Result<[u8; 32], String> {
    <[u8; 32]>::from_hex(text).map_err(|e| format!("constant: {e}"))
}

/// `a - b` as 32-byte big-endian numbers, for `a >= b`.
fn subtract(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0u8;
    for ((o, x), y) in out.iter_mut().zip(a).zip(b).rev() {
        let (first, under_one) = x.overflowing_sub(*y);
        let (second, under_two) = first.overflowing_sub(borrow);
        *o = second;
        borrow = u8::from(under_one || under_two);
    }
    out
}

/// `number + 1` for a 32-byte big-endian number below `2^256 - 1`.
fn increment(number: &[u8; 32]) -> [u8; 32] {
    let mut out = *number;
    for byte in out.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
    out
}

/// Reads one DER `INTEGER` of at most 32 bytes (after its sign byte) from the start of `bytes`.
fn integer(bytes: &[u8]) -> Option<([u8; 32], &[u8])> {
    let [0x02, len, rest @ ..] = bytes else {
        return None;
    };
    let (value, tail) = rest.split_at_checked(usize::from(*len))?;
    let value = value.strip_prefix(&[0]).unwrap_or(value);
    let pad = 32usize.checked_sub(value.len())?;
    let mut out = [0u8; 32];
    for (o, v) in out.iter_mut().skip(pad).zip(value) {
        *o = *v;
    }
    Some((out, tail))
}

/// Splits a DER `Ecdsa-Sig-Value` into `r` and `s`.
fn der_parts(sig: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    let [0x30, len, body @ ..] = sig else {
        return None;
    };
    if usize::from(*len) != body.len() {
        return None;
    }
    let (r, rest) = integer(body)?;
    let (s, rest) = integer(rest)?;
    rest.is_empty().then_some((r, s))
}

/// Encodes `r` and `s` as a DER `Ecdsa-Sig-Value`.
fn der_signature(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::new();
    for number in [r, s] {
        let trimmed: Vec<u8> = number.iter().copied().skip_while(|b| *b == 0).collect();
        let pad = trimmed.first().is_some_and(|b| b & 0x80 != 0);
        body.push(0x02);
        body.push(u8::try_from(trimmed.len() + usize::from(pad)).unwrap_or(0));
        if pad {
            body.push(0);
        }
        body.extend_from_slice(&trimmed);
    }
    let mut out = vec![0x30, u8::try_from(body.len()).unwrap_or(0)];
    out.extend_from_slice(&body);
    out
}

fn signing_key<S: EcdsaP256Scheme>(scalar: &[u8]) -> Result<EcdsaP256SigningKey<S>, String> {
    EcdsaP256SigningKey::try_from_slice(scalar).map_err(|e| format!("a valid scalar: {e}"))
}

/// Private keys: exactly 32 bytes, at least 1 and below `n`; redacted and compared by value;
/// the public keys of 1 and `n - 1` are `G` and `-G`.
fn private_keys<S: EcdsaP256Scheme>() -> Result<(), String> {
    let order = bytes32(ORDER)?;
    let mut one = [0u8; 32];
    one[31] = 1;
    let below = subtract(&order, &one);
    for len in [0usize, 1, 24, 31, 33, 64] {
        ensure_eq!(
            EcdsaP256SigningKey::<S>::try_from_slice(&vec![1u8; len]).map(|_| ()),
            Err(Error::Rejected),
            "private key of {len} bytes"
        );
    }
    for (name, scalar) in [
        ("zero", [0u8; 32]),
        ("n", order),
        ("n + 1", increment(&order)),
        ("all ff", [0xffu8; 32]),
    ] {
        ensure_eq!(
            S::check_signing_key(&scalar),
            Err(Error::Rejected),
            "scheme check of {name}"
        );
        ensure_eq!(
            EcdsaP256SigningKey::<S>::try_from_slice(&scalar).map(|_| ()),
            Err(Error::Rejected),
            "private key {name}"
        );
    }
    for (name, scalar, y) in [
        ("1", one, bytes32(BASE_Y)?),
        (
            "n - 1",
            below,
            subtract(&bytes32(PRIME)?, &bytes32(BASE_Y)?),
        ),
    ] {
        ensure_eq!(
            S::check_signing_key(&scalar),
            Ok(()),
            "scheme check of {name}"
        );
        let key = signing_key::<S>(&scalar)?;
        ensure_eq!(
            key.expose_secret(),
            scalar.as_slice(),
            "round trip of {name}"
        );
        ensure_eq!(
            format!("{key:?}"),
            "EcdsaP256SigningKey([redacted])",
            "Debug of {name}"
        );
        ensure!(
            key == signing_key::<S>(&scalar)?,
            "equal keys differ: {name}"
        );
        let public = S::verifying_key(&key).map_err(|e| e.to_string())?;
        ensure_eq!(
            public.x(),
            bytes32(BASE_X)?,
            "x of the public key of {name}"
        );
        ensure_eq!(public.y(), y, "y of the public key of {name}");
    }
    ensure!(
        signing_key::<S>(&one)? != signing_key::<S>(&below)?,
        "different keys compare equal"
    );
    Ok(())
}

/// Public keys: exactly `04 || x || y` on the curve, and the accessors.
fn public_keys<S: EcdsaP256Scheme>() -> Result<(), String> {
    let key = signing_key::<S>(&[7u8; 32])?;
    let public = S::verifying_key(&key).map_err(|e| e.to_string())?;
    let encoded = *public.as_bytes();
    ensure_eq!(encoded.first(), Some(&0x04), "tag");
    let copy = EcdsaP256VerifyingKey::<S>::try_from_slice(&encoded).map_err(|e| e.to_string())?;
    ensure!(
        copy == public && copy.clone() == public,
        "public key round trip"
    );
    ensure_eq!(S::check_verifying_key(&encoded), Ok(()), "scheme check");
    let (x, y) = (public.x(), public.y());
    ensure_eq!(x.as_slice(), &encoded[1..33], "x");
    ensure_eq!(y.as_slice(), &encoded[33..], "y");
    ensure!(
        EcdsaP256VerifyingKey::<S>::from_coordinates(&x, &y).ok() == Some(public.clone()),
        "from_coordinates"
    );
    let prefix = encoded
        .first_chunk::<8>()
        .map(hex::encode)
        .unwrap_or_default();
    ensure_eq!(
        format!("{public:?}"),
        format!("EcdsaP256VerifyingKey({prefix}..)"),
        "Debug"
    );

    // Lengths, and the encodings of 33 bytes: compressed and the vendor's compact tag.
    let mut refused: Vec<(String, Vec<u8>)> = [0usize, 1, 32, 33, 64, 66]
        .iter()
        .map(|len| {
            let mut bytes = encoded.to_vec();
            bytes.resize(*len, 0);
            (format!("{len} bytes"), bytes)
        })
        .collect();
    refused.push(("the identity".to_owned(), vec![0]));
    for tag in [0x02u8, 0x03, 0x05] {
        let mut bytes = vec![tag];
        bytes.extend_from_slice(&x);
        refused.push((format!("33 bytes, tag {tag:#04x}"), bytes));
    }
    for (name, bytes) in &refused {
        ensure_eq!(
            EcdsaP256VerifyingKey::<S>::try_from_slice(bytes).map(|_| ()),
            Err(Error::Rejected),
            "public key of {name}"
        );
    }

    // The 65-byte forms, which reach the scheme.
    let mut full: Vec<(&str, [u8; 65])> = vec![
        ("all zero", [0; 65]),
        ("04 and zeros", {
            let mut bytes = [0u8; 65];
            bytes[0] = 4;
            bytes
        }),
        ("off the curve", {
            let mut bytes = encoded;
            bytes[64] ^= 1;
            bytes
        }),
        ("x not below p", {
            let mut bytes = encoded;
            for (to, from) in bytes.iter_mut().skip(1).zip(bytes32(PRIME)?) {
                *to = from;
            }
            bytes
        }),
    ];
    for tag in [0x00u8, 0x02, 0x03, 0x05, 0x06, 0x07] {
        let mut bytes = encoded;
        bytes[0] = tag;
        full.push(("a wrong tag", bytes));
    }
    for (name, bytes) in &full {
        ensure_eq!(
            S::check_verifying_key(bytes),
            Err(Error::Rejected),
            "scheme check of {name} (tag {:#04x})",
            bytes[0]
        );
        ensure_eq!(
            EcdsaP256VerifyingKey::<S>::try_from_slice(bytes).map(|_| ()),
            Err(Error::Rejected),
            "public key: {name} (tag {:#04x})",
            bytes[0]
        );
    }
    let mut off = y;
    off[31] ^= 1;
    ensure_eq!(
        EcdsaP256VerifyingKey::<S>::from_coordinates(&x, &off).map(|_| ()),
        Err(Error::Rejected),
        "coordinates off the curve"
    );
    Ok(())
}

/// Generation: a refused draw is retried at most eight times, and a broken or failing `Rng`
/// is `Error::Rng`.
fn generation<S: EcdsaP256Scheme>() -> Result<(), String> {
    for byte in [0u8, 0xff] {
        let mut rng = Repeat { byte, calls: 0 };
        ensure_eq!(
            EcdsaP256SigningKey::<S>::generate(&mut rng).map(|_| ()),
            Err(Error::Rng),
            "an Rng that only returns {byte:#04x}"
        );
        ensure_eq!(rng.calls, 9, "draws before giving up on {byte:#04x}");
    }
    ensure_eq!(
        EcdsaP256SigningKey::<S>::generate(&mut FailingRng).map(|_| ()),
        Err(Error::Rng),
        "a failing Rng"
    );
    let mut rng = ZeroFirst { calls: 0 };
    let key = EcdsaP256SigningKey::<S>::generate(&mut rng).map_err(|e| e.to_string())?;
    ensure_eq!(
        key.expose_secret(),
        [0x11u8; 32].as_slice(),
        "the second draw"
    );
    ensure_eq!(rng.calls, 2, "draws after a refused one");
    let mut rng = FixedRng::new([5u8; 32]);
    let first = EcdsaP256SigningKey::<S>::generate(&mut rng).map_err(|e| e.to_string())?;
    let second = EcdsaP256SigningKey::<S>::generate(&mut rng).map_err(|e| e.to_string())?;
    ensure!(first != second, "two generated keys are equal");
    Ok(())
}

/// Signing: DER of at most 72 bytes with a low `s`, hedged, verifies; a failing `Rng` signs
/// nothing.
fn signing<S: EcdsaP256Scheme>() -> Result<(), String> {
    let key = signing_key::<S>(&[9u8; 32])?;
    let public = S::verifying_key(&key).map_err(|e| e.to_string())?;
    ensure_eq!(
        S::sign(&key, b"m", &mut FailingRng),
        Err(Error::Rng),
        "failing Rng"
    );
    let same = |seed: u8| S::sign(&key, b"m", &mut FixedRng::new([seed; 32]));
    ensure_eq!(same(1), same(1), "the same Rng stream");
    ensure!(same(1) != same(2), "signing ignores the Rng (not hedged)");

    let half = bytes32(HALF_ORDER)?;
    let mut rng = FixedRng::new([3u8; 32]);
    for i in 0..SIGNATURES {
        let msg = i.to_be_bytes();
        let sig = S::sign(&key, &msg, &mut rng).map_err(|e| format!("sign {i}: {e}"))?;
        ensure!(
            sig.len() <= MAX_SIGNATURE_LEN,
            "signature {i}: {} bytes",
            sig.len()
        );
        let (_, s) = der_parts(&sig).ok_or_else(|| format!("signature {i} is not DER"))?;
        ensure!(s <= half, "signature {i} has a high s");
        ensure_eq!(S::verify(&public, &msg, &sig), Ok(()), "verify {i}");
    }
    let big = pattern(1 << 20, 9);
    for msg in [&[][..], big.as_slice()] {
        let sig = S::sign(&key, msg, &mut rng).map_err(|e| e.to_string())?;
        ensure_eq!(
            S::verify(&public, msg, &sig),
            Ok(()),
            "verify {} bytes",
            msg.len()
        );
    }
    Ok(())
}

/// Verification: both halves of `s`, one opaque error for every failure, and no panic on any
/// length or any single changed byte.
fn verification<S: EcdsaP256Scheme>() -> Result<(), String> {
    let key = signing_key::<S>(&[11u8; 32])?;
    let public = S::verifying_key(&key).map_err(|e| e.to_string())?;
    let other = S::verifying_key(&signing_key::<S>(&[12u8; 32])?).map_err(|e| e.to_string())?;
    let msg = pattern(100, 4);
    let sig = S::sign(&key, &msg, &mut FixedRng::new([4u8; 32])).map_err(|e| e.to_string())?;
    ensure_eq!(S::verify(&public, &msg, &sig), Ok(()), "the signature");

    let (r, s) = der_parts(&sig).ok_or("the signature is not DER")?;
    ensure_eq!(der_signature(&r, &s), sig, "the suite's own DER encoder");
    let high = der_signature(&r, &subtract(&bytes32(ORDER)?, &s));
    ensure_eq!(S::verify(&public, &msg, &high), Ok(()), "a high s");

    ensure_eq!(
        S::verify(&other, &msg, &sig),
        Err(Error::Rejected),
        "other key"
    );
    ensure_eq!(
        S::verify(&public, &flipped(&msg, 0, 1), &sig),
        Err(Error::Rejected),
        "a changed message"
    );
    let mut raw = r.to_vec();
    raw.extend_from_slice(&s);
    ensure_eq!(
        S::verify(&public, &msg, &raw),
        Err(Error::Rejected),
        "a raw 64-byte signature"
    );
    for (name, parts) in [
        ("r = 0", ([0u8; 32], s)),
        ("s = 0", (r, [0u8; 32])),
        ("r = n", (bytes32(ORDER)?, s)),
        ("s = n", (r, bytes32(ORDER)?)),
    ] {
        ensure_eq!(
            S::verify(&public, &msg, &der_signature(&parts.0, &parts.1)),
            Err(Error::Rejected),
            "{name}"
        );
    }

    for len in 0..=80usize {
        // A prefix of the signature, padded with zeros past its end, and filler that starts
        // like a DER sequence.
        let mut prefix = sig.clone();
        prefix.resize(len, 0);
        let mut filler = pattern(len, 0x30);
        if len != sig.len() {
            ensure_eq!(
                S::verify(&public, &msg, &prefix),
                Err(Error::Rejected),
                "prefix of {len} bytes"
            );
        }
        ensure_eq!(
            S::verify(&public, &msg, &filler),
            Err(Error::Rejected),
            "filler of {len} bytes"
        );
        for (to, from) in filler
            .iter_mut()
            .zip([0x30, u8::try_from(len).unwrap_or(0)])
        {
            *to = from;
        }
        ensure_eq!(
            S::verify(&public, &msg, &filler),
            Err(Error::Rejected),
            "sequence header and filler, {len} bytes"
        );
    }
    // Every byte position is changed, the DER framing included, but with three masks (lowest
    // bit, highest bit, all bits) instead of all 255: a deliberate reduction, to keep the
    // per-commit run short.
    for index in 0..sig.len() {
        for mask in [0x01u8, 0x80, 0xff] {
            ensure_eq!(
                S::verify(&public, &msg, &flipped(&sig, index, mask)),
                Err(Error::Rejected),
                "byte {index} changed by {mask:#04x}"
            );
        }
    }
    Ok(())
}

/// Runs the ES256 contract for `S`.
///
/// Covers: private keys of the wrong length and of the values 0, `n`, `n + 1` and all `ff`
/// are refused and 1 and `n - 1` are `G` and `-G`; public keys that are compressed, hybrid,
/// tagged `0x05`, the identity, off the curve or all zero are refused; generation with a
/// broken `Rng` is `Error::Rng` after nine draws; 1,000 signatures are DER of at most 72 bytes
/// with a low `s` and verify; signing is hedged and draws nothing from a failing `Rng`; high
/// `s` is accepted; every wrong length is `Rejected`, and so is a change to any byte position
/// of a signature (tried with three masks per byte).
///
/// # Errors
///
/// A message naming the first failed check.
pub fn ecdsa_p256<S: EcdsaP256Scheme>() -> Result<(), String> {
    private_keys::<S>()?;
    public_keys::<S>()?;
    generation::<S>()?;
    signing::<S>()?;
    verification::<S>()
}
