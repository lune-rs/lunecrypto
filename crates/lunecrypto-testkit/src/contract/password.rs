//! The password-hash contract suite.

use lunecrypto_core::Error;
use lunecrypto_core::password::{Argon2Params, PasswordHash, VerifyBounds};

use super::{ensure, ensure_eq};

/// Cheap parameters for the round trips (the bounds allow any `m ≥ 8 · p`).
const TEST_PARAMS: Argon2Params = Argon2Params {
    m_kib: 64,
    t: 2,
    p: 2,
};

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 without padding, as PHC strings use it.
fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut n = 0u32;
        for (i, byte) in chunk.iter().enumerate() {
            n |= u32::from(*byte) << (16 - 8 * i);
        }
        for i in 0..=chunk.len() {
            let index = usize::try_from((n >> (18 - 6 * i)) & 0x3f).unwrap_or(0);
            out.push(char::from(B64.get(index).copied().unwrap_or(b'A')));
        }
    }
    out
}

/// Decodes unpadded standard base64; `None` on any character outside the alphabet.
fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let value = B64.iter().position(|b| *b == c)?;
        acc = (acc << 6) | u32::try_from(value).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// The `$`-separated fields of a PHC string: `["", ident, version, params, salt, hash]`.
fn fields(phc: &str) -> Vec<String> {
    phc.split('$').map(str::to_owned).collect()
}

/// A copy of `parts` with field `index` replaced by `value`, joined back with `$`.
fn with_field(parts: &[String], index: usize, value: &str) -> String {
    let mut copy = parts.to_vec();
    if let Some(field) = copy.get_mut(index) {
        value.clone_into(field);
    }
    copy.join("$")
}

/// Runs the password-hash contract for `P`.
///
/// Covers: hash then verify round trips (empty, ASCII and non-ASCII passwords) under
/// cheap parameters, with the `$argon2id$v=19$m=..,t=..,p=..$` prefix, a 16-byte salt and
/// a 32-byte hash; the same salt gives the same string; a wrong password is `Rejected`;
/// parameters the backend cannot run (`t = 0`, `p = 0`, `m < 8 · p`) are
/// `InvalidParameter` when hashing; the parameters accepted in any order; every D43 rule
/// broken by one (built by editing a valid string: length 257, identifier, version,
/// duplicate, missing and extra parameters, `m`, `t`, `p`, salt and hash lengths just
/// outside the bounds) is `Rejected`; and each [`VerifyBounds`] field tightened by one
/// below the string's own value is `Rejected`, which a verifier that ignored the field
/// would accept.
///
/// # Errors
///
/// A message naming the first failed check.
#[allow(clippy::too_many_lines)]
pub fn password<P: PasswordHash>() -> Result<(), String> {
    let bounds = VerifyBounds::DEFAULT;
    let salt = [0x5au8; 16];
    for password in [&b""[..], b"correct horse", "pässwörd ✓".as_bytes()] {
        let phc = P::hash(password, &salt, &TEST_PARAMS).map_err(|e| e.to_string())?;
        ensure_eq!(
            P::verify(password, &phc, &bounds),
            Ok(()),
            "verify {password:?}"
        );
        ensure_eq!(
            P::hash(password, &salt, &TEST_PARAMS).map_err(|e| e.to_string())?,
            phc,
            "determinism for {password:?}"
        );
        ensure_eq!(
            P::verify(b"wrong", &phc, &bounds),
            Err(Error::Rejected),
            "wrong password for {password:?}"
        );
    }

    let phc = P::hash(b"pw", &salt, &TEST_PARAMS).map_err(|e| e.to_string())?;
    ensure!(
        phc.starts_with("$argon2id$v=19$m=64,t=2,p=2$"),
        "PHC prefix: {phc}"
    );
    let parts = fields(&phc);
    ensure_eq!(parts.len(), 6, "PHC fields of {phc}");
    let salt_field = parts.get(4).cloned().unwrap_or_default();
    let hash_field = parts.get(5).cloned().unwrap_or_default();
    ensure_eq!(b64_decode(&salt_field), Some(salt.to_vec()), "salt field");
    let hash = b64_decode(&hash_field).ok_or("hash field is not base64")?;
    ensure_eq!(hash.len(), 32, "hash length");
    ensure_eq!(
        P::verify(b"pw", &with_field(&parts, 3, "p=2,m=64,t=2"), &bounds),
        Ok(()),
        "parameters in another order"
    );

    for (m_kib, t, p) in [(64, 0, 1), (64, 1, 0), (15, 1, 2), (7, 1, 1)] {
        ensure_eq!(
            P::hash(b"pw", &salt, &Argon2Params { m_kib, t, p }),
            Err(Error::InvalidParameter),
            "hash with m={m_kib}, t={t}, p={p}"
        );
    }

    let resized = |field: &[u8], len: usize| {
        let mut bytes = field.to_vec();
        bytes.resize(len, 0x33);
        b64_encode(&bytes)
    };
    let mut broken: Vec<(String, String)> = vec![
        ("argon2i".into(), with_field(&parts, 1, "argon2i")),
        ("argon2d".into(), with_field(&parts, 1, "argon2d")),
        ("Argon2id".into(), with_field(&parts, 1, "Argon2id")),
        ("v=16".into(), with_field(&parts, 2, "v=16")),
        ("v=20".into(), with_field(&parts, 2, "v=20")),
        (
            "no version".into(),
            format!("$argon2id$m=64,t=2,p=2${salt_field}${hash_field}"),
        ),
        (
            "duplicate m".into(),
            with_field(&parts, 3, "m=64,m=64,t=2,p=2"),
        ),
        ("missing m".into(), with_field(&parts, 3, "t=2,p=2")),
        ("missing t".into(), with_field(&parts, 3, "m=64,p=2")),
        ("missing p".into(), with_field(&parts, 3, "m=64,t=2")),
        (
            "keyid".into(),
            with_field(&parts, 3, "m=64,t=2,p=2,keyid=AAAA"),
        ),
        (
            "data".into(),
            with_field(&parts, 3, "m=64,t=2,p=2,data=AAAA"),
        ),
        ("hex m".into(), with_field(&parts, 3, "m=0x40,t=2,p=2")),
        ("signed t".into(), with_field(&parts, 3, "m=64,t=+2,p=2")),
        ("m = 8p - 1".into(), with_field(&parts, 3, "m=15,t=2,p=2")),
        (
            "m above bound".into(),
            with_field(&parts, 3, "m=262145,t=2,p=2"),
        ),
        ("t = 0".into(), with_field(&parts, 3, "m=64,t=0,p=2")),
        (
            "t above bound".into(),
            with_field(&parts, 3, "m=64,t=17,p=2"),
        ),
        ("p = 0".into(), with_field(&parts, 3, "m=64,t=2,p=0")),
        (
            "p above bound".into(),
            with_field(&parts, 3, "m=1024,t=2,p=17"),
        ),
        ("salt 7".into(), with_field(&parts, 4, &resized(&salt, 7))),
        ("salt 49".into(), with_field(&parts, 4, &resized(&salt, 49))),
        ("hash 15".into(), with_field(&parts, 5, &resized(&hash, 15))),
        ("hash 65".into(), with_field(&parts, 5, &resized(&hash, 65))),
        ("trailing field".into(), format!("{phc}$")),
    ];
    // Length 257: the string padded with leading zeros in `m`.
    let pad = 257usize.saturating_sub(phc.len());
    let long = with_field(&parts, 3, &format!("m={}64,t=2,p=2", "0".repeat(pad)));
    ensure_eq!(long.len(), 257, "padded string length");
    broken.push(("length 257".into(), long));
    for (what, candidate) in &broken {
        ensure_eq!(
            P::verify(b"pw", candidate, &bounds),
            Err(Error::Rejected),
            "{what}: {candidate}"
        );
    }

    // Each bound tightened just below the string's own value: discriminating, because the
    // string verifies under the default bounds.
    let tightened = [
        (
            "max_phc_len",
            VerifyBounds {
                max_phc_len: phc.len() - 1,
                ..bounds
            },
        ),
        (
            "max_m_kib",
            VerifyBounds {
                max_m_kib: 63,
                ..bounds
            },
        ),
        ("max_t", VerifyBounds { max_t: 1, ..bounds }),
        ("max_p", VerifyBounds { max_p: 1, ..bounds }),
        (
            "min_salt_len",
            VerifyBounds {
                min_salt_len: 17,
                ..bounds
            },
        ),
        (
            "max_salt_len",
            VerifyBounds {
                max_salt_len: 15,
                ..bounds
            },
        ),
        (
            "min_hash_len",
            VerifyBounds {
                min_hash_len: 33,
                ..bounds
            },
        ),
        (
            "max_hash_len",
            VerifyBounds {
                max_hash_len: 31,
                ..bounds
            },
        ),
    ];
    ensure_eq!(
        P::verify(b"pw", &phc, &bounds),
        Ok(()),
        "untightened bounds"
    );
    for (what, tight) in tightened {
        ensure_eq!(
            P::verify(b"pw", &phc, &tight),
            Err(Error::Rejected),
            "{what} tightened"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{b64_decode, b64_encode};

    /// RFC 4648 §10 test vectors, without padding.
    #[test]
    fn base64_matches_rfc4648() {
        let cases = [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in cases {
            assert_eq!(b64_encode(plain.as_bytes()), encoded);
            assert_eq!(b64_decode(encoded), Some(plain.as_bytes().to_vec()));
        }
        assert_eq!(b64_encode(&[0xfb, 0xff]), "+/8");
        assert_eq!(b64_decode("a-b"), None);
    }
}
