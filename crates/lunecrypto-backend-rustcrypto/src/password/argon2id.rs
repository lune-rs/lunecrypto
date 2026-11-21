//! Argon2id over the `argon2` crate. The only module that names it.
//!
//! Hashing writes the standard PHC string itself (checked against the vendor's writer in
//! the tests). Verification never lets the stored string choose anything (D43): lunecrypto parses the string itself
//! ([`parse`], pure, no hashing), refuses every field outside its rules and the caller's
//! [`VerifyBounds`], builds the vendor `Params` from its own validated integers, runs
//! `hash_password_into_with_memory` with the decoded salt, and compares in constant time. The vendor's
//! PHC verifier and its params-from-string conversion are never called: the first lets
//! the string pick the algorithm and the memory cost, the second reads the string's own
//! numbers.
//!
//! Both paths hand the vendor a block buffer the adapter owns ([`WipedBlocks`]): the
//! vendor's own allocation is freed unwiped, and its blocks hold password-derived bytes.
//! The buffer is reserved fallibly, so an allocation failure is an error, never an abort.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use lunecrypto_core::password::{Argon2Params, PasswordHash, VerifyBounds};
use lunecrypto_core::{Error, SecretVec};
use zeroize::Zeroize as _;

/// Argon2id, version 0x13 (RFC 9106), written and read as a PHC string.
///
/// Implements the core [`PasswordHash`] SPI. `hash` refuses parameters that the default
/// [`VerifyBounds`] would refuse, so every string it writes verifies under the defaults.
///
/// # Security
///
/// Takes passwords. `verify` treats the PHC string as hostile: it is parsed and bounded
/// before any hashing, and the output is compared in constant time.
///
/// # Examples
///
/// ```
/// use lunecrypto_backend_rustcrypto::Argon2id;
/// use lunecrypto_core::password::{Argon2Params, PasswordHash, VerifyBounds};
///
/// # fn main() -> Result<(), lunecrypto_core::Error> {
/// let cheap = Argon2Params { m_kib: 64, t: 1, p: 1 };
/// let phc = Argon2id::hash(b"hunter2", &[7u8; 16], &cheap)?;
/// assert!(phc.starts_with("$argon2id$v=19$m=64,t=1,p=1$"));
/// assert_eq!(Argon2id::verify(b"hunter2", &phc, &VerifyBounds::DEFAULT), Ok(()));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Argon2id;

/// The only identifier accepted and written.
const IDENT: &str = "argon2id";
/// The only version field accepted and written (0x13).
const VERSION_FIELD: &str = "v=19";
/// The output length `hash` writes.
const OUTPUT_LEN: usize = 32;

/// The fields of a PHC string that passed every rule, in lunecrypto's own types.
#[derive(Debug)]
struct Validated {
    m_kib: u32,
    t: u32,
    p: u32,
    salt: Vec<u8>,
    /// The decoded expected output; wiped on drop.
    expected: SecretVec,
}

/// The cost rules shared by hashing and verification: `p ≥ 1`, `t ≥ 1`, `m ≥ 8 · p`, and
/// each at most its bound. One predicate for both sides keeps "hash succeeds ⇒ the default
/// verifier accepts its parameters" true by construction.
fn cost_within(m_kib: u32, t: u32, p: u32, bounds: &VerifyBounds) -> bool {
    (1..=bounds.max_p).contains(&p)
        && (1..=bounds.max_t).contains(&t)
        && u64::from(m_kib) >= 8 * u64::from(p)
        && m_kib <= bounds.max_m_kib
}

/// A PHC decimal: ASCII digits only, no sign, no leading zero (except `0` itself), no
/// overflow of `u32`. Stricter than the vendor's own reader on purpose.
fn decimal(text: &str) -> Result<u32, Error> {
    let bytes = text.as_bytes();
    let well_formed = !bytes.is_empty()
        && bytes.iter().all(u8::is_ascii_digit)
        && (bytes.len() == 1 || !text.starts_with('0'));
    if !well_formed {
        return Err(Error::Rejected);
    }
    text.parse::<u32>().map_err(|_| Error::Rejected)
}

/// The value of one standard-alphabet base64 character.
fn b64_value(c: u8) -> Option<u32> {
    let value = match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(value))
}

/// Strict, canonical, unpadded standard base64 (the PHC "B64"): no `=`, no whitespace, no
/// length of the form `4k + 1`, and the unused low bits of the last character are zero.
fn b64_decode(text: &str) -> Result<Vec<u8>, Error> {
    if text.len() % 4 == 1 {
        return Err(Error::Rejected);
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        acc = ((acc << 6) | b64_value(c).ok_or(Error::Rejected)?) & 0xfff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).map_err(|_| Error::Rejected)?);
        }
    }
    // Leftover bits (2 or 4) must be zero: one encoding per byte string.
    if acc & ((1 << bits) - 1) != 0 {
        return Err(Error::Rejected);
    }
    Ok(out)
}

/// Parses and checks a stored PHC string against D43 and `bounds`. Pure: no hashing, no
/// vendor call. Every failure is [`Error::Rejected`].
fn parse(phc: &str, bounds: &VerifyBounds) -> Result<Validated, Error> {
    if phc.len() > bounds.max_phc_len {
        return Err(Error::Rejected);
    }
    // Exactly `$ident$v=19$params$salt$hash`: an empty first field and five more.
    let mut fields = phc.split('$');
    let (Some(""), Some(ident), Some(version), Some(params), Some(salt), Some(hash), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return Err(Error::Rejected);
    };
    if ident != IDENT || version != VERSION_FIELD {
        return Err(Error::Rejected);
    }
    // Every pair is read; a key other than m, t, p or a repeated key is refused.
    let (mut m, mut t, mut p) = (None, None, None);
    for pair in params.split(',') {
        let (key, value) = pair.split_once('=').ok_or(Error::Rejected)?;
        let slot = match key {
            "m" => &mut m,
            "t" => &mut t,
            "p" => &mut p,
            _ => return Err(Error::Rejected),
        };
        if slot.replace(decimal(value)?).is_some() {
            return Err(Error::Rejected);
        }
    }
    let (Some(m_kib), Some(t), Some(p)) = (m, t, p) else {
        return Err(Error::Rejected);
    };
    if !cost_within(m_kib, t, p, bounds) {
        return Err(Error::Rejected);
    }
    let salt = b64_decode(salt)?;
    let expected = SecretVec::from_vec(b64_decode(hash)?);
    let salt_ok = (bounds.min_salt_len..=bounds.max_salt_len).contains(&salt.len());
    let hash_ok = (bounds.min_hash_len..=bounds.max_hash_len).contains(&expected.len());
    if !salt_ok || !hash_ok {
        return Err(Error::Rejected);
    }
    Ok(Validated {
        m_kib,
        t,
        p,
        salt,
        expected,
    })
}

/// Argon2 working memory owned by the adapter and wiped on drop (the vendor's own buffer
/// is freed unwiped).
struct WipedBlocks(Vec<Block>);

impl WipedBlocks {
    /// Reserves exactly `count` zeroed blocks; an allocation failure is
    /// `argon2::Error::OutOfMemory`, never an abort.
    fn new(count: usize) -> Result<Self, argon2::Error> {
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(count)
            .map_err(|_| argon2::Error::OutOfMemory)?;
        blocks.resize(count, Block::new());
        Ok(Self(blocks))
    }
}

impl Drop for WipedBlocks {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Argon2id over `password` into `out`, with the working memory in a [`WipedBlocks`].
fn derive(
    params: Params,
    password: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), argon2::Error> {
    let mut memory = WipedBlocks::new(params.block_count())?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into_with_memory(
        password,
        salt,
        out,
        memory.0.as_mut_slice(),
    )
}

/// Runs Argon2id over `password` with lunecrypto's validated numbers, into a wiped buffer
/// of the expected output's length.
fn compute(password: &[u8], fields: &Validated) -> Result<SecretVec, Error> {
    let params = Params::new(
        fields.m_kib,
        fields.t,
        fields.p,
        Some(fields.expected.len()),
    )
    .map_err(|_| Error::Rejected)?;
    let mut out = SecretVec::zeroed(fields.expected.len());
    derive(params, password, &fields.salt, out.expose_secret_mut()).map_err(|_| Error::Rejected)?;
    Ok(out)
}

/// Standard-alphabet base64 without padding (the PHC "B64").
fn b64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut n = 0u32;
        for (i, byte) in chunk.iter().enumerate() {
            n |= u32::from(*byte) << (16 - 8 * i);
        }
        for i in 0..=chunk.len() {
            let index = usize::try_from((n >> (18 - 6 * i)) & 0x3f).unwrap_or(0);
            out.push(char::from(TABLE.get(index).copied().unwrap_or(b'A')));
        }
    }
    out
}

/// [`parse`], then `run` (the hashing step, injectable so tests can count it), then the
/// constant-time compare.
fn verify_with(
    password: &[u8],
    phc: &str,
    bounds: &VerifyBounds,
    run: impl FnOnce(&[u8], &Validated) -> Result<SecretVec, Error>,
) -> Result<(), Error> {
    let fields = parse(phc, bounds)?;
    let computed = run(password, &fields)?;
    // `SecretVec` equality is `subtle::ConstantTimeEq` over the bytes; both buffers have
    // the decoded hash's length, and both are wiped when they drop here.
    if computed == fields.expected {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}

impl PasswordHash for Argon2id {
    fn hash(password: &[u8], salt: &[u8; 16], params: &Argon2Params) -> Result<String, Error> {
        if !cost_within(params.m_kib, params.t, params.p, &VerifyBounds::DEFAULT) {
            return Err(Error::InvalidParameter);
        }
        let vendor = Params::new(params.m_kib, params.t, params.p, Some(OUTPUT_LEN))
            .map_err(|_| Error::InvalidParameter)?;
        // The hash is public data (it is stored), but the buffer is wiped like the verify path's.
        let mut out = SecretVec::zeroed(OUTPUT_LEN);
        // The vendor errors left are a password longer than 2^32 - 1 bytes and an
        // allocation failure for the working memory.
        derive(vendor, password, salt, out.expose_secret_mut())
            .map_err(|_| Error::InvalidParameter)?;
        Ok(format!(
            "${IDENT}${VERSION_FIELD}$m={},t={},p={}${}${}",
            params.m_kib,
            params.t,
            params.p,
            b64_encode(salt),
            b64_encode(out.expose_secret())
        ))
    }

    fn verify(password: &[u8], phc: &str, bounds: &VerifyBounds) -> Result<(), Error> {
        verify_with(password, phc, bounds, compute)
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::{String, ToString as _};
    use alloc::vec;
    use core::cell::Cell;

    use lunecrypto_testkit::{argon2_kat, vectors};

    use super::*;

    type TestResult = Result<(), String>;

    const CHEAP: Argon2Params = Argon2Params {
        m_kib: 64,
        t: 1,
        p: 1,
    };

    /// `verify` with a hashing step that counts its calls and then really hashes.
    fn verify_counted(
        password: &[u8],
        phc: &str,
        bounds: &VerifyBounds,
    ) -> (Result<(), Error>, usize) {
        let calls = Cell::new(0usize);
        let result = verify_with(password, phc, bounds, |pwd, fields| {
            calls.set(calls.get() + 1);
            compute(pwd, fields)
        });
        (result, calls.get())
    }

    fn sample() -> Result<String, Error> {
        Argon2id::hash(b"pw", &[0x5a; 16], &CHEAP)
    }

    #[test]
    fn rfc_9106_known_answer_through_the_vendor() -> TestResult {
        let kat = argon2_kat::parse(&vectors::read("phc-winner-argon2/kats/argon2id")?)?;
        assert_eq!(kat.version, 0x13);
        let mut builder = argon2::ParamsBuilder::new();
        builder
            .m_cost(kat.m_kib)
            .t_cost(kat.t)
            .p_cost(kat.p)
            .output_len(kat.tag_len)
            .data(argon2::AssociatedData::new(&kat.ad).map_err(|e| format!("ad: {e}"))?);
        let params = builder.build().map_err(|e| format!("params: {e}"))?;
        let argon =
            Argon2::new_with_secret(&kat.secret, Algorithm::Argon2id, Version::V0x13, params)
                .map_err(|e| format!("secret: {e}"))?;
        let mut out = vec![0u8; kat.tag_len];
        argon
            .hash_password_into(&kat.password, &kat.salt, &mut out)
            .map_err(|e| format!("hash: {e}"))?;
        assert_eq!(out, kat.tag);
        Ok(())
    }

    #[test]
    fn a_valid_string_runs_the_hash_exactly_once() -> TestResult {
        let phc = sample().map_err(|e| e.to_string())?;
        assert_eq!(
            verify_counted(b"pw", &phc, &VerifyBounds::DEFAULT),
            (Ok(()), 1)
        );
        assert_eq!(
            verify_counted(b"wrong", &phc, &VerifyBounds::DEFAULT),
            (Err(Error::Rejected), 1)
        );
        Ok(())
    }

    /// Every D43 rule broken: `Rejected`, and the hashing step never ran.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn parser_differentials_are_refused_before_any_hashing() -> TestResult {
        let phc = sample().map_err(|e| e.to_string())?;
        let parts: Vec<&str> = phc.split('$').collect();
        let (salt, hash) = match parts.as_slice() {
            [_, _, _, _, salt, hash] => (*salt, *hash),
            _ => return Err(format!("not six fields: {phc}")),
        };
        let with = |ident: &str, version: &str, params: &str, salt: &str, hash: &str| {
            format!("${ident}${version}${params}${salt}${hash}")
        };
        let ok_params = "m=64,t=1,p=1";
        // Base64 of `len` bytes 0x33, canonical.
        let b64_of = |len: usize| b64_encode(&vec![0x33u8; len]);
        // Control: the rebuilt string is the sample and verifies.
        assert_eq!(with(IDENT, VERSION_FIELD, ok_params, salt, hash), phc);

        let cases: Vec<(&str, String)> = vec![
            ("argon2i", with("argon2i", "v=19", ok_params, salt, hash)),
            ("argon2d", with("argon2d", "v=19", ok_params, salt, hash)),
            ("Argon2id", with("Argon2id", "v=19", ok_params, salt, hash)),
            ("missing v=", format!("$argon2id${ok_params}${salt}${hash}")),
            ("v=16", with(IDENT, "v=16", ok_params, salt, hash)),
            ("v=019", with(IDENT, "v=019", ok_params, salt, hash)),
            (
                "duplicate m",
                with(IDENT, "v=19", "m=64,m=64,t=1,p=1", salt, hash),
            ),
            (
                "duplicate m, other value",
                with(IDENT, "v=19", "m=64,t=1,p=1,m=128", salt, hash),
            ),
            (
                "unknown x=1",
                with(IDENT, "v=19", "m=64,t=1,p=1,x=1", salt, hash),
            ),
            (
                "keyid",
                with(IDENT, "v=19", "m=64,t=1,p=1,keyid=AAAAAA", salt, hash),
            ),
            (
                "data",
                with(IDENT, "v=19", "m=64,t=1,p=1,data=AAAAAA", salt, hash),
            ),
            ("empty params", with(IDENT, "v=19", "", salt, hash)),
            (
                "trailing comma",
                with(IDENT, "v=19", "m=64,t=1,p=1,", salt, hash),
            ),
            (
                "missing value",
                with(IDENT, "v=19", "m=,t=1,p=1", salt, hash),
            ),
            ("no =", with(IDENT, "v=19", "m64,t=1,p=1", salt, hash)),
            (
                "m = 262145",
                with(IDENT, "v=19", "m=262145,t=1,p=1", salt, hash),
            ),
            (
                "m = 2^32",
                with(IDENT, "v=19", "m=4294967296,t=1,p=1", salt, hash),
            ),
            ("t = 17", with(IDENT, "v=19", "m=64,t=17,p=1", salt, hash)),
            ("t = 0", with(IDENT, "v=19", "m=64,t=0,p=1", salt, hash)),
            ("p = 17", with(IDENT, "v=19", "m=1024,t=1,p=17", salt, hash)),
            ("p = 0", with(IDENT, "v=19", "m=64,t=1,p=0", salt, hash)),
            ("m < 8p", with(IDENT, "v=19", "m=31,t=1,p=4", salt, hash)),
            (
                "leading zero",
                with(IDENT, "v=19", "m=064,t=1,p=1", salt, hash),
            ),
            (
                "plus sign",
                with(IDENT, "v=19", "m=+64,t=1,p=1", salt, hash),
            ),
            (
                "minus sign",
                with(IDENT, "v=19", "m=-64,t=1,p=1", salt, hash),
            ),
            ("hex", with(IDENT, "v=19", "m=0x40,t=1,p=1", salt, hash)),
            (
                "space in value",
                with(IDENT, "v=19", "m= 64,t=1,p=1", salt, hash),
            ),
            ("leading space", format!(" {phc}")),
            ("trailing space", format!("{phc} ")),
            ("trailing newline", format!("{phc}\n")),
            ("trailing $", format!("{phc}$")),
            ("missing hash", format!("$argon2id$v=19${ok_params}${salt}")),
            ("salt 7", with(IDENT, "v=19", ok_params, &b64_of(7), hash)),
            ("salt 49", with(IDENT, "v=19", ok_params, &b64_of(49), hash)),
            ("hash 15", with(IDENT, "v=19", ok_params, salt, &b64_of(15))),
            ("hash 65", with(IDENT, "v=19", ok_params, salt, &b64_of(65))),
            (
                "padded salt",
                with(IDENT, "v=19", ok_params, &format!("{salt}=="), hash),
            ),
            (
                "url-safe alphabet",
                with(IDENT, "v=19", ok_params, "AAAAAAAAAAAAAAAAAAAA_-", hash),
            ),
            (
                "non-canonical tail bits",
                with(IDENT, "v=19", ok_params, "AAAAAAAAAAAAAAAAAAAAAB", hash),
            ),
            (
                "4k+1 length",
                with(IDENT, "v=19", ok_params, "AAAAAAAAAAAAAAAAAAAAAAAAA", hash),
            ),
            ("257 bytes", long_257()),
        ];
        let bounds = VerifyBounds::DEFAULT;
        for (what, candidate) in &cases {
            assert!(
                parse(candidate, &bounds).is_err(),
                "{what}: parsed {candidate}"
            );
            assert_eq!(
                verify_counted(b"pw", candidate, &bounds),
                (Err(Error::Rejected), 0),
                "{what}: {candidate}"
            );
        }
        Ok(())
    }

    /// A well-formed string of exactly 257 bytes: 48-byte salt and a 118-byte hash. Under
    /// the default bounds no well-formed string is longer than 185 bytes, so the length
    /// bound is shown with `max_hash_len` relaxed.
    fn long_257() -> String {
        format!(
            "$argon2id$v=19$m=262144,t=16,p=16${}${}",
            "A".repeat(64),
            "A".repeat(158)
        )
    }

    #[test]
    fn the_length_bound_is_exact() {
        let phc = long_257();
        assert_eq!(phc.len(), 257);
        let relaxed = VerifyBounds {
            max_phc_len: 257,
            max_hash_len: 200,
            ..VerifyBounds::DEFAULT
        };
        assert!(parse(&phc, &relaxed).is_ok());
        let at_256 = VerifyBounds {
            max_phc_len: 256,
            ..relaxed
        };
        assert!(parse(&phc, &at_256).is_err());
        assert!(parse(&phc, &VerifyBounds::DEFAULT).is_err());
    }

    #[test]
    fn the_maximum_costs_parse_and_one_more_does_not() {
        let bounds = VerifyBounds::DEFAULT;
        let salt = "A".repeat(22);
        let hash = "A".repeat(43);
        let at = |params: &str| format!("$argon2id$v=19${params}${salt}${hash}");
        for ok in [
            "m=262144,t=16,p=16",
            "m=128,t=1,p=16",
            "m=8,t=1,p=1",
            "p=1,t=1,m=8",
        ] {
            assert!(parse(&at(ok), &bounds).is_ok(), "{ok}");
        }
        for bad in [
            "m=262145,t=1,p=1",
            "m=128,t=17,p=1",
            "m=136,t=1,p=17",
            "m=7,t=1,p=1",
        ] {
            assert!(parse(&at(bad), &bounds).is_err(), "{bad}");
        }
    }

    /// Orchestrator ruling: `hash` succeeds ⇒ the default verifier accepts its parameters.
    #[test]
    fn hash_refuses_what_the_default_verifier_would_refuse() -> TestResult {
        let bounds = VerifyBounds::DEFAULT;
        let salt = [1u8; 16];
        // Inside, at the edges that are cheap to run: t and p at their maximum.
        for params in [
            Argon2Params {
                m_kib: 128,
                t: 16,
                p: 1,
            },
            Argon2Params {
                m_kib: 128,
                t: 1,
                p: 16,
            },
            Argon2Params {
                m_kib: 8,
                t: 1,
                p: 1,
            },
        ] {
            let phc =
                Argon2id::hash(b"pw", &salt, &params).map_err(|e| format!("{params:?}: {e}"))?;
            assert_eq!(Argon2id::verify(b"pw", &phc, &bounds), Ok(()), "{params:?}");
        }
        // m at its maximum: the shared predicate admits it on both sides (not hashed here:
        // 256 MiB per run).
        assert!(cost_within(bounds.max_m_kib, 1, 1, &bounds));
        // One past each edge.
        for params in [
            Argon2Params {
                m_kib: bounds.max_m_kib + 1,
                t: 1,
                p: 1,
            },
            Argon2Params {
                m_kib: 128,
                t: 17,
                p: 1,
            },
            Argon2Params {
                m_kib: 136,
                t: 1,
                p: 17,
            },
            Argon2Params {
                m_kib: 7,
                t: 1,
                p: 1,
            },
            Argon2Params {
                m_kib: 64,
                t: 0,
                p: 1,
            },
            Argon2Params {
                m_kib: 64,
                t: 1,
                p: 0,
            },
        ] {
            assert_eq!(
                Argon2id::hash(b"pw", &salt, &params),
                Err(Error::InvalidParameter),
                "{params:?}"
            );
        }
        Ok(())
    }

    /// `hash` writes the string itself; it must be the string the vendor's own writer
    /// produces (the standard PHC form other verifiers read).
    #[test]
    fn the_phc_string_equals_the_vendors_writer() -> TestResult {
        use argon2::PasswordHasher as _;
        for (salt, params) in [
            ([0x5a; 16], CHEAP),
            (
                [0xff; 16],
                Argon2Params {
                    m_kib: 128,
                    t: 3,
                    p: 2,
                },
            ),
            (
                [0; 16],
                Argon2Params {
                    m_kib: 8,
                    t: 1,
                    p: 1,
                },
            ),
        ] {
            let ours = Argon2id::hash(b"pw", &salt, &params).map_err(|e| e.to_string())?;
            let vendor = Params::new(params.m_kib, params.t, params.p, Some(OUTPUT_LEN))
                .map_err(|e| e.to_string())?;
            let theirs = Argon2::new(Algorithm::Argon2id, Version::V0x13, vendor)
                .hash_password_with_salt(b"pw", &salt)
                .map_err(|e| e.to_string())?;
            assert_eq!(ours, theirs.to_string());
        }
        Ok(())
    }

    /// The adapter-owned memory gives the vendor's own answer, and an impossible
    /// reservation is an error, not an abort.
    #[test]
    fn owned_memory_matches_the_vendor_allocation_and_failure_is_an_error() -> TestResult {
        let params = || Params::new(64, 2, 2, Some(32)).map_err(|e| e.to_string());
        let (mut owned, mut vendor) = ([0u8; 32], [0u8; 32]);
        derive(params()?, b"pw", &[3u8; 16], &mut owned).map_err(|e| e.to_string())?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params()?)
            .hash_password_into(b"pw", &[3u8; 16], &mut vendor)
            .map_err(|e| e.to_string())?;
        assert_eq!(owned, vendor);
        assert_eq!(
            WipedBlocks::new(usize::MAX / Block::SIZE).err(),
            Some(argon2::Error::OutOfMemory)
        );
        Ok(())
    }

    #[test]
    fn base64_encoding_round_trips_through_the_strict_decoder() {
        for len in 0..=70 {
            let bytes: Vec<u8> = (0..len)
                .map(|i| u8::try_from(i * 7 % 256).unwrap_or(0))
                .collect();
            assert_eq!(b64_decode(&b64_encode(&bytes)), Ok(bytes), "{len}");
        }
        assert_eq!(b64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(b64_encode(&[0xfb, 0xff]), "+/8");
    }

    #[test]
    fn base64_is_strict_and_canonical() {
        assert_eq!(b64_decode(""), Ok(vec![]));
        assert_eq!(b64_decode("Zg"), Ok(b"f".to_vec()));
        assert_eq!(b64_decode("Zm8"), Ok(b"fo".to_vec()));
        assert_eq!(b64_decode("Zm9vYmFy"), Ok(b"foobar".to_vec()));
        assert_eq!(b64_decode("+/8"), Ok(vec![0xfb, 0xff]));
        for bad in ["Zh", "Zm9", "Z", "Zg==", "Zm9v\n", "Zm 9v", "Zm-v", "Zm_v"] {
            assert_eq!(b64_decode(bad), Err(Error::Rejected), "{bad:?}");
        }
    }

    #[test]
    fn decimals_are_digits_only() {
        assert_eq!(decimal("0"), Ok(0));
        assert_eq!(decimal("19456"), Ok(19456));
        assert_eq!(decimal("4294967295"), Ok(u32::MAX));
        for bad in [
            "",
            "+1",
            "-1",
            "01",
            "00",
            "4294967296",
            "1 ",
            " 1",
            "1e3",
            "0x10",
            "１",
        ] {
            assert_eq!(decimal(bad), Err(Error::Rejected), "{bad:?}");
        }
    }
}
