//! The HKDF contract suite.

use lunecrypto_core::Error;
use lunecrypto_core::kdf::{Hkdf, HkdfPrk};

use super::{ensure, ensure_eq, pattern};

/// Runs the HKDF contract for `K`.
///
/// Covers: `extract` then `expand` equals `derive` across ikm, salt, info and output
/// lengths (0..=64 for the inputs, including empty); an output of 0 bytes is empty and one
/// of `MAX_OUTPUT_LEN` works; one byte more, and `usize::MAX`, are `InvalidParameter`; an
/// empty salt equals a salt of `PRK_LEN` zero bytes; a longer output extends a shorter one;
/// and the output depends on ikm, salt and info.
///
/// # Errors
///
/// A message naming the first failed check.
pub fn hkdf<K: Hkdf>() -> Result<(), String> {
    let max = <K::Prk as HkdfPrk>::MAX_OUTPUT_LEN;

    for ikm_len in 0..=64usize {
        let ikm = pattern(ikm_len, 31);
        for salt_len in [0usize, 1, 32, 64] {
            let salt = pattern(salt_len, 32);
            for info_len in [0usize, 1, 64] {
                let info = pattern(info_len, 33);
                let prk = K::extract(&salt, &ikm);
                ensure_eq!(
                    prk.expose_secret().len(),
                    <K::Prk as HkdfPrk>::PRK_LEN,
                    "PRK length"
                );
                for len in [0usize, 1, 31, 32, 33, 64, 255] {
                    let expanded =
                        K::expand(&prk, &info, len).map_err(|e| format!("expand {len}: {e}"))?;
                    let derived = K::derive(&salt, &ikm, &info, len)
                        .map_err(|e| format!("derive {len}: {e}"))?;
                    ensure_eq!(expanded.len(), len, "output length");
                    ensure!(
                        expanded == derived,
                        "extract+expand differs from derive (ikm {ikm_len}, salt {salt_len}, info {info_len}, len {len})"
                    );
                }
            }
        }
    }

    let (ikm, salt, info) = (pattern(22, 41), pattern(13, 42), pattern(10, 43));
    let prk = K::extract(&salt, &ikm);
    ensure!(
        K::expand(&prk, &info, 0)
            .map_err(|e| e.to_string())?
            .is_empty(),
        "a 0-byte output is empty"
    );
    ensure_eq!(
        K::expand(&prk, &info, max)
            .map_err(|e| e.to_string())?
            .len(),
        max,
        "maximal output"
    );
    for len in [max + 1, max + 32, usize::MAX] {
        ensure_eq!(
            K::expand(&prk, &info, len).map(|_| ()),
            Err(Error::InvalidParameter),
            "expand of {len}"
        );
        ensure_eq!(
            K::derive(&salt, &ikm, &info, len).map(|_| ()),
            Err(Error::InvalidParameter),
            "derive of {len}"
        );
    }

    let no_salt = K::extract(&[], &ikm);
    let zero_salt = K::extract(&vec![0u8; <K::Prk as HkdfPrk>::PRK_LEN], &ikm);
    ensure!(
        no_salt.expose_secret() == zero_salt.expose_secret(),
        "an empty salt differs from a zero salt"
    );
    let short = K::derive(&salt, &ikm, &info, 42).map_err(|e| e.to_string())?;
    let long = K::derive(&salt, &ikm, &info, 64).map_err(|e| e.to_string())?;
    ensure_eq!(
        Some(short.expose_secret()),
        long.expose_secret().get(..42),
        "a longer output extends a shorter one"
    );
    for (what, other) in [
        ("salt", K::derive(b"other-salt", &ikm, &info, 42)),
        ("ikm", K::derive(&salt, b"other-ikm", &info, 42)),
        ("info", K::derive(&salt, &ikm, b"other-info", 42)),
    ] {
        ensure!(
            other.map_err(|e| e.to_string())? != short,
            "the output does not depend on {what}"
        );
    }
    Ok(())
}
