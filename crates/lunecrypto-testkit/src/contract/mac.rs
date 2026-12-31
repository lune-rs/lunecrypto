//! The MAC contract suite.

use lunecrypto_core::Error;
use lunecrypto_core::mac::{Mac, MacKey};

use super::{ensure, ensure_eq, flipped, pattern};

/// Runs the MAC contract for `M`. `make_key(b)` builds a key from the seed byte `b`;
/// different bytes must give different keys.
///
/// Covers: compute then verify for data of length 0..=64 (empty included); determinism;
/// every byte of the tag flipped is `Rejected`; a tag of every length up to one past the
/// longer of 64 and `TAG_LEN`, `TAG_LEN` itself excepted,
/// is `Rejected` (a truncated tag is refused, never compared as a prefix); a wrong key or
/// other data is `Rejected`.
///
/// # Errors
///
/// A message naming the first failed check.
pub fn mac<M: Mac>(make_key: fn(u8) -> M::Key) -> Result<(), String> {
    let key = make_key(1);
    let other = make_key(2);
    let tag_len = <M::Key as MacKey>::TAG_LEN;

    for len in 0..=64usize {
        let data = pattern(len, 21);
        let tag = M::compute(&key, &data).map_err(|e| format!("compute {len}: {e}"))?;
        let tag = tag.as_ref().to_vec();
        ensure_eq!(tag.len(), tag_len, "tag length for {len} bytes of data");
        ensure_eq!(
            M::verify(&key, &data, &tag),
            Ok(()),
            "verify for {len} bytes of data"
        );
        let again = M::compute(&key, &data).map_err(|e| e.to_string())?;
        ensure_eq!(
            again.as_ref(),
            tag.as_slice(),
            "determinism for {len} bytes"
        );
        ensure_eq!(
            M::verify(&other, &data, &tag),
            Err(Error::Rejected),
            "wrong key, {len} bytes"
        );
        if len > 0 {
            ensure_eq!(
                M::verify(&key, &flipped(&data, 0, 1), &tag),
                Err(Error::Rejected),
                "other data, {len} bytes"
            );
        }
    }

    let data = pattern(32, 22);
    let tag = M::compute(&key, &data).map_err(|e| e.to_string())?;
    let tag = tag.as_ref().to_vec();
    for index in 0..tag.len() {
        for mask in [0x01u8, 0x80] {
            ensure_eq!(
                M::verify(&key, &data, &flipped(&tag, index, mask)),
                Err(Error::Rejected),
                "tag byte {index} flipped by {mask:#04x}"
            );
        }
    }
    for len in (0..=tag_len.max(64) + 1).filter(|len| *len != tag_len) {
        // A prefix of the right tag (truncated or, past the tag, padded with zeros).
        let mut candidate = tag.clone();
        candidate.resize(len, 0);
        ensure_eq!(
            M::verify(&key, &data, &candidate),
            Err(Error::Rejected),
            "tag of {len} bytes"
        );
    }
    ensure!(
        M::verify(&key, &flipped(&data, 5, 1), &tag).is_err(),
        "verify accepted other data"
    );
    Ok(())
}
