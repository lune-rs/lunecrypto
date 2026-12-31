//! The published HMAC test cases of RFC 2202 (HMAC-SHA-1, section 3) and RFC 4231
//! (HMAC-SHA-512, section 4), typed from the RFC text and checked once with Python's `hmac`.
//! The Wycheproof files run through [`wycheproof::run_mac`](crate::wycheproof::run_mac).

use lunecrypto_core::Error;
use lunecrypto_core::mac::{Mac, MacKey};

/// One published case: a key, a message and the tag in hex. A tag shorter than the
/// algorithm's is a truncated one (RFC 4231 case 5).
#[derive(Debug, Clone, Copy)]
pub struct Case {
    /// The HMAC key.
    pub key: &'static [u8],
    /// The message.
    pub data: &'static [u8],
    /// The expected tag, hex, possibly truncated.
    pub tag: &'static str,
}

/// RFC 2202 section 3, test cases 1 to 7.
pub const RFC2202_SHA1: [Case; 7] = [
    Case {
        key: &[0x0b; 20],
        data: b"Hi There",
        tag: "b617318655057264e28bc0b6fb378c8ef146be00",
    },
    Case {
        key: b"Jefe",
        data: b"what do ya want for nothing?",
        tag: "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
    },
    Case {
        key: &[0xaa; 20],
        data: &[0xdd; 50],
        tag: "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
    },
    Case {
        key: &[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
        ],
        data: &[0xcd; 50],
        tag: "4c9007f4026250c6bc8414f9bf50c86c2d7235da",
    },
    Case {
        key: &[0x0c; 20],
        data: b"Test With Truncation",
        tag: "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04",
    },
    Case {
        key: &[0xaa; 80],
        data: b"Test Using Larger Than Block-Size Key - Hash Key First",
        tag: "aa4ae5e15272d00e95705637ce8a3b55ed402112",
    },
    Case {
        key: &[0xaa; 80],
        data: b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
        tag: "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
    },
];

/// RFC 4231 section 4, test cases 1 to 7 (the HMAC-SHA-512 outputs; case 5 is truncated to
/// 128 bits).
pub const RFC4231_SHA512: [Case; 7] = [
    Case {
        key: &[0x0b; 20],
        data: b"Hi There",
        tag: "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
              daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
    },
    Case {
        key: b"Jefe",
        data: b"what do ya want for nothing?",
        tag: "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
              9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
    },
    Case {
        key: &[0xaa; 20],
        data: &[0xdd; 50],
        tag: "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39\
              bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
    },
    Case {
        key: &[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
        ],
        data: &[0xcd; 50],
        tag: "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db\
              a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
    },
    Case {
        key: &[0x0c; 20],
        data: b"Test With Truncation",
        tag: "415fad6271580a531d4179bc891d87a6",
    },
    Case {
        key: &[0xaa; 131],
        data: b"Test Using Larger Than Block-Size Key - Hash Key First",
        tag: "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
              6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
    },
    Case {
        key: &[0xaa; 131],
        data: b"This is a test using a larger than block-size key and a larger than \
                block-size data. The key needs to be hashed before being used by the HMAC \
                algorithm.",
        tag: "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944\
              b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
    },
];

/// Runs published cases against `M` and returns how many ran.
///
/// A full-length tag must equal `compute` and pass `verify`; a truncated one must be a
/// prefix of `compute` and be refused by `verify`.
///
/// # Errors
///
/// A message naming the first failing case (1-based).
pub fn run<M: Mac>(
    cases: &[Case],
    make_key: fn(&[u8]) -> Result<M::Key, Error>,
) -> Result<usize, String> {
    for (index, case) in cases.iter().enumerate() {
        run_case::<M>(case, make_key).map_err(|m| format!("case {}: {m}", index + 1))?;
    }
    Ok(cases.len())
}

fn run_case<M: Mac>(
    case: &Case,
    make_key: fn(&[u8]) -> Result<M::Key, Error>,
) -> Result<(), String> {
    let tag = hex::decode(case.tag).map_err(|e| format!("tag: not hex: {e}"))?;
    let key = make_key(case.key).map_err(|e| format!("key refused: {e}"))?;
    let computed = M::compute(&key, case.data).map_err(|e| format!("compute: {e}"))?;
    if computed.as_ref().get(..tag.len()) != Some(tag.as_slice()) {
        return Err("the tag (or its prefix) differs from compute".into());
    }
    let verified = M::verify(&key, case.data, &tag);
    if tag.len() == <M::Key as MacKey>::TAG_LEN {
        verified.map_err(|e| format!("verify of the full-length tag: {e}"))
    } else if verified == Err(Error::Rejected) {
        Ok(())
    } else {
        Err(format!(
            "verify must refuse a truncated tag, got {verified:?}"
        ))
    }
}
