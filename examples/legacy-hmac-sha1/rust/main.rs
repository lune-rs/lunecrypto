//! Task `legacy-hmac-sha1`: the HMAC-SHA-1 of a one-time code (RFC 4226).
//!
//! Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new
//! designs. lunecrypto computes the HMAC only. The application truncates the tag to a code,
//! compares codes in constant time, limits the attempts and refuses a used code.

use lunecrypto::{Error, mac::legacy_hmac_sha1};

fn main() -> Result<(), Error> {
    // The secret of RFC 4226 appendix D, so that the result can be checked. A real secret
    // comes from `legacy_hmac_sha1::generate_key` or from the enrolment data.
    let key = legacy_hmac_sha1::Key::try_from_slice(b"12345678901234567890")?;

    // The message is the counter, 8 bytes, big-endian (for TOTP: the time step).
    let counter = 0u64.to_be_bytes();
    let tag = legacy_hmac_sha1::compute(&key, &counter)?;

    // The appendix's HMAC-SHA-1 value for counter 0, checked in constant time.
    let expected = [
        0xcc, 0x93, 0xcf, 0x18, 0x50, 0x8d, 0x94, 0x93, 0x4c, 0x64, 0xb6, 0x5d, 0x8b, 0xa7, 0x66,
        0x7f, 0xb7, 0xcd, 0xe4, 0xb0,
    ];
    legacy_hmac_sha1::verify(&key, &counter, &expected)?;
    assert_eq!(tag.as_bytes(), &expected);

    // A truncated tag is refused: `verify` never checks a code.
    assert_eq!(
        legacy_hmac_sha1::verify(&key, &counter, expected.get(..16).unwrap_or_default()),
        Err(Error::Rejected)
    );
    println!("legacy-hmac-sha1: ok");
    Ok(())
}
