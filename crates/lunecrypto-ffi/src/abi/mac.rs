//! `lc_mac_*`: message authentication with HMAC-SHA-256, over `lunecrypto::mac`.
//!
//! The key is a byte string of any length of at least one byte (`(ptr, len)`); a generated key is
//! `LC_MAC_GENERATED_KEY_LEN` bytes and written through the library-sized output shape of
//! D60 B3 (its length is a constant, known before any randomness is drawn). The tag is a
//! fixed output struct, `verify` is status only.

use lunecrypto::{Error, mac};

use super::types::{LC_MAC_GENERATED_KEY_LEN, lc_mac_hmac_sha256_tag_t, lc_mac_tag_t};
use super::{OutBuf, input, out_struct, status, with_out, write_struct};

/// Shared body of both `generate_key` functions.
///
/// # Safety
///
/// As the exported `generate_key` functions.
unsafe fn generate_key_impl(
    key: *mut u8,
    key_len: *mut usize,
    generate: impl FnOnce() -> Result<mac::Key, Error>,
) -> i32 {
    let body = |buf: &OutBuf| {
        buf.require(LC_MAC_GENERATED_KEY_LEN)?;
        let generated = generate()?;
        buf.write(generated.expose_secret())
    };
    // SAFETY: the caller guarantees the `(key, key_len)` rules of `with_out`.
    unsafe { with_out(key, key_len, body) }
}

/// Shared body of both `compute` functions: the tag struct is checked first, the key is
/// copied into a zeroizing buffer by the facade.
///
/// # Safety
///
/// As the exported `compute` functions.
unsafe fn compute_impl(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    tag: *mut lc_mac_hmac_sha256_tag_t,
    compute: impl FnOnce(&mac::Key, &[u8]) -> Result<mac::Tag, Error>,
) -> i32 {
    status((|| {
        let out = out_struct(tag)?;
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length and not written during the call.
        let key = unsafe { input(key, key_len) }?;
        // SAFETY: as above.
        let data = unsafe { input(data, data_len) }?;
        let key = mac::Key::try_from_slice(key)?;
        let computed = compute(&key, data)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct
        // that overlaps no input.
        unsafe { write_struct(out, computed.as_bytes()) };
        Ok(())
    })())
}

/// Shared body of both `verify` functions.
///
/// # Safety
///
/// As the exported `verify` functions.
unsafe fn verify_impl(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    tag: *const u8,
    tag_len: usize,
    verify: impl FnOnce(&mac::Key, &[u8], &[u8]) -> Result<(), Error>,
) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length.
        let key = unsafe { input(key, key_len) }?;
        // SAFETY: as above.
        let data = unsafe { input(data, data_len) }?;
        // SAFETY: as above.
        let tag = unsafe { input(tag, tag_len) }?;
        let key = mac::Key::try_from_slice(key)?;
        verify(&key, data, tag)
    })())
}

/// Generates a new random HMAC-SHA-256 key of exactly `LC_MAC_GENERATED_KEY_LEN` bytes (R)
/// from the operating system's randomness and writes it to `key`. A key you bring yourself
/// may be any length of at least one byte.
///
/// Buffer protocol: on entry `*key_len` is the capacity of `key`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*key_len = R` and `key` untouched,
/// before any randomness is drawn. On success exactly R bytes are written and `*key_len =
/// R`. On any other failure `key` is untouched and `*key_len = 0`. Wipe the key with
/// `lc_wipe` when you no longer need it.
///
/// # Safety
///
/// - `key_len` must be valid for reads and writes of a `size_t`; `key` must be NULL or
///   valid for writes of `*key_len` bytes.
/// - Overlap: `key_len` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `key` is untouched and `*key_len = 0`.
/// - `LC_ERROR_INVALID_PARAMETER`: `key_len` is NULL, `key` is NULL with a capacity of R or
///   more, or a capacity below R (`*key_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mac_generate_key(key: *mut u8, key_len: *mut usize) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `generate_key_impl`'s.
    unsafe { generate_key_impl(key, key_len, mac::generate_key) }
}

/// Computes the the default MAC (HMAC-SHA-256) tag of `data` under `key` and writes the
/// 32-byte tag to `*tag`. The key is any byte string of at least one byte. Check a tag with
/// `lc_mac_verify`; never compare tags with `memcmp`.
///
/// # Safety
///
/// - `key` and `data` must each be NULL with length 0, or valid for reads of their length.
/// - `tag` must be valid for writes of `sizeof(lc_mac_tag_t)` bytes; it is written only on
///   success.
/// - Overlap: `tag` must not overlap `key` or `data`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `key_len` is 0 (an empty key is refused).
/// - `LC_ERROR_INVALID_PARAMETER`: `tag` is NULL, a NULL input with a non-zero length, or a
///   length above `PTRDIFF_MAX`. `*tag` is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mac_compute(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    tag: *mut lc_mac_tag_t,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `compute_impl`'s.
    unsafe { compute_impl(key, key_len, data, data_len, tag, mac::compute) }
}

/// Checks that `tag` is the the default MAC (HMAC-SHA-256) tag of `data` under `key`,
/// comparing in constant time. Returns `LC_OK` on a match. A tag of any length other than
/// 32 bytes does not match (it is never compared as a prefix).
///
/// # Safety
///
/// - `key`, `data` and `tag` must each be NULL with length 0, or valid for reads of their
///   length.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the tag does not match, `tag_len` is not 32, or `key_len` is 0.
///   One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL input with a non-zero length, or a length above
///   `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mac_verify(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    tag: *const u8,
    tag_len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `verify_impl`'s.
    unsafe { verify_impl(key, key_len, data, data_len, tag, tag_len, mac::verify) }
}

/// Generates a new random HMAC-SHA-256 key of exactly
/// `LC_MAC_HMAC_SHA256_GENERATED_KEY_LEN` bytes (R) from the operating system's randomness
/// and writes it to `key`. A key you bring yourself may be any length of at least one byte.
///
/// Buffer protocol: on entry `*key_len` is the capacity of `key`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*key_len = R` and `key` untouched,
/// before any randomness is drawn. On success exactly R bytes are written and `*key_len =
/// R`. On any other failure `key` is untouched and `*key_len = 0`. Wipe the key with
/// `lc_wipe` when you no longer need it.
///
/// # Safety
///
/// - `key_len` must be valid for reads and writes of a `size_t`; `key` must be NULL or
///   valid for writes of `*key_len` bytes.
/// - Overlap: `key_len` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `key` is untouched and `*key_len = 0`.
/// - `LC_ERROR_INVALID_PARAMETER`: `key_len` is NULL, `key` is NULL with a capacity of R or
///   more, or a capacity below R (`*key_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mac_hmac_sha256_generate_key(key: *mut u8, key_len: *mut usize) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `generate_key_impl`'s.
    unsafe { generate_key_impl(key, key_len, mac::hmac_sha256::generate_key) }
}

/// Computes the HMAC-SHA-256 (RFC 2104) tag of `data` under `key` and writes the 32-byte
/// tag to `*tag`. The key is any byte string of at least one byte. Check a tag with
/// `lc_mac_hmac_sha256_verify`; never compare tags with `memcmp`.
///
/// # Safety
///
/// - `key` and `data` must each be NULL with length 0, or valid for reads of their length.
/// - `tag` must be valid for writes of `sizeof(lc_mac_hmac_sha256_tag_t)` bytes; it is
///   written only on success.
/// - Overlap: `tag` must not overlap `key` or `data`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `key_len` is 0 (an empty key is refused).
/// - `LC_ERROR_INVALID_PARAMETER`: `tag` is NULL, a NULL input with a non-zero length, or a
///   length above `PTRDIFF_MAX`. `*tag` is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mac_hmac_sha256_compute(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    tag: *mut lc_mac_hmac_sha256_tag_t,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `compute_impl`'s.
    unsafe { compute_impl(key, key_len, data, data_len, tag, mac::hmac_sha256::compute) }
}

/// Checks that `tag` is the HMAC-SHA-256 (RFC 2104) tag of `data` under `key`, comparing in
/// constant time. Returns `LC_OK` on a match. A tag of any length other than 32 bytes does
/// not match (it is never compared as a prefix).
///
/// # Safety
///
/// - `key`, `data` and `tag` must each be NULL with length 0, or valid for reads of their
///   length.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the tag does not match, `tag_len` is not 32, or `key_len` is 0.
///   One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL input with a non-zero length, or a length above
///   `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mac_hmac_sha256_verify(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    tag: *const u8,
    tag_len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `verify_impl`'s.
    unsafe {
        verify_impl(
            key,
            key_len,
            data,
            data_len,
            tag,
            tag_len,
            mac::hmac_sha256::verify,
        )
    }
}
