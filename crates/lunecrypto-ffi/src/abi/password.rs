//! `lc_password_*`: password hashing with Argon2id, over `lunecrypto::password`.
//!
//! Shapes fixed here: a library-sized output of a fixed length (a PHC string, R =
//! `LC_PASSWORD_HASH_LEN`, checked before Argon2id runs) and a status-only `verify`.

use lunecrypto::{Error, password};
use zeroize::Zeroize;

use super::types::LC_PASSWORD_HASH_LEN;
use super::{OutBuf, input, status, with_out};

/// Shared body of both `hash` functions: the capacity check against
/// `LC_PASSWORD_HASH_LEN` runs before the hash function does any work.
///
/// # Safety
///
/// As the exported `hash` functions.
unsafe fn hash_impl(
    password: *const u8,
    password_len: usize,
    out: *mut u8,
    out_len: *mut usize,
    hash: impl FnOnce(&[u8]) -> Result<String, Error>,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `password` is NULL with length 0, or readable for
        // its length and not written during the call except through `out`.
        let password = unsafe { input(password, password_len) }?;
        // The capacity check runs before Argon2id (D60 B3).
        buf.require(LC_PASSWORD_HASH_LEN)?;
        let mut phc = hash(password)?;
        let written = buf.write(phc.as_bytes());
        phc.zeroize();
        written
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Shared body of both `verify` functions: a PHC string that is not UTF-8 is `Rejected`.
///
/// # Safety
///
/// As the exported `verify` functions.
unsafe fn verify_impl(
    password: *const u8,
    password_len: usize,
    phc: *const u8,
    phc_len: usize,
    verify: impl FnOnce(&[u8], &str) -> Result<(), Error>,
) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `password` is NULL with length 0, or readable for
        // its length.
        let password = unsafe { input(password, password_len) }?;
        // SAFETY: as above, for `phc`.
        let phc = unsafe { input(phc, phc_len) }?;
        let phc = core::str::from_utf8(phc).map_err(|_| Error::Rejected)?;
        verify(password, phc)
    })())
}

/// Hashes `password` for storage with Argon2id (m = 19456 KiB, t = 2, p = 1) and a fresh
/// random 16-byte salt. Writes the PHC string to store, exactly `LC_PASSWORD_HASH_LEN`
/// ASCII bytes (R) with no NUL terminator, to `out`.
///
/// Buffer protocol: on entry `*out_len` is the capacity of `out`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*out_len = R` and `out` untouched,
/// before any hashing. On success exactly R bytes are written and `*out_len = R`. On any
/// other failure `out` is untouched and `*out_len = 0`.
///
/// # Safety
///
/// - `password` must be NULL with length 0, or valid for reads of `password_len` bytes.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` may overlap `password`, exactly or partially (it is read before `out`
///   is written). `out_len` must not overlap `out` or `password`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `password`
///   with a non-zero length, a length above `PTRDIFF_MAX` or 2^32 - 1, the working memory
///   (about 19 MiB) not available, or a capacity below R (`*out_len = R`).
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is hashed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_password_hash(
    password: *const u8,
    password_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `hash_impl`'s.
    unsafe { hash_impl(password, password_len, out, out_len, password::hash) }
}

/// Checks `password` against the stored PHC string `phc` (bytes with a length, no NUL).
/// Returns `LC_OK` on a match.
///
/// # Safety
///
/// - `password` and `phc` must each be NULL with length 0, or valid for reads of their
///   length.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the password does not match, or `phc` is not UTF-8, not a
///   supported Argon2id PHC string, or outside the accepted bounds. One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL input with a non-zero length, or a length above
///   `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_password_verify(
    password: *const u8,
    password_len: usize,
    phc: *const u8,
    phc_len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `verify_impl`'s.
    unsafe { verify_impl(password, password_len, phc, phc_len, password::verify) }
}

/// Hashes `password` for storage with Argon2id: the same function as `lc_password_hash`,
/// named for the algorithm (m = 19456 KiB, t = 2, p = 1, a fresh random 16-byte salt).
/// Writes the PHC string, exactly `LC_PASSWORD_HASH_LEN` ASCII bytes (R) with no NUL
/// terminator, to `out`.
///
/// Buffer protocol: on entry `*out_len` is the capacity of `out`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*out_len = R` and `out` untouched,
/// before any hashing. On success exactly R bytes are written and `*out_len = R`. On any
/// other failure `out` is untouched and `*out_len = 0`.
///
/// # Safety
///
/// - `password` must be NULL with length 0, or valid for reads of `password_len` bytes.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` may overlap `password`, exactly or partially (it is read before `out`
///   is written). `out_len` must not overlap `out` or `password`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `password`
///   with a non-zero length, a length above `PTRDIFF_MAX` or 2^32 - 1, the working memory
///   (about 19 MiB) not available, or a capacity below R (`*out_len = R`).
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is hashed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_password_argon2id_hash(
    password: *const u8,
    password_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `hash_impl`'s.
    unsafe {
        hash_impl(
            password,
            password_len,
            out,
            out_len,
            password::argon2id::hash,
        )
    }
}

/// Checks `password` against the stored Argon2id PHC string `phc` (bytes with a length, no
/// NUL): the same function as `lc_password_verify`, named for the algorithm. Returns
/// `LC_OK` on a match.
///
/// # Safety
///
/// - `password` and `phc` must each be NULL with length 0, or valid for reads of their
///   length.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the password does not match, or `phc` is not UTF-8, not a
///   supported Argon2id PHC string, or outside the accepted bounds. One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL input with a non-zero length, or a length above
///   `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_password_argon2id_verify(
    password: *const u8,
    password_len: usize,
    phc: *const u8,
    phc_len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `verify_impl`'s.
    unsafe {
        verify_impl(
            password,
            password_len,
            phc,
            phc_len,
            password::argon2id::verify,
        )
    }
}
