//! `lc_hash_*`: hashing, over `lunecrypto::hash`.
//!
//! Shape: a fixed output struct (the digest), written only on success.

use lunecrypto::hash;

use super::types::{
    lc_hash_blake3_digest_t, lc_hash_digest_t, lc_hash_sha3_256_digest_t, lc_hash_sha256_digest_t,
    lc_hash_sha512_digest_t,
};
use super::{input, out_struct, status, write_struct};

/// Shared body of every hash: the digest is public, so there is nothing to wipe.
///
/// # Safety
///
/// As the exported `digest` functions.
unsafe fn digest_impl<T, const N: usize>(
    data: *const u8,
    data_len: usize,
    out: *mut T,
    digest: impl FnOnce(&[u8]) -> [u8; N],
) -> i32 {
    status((|| {
        let out = out_struct(out)?;
        // SAFETY: the caller guarantees `data` is NULL with length 0, or readable for its
        // length and not written during the call.
        let data = unsafe { input(data, data_len) }?;
        let digest = digest(data);
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct
        // that overlaps no input.
        unsafe { write_struct(out, &digest) };
        Ok(())
    })())
}

/// Hashes `data` with SHA-256 (FIPS 180-4), the default hash, and writes the 32-byte digest
/// to `*out`. Use it to fingerprint data; do not use it to authenticate a message
/// (`lc_mac_*`), to store a password (`lc_password_*`) or to derive a key (`lc_kdf_*`).
///
/// # Safety
///
/// - `data` must be NULL with length 0, or valid for reads of `data_len` bytes.
/// - `out` must be valid for writes of `sizeof(lc_hash_digest_t)` bytes; it is written only
///   on success.
/// - Overlap: `out` must not overlap `data` (a struct output may not overlap any input).
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `out` is NULL, `data` is NULL with a non-zero length, or
///   `data_len` is above `PTRDIFF_MAX`. `*out` is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_hash_digest(
    data: *const u8,
    data_len: usize,
    out: *mut lc_hash_digest_t,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `digest_impl`'s.
    unsafe { digest_impl(data, data_len, out, hash::digest) }
}

/// Hashes `data` with SHA-256 (FIPS 180-4) and writes the 32-byte digest to `*out`. Use it
/// to fingerprint data; do not use it to authenticate a message (`lc_mac_*`), to store a
/// password (`lc_password_*`) or to derive a key (`lc_kdf_*`).
///
/// # Safety
///
/// - `data` must be NULL with length 0, or valid for reads of `data_len` bytes.
/// - `out` must be valid for writes of `sizeof(lc_hash_sha256_digest_t)` bytes; it is
///   written only on success.
/// - Overlap: `out` must not overlap `data` (a struct output may not overlap any input).
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `out` is NULL, `data` is NULL with a non-zero length, or
///   `data_len` is above `PTRDIFF_MAX`. `*out` is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_hash_sha256_digest(
    data: *const u8,
    data_len: usize,
    out: *mut lc_hash_sha256_digest_t,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `digest_impl`'s.
    unsafe { digest_impl(data, data_len, out, hash::sha256::digest) }
}

/// Hashes `data` with SHA-512 (FIPS 180-4) and writes the 64-byte digest to `*out`. Use it
/// to fingerprint data; do not use it to authenticate a message (`lc_mac_*`), to store a
/// password (`lc_password_*`) or to derive a key (`lc_kdf_*`).
///
/// # Safety
///
/// - `data` must be NULL with length 0, or valid for reads of `data_len` bytes.
/// - `out` must be valid for writes of `sizeof(lc_hash_sha512_digest_t)` bytes; it is
///   written only on success.
/// - Overlap: `out` must not overlap `data` (a struct output may not overlap any input).
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `out` is NULL, `data` is NULL with a non-zero length, or
///   `data_len` is above `PTRDIFF_MAX`. `*out` is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_hash_sha512_digest(
    data: *const u8,
    data_len: usize,
    out: *mut lc_hash_sha512_digest_t,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `digest_impl`'s.
    unsafe { digest_impl(data, data_len, out, hash::sha512::digest) }
}

/// Hashes `data` with SHA3-256 (FIPS 202) and writes the 32-byte digest to `*out`. Use it
/// to fingerprint data; do not use it to authenticate a message (`lc_mac_*`), to store a
/// password (`lc_password_*`) or to derive a key (`lc_kdf_*`).
///
/// # Safety
///
/// - `data` must be NULL with length 0, or valid for reads of `data_len` bytes.
/// - `out` must be valid for writes of `sizeof(lc_hash_sha3_256_digest_t)` bytes; it is
///   written only on success.
/// - Overlap: `out` must not overlap `data` (a struct output may not overlap any input).
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `out` is NULL, `data` is NULL with a non-zero length, or
///   `data_len` is above `PTRDIFF_MAX`. `*out` is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_hash_sha3_256_digest(
    data: *const u8,
    data_len: usize,
    out: *mut lc_hash_sha3_256_digest_t,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `digest_impl`'s.
    unsafe { digest_impl(data, data_len, out, hash::sha3_256::digest) }
}

/// Hashes `data` with BLAKE3 with its default 32-byte output and writes the 32-byte digest
/// to `*out`. Use it to fingerprint data; do not use it to authenticate a message
/// (`lc_mac_*`), to store a password (`lc_password_*`) or to derive a key (`lc_kdf_*`).
///
/// # Safety
///
/// - `data` must be NULL with length 0, or valid for reads of `data_len` bytes.
/// - `out` must be valid for writes of `sizeof(lc_hash_blake3_digest_t)` bytes; it is
///   written only on success.
/// - Overlap: `out` must not overlap `data` (a struct output may not overlap any input).
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `out` is NULL, `data` is NULL with a non-zero length, or
///   `data_len` is above `PTRDIFF_MAX`. `*out` is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_hash_blake3_digest(
    data: *const u8,
    data_len: usize,
    out: *mut lc_hash_blake3_digest_t,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `digest_impl`'s.
    unsafe { digest_impl(data, data_len, out, hash::blake3::digest) }
}
