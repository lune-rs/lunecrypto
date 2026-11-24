//! `lc_kdf_*`: key derivation (HKDF-SHA-256), over `lunecrypto::kdf`.
//!
//! Shapes: a caller-sized output `(uint8_t *out, size_t len)` (`derive`, `expand`) and a
//! fixed output struct (`extract`).

use lunecrypto::{Error, SecretVec, kdf};

use super::types::lc_kdf_hkdf_sha256_prk_t;
use super::{input, out_struct, read_struct, status, write_struct};

/// Copies a derived key into the caller's `out` (memmove, skipped when `len` is 0). The
/// callers have already refused a NULL `out` with `len > 0`, so no derivation is wasted on
/// it.
///
/// # Safety
///
/// `out` must be NULL with `len` 0, or valid for writes of `len` bytes.
unsafe fn write_derived(out: *mut u8, len: usize, derived: &SecretVec) -> Result<(), Error> {
    let bytes = derived.expose_secret();
    if bytes.len() != len {
        return Err(Error::InvalidParameter);
    }
    if len > 0 {
        // SAFETY: `out` is non-NULL (the callers check it before deriving) and the caller
        // guarantees it is writable for `len` bytes; `copy` is memmove, so overlap with an
        // input (consumed by now) is allowed.
        unsafe { core::ptr::copy(bytes.as_ptr(), out, len) };
    }
    Ok(())
}

/// Shared body of `lc_kdf_derive` and `lc_kdf_hkdf_sha256_derive`.
///
/// # Safety
///
/// As the exported `derive` functions.
#[allow(clippy::too_many_arguments)]
unsafe fn derive_impl(
    ikm: *const u8,
    ikm_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    len: usize,
    derive: impl FnOnce(&[u8], &[u8], &[u8], usize) -> Result<SecretVec, Error>,
) -> i32 {
    status((|| {
        if len > 0 && out.is_null() {
            return Err(Error::InvalidParameter);
        }
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length and not written during the call except through `out`.
        let ikm = unsafe { input(ikm, ikm_len) }?;
        // SAFETY: as above.
        let salt = unsafe { input(salt, salt_len) }?;
        // SAFETY: as above.
        let info = unsafe { input(info, info_len) }?;
        let derived = derive(ikm, salt, info, len)?;
        // SAFETY: `out` is NULL only with `len == 0` (checked above) and the caller
        // guarantees it is writable for `len` bytes.
        unsafe { write_derived(out, len, &derived) }
    })())
}

/// Derives `len` bytes from the input keying material `ikm`, `salt` and `info` with
/// HKDF-SHA-256 (RFC 5869) and writes them to `out`. An empty `salt` means "no salt";
/// `info` must be distinct for each purpose of the derived key. `len` may be 0 up to 8160.
///
/// # Safety
///
/// - `ikm`, `salt` and `info` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `out` must be NULL with `len` 0, or valid for writes of `len` bytes. It is written
///   only on success.
/// - Overlap: `out` may overlap `ikm`, `salt` or `info`, exactly or partially (every input
///   is read before `out` is written).
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `len` above 8160, `out` NULL with `len` above 0, a NULL
///   input with a non-zero length, or a length above `PTRDIFF_MAX`. `out` is untouched.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lc_kdf_derive(
    ikm: *const u8,
    ikm_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `derive_impl`'s.
    unsafe {
        derive_impl(
            ikm,
            ikm_len,
            salt,
            salt_len,
            info,
            info_len,
            out,
            len,
            kdf::derive,
        )
    }
}

/// Derives `len` bytes from the input keying material `ikm`, `salt` and `info` with
/// HKDF-SHA-256 (RFC 5869) and writes them to `out`: the same function as `lc_kdf_derive`,
/// named for the algorithm. Use it when a protocol names HKDF-SHA-256. `len` may be 0 up to
/// `LC_KDF_MAX_OUTPUT_LEN` (8160).
///
/// # Safety
///
/// - `ikm`, `salt` and `info` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `out` must be NULL with `len` 0, or valid for writes of `len` bytes. It is written
///   only on success.
/// - Overlap: `out` may overlap `ikm`, `salt` or `info`, exactly or partially (every input
///   is read before `out` is written).
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `len` above 8160, `out` NULL with `len` above 0, a NULL
///   input with a non-zero length, or a length above `PTRDIFF_MAX`. `out` is untouched.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lc_kdf_hkdf_sha256_derive(
    ikm: *const u8,
    ikm_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `derive_impl`'s.
    unsafe {
        derive_impl(
            ikm,
            ikm_len,
            salt,
            salt_len,
            info,
            info_len,
            out,
            len,
            kdf::hkdf_sha256::derive,
        )
    }
}

/// The HKDF-SHA-256 extract step (RFC 5869): condenses the input keying material `ikm` and
/// `salt` into a 32-byte pseudorandom key and writes it to `*prk`. An empty `salt` means
/// "no salt". Pass the result to `lc_kdf_hkdf_sha256_expand`. To derive keys in one step,
/// use `lc_kdf_derive`.
///
/// # Safety
///
/// - `ikm` and `salt` must each be NULL with length 0, or valid for reads of their length.
/// - `prk` must be valid for writes of `sizeof(lc_kdf_hkdf_sha256_prk_t)` bytes; it is
///   written only on success.
/// - Overlap: `prk` must not overlap `ikm` or `salt` (a struct output may not overlap any
///   input).
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `prk` is NULL, a NULL input with a non-zero length, or a
///   length above `PTRDIFF_MAX`. `*prk` is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kdf_hkdf_sha256_extract(
    ikm: *const u8,
    ikm_len: usize,
    salt: *const u8,
    salt_len: usize,
    prk: *mut lc_kdf_hkdf_sha256_prk_t,
) -> i32 {
    status((|| {
        let out = out_struct(prk)?;
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length and not written during the call.
        let ikm = unsafe { input(ikm, ikm_len) }?;
        // SAFETY: as above.
        let salt = unsafe { input(salt, salt_len) }?;
        let extracted = kdf::hkdf_sha256::extract(ikm, salt);
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct
        // that overlaps no input.
        unsafe { write_struct(out, extracted.expose_secret()) };
        Ok(())
    })())
}

/// The HKDF-SHA-256 expand step (RFC 5869): derives `len` bytes from the pseudorandom key
/// `prk` (from `lc_kdf_hkdf_sha256_extract`) and `info`, and writes them to `out`. Use a
/// distinct `info` for each purpose of the derived key. `len` may be 0 up to
/// `LC_KDF_MAX_OUTPUT_LEN` (8160).
///
/// # Safety
///
/// - `prk` must be valid for reads of `sizeof(lc_kdf_hkdf_sha256_prk_t)` bytes.
/// - `info` must be NULL with length 0, or valid for reads of `info_len` bytes.
/// - `out` must be NULL with `len` 0, or valid for writes of `len` bytes. It is written
///   only on success.
/// - Overlap: `out` may overlap `info`, exactly or partially (it is read before `out` is
///   written); `out` must not overlap `prk`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `len` above 8160, `prk` NULL, `out` NULL with `len`
///   above 0, `info` NULL with a non-zero length, or a length above `PTRDIFF_MAX`. `out`
///   is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kdf_hkdf_sha256_expand(
    prk: *const lc_kdf_hkdf_sha256_prk_t,
    info: *const u8,
    info_len: usize,
    out: *mut u8,
    len: usize,
) -> i32 {
    status((|| {
        if len > 0 && out.is_null() {
            return Err(Error::InvalidParameter);
        }
        // SAFETY: the caller guarantees `prk` is NULL or readable for one struct.
        let prk = unsafe { read_struct(prk) }?;
        // SAFETY: the caller guarantees `info` is NULL with length 0, or readable for its
        // length and not written during the call except through `out`.
        let info = unsafe { input(info, info_len) }?;
        let derived =
            kdf::hkdf_sha256::expand(&kdf::hkdf_sha256::Prk::from_bytes(prk.bytes), info, len)?;
        // SAFETY: `out` is NULL only with `len == 0` (checked above) and the caller
        // guarantees it is writable for `len` bytes.
        unsafe { write_derived(out, len, &derived) }
    })())
}
