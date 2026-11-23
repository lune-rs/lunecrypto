//! `lc_kdf_*`: key derivation (HKDF-SHA-256), over `lunecrypto::kdf`.
//!
//! Shape fixed here: a caller-sized output `(uint8_t *out, size_t len)`.

use lunecrypto::{Error, kdf};

use super::{input, status};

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
        let derived = kdf::derive(ikm, salt, info, len)?;
        let bytes = derived.expose_secret();
        if bytes.len() != len {
            return Err(Error::InvalidParameter);
        }
        if len > 0 {
            // SAFETY: `out` is non-NULL (checked above) and the caller guarantees it is
            // writable for `len` bytes; `copy` is memmove, so overlap with an input
            // (consumed by now) is allowed.
            unsafe { core::ptr::copy(bytes.as_ptr(), out, len) };
        }
        Ok(())
    })())
}
