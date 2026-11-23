//! `lc_aead_*`: symmetric authenticated encryption (AEAD box v1), over `lunecrypto::aead`.
//! The default functions use XChaCha20-Poly1305; `lc_aead_xchacha20poly1305_*` and
//! `lc_aead_aes256gcm_*` name the algorithm.
//!
//! Shapes fixed here for every later family: a struct output (`generate_key`), a
//! library-sized byte output (`seal`, `open`).

use lunecrypto::aead::{self, aes256gcm, xchacha20poly1305};
use lunecrypto::{Error, SecretVec};

use super::types::{
    LC_AEAD_AES256GCM_OVERHEAD, LC_AEAD_OVERHEAD, LC_AEAD_XCHACHA20POLY1305_OVERHEAD,
    lc_aead_aes256gcm_key_t, lc_aead_key_t, lc_aead_xchacha20poly1305_key_t,
};
use super::{OutBuf, add_len, input, out_struct, read_struct, status, with_out, write_struct};

/// Shared body of every AEAD `seal`: `R = plaintext_len + overhead`, checked before any
/// randomness is drawn.
///
/// # Safety
///
/// As the exported `seal` functions.
#[allow(clippy::too_many_arguments)]
unsafe fn seal_impl<S>(
    key: *const S,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_len: *mut usize,
    overhead: usize,
    seal: impl FnOnce(&S, &[u8], &[u8]) -> Result<Vec<u8>, Error>,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length and not written during the call except through `out`.
        let plaintext = unsafe { input(plaintext, plaintext_len) }?;
        // SAFETY: as above.
        let aad = unsafe { input(aad, aad_len) }?;
        buf.require(add_len(plaintext.len(), overhead)?)?;
        let sealed = seal(&key, plaintext, aad)?;
        buf.write(&sealed)
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Shared body of every AEAD `open`: `R = sealed_len - overhead`; a box shorter than the
/// overhead is `Rejected` (a peer input), before any cryptographic work.
///
/// # Safety
///
/// As the exported `open` functions.
#[allow(clippy::too_many_arguments)]
unsafe fn open_impl<S>(
    key: *const S,
    sealed: *const u8,
    sealed_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_len: *mut usize,
    overhead: usize,
    open: impl FnOnce(&S, &[u8], &[u8]) -> Result<SecretVec, Error>,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length and not written during the call except through `out`.
        let sealed = unsafe { input(sealed, sealed_len) }?;
        // SAFETY: as above.
        let aad = unsafe { input(aad, aad_len) }?;
        let needed = sealed.len().checked_sub(overhead).ok_or(Error::Rejected)?;
        buf.require(needed)?;
        let plaintext = open(&key, sealed, aad)?;
        buf.write(plaintext.expose_secret())
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Generates a new random key of the default AEAD (XChaCha20-Poly1305) from the operating
/// system's randomness and writes it to `*key`.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_aead_key_t)` bytes. It is written only on
/// success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_aead_generate_key(key: *mut lc_aead_key_t) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = aead::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Encrypts `plaintext` under `key`, binding `aad`, with the default AEAD
/// (XChaCha20-Poly1305) and a fresh random nonce. Writes an AEAD box v1 of exactly
/// `plaintext_len + LC_AEAD_OVERHEAD` bytes (R) to `out`.
///
/// Buffer protocol: on entry `*out_len` is the capacity of `out`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*out_len = R` and `out` untouched (pass
/// `out = NULL`, `*out_len = 0` to ask for R). On success exactly R bytes are written and
/// `*out_len = R`. On any other failure `out` is untouched and `*out_len = 0`.
///
/// `aad` is authenticated but not encrypted or stored; give the same `aad` to
/// `lc_aead_open`. Empty `plaintext` or `aad` may be `NULL` with length 0.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_aead_key_t)` bytes.
/// - `plaintext` and `aad` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` may overlap `plaintext` or `aad`, exactly or partially (every input is
///   read before `out` is written). `out_len` must not overlap `key`, `out` or any input.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, `plaintext_len + LC_AEAD_OVERHEAD`
///   overflowing, or a capacity below R (`*out_len = R`).
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is encrypted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_aead_seal(
    key: *const lc_aead_key_t,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `seal_impl`'s.
    unsafe {
        seal_impl(
            key,
            plaintext,
            plaintext_len,
            aad,
            aad_len,
            out,
            out_len,
            LC_AEAD_OVERHEAD,
            |k, p, a| aead::seal(&aead::Key::from_bytes(k.bytes), p, a),
        )
    }
}

/// Decrypts and authenticates an AEAD box v1 made by `lc_aead_seal` under `key` with the
/// same `aad`. Writes the plaintext, exactly `sealed_len - LC_AEAD_OVERHEAD` bytes (R), to
/// `out`.
///
/// Buffer protocol: as `lc_aead_seal`. A `sealed_len` below `LC_AEAD_OVERHEAD` is
/// `LC_ERROR_REJECTED` with `*out_len = 0`. An empty plaintext (R = 0) writes nothing, so
/// `out` may then be NULL.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_aead_key_t)` bytes.
/// - `sealed` and `aad` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` may overlap `sealed` or `aad`, exactly or partially (decrypting in
///   place with `out == sealed` is allowed; every input is read before `out` is written).
///   `out_len` must not overlap `key`, `out` or any input.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the box is malformed or too short, the key or `aad` is wrong,
///   or the box was altered. One opaque error; `out` is untouched and `*out_len = 0`.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R
///   (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_aead_open(
    key: *const lc_aead_key_t,
    sealed: *const u8,
    sealed_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `open_impl`'s.
    unsafe {
        open_impl(
            key,
            sealed,
            sealed_len,
            aad,
            aad_len,
            out,
            out_len,
            LC_AEAD_OVERHEAD,
            |k, s, a| aead::open(&aead::Key::from_bytes(k.bytes), s, a),
        )
    }
}

/// Generates a new random XChaCha20-Poly1305 key from the operating system's randomness
/// and writes it to `*key`.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_aead_xchacha20poly1305_key_t)` bytes. It
/// is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_aead_xchacha20poly1305_generate_key(
    key: *mut lc_aead_xchacha20poly1305_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = xchacha20poly1305::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Encrypts with XChaCha20-Poly1305, explicitly: the same box, buffer protocol and errors
/// as `lc_aead_seal`, with R = `plaintext_len + LC_AEAD_XCHACHA20POLY1305_OVERHEAD`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_aead_xchacha20poly1305_key_t)` bytes.
/// - `plaintext` and `aad` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` may overlap `plaintext` or `aad`, exactly or partially. `out_len` must
///   not overlap `key`, `out` or any input.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, a length overflow, or a capacity
///   below R (`*out_len = R`).
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is encrypted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_aead_xchacha20poly1305_seal(
    key: *const lc_aead_xchacha20poly1305_key_t,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `seal_impl`'s.
    unsafe {
        seal_impl(
            key,
            plaintext,
            plaintext_len,
            aad,
            aad_len,
            out,
            out_len,
            LC_AEAD_XCHACHA20POLY1305_OVERHEAD,
            |k, p, a| xchacha20poly1305::seal(&xchacha20poly1305::Key::from_bytes(k.bytes), p, a),
        )
    }
}

/// Decrypts with XChaCha20-Poly1305, explicitly: the same box, buffer protocol and errors
/// as `lc_aead_open`, with R = `sealed_len - LC_AEAD_XCHACHA20POLY1305_OVERHEAD`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_aead_xchacha20poly1305_key_t)` bytes.
/// - `sealed` and `aad` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` may overlap `sealed` or `aad`, exactly or partially (in place is
///   allowed). `out_len` must not overlap `key`, `out` or any input.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: malformed, too short, wrong key or `aad`, or altered; one
///   opaque error, `out` untouched, `*out_len = 0`.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R
///   (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_aead_xchacha20poly1305_open(
    key: *const lc_aead_xchacha20poly1305_key_t,
    sealed: *const u8,
    sealed_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `open_impl`'s.
    unsafe {
        open_impl(
            key,
            sealed,
            sealed_len,
            aad,
            aad_len,
            out,
            out_len,
            LC_AEAD_XCHACHA20POLY1305_OVERHEAD,
            |k, s, a| xchacha20poly1305::open(&xchacha20poly1305::Key::from_bytes(k.bytes), s, a),
        )
    }
}

/// Generates a new random AES-256-GCM key from the operating system's randomness and
/// writes it to `*key`.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_aead_aes256gcm_key_t)` bytes. It is
/// written only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_aead_aes256gcm_generate_key(key: *mut lc_aead_aes256gcm_key_t) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = aes256gcm::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Encrypts with AES-256-GCM (random 96-bit nonce; at most 2^32 messages per key): the
/// same buffer protocol and errors as `lc_aead_seal`, with R =
/// `plaintext_len + LC_AEAD_AES256GCM_OVERHEAD`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_aead_aes256gcm_key_t)` bytes.
/// - `plaintext` and `aad` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` may overlap `plaintext` or `aad`, exactly or partially. `out_len` must
///   not overlap `key`, `out` or any input.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, a length overflow, or a capacity
///   below R (`*out_len = R`).
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is encrypted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_aead_aes256gcm_seal(
    key: *const lc_aead_aes256gcm_key_t,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `seal_impl`'s.
    unsafe {
        seal_impl(
            key,
            plaintext,
            plaintext_len,
            aad,
            aad_len,
            out,
            out_len,
            LC_AEAD_AES256GCM_OVERHEAD,
            |k, p, a| aes256gcm::seal(&aes256gcm::Key::from_bytes(k.bytes), p, a),
        )
    }
}

/// Decrypts with AES-256-GCM: the same buffer protocol and errors as `lc_aead_open`, with
/// R = `sealed_len - LC_AEAD_AES256GCM_OVERHEAD`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_aead_aes256gcm_key_t)` bytes.
/// - `sealed` and `aad` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` may overlap `sealed` or `aad`, exactly or partially (in place is
///   allowed). `out_len` must not overlap `key`, `out` or any input.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: malformed, too short, wrong key or `aad`, or altered; one
///   opaque error, `out` untouched, `*out_len = 0`.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R
///   (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_aead_aes256gcm_open(
    key: *const lc_aead_aes256gcm_key_t,
    sealed: *const u8,
    sealed_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `open_impl`'s.
    unsafe {
        open_impl(
            key,
            sealed,
            sealed_len,
            aad,
            aad_len,
            out,
            out_len,
            LC_AEAD_AES256GCM_OVERHEAD,
            |k, s, a| aes256gcm::open(&aes256gcm::Key::from_bytes(k.bytes), s, a),
        )
    }
}
