//! `lc_sealed_*`: public-key encryption to a recipient's key (sealed box v1: HPKE with
//! X-Wing, HKDF-SHA256 and ChaCha20-Poly1305), over `lunecrypto::sealed`.

use lunecrypto::sealed;

use super::types::{LC_SEALED_OVERHEAD, lc_sealed_public_key_t, lc_sealed_secret_key_t};
use super::{OutBuf, add_len, input, out_struct, read_struct, status, with_out, write_struct};

/// Generates a new random sealed-box secret key (an X-Wing decapsulation key) from the
/// operating system's randomness and writes it to `*key`. Publish
/// `lc_sealed_public_key` of it.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_sealed_secret_key_t)` bytes. It is written
/// only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sealed_generate_key(key: *mut lc_sealed_secret_key_t) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = sealed::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Writes the public key of the sealed-box secret key `key` to `*public_key`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sealed_secret_key_t)` bytes.
/// - `public_key` must be valid for writes of `sizeof(lc_sealed_public_key_t)` bytes; it
///   is written only on success.
/// - Overlap: `public_key` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `key` or `public_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sealed_public_key(
    key: *const lc_sealed_secret_key_t,
    public_key: *mut lc_sealed_public_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(public_key)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let public = sealed::public_key(&sealed::SecretKey::from_bytes(key.bytes));
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, public.as_bytes()) };
        Ok(())
    })())
}

/// Encrypts `plaintext` to the recipient's public key `key`, binding `aad`. Writes a
/// sealed box v1 of exactly `plaintext_len + LC_SEALED_OVERHEAD` bytes (R) to `out`.
/// Anyone with the public key can seal: the box does not authenticate its sender.
///
/// Buffer protocol: on entry `*out_len` is the capacity of `out`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*out_len = R` and `out` untouched (pass
/// `out = NULL`, `*out_len = 0` to ask for R). On success exactly R bytes are written and
/// `*out_len = R`. On any other failure `out` is untouched and `*out_len = 0`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sealed_public_key_t)` bytes.
/// - `plaintext` and `aad` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` may overlap `plaintext` or `aad`, exactly or partially (every input is
///   read before `out` is written). `out_len` must not overlap `key`, `out` or any input.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `key` is not a valid public key (checked before any randomness
///   is drawn).
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, `plaintext_len + LC_SEALED_OVERHEAD`
///   overflowing, or a capacity below R (`*out_len = R`).
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is encrypted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sealed_seal(
    key: *const lc_sealed_public_key_t,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length and not written during the call except through `out`.
        let plaintext = unsafe { input(plaintext, plaintext_len) }?;
        // SAFETY: as above.
        let aad = unsafe { input(aad, aad_len) }?;
        buf.require(add_len(plaintext.len(), LC_SEALED_OVERHEAD)?)?;
        let boxed = sealed::seal(&sealed::PublicKey::from_bytes(key.bytes), plaintext, aad)?;
        buf.write(&boxed)
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Decrypts and authenticates a sealed box v1 with the recipient's secret key `key` and
/// the same `aad`. Writes the plaintext, exactly `sealed_len - LC_SEALED_OVERHEAD` bytes
/// (R), to `out`.
///
/// Buffer protocol: as `lc_sealed_seal`. A `sealed_len` below `LC_SEALED_OVERHEAD` is
/// `LC_ERROR_REJECTED` with `*out_len = 0`. An empty plaintext (R = 0) writes nothing, so
/// `out` may then be NULL.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sealed_secret_key_t)` bytes.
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
pub unsafe extern "C" fn lc_sealed_open(
    key: *const lc_sealed_secret_key_t,
    sealed: *const u8,
    sealed_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length and not written during the call except through `out`.
        let boxed = unsafe { input(sealed, sealed_len) }?;
        // SAFETY: as above.
        let aad = unsafe { input(aad, aad_len) }?;
        let needed = boxed
            .len()
            .checked_sub(LC_SEALED_OVERHEAD)
            .ok_or(lunecrypto::Error::Rejected)?;
        buf.require(needed)?;
        let plaintext = sealed::open(&sealed::SecretKey::from_bytes(key.bytes), boxed, aad)?;
        buf.write(plaintext.expose_secret())
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}
