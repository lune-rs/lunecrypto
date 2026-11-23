//! `lc_kem_*`: key encapsulation with the default KEM (X-Wing), over `lunecrypto::kem`.
//!
//! Shape fixed here: a call with two outputs (`lc_kem_encapsulate`: a library-sized
//! ciphertext and a shared-secret struct), both written only after every input is read.

use lunecrypto::kem;

use super::types::{
    LC_KEM_CIPHERTEXT_LEN, lc_kem_decapsulation_key_t, lc_kem_encapsulation_key_t,
    lc_kem_shared_secret_t,
};
use super::{OutBuf, input, out_struct, read_struct, status, with_out, write_struct};

/// Generates a new random decapsulation (secret) key of the default KEM (X-Wing) from the
/// operating system's randomness and writes it to `*key`.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_kem_decapsulation_key_t)` bytes. It is
/// written only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kem_generate_key(key: *mut lc_kem_decapsulation_key_t) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = kem::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Writes the encapsulation (public) key of the decapsulation key `key` to
/// `*encapsulation_key`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_kem_decapsulation_key_t)` bytes.
/// - `encapsulation_key` must be valid for writes of `sizeof(lc_kem_encapsulation_key_t)`
///   bytes; it is written only on success.
/// - Overlap: `encapsulation_key` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `key` or `encapsulation_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kem_encapsulation_key(
    key: *const lc_kem_decapsulation_key_t,
    encapsulation_key: *mut lc_kem_encapsulation_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(encapsulation_key)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let public = kem::encapsulation_key(&kem::DecapsulationKey::from_bytes(key.bytes));
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, public.as_bytes()) };
        Ok(())
    })())
}

/// Encapsulates a fresh shared secret to the encapsulation key `key` with the default KEM
/// (X-Wing). Writes the ciphertext, exactly `LC_KEM_CIPHERTEXT_LEN` bytes (R), to
/// `ciphertext` and the shared secret to `*shared_secret`. Send the ciphertext to the key's
/// owner, who recovers the same secret with `lc_kem_decapsulate`.
///
/// Buffer protocol for `ciphertext`: on entry `*ciphertext_len` is its capacity. If it is
/// below R, the call returns `LC_ERROR_INVALID_PARAMETER` with `*ciphertext_len = R` and
/// neither output written. On success both outputs are written and `*ciphertext_len = R`.
/// On any other failure neither output is written and `*ciphertext_len = 0`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_kem_encapsulation_key_t)` bytes.
/// - `ciphertext_len` must be valid for reads and writes of a `size_t`; `ciphertext` must
///   be NULL or valid for writes of `*ciphertext_len` bytes.
/// - `shared_secret` must be valid for writes of `sizeof(lc_kem_shared_secret_t)` bytes.
/// - Overlap: the outputs `ciphertext`, `ciphertext_len` and `shared_secret` must not
///   overlap each other or `key`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `key` is not a valid encapsulation key.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer, or a capacity below R
///   (`*ciphertext_len = R`).
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is written.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kem_encapsulate(
    key: *const lc_kem_encapsulation_key_t,
    ciphertext: *mut u8,
    ciphertext_len: *mut usize,
    shared_secret: *mut lc_kem_shared_secret_t,
) -> i32 {
    let body = |buf: &OutBuf| {
        let secret_out = out_struct(shared_secret)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        buf.require(LC_KEM_CIPHERTEXT_LEN)?;
        let (encapsulated, secret) =
            kem::encapsulate(&kem::EncapsulationKey::from_bytes(key.bytes))?;
        buf.write(&encapsulated)?;
        // SAFETY: `secret_out` is non-NULL and the caller guarantees it is writable for one
        // struct, overlapping no other argument.
        unsafe { write_struct(secret_out, secret.expose_secret()) };
        Ok(())
    };
    // SAFETY: the caller guarantees the `(ciphertext, ciphertext_len)` rules of `with_out`.
    unsafe { with_out(ciphertext, ciphertext_len, body) }
}

/// Recovers the shared secret from `ciphertext` with the decapsulation key `key` (default
/// KEM, X-Wing) and writes it to `*shared_secret`.
///
/// A ciphertext of the right length that was altered gives a different, unrelated secret
/// (implicit rejection), not an error: authenticate what you derive from it.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_kem_decapsulation_key_t)` bytes.
/// - `ciphertext` must be NULL with length 0, or valid for reads of `ciphertext_len`
///   bytes.
/// - `shared_secret` must be valid for writes of `sizeof(lc_kem_shared_secret_t)` bytes;
///   it is written only on success.
/// - Overlap: `shared_secret` must not overlap `key` or `ciphertext`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `ciphertext_len` is not `LC_KEM_CIPHERTEXT_LEN`.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, or a length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kem_decapsulate(
    key: *const lc_kem_decapsulation_key_t,
    ciphertext: *const u8,
    ciphertext_len: usize,
    shared_secret: *mut lc_kem_shared_secret_t,
) -> i32 {
    status((|| {
        let out = out_struct(shared_secret)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees `ciphertext` is NULL with length 0 or readable for
        // its length.
        let ciphertext = unsafe { input(ciphertext, ciphertext_len) }?;
        let secret = kem::decapsulate(&kem::DecapsulationKey::from_bytes(key.bytes), ciphertext)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct
        // that overlaps no input.
        unsafe { write_struct(out, secret.expose_secret()) };
        Ok(())
    })())
}
