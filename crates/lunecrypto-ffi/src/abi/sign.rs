//! `lc_sign_*`: digital signatures, over `lunecrypto::sign`: the default (ML-DSA-65), and
//! the explicit `ed25519`, `mldsa44`, `mldsa65` and `mldsa87` forms.
//!
//! Shapes: a struct output (`generate_key`, `verifying_key`), a library-sized byte output of
//! a fixed length (`sign`: R is the algorithm's signature length, checked before any
//! randomness is drawn) and a status-only `verify`.

use lunecrypto::{Error, sign};

use super::types::{
    LC_SIGN_ED25519_SIGNATURE_LEN, LC_SIGN_MLDSA44_SIGNATURE_LEN, LC_SIGN_MLDSA65_SIGNATURE_LEN,
    LC_SIGN_MLDSA87_SIGNATURE_LEN, LC_SIGN_SIGNATURE_LEN, lc_sign_ed25519_signing_key_t,
    lc_sign_ed25519_verifying_key_t, lc_sign_mldsa44_signing_key_t,
    lc_sign_mldsa44_verifying_key_t, lc_sign_mldsa65_signing_key_t,
    lc_sign_mldsa65_verifying_key_t, lc_sign_mldsa87_signing_key_t,
    lc_sign_mldsa87_verifying_key_t, lc_sign_signing_key_t, lc_sign_verifying_key_t,
};
use super::{OutBuf, input, out_struct, read_struct, status, with_out, write_struct};

/// Shared body of every `sign`: R is the signature length of the algorithm, checked before
/// any randomness is drawn.
///
/// # Safety
///
/// As the exported `sign` functions.
unsafe fn sign_impl<K>(
    key: *const K,
    msg: *const u8,
    msg_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
    required: usize,
    signer: impl FnOnce(&K, &[u8]) -> Result<Vec<u8>, Error>,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees `msg` is NULL with length 0, or readable for its
        // length and not written during the call except through `sig`.
        let msg = unsafe { input(msg, msg_len) }?;
        buf.require(required)?;
        let signature = signer(&key, msg)?;
        buf.write(&signature)
    };
    // SAFETY: the caller guarantees the `(sig, sig_len)` rules of `with_out`.
    unsafe { with_out(sig, sig_len, body) }
}

/// Shared body of every `verify`: a peer's signature of the wrong length or encoding is
/// `Rejected`, never `InvalidParameter`.
///
/// # Safety
///
/// As the exported `verify` functions.
unsafe fn verify_impl<K>(
    key: *const K,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
    verify: impl FnOnce(&K, &[u8], &[u8]) -> Result<(), Error>,
) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length.
        let msg = unsafe { input(msg, msg_len) }?;
        // SAFETY: as above.
        let sig = unsafe { input(sig, sig_len) }?;
        verify(&key, msg, sig)
    })())
}

/// Generates a new random ML-DSA-65 signing key from the operating system's randomness and
/// writes it to `*key`. Publish `lc_sign_verifying_key` of it, never the signing key.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_sign_signing_key_t)` bytes. It is written
/// only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_generate_key(key: *mut lc_sign_signing_key_t) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = sign::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Writes the verifying (public) key of the signing key `key` to `*verifying_key`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_signing_key_t)` bytes.
/// - `verifying_key` must be valid for writes of `sizeof(lc_sign_verifying_key_t)` bytes;
///   it is written only on success.
/// - Overlap: `verifying_key` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `key` or `verifying_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_verifying_key(
    key: *const lc_sign_signing_key_t,
    verifying_key: *mut lc_sign_verifying_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(verifying_key)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let public = sign::verifying_key(&sign::SigningKey::from_bytes(key.bytes));
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, public.as_bytes()) };
        Ok(())
    })())
}

/// Signs `msg` with the signing key `key` using the default signature scheme, ML-DSA-65
/// (FIPS 204) and writes the signature, exactly `LC_SIGN_SIGNATURE_LEN` bytes (R), to
/// `sig`. The signature is hedged with fresh randomness: signing the same message twice
/// gives two different valid signatures. Check it with `lc_sign_verify`.
///
/// Buffer protocol: on entry `*sig_len` is the capacity of `sig`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*sig_len = R` and `sig` untouched (pass
/// `sig = NULL`, `*sig_len = 0` to ask for R). On success exactly R bytes are written and
/// `*sig_len = R`. On any other failure `sig` is untouched and `*sig_len = 0`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_signing_key_t)` bytes.
/// - `msg` must be NULL with length 0, or valid for reads of `msg_len` bytes.
/// - `sig_len` must be valid for reads and writes of a `size_t`; `sig` must be NULL or
///   valid for writes of `*sig_len` bytes.
/// - Overlap: `sig` may overlap `msg`, exactly or partially (every input is read before
///   `sig` is written). `sig_len` must not overlap `key`, `sig` or `msg`.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is signed, `sig` is untouched
///   and `*sig_len = 0`.
/// - `LC_ERROR_REJECTED`: the library could not sign with this key (unreachable for a key
///   made by this library).
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, `msg` NULL with a
///   non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R (`*sig_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_sign(
    key: *const lc_sign_signing_key_t,
    msg: *const u8,
    msg_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `sign_impl`'s.
    unsafe {
        sign_impl(
            key,
            msg,
            msg_len,
            sig,
            sig_len,
            LC_SIGN_SIGNATURE_LEN,
            |k, msg| sign::sign(&sign::SigningKey::from_bytes(k.bytes), msg),
        )
    }
}

/// Checks that `sig` is a valid ML-DSA-65 signature of `msg` under the verifying key `key`.
/// Returns `LC_OK` on a valid signature. A signature proves who signed only if `key` is
/// known to belong to the signer.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_verifying_key_t)` bytes.
/// - `msg` and `sig` must each be NULL with length 0, or valid for reads of their length.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the signature is not valid for this message and key, has the
///   wrong length or encoding, or `key` is not a valid verifying key. One opaque error,
///   whatever the cause.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL, a NULL input with a non-zero length, or a
///   length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_verify(
    key: *const lc_sign_verifying_key_t,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `verify_impl`'s.
    unsafe {
        verify_impl(key, msg, msg_len, sig, sig_len, |k, msg, sig| {
            sign::verify(&sign::VerifyingKey::from_bytes(k.bytes), msg, sig)
        })
    }
}

/// Generates a new random Ed25519 signing key from the operating system's randomness and
/// writes it to `*key`. Publish `lc_sign_ed25519_verifying_key` of it, never the signing
/// key.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_sign_ed25519_signing_key_t)` bytes. It is
/// written only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_ed25519_generate_key(
    key: *mut lc_sign_ed25519_signing_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = sign::ed25519::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Writes the verifying (public) key of the signing key `key` to `*verifying_key`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_ed25519_signing_key_t)` bytes.
/// - `verifying_key` must be valid for writes of `sizeof(lc_sign_ed25519_verifying_key_t)`
///   bytes; it is written only on success.
/// - Overlap: `verifying_key` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `key` or `verifying_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_ed25519_verifying_key(
    key: *const lc_sign_ed25519_signing_key_t,
    verifying_key: *mut lc_sign_ed25519_verifying_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(verifying_key)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let public =
            sign::ed25519::verifying_key(&sign::ed25519::SigningKey::from_bytes(key.bytes));
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, public.as_bytes()) };
        Ok(())
    })())
}

/// Signs `msg` with the signing key `key` using Ed25519 (RFC 8032) and writes the
/// signature, exactly `LC_SIGN_ED25519_SIGNATURE_LEN` bytes (R), to `sig`. Signing is
/// deterministic: the same key and message give the same signature. It draws no randomness.
/// Check it with `lc_sign_ed25519_verify`.
///
/// Buffer protocol: on entry `*sig_len` is the capacity of `sig`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*sig_len = R` and `sig` untouched (pass
/// `sig = NULL`, `*sig_len = 0` to ask for R). On success exactly R bytes are written and
/// `*sig_len = R`. On any other failure `sig` is untouched and `*sig_len = 0`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_ed25519_signing_key_t)` bytes.
/// - `msg` must be NULL with length 0, or valid for reads of `msg_len` bytes.
/// - `sig_len` must be valid for reads and writes of a `size_t`; `sig` must be NULL or
///   valid for writes of `*sig_len` bytes.
/// - Overlap: `sig` may overlap `msg`, exactly or partially (every input is read before
///   `sig` is written). `sig_len` must not overlap `key`, `sig` or `msg`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the library could not sign with this key (unreachable for a key
///   made by this library).
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, `msg` NULL with a
///   non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R (`*sig_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_ed25519_sign(
    key: *const lc_sign_ed25519_signing_key_t,
    msg: *const u8,
    msg_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `sign_impl`'s.
    unsafe {
        sign_impl(
            key,
            msg,
            msg_len,
            sig,
            sig_len,
            LC_SIGN_ED25519_SIGNATURE_LEN,
            |k, msg| sign::ed25519::sign(&sign::ed25519::SigningKey::from_bytes(k.bytes), msg),
        )
    }
}

/// Checks that `sig` is a valid Ed25519 signature of `msg` under the verifying key `key`.
/// Returns `LC_OK` on a valid signature. A signature proves who signed only if `key` is
/// known to belong to the signer.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_ed25519_verifying_key_t)` bytes.
/// - `msg` and `sig` must each be NULL with length 0, or valid for reads of their length.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the signature is not valid for this message and key, has the
///   wrong length or encoding, or `key` is not a valid verifying key. One opaque error,
///   whatever the cause.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL, a NULL input with a non-zero length, or a
///   length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_ed25519_verify(
    key: *const lc_sign_ed25519_verifying_key_t,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `verify_impl`'s.
    unsafe {
        verify_impl(key, msg, msg_len, sig, sig_len, |k, msg, sig| {
            sign::ed25519::verify(&sign::ed25519::VerifyingKey::from_bytes(k.bytes), msg, sig)
        })
    }
}

/// Generates a new random ML-DSA-44 signing key from the operating system's randomness and
/// writes it to `*key`. Publish `lc_sign_mldsa44_verifying_key` of it, never the signing
/// key.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_sign_mldsa44_signing_key_t)` bytes. It is
/// written only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa44_generate_key(
    key: *mut lc_sign_mldsa44_signing_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = sign::mldsa44::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Writes the verifying (public) key of the signing key `key` to `*verifying_key`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_mldsa44_signing_key_t)` bytes.
/// - `verifying_key` must be valid for writes of `sizeof(lc_sign_mldsa44_verifying_key_t)`
///   bytes; it is written only on success.
/// - Overlap: `verifying_key` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `key` or `verifying_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa44_verifying_key(
    key: *const lc_sign_mldsa44_signing_key_t,
    verifying_key: *mut lc_sign_mldsa44_verifying_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(verifying_key)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let public =
            sign::mldsa44::verifying_key(&sign::mldsa44::SigningKey::from_bytes(key.bytes));
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, public.as_bytes()) };
        Ok(())
    })())
}

/// Signs `msg` with the signing key `key` using ML-DSA-44 (FIPS 204) and writes the
/// signature, exactly `LC_SIGN_MLDSA44_SIGNATURE_LEN` bytes (R), to `sig`. The signature is
/// hedged with fresh randomness: signing the same message twice gives two different valid
/// signatures. Check it with `lc_sign_mldsa44_verify`.
///
/// Buffer protocol: on entry `*sig_len` is the capacity of `sig`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*sig_len = R` and `sig` untouched (pass
/// `sig = NULL`, `*sig_len = 0` to ask for R). On success exactly R bytes are written and
/// `*sig_len = R`. On any other failure `sig` is untouched and `*sig_len = 0`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_mldsa44_signing_key_t)` bytes.
/// - `msg` must be NULL with length 0, or valid for reads of `msg_len` bytes.
/// - `sig_len` must be valid for reads and writes of a `size_t`; `sig` must be NULL or
///   valid for writes of `*sig_len` bytes.
/// - Overlap: `sig` may overlap `msg`, exactly or partially (every input is read before
///   `sig` is written). `sig_len` must not overlap `key`, `sig` or `msg`.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is signed, `sig` is untouched
///   and `*sig_len = 0`.
/// - `LC_ERROR_REJECTED`: the library could not sign with this key (unreachable for a key
///   made by this library).
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, `msg` NULL with a
///   non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R (`*sig_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa44_sign(
    key: *const lc_sign_mldsa44_signing_key_t,
    msg: *const u8,
    msg_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `sign_impl`'s.
    unsafe {
        sign_impl(
            key,
            msg,
            msg_len,
            sig,
            sig_len,
            LC_SIGN_MLDSA44_SIGNATURE_LEN,
            |k, msg| sign::mldsa44::sign(&sign::mldsa44::SigningKey::from_bytes(k.bytes), msg),
        )
    }
}

/// Checks that `sig` is a valid ML-DSA-44 signature of `msg` under the verifying key `key`.
/// Returns `LC_OK` on a valid signature. A signature proves who signed only if `key` is
/// known to belong to the signer.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_mldsa44_verifying_key_t)` bytes.
/// - `msg` and `sig` must each be NULL with length 0, or valid for reads of their length.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the signature is not valid for this message and key, has the
///   wrong length or encoding, or `key` is not a valid verifying key. One opaque error,
///   whatever the cause.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL, a NULL input with a non-zero length, or a
///   length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa44_verify(
    key: *const lc_sign_mldsa44_verifying_key_t,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `verify_impl`'s.
    unsafe {
        verify_impl(key, msg, msg_len, sig, sig_len, |k, msg, sig| {
            sign::mldsa44::verify(&sign::mldsa44::VerifyingKey::from_bytes(k.bytes), msg, sig)
        })
    }
}

/// Generates a new random ML-DSA-65 signing key from the operating system's randomness and
/// writes it to `*key`. Publish `lc_sign_mldsa65_verifying_key` of it, never the signing
/// key.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_sign_mldsa65_signing_key_t)` bytes. It is
/// written only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa65_generate_key(
    key: *mut lc_sign_mldsa65_signing_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = sign::mldsa65::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Writes the verifying (public) key of the signing key `key` to `*verifying_key`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_mldsa65_signing_key_t)` bytes.
/// - `verifying_key` must be valid for writes of `sizeof(lc_sign_mldsa65_verifying_key_t)`
///   bytes; it is written only on success.
/// - Overlap: `verifying_key` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `key` or `verifying_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa65_verifying_key(
    key: *const lc_sign_mldsa65_signing_key_t,
    verifying_key: *mut lc_sign_mldsa65_verifying_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(verifying_key)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let public =
            sign::mldsa65::verifying_key(&sign::mldsa65::SigningKey::from_bytes(key.bytes));
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, public.as_bytes()) };
        Ok(())
    })())
}

/// Signs `msg` with the signing key `key` using ML-DSA-65 (FIPS 204) and writes the
/// signature, exactly `LC_SIGN_MLDSA65_SIGNATURE_LEN` bytes (R), to `sig`. The signature is
/// hedged with fresh randomness: signing the same message twice gives two different valid
/// signatures. Check it with `lc_sign_mldsa65_verify`.
///
/// Buffer protocol: on entry `*sig_len` is the capacity of `sig`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*sig_len = R` and `sig` untouched (pass
/// `sig = NULL`, `*sig_len = 0` to ask for R). On success exactly R bytes are written and
/// `*sig_len = R`. On any other failure `sig` is untouched and `*sig_len = 0`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_mldsa65_signing_key_t)` bytes.
/// - `msg` must be NULL with length 0, or valid for reads of `msg_len` bytes.
/// - `sig_len` must be valid for reads and writes of a `size_t`; `sig` must be NULL or
///   valid for writes of `*sig_len` bytes.
/// - Overlap: `sig` may overlap `msg`, exactly or partially (every input is read before
///   `sig` is written). `sig_len` must not overlap `key`, `sig` or `msg`.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is signed, `sig` is untouched
///   and `*sig_len = 0`.
/// - `LC_ERROR_REJECTED`: the library could not sign with this key (unreachable for a key
///   made by this library).
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, `msg` NULL with a
///   non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R (`*sig_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa65_sign(
    key: *const lc_sign_mldsa65_signing_key_t,
    msg: *const u8,
    msg_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `sign_impl`'s.
    unsafe {
        sign_impl(
            key,
            msg,
            msg_len,
            sig,
            sig_len,
            LC_SIGN_MLDSA65_SIGNATURE_LEN,
            |k, msg| sign::mldsa65::sign(&sign::mldsa65::SigningKey::from_bytes(k.bytes), msg),
        )
    }
}

/// Checks that `sig` is a valid ML-DSA-65 signature of `msg` under the verifying key `key`.
/// Returns `LC_OK` on a valid signature. A signature proves who signed only if `key` is
/// known to belong to the signer.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_mldsa65_verifying_key_t)` bytes.
/// - `msg` and `sig` must each be NULL with length 0, or valid for reads of their length.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the signature is not valid for this message and key, has the
///   wrong length or encoding, or `key` is not a valid verifying key. One opaque error,
///   whatever the cause.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL, a NULL input with a non-zero length, or a
///   length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa65_verify(
    key: *const lc_sign_mldsa65_verifying_key_t,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `verify_impl`'s.
    unsafe {
        verify_impl(key, msg, msg_len, sig, sig_len, |k, msg, sig| {
            sign::mldsa65::verify(&sign::mldsa65::VerifyingKey::from_bytes(k.bytes), msg, sig)
        })
    }
}

/// Generates a new random ML-DSA-87 signing key from the operating system's randomness and
/// writes it to `*key`. Publish `lc_sign_mldsa87_verifying_key` of it, never the signing
/// key.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_sign_mldsa87_signing_key_t)` bytes. It is
/// written only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa87_generate_key(
    key: *mut lc_sign_mldsa87_signing_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = sign::mldsa87::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Writes the verifying (public) key of the signing key `key` to `*verifying_key`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_mldsa87_signing_key_t)` bytes.
/// - `verifying_key` must be valid for writes of `sizeof(lc_sign_mldsa87_verifying_key_t)`
///   bytes; it is written only on success.
/// - Overlap: `verifying_key` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `key` or `verifying_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa87_verifying_key(
    key: *const lc_sign_mldsa87_signing_key_t,
    verifying_key: *mut lc_sign_mldsa87_verifying_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(verifying_key)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let public =
            sign::mldsa87::verifying_key(&sign::mldsa87::SigningKey::from_bytes(key.bytes));
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, public.as_bytes()) };
        Ok(())
    })())
}

/// Signs `msg` with the signing key `key` using ML-DSA-87 (FIPS 204) and writes the
/// signature, exactly `LC_SIGN_MLDSA87_SIGNATURE_LEN` bytes (R), to `sig`. The signature is
/// hedged with fresh randomness: signing the same message twice gives two different valid
/// signatures. Check it with `lc_sign_mldsa87_verify`.
///
/// Buffer protocol: on entry `*sig_len` is the capacity of `sig`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*sig_len = R` and `sig` untouched (pass
/// `sig = NULL`, `*sig_len = 0` to ask for R). On success exactly R bytes are written and
/// `*sig_len = R`. On any other failure `sig` is untouched and `*sig_len = 0`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_mldsa87_signing_key_t)` bytes.
/// - `msg` must be NULL with length 0, or valid for reads of `msg_len` bytes.
/// - `sig_len` must be valid for reads and writes of a `size_t`; `sig` must be NULL or
///   valid for writes of `*sig_len` bytes.
/// - Overlap: `sig` may overlap `msg`, exactly or partially (every input is read before
///   `sig` is written). `sig_len` must not overlap `key`, `sig` or `msg`.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is signed, `sig` is untouched
///   and `*sig_len = 0`.
/// - `LC_ERROR_REJECTED`: the library could not sign with this key (unreachable for a key
///   made by this library).
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, `msg` NULL with a
///   non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R (`*sig_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa87_sign(
    key: *const lc_sign_mldsa87_signing_key_t,
    msg: *const u8,
    msg_len: usize,
    sig: *mut u8,
    sig_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `sign_impl`'s.
    unsafe {
        sign_impl(
            key,
            msg,
            msg_len,
            sig,
            sig_len,
            LC_SIGN_MLDSA87_SIGNATURE_LEN,
            |k, msg| sign::mldsa87::sign(&sign::mldsa87::SigningKey::from_bytes(k.bytes), msg),
        )
    }
}

/// Checks that `sig` is a valid ML-DSA-87 signature of `msg` under the verifying key `key`.
/// Returns `LC_OK` on a valid signature. A signature proves who signed only if `key` is
/// known to belong to the signer.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_sign_mldsa87_verifying_key_t)` bytes.
/// - `msg` and `sig` must each be NULL with length 0, or valid for reads of their length.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the signature is not valid for this message and key, has the
///   wrong length or encoding, or `key` is not a valid verifying key. One opaque error,
///   whatever the cause.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL, a NULL input with a non-zero length, or a
///   length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_sign_mldsa87_verify(
    key: *const lc_sign_mldsa87_verifying_key_t,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `verify_impl`'s.
    unsafe {
        verify_impl(key, msg, msg_len, sig, sig_len, |k, msg, sig| {
            sign::mldsa87::verify(&sign::mldsa87::VerifyingKey::from_bytes(k.bytes), msg, sig)
        })
    }
}
