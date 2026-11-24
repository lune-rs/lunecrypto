//! `lc_kex_*`: key exchange (HPKE with X-Wing, one message from the initiator to the
//! responder), and the raw `x25519` Diffie-Hellman, over `lunecrypto::kex`.
//!
//! Shapes: struct outputs (keys), and two outputs for `initiate` (a library-sized message and
//! a shared-key struct, both written only after every input is read).

use lunecrypto::kex;

use super::types::{
    LC_KEX_MESSAGE_LEN, lc_kex_public_key_t, lc_kex_secret_key_t, lc_kex_shared_key_t,
    lc_kex_x25519_public_key_t, lc_kex_x25519_secret_key_t, lc_kex_x25519_shared_secret_t,
};
use super::{OutBuf, input, out_struct, read_struct, status, with_out, write_struct};

/// Generates a new random key-exchange secret key (an X-Wing decapsulation key) from the
/// operating system's randomness and writes it to `*key`. Publish `lc_kex_public_key` of
/// it.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_kex_secret_key_t)` bytes. It is written
/// only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kex_generate_key(key: *mut lc_kex_secret_key_t) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = kex::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Writes the public key of the key-exchange secret key `key` to `*public_key`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_kex_secret_key_t)` bytes.
/// - `public_key` must be valid for writes of `sizeof(lc_kex_public_key_t)` bytes; it is
///   written only on success.
/// - Overlap: `public_key` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `key` or `public_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kex_public_key(
    key: *const lc_kex_secret_key_t,
    public_key: *mut lc_kex_public_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(public_key)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let public = kex::public_key(&kex::SecretKey::from_bytes(key.bytes));
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, public.as_bytes()) };
        Ok(())
    })())
}

/// Starts a key exchange as the initiator: derives a fresh 32-byte key for the responder's
/// public key `peer` and `context`, writes the message to send to the responder, exactly
/// `LC_KEX_MESSAGE_LEN` bytes (R), to `message`, and the key to `*shared_key`. The
/// responder derives the same key with `lc_kex_respond`.
///
/// Put the protocol name, its version and both parties' identities in `context`: it is
/// bound into the key. The exchange authenticates neither side and gives no key
/// confirmation.
///
/// Buffer protocol for `message`: on entry `*message_len` is its capacity. If it is below
/// R, the call returns `LC_ERROR_INVALID_PARAMETER` with `*message_len = R` and neither
/// output written. On success both outputs are written and `*message_len = R`. On any other
/// failure neither output is written and `*message_len = 0`.
///
/// # Safety
///
/// - `peer` must be valid for reads of `sizeof(lc_kex_public_key_t)` bytes.
/// - `context` must be NULL with length 0, or valid for reads of `context_len` bytes.
/// - `message_len` must be valid for reads and writes of a `size_t`; `message` must be NULL
///   or valid for writes of `*message_len` bytes.
/// - `shared_key` must be valid for writes of `sizeof(lc_kex_shared_key_t)` bytes.
/// - Overlap: the outputs `message`, `message_len` and `shared_key` must not overlap each
///   other, `peer` or `context`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `peer` is not a valid public key.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, `context` NULL with
///   a non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R (`*message_len
///   = R`).
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is written.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kex_initiate(
    peer: *const lc_kex_public_key_t,
    context: *const u8,
    context_len: usize,
    message: *mut u8,
    message_len: *mut usize,
    shared_key: *mut lc_kex_shared_key_t,
) -> i32 {
    let body = |buf: &OutBuf| {
        let key_out = out_struct(shared_key)?;
        // SAFETY: the caller guarantees `peer` is NULL or readable for one struct.
        let peer = unsafe { read_struct(peer) }?;
        // SAFETY: the caller guarantees `context` is NULL with length 0, or readable for its
        // length and not written during the call.
        let context = unsafe { input(context, context_len) }?;
        buf.require(LC_KEX_MESSAGE_LEN)?;
        let (sent, shared) = kex::initiate(&kex::PublicKey::from_bytes(peer.bytes), context)?;
        buf.write(&sent)?;
        // SAFETY: `key_out` is non-NULL and the caller guarantees it is writable for one
        // struct, overlapping no other argument.
        unsafe { write_struct(key_out, shared.expose_secret()) };
        Ok(())
    };
    // SAFETY: the caller guarantees the `(message, message_len)` rules of `with_out`.
    unsafe { with_out(message, message_len, body) }
}

/// Completes a key exchange as the responder: derives the 32-byte key from the initiator's
/// `message` and the same `context`, with the secret key `key`, and writes it to
/// `*shared_key`.
///
/// A `message` of the right length that was altered, a different `context` or the wrong
/// `key` gives a different, unrelated key (implicit rejection), not an error: the mismatch
/// shows when the key is first used, for example as `lc_aead_open` returning
/// `LC_ERROR_REJECTED`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_kex_secret_key_t)` bytes.
/// - `message` and `context` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `shared_key` must be valid for writes of `sizeof(lc_kex_shared_key_t)` bytes; it is
///   written only on success.
/// - Overlap: `shared_key` must not overlap `key`, `message` or `context`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `message_len` is not `LC_KEX_MESSAGE_LEN`.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, or a length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kex_respond(
    key: *const lc_kex_secret_key_t,
    message: *const u8,
    message_len: usize,
    context: *const u8,
    context_len: usize,
    shared_key: *mut lc_kex_shared_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(shared_key)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length.
        let message = unsafe { input(message, message_len) }?;
        // SAFETY: as above.
        let context = unsafe { input(context, context_len) }?;
        let shared = kex::respond(&kex::SecretKey::from_bytes(key.bytes), message, context)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct
        // that overlaps no input.
        unsafe { write_struct(out, shared.expose_secret()) };
        Ok(())
    })())
}

/// Generates a new random X25519 secret key from the operating system's randomness and
/// writes it to `*key`. Publish `lc_kex_x25519_public_key` of it.
///
/// # Safety
///
/// `key` must be valid for writes of `sizeof(lc_kex_x25519_secret_key_t)` bytes. It is
/// written only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*key` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kex_x25519_generate_key(key: *mut lc_kex_x25519_secret_key_t) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        let generated = kex::x25519::generate_key()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Writes the public key of the X25519 secret key `key` to `*public_key`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_kex_x25519_secret_key_t)` bytes.
/// - `public_key` must be valid for writes of `sizeof(lc_kex_x25519_public_key_t)` bytes;
///   it is written only on success.
/// - Overlap: `public_key` must not overlap `key`.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `key` or `public_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kex_x25519_public_key(
    key: *const lc_kex_x25519_secret_key_t,
    public_key: *mut lc_kex_x25519_public_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(public_key)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let public = kex::x25519::public_key(&kex::x25519::SecretKey::from_bytes(key.bytes));
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, public.as_bytes()) };
        Ok(())
    })())
}

/// Computes the raw X25519 Diffie-Hellman shared secret of the secret key `key` and the
/// peer's public key `peer` (RFC 7748) and writes it to `*shared_secret`. Use it only where
/// a protocol names X25519; for new designs use `lc_kex_initiate` and `lc_kex_respond`. Run
/// the secret through a KDF (`lc_kdf_*`) before using it as a key.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_kex_x25519_secret_key_t)` bytes.
/// - `peer` must be valid for reads of `sizeof(lc_kex_x25519_public_key_t)` bytes.
/// - `shared_secret` must be valid for writes of `sizeof(lc_kex_x25519_shared_secret_t)`
///   bytes; it is written only on success.
/// - Overlap: `shared_secret` must not overlap `key` or `peer`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `peer` is a low-order point (the result would be all zeros).
/// - `LC_ERROR_INVALID_PARAMETER`: `key`, `peer` or `shared_secret` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_kex_x25519_diffie_hellman(
    key: *const lc_kex_x25519_secret_key_t,
    peer: *const lc_kex_x25519_public_key_t,
    shared_secret: *mut lc_kex_x25519_shared_secret_t,
) -> i32 {
    status((|| {
        let out = out_struct(shared_secret)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees `peer` is NULL or readable for one struct.
        let peer = unsafe { read_struct(peer) }?;
        let shared = kex::x25519::diffie_hellman(
            &kex::x25519::SecretKey::from_bytes(key.bytes),
            &kex::x25519::PublicKey::from_bytes(peer.bytes),
        )?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct
        // that overlaps no input.
        unsafe { write_struct(out, shared.expose_secret()) };
        Ok(())
    })())
}
