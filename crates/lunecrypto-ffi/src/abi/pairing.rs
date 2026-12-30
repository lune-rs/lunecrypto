//! `lc_pairing_*`: two devices that share a 48-byte random secret agree on keys through
//! ML-KEM-1024, confirm each other and keep a key for reconnecting, over
//! `lunecrypto::pairing`.
//!
//! Shapes: struct outputs (secrets, keys, the tag), handle outputs (the four states) and, for
//! `initiate`, a handle and a library-sized message, both written only after every input is
//! read. A consuming call (`respond`, `respond_reconnect`, `bind_transcript`, `confirm`)
//! checks every pointer first, so a caller mistake leaves the handle intact, and only then
//! takes the state out of the handle: the handle is empty whatever the result (D76 H1-H4).

use lunecrypto::kem::mlkem1024;
use lunecrypto::{Error, pairing};

use super::types::{
    LC_PAIRING_MESSAGE_LEN, lc_aead_key_t, lc_hash_sha512_digest_t,
    lc_kem_mlkem1024_decapsulation_key_t, lc_pairing_comparison_secret_t,
    lc_pairing_confirmation_tag_t, lc_pairing_confirmed_t, lc_pairing_exchange_t,
    lc_pairing_one_time_secret_t, lc_pairing_public_key_t, lc_pairing_responder_t,
    lc_pairing_saved_key_t, lc_pairing_unconfirmed_t,
};
use super::{
    OutBuf, free_handle, handle_mut, handle_ref, input, out_handle, out_struct, read_struct,
    status, with_out, write_handle, write_struct,
};

/// The message, `psk_id` and context of a `respond` call.
type RespondInputs<'a> = (&'a [u8], &'a [u8], &'a [u8]);

/// The inputs of a `respond` call, borrowed for the call.
///
/// # Safety
///
/// Each `(ptr, len)` pair follows `input`, for `'a`.
unsafe fn respond_inputs<'a>(
    message: (*const u8, usize),
    psk_id: (*const u8, usize),
    context: (*const u8, usize),
) -> Result<RespondInputs<'a>, Error> {
    // SAFETY: the caller guarantees each pair follows the `input` rules.
    let message = unsafe { input(message.0, message.1) }?;
    // SAFETY: as above.
    let psk_id = unsafe { input(psk_id.0, psk_id.1) }?;
    // SAFETY: as above.
    let context = unsafe { input(context.0, context.1) }?;
    Ok((message, psk_id, context))
}

/// Shared body of the two `initiate` calls: every pointer and the message capacity are
/// checked before any randomness is drawn; the handle and the message are written only after
/// every input is read.
///
/// # Safety
///
/// As `lc_pairing_initiate`, with `psk` following `read_struct`.
#[allow(clippy::too_many_arguments)]
unsafe fn initiate_impl<S>(
    peer: *const lc_pairing_public_key_t,
    psk: *const S,
    psk_id: (*const u8, usize),
    context: (*const u8, usize),
    exchange: *mut *mut lc_pairing_exchange_t,
    message: *mut u8,
    message_len: *mut usize,
    start: impl FnOnce(
        &pairing::PublicKey,
        &S,
        &[u8],
        &[u8],
    ) -> Result<(Vec<u8>, pairing::Exchange), Error>,
) -> i32 {
    let body = |buf: &OutBuf| {
        let exchange_out = out_handle(exchange)?;
        // SAFETY: the caller guarantees `peer` is NULL or readable for one struct.
        let peer = unsafe { read_struct(peer) }?;
        // SAFETY: the caller guarantees `psk` is NULL or readable for one struct.
        let psk = unsafe { read_struct(psk) }?;
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for its
        // length and not written during the call except through `message`.
        let psk_id = unsafe { input(psk_id.0, psk_id.1) }?;
        // SAFETY: as above.
        let context = unsafe { input(context.0, context.1) }?;
        buf.require(LC_PAIRING_MESSAGE_LEN)?;
        let peer = pairing::PublicKey::from_bytes(peer.bytes);
        let (sent, started) = start(&peer, &psk, psk_id, context)?;
        buf.write(&sent)?;
        // SAFETY: `exchange_out` is non-NULL and the caller guarantees one writable pointer.
        unsafe {
            write_handle(
                exchange_out,
                lc_pairing_exchange_t {
                    exchange: Some(started),
                },
            );
        };
        Ok(())
    };
    // SAFETY: the caller guarantees the `(message, message_len)` rules of `with_out`.
    unsafe { with_out(message, message_len, body) }
}

/// Shared body of the two `respond` calls: the pointers, then the handle is emptied, then the
/// message is read.
///
/// # Safety
///
/// As `lc_pairing_responder_respond`, with `psk` following `read_struct`.
unsafe fn respond_impl<S>(
    responder: *mut lc_pairing_responder_t,
    message: (*const u8, usize),
    psk: *const S,
    psk_id: (*const u8, usize),
    context: (*const u8, usize),
    exchange: *mut *mut lc_pairing_exchange_t,
    respond: impl FnOnce(
        pairing::Responder,
        &[u8],
        &S,
        &[u8],
        &[u8],
    ) -> Result<pairing::Exchange, Error>,
) -> i32 {
    status((|| {
        let out = out_handle(exchange)?;
        // SAFETY: the caller guarantees `responder` is NULL or a live handle used only here.
        let handle = unsafe { handle_mut(responder) }?;
        // SAFETY: the caller guarantees `psk` is NULL or readable for one struct.
        let psk = unsafe { read_struct(psk) }?;
        // SAFETY: the caller guarantees each pair is NULL with length 0, or readable for its
        // length and not written during the call.
        let (message, psk_id, context) = unsafe { respond_inputs(message, psk_id, context) }?;
        let taken = handle.responder.take().ok_or(Error::InvalidParameter)?;
        let answered = respond(taken, message, &psk, psk_id, context)?;
        // SAFETY: `out` is non-NULL and the caller guarantees one writable pointer.
        unsafe {
            write_handle(
                out,
                lc_pairing_exchange_t {
                    exchange: Some(answered),
                },
            );
        };
        Ok(())
    })())
}

/// Generates a fresh one-time secret from the operating system's randomness and writes it to
/// `*secret`. Give it to the peer over a channel an attacker cannot read, and use it for one
/// pairing only.
///
/// # Safety
///
/// `secret` must be valid for writes of `sizeof(lc_pairing_one_time_secret_t)` bytes. It is
/// written only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*secret` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `secret` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_generate_one_time_secret(
    secret: *mut lc_pairing_one_time_secret_t,
) -> i32 {
    status((|| {
        let out = out_struct(secret)?;
        let generated = pairing::generate_one_time_secret()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, generated.expose_secret()) };
        Ok(())
    })())
}

/// Makes a responder with a fresh ML-KEM-1024 key pair and stores its handle in
/// `*responder`. Give the initiator `lc_pairing_responder_public_key` of it. The secret key
/// stays inside the handle and cannot be read.
///
/// # Safety
///
/// `responder` must be valid for writes of one pointer. It is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; `*responder` is untouched.
/// - `LC_ERROR_INVALID_PARAMETER`: `responder` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_responder_generate(
    responder: *mut *mut lc_pairing_responder_t,
) -> i32 {
    status((|| {
        let out = out_handle(responder)?;
        let generated = pairing::Responder::generate()?;
        // SAFETY: `out` is non-NULL and the caller guarantees one writable pointer.
        unsafe {
            write_handle(
                out,
                lc_pairing_responder_t {
                    responder: Some(generated),
                },
            );
        };
        Ok(())
    })())
}

/// Makes a responder from a key the caller holds, for an application that must survive a
/// restart between showing the public key and reading the message, and stores its handle in
/// `*responder`. Use the key for one pairing only, and never also for the raw `lc_kem_*`
/// calls.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_kem_mlkem1024_decapsulation_key_t)` bytes.
/// - `responder` must be valid for writes of one pointer. It is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `key` or `responder` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_responder_from_key(
    key: *const lc_kem_mlkem1024_decapsulation_key_t,
    responder: *mut *mut lc_pairing_responder_t,
) -> i32 {
    status((|| {
        let out = out_handle(responder)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let made = pairing::Responder::from_key(mlkem1024::DecapsulationKey::from_bytes(key.bytes));
        // SAFETY: `out` is non-NULL and the caller guarantees one writable pointer.
        unsafe {
            write_handle(
                out,
                lc_pairing_responder_t {
                    responder: Some(made),
                },
            );
        };
        Ok(())
    })())
}

/// Writes the responder's public key to `*public_key`. It is public: give it to the
/// initiator.
///
/// # Safety
///
/// - `responder` must be a live responder handle, not used by another thread during the call.
/// - `public_key` must be valid for writes of `sizeof(lc_pairing_public_key_t)` bytes; it is
///   written only on success.
/// - Overlap: `public_key` must not overlap the responder's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `responder` or `public_key` is NULL, or the handle was
///   emptied by a `respond` call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_responder_public_key(
    responder: *const lc_pairing_responder_t,
    public_key: *mut lc_pairing_public_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(public_key)?;
        // SAFETY: the caller guarantees `responder` is NULL or a live handle used only here.
        let handle = unsafe { handle_ref(responder) }?;
        let public = handle
            .responder
            .as_ref()
            .ok_or(Error::InvalidParameter)?
            .public_key();
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, public.as_bytes()) };
        Ok(())
    })())
}

/// Reads the initiator's first-pairing `message` and stores this side's exchange handle in
/// `*exchange`. A wrong `secret`, `psk_id` or `context`, or a modified message of the right
/// shape, gives no error here: it fails at `lc_pairing_unconfirmed_confirm`.
///
/// The call consumes the responder. It checks every pointer first: if one is not allowed it
/// returns `LC_ERROR_INVALID_PARAMETER` and the handle is unchanged. Otherwise the handle is
/// emptied whatever the result, and a later use of it is `LC_ERROR_INVALID_PARAMETER`; free it
/// with `lc_pairing_responder_free` all the same.
///
/// # Safety
///
/// - `responder` must be a live responder handle, not used by another thread during the call.
/// - `message`, `psk_id` and `context` must each be NULL with length 0, or valid for reads of
///   their length.
/// - `secret` must be valid for reads of `sizeof(lc_pairing_one_time_secret_t)` bytes.
/// - `exchange` must be valid for writes of one pointer. It is written only on success.
/// - Overlap: `exchange` must not overlap any input or the responder's memory.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `message` is not a first-pairing message of
///   `LC_PAIRING_MESSAGE_LEN` bytes.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, an emptied handle, `psk_id` not 1 to 255
///   bytes, or `context` over 65000 bytes.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lc_pairing_responder_respond(
    responder: *mut lc_pairing_responder_t,
    message: *const u8,
    message_len: usize,
    secret: *const lc_pairing_one_time_secret_t,
    psk_id: *const u8,
    psk_id_len: usize,
    context: *const u8,
    context_len: usize,
    exchange: *mut *mut lc_pairing_exchange_t,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `respond_impl`'s.
    unsafe {
        respond_impl(
            responder,
            (message, message_len),
            secret,
            (psk_id, psk_id_len),
            (context, context_len),
            exchange,
            |responder, message, secret, psk_id, context| {
                let secret = pairing::OneTimeSecret::from_bytes(secret.bytes);
                responder.respond(message, &secret, psk_id, context)
            },
        )
    }
}

/// Reads the initiator's reconnect `message`, with the saved key of an earlier exchange, and
/// stores this side's exchange handle in `*exchange`. The saved key is read, never changed.
/// Make a new responder for every reconnect.
///
/// The call consumes the responder, as `lc_pairing_responder_respond` does: a caller mistake
/// with a pointer leaves the handle unchanged, and every other outcome empties it.
///
/// # Safety
///
/// - `responder` must be a live responder handle, not used by another thread during the call.
/// - `message`, `psk_id` and `context` must each be NULL with length 0, or valid for reads of
///   their length.
/// - `saved` must be valid for reads of `sizeof(lc_pairing_saved_key_t)` bytes.
/// - `exchange` must be valid for writes of one pointer. It is written only on success.
/// - Overlap: `exchange` must not overlap any input or the responder's memory.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `message` is not a reconnect message of `LC_PAIRING_MESSAGE_LEN`
///   bytes.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, an emptied handle, `psk_id` not 1 to 255
///   bytes, or `context` over 65000 bytes.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lc_pairing_responder_respond_reconnect(
    responder: *mut lc_pairing_responder_t,
    message: *const u8,
    message_len: usize,
    saved: *const lc_pairing_saved_key_t,
    psk_id: *const u8,
    psk_id_len: usize,
    context: *const u8,
    context_len: usize,
    exchange: *mut *mut lc_pairing_exchange_t,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `respond_impl`'s.
    unsafe {
        respond_impl(
            responder,
            (message, message_len),
            saved,
            (psk_id, psk_id_len),
            (context, context_len),
            exchange,
            |responder, message, saved, psk_id, context| {
                let saved = pairing::SavedKey::from_bytes(saved.bytes);
                responder.respond_reconnect(message, &saved, psk_id, context)
            },
        )
    }
}

/// Frees a responder handle, emptied or not; its secret key is zeroized. NULL is a no-op.
///
/// # Safety
///
/// `responder` must be NULL or a live handle from `lc_pairing_responder_generate` or
/// `lc_pairing_responder_from_key` that is not used by anyone during or after this call. A
/// double free or a use after free is undefined behaviour.
///
/// # Errors
///
/// None; the function returns nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_responder_free(responder: *mut lc_pairing_responder_t) {
    // SAFETY: the caller guarantees `responder` is NULL or a live handle freed only here.
    unsafe { free_handle(responder) };
}

/// Starts a first pairing with the responder that owns `peer`: writes the message to send to
/// it, exactly `LC_PAIRING_MESSAGE_LEN` bytes (R), to `message`, and stores this side's
/// exchange handle in `*exchange`. Nothing is authenticated until
/// `lc_pairing_unconfirmed_confirm`.
///
/// Buffer protocol for `message`: on entry `*message_len` is its capacity. If it is below R,
/// the call returns `LC_ERROR_INVALID_PARAMETER` with `*message_len = R` before any
/// cryptographic work. On success `message` is written and `*message_len = R`. On any other
/// failure `message` and `*exchange` are untouched and `*message_len = 0`.
///
/// # Safety
///
/// - `peer` must be valid for reads of `sizeof(lc_pairing_public_key_t)` bytes.
/// - `secret` must be valid for reads of `sizeof(lc_pairing_one_time_secret_t)` bytes.
/// - `psk_id` and `context` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `exchange` must be valid for writes of one pointer.
/// - `message_len` must be valid for reads and writes of a `size_t`; `message` must be NULL
///   or valid for writes of `*message_len` bytes.
/// - Overlap: `message` may overlap `psk_id` or `context` (every input is read before
///   anything is written). `exchange` and `message_len` must not overlap each other,
///   `message` or any input.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `peer` is not a valid ML-KEM-1024 key.
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is written.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, `psk_id` not 1 to 255 bytes, `context`
///   over 65000 bytes, or a capacity below R (`*message_len = R`).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lc_pairing_initiate(
    peer: *const lc_pairing_public_key_t,
    secret: *const lc_pairing_one_time_secret_t,
    psk_id: *const u8,
    psk_id_len: usize,
    context: *const u8,
    context_len: usize,
    exchange: *mut *mut lc_pairing_exchange_t,
    message: *mut u8,
    message_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `initiate_impl`'s.
    unsafe {
        initiate_impl(
            peer,
            secret,
            (psk_id, psk_id_len),
            (context, context_len),
            exchange,
            message,
            message_len,
            |peer, secret, psk_id, context| {
                let secret = pairing::OneTimeSecret::from_bytes(secret.bytes);
                pairing::initiate(peer, &secret, psk_id, context)
            },
        )
    }
}

/// Starts a reconnect with the saved key of an earlier exchange. The responder makes a new
/// responder and calls `lc_pairing_responder_respond_reconnect`. The saved key is read, never
/// changed; the confirmed exchange has a new one, which the application may use or ignore.
/// A stolen saved key lets the thief pose as either device until the devices pair again.
///
/// Buffer protocol for `message`: as `lc_pairing_initiate`.
///
/// # Safety
///
/// - `peer` must be valid for reads of `sizeof(lc_pairing_public_key_t)` bytes.
/// - `saved` must be valid for reads of `sizeof(lc_pairing_saved_key_t)` bytes.
/// - `psk_id` and `context` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `exchange` must be valid for writes of one pointer.
/// - `message_len` must be valid for reads and writes of a `size_t`; `message` must be NULL
///   or valid for writes of `*message_len` bytes.
/// - Overlap: `message` may overlap `psk_id` or `context` (every input is read before
///   anything is written). `exchange` and `message_len` must not overlap each other,
///   `message` or any input.
///
/// # Errors
///
/// As `lc_pairing_initiate`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lc_pairing_initiate_reconnect(
    peer: *const lc_pairing_public_key_t,
    saved: *const lc_pairing_saved_key_t,
    psk_id: *const u8,
    psk_id_len: usize,
    context: *const u8,
    context_len: usize,
    exchange: *mut *mut lc_pairing_exchange_t,
    message: *mut u8,
    message_len: *mut usize,
) -> i32 {
    // SAFETY: the caller upholds this function's `# Safety`, which is `initiate_impl`'s.
    unsafe {
        initiate_impl(
            peer,
            saved,
            (psk_id, psk_id_len),
            (context, context_len),
            exchange,
            message,
            message_len,
            |peer, saved, psk_id, context| {
                let saved = pairing::SavedKey::from_bytes(saved.bytes);
                pairing::initiate_reconnect(peer, &saved, psk_id, context)
            },
        )
    }
}

/// Binds the SHA-512 hash of the application's transcript: derives the keys and this side's
/// confirmation tag and stores the unconfirmed handle in `*unconfirmed`. The transcript must
/// cover the public key, the message, both sides' nonces and `psk_id`; a hash that differs
/// between the sides gives no error here, `lc_pairing_unconfirmed_confirm` refuses it.
///
/// The transcript or the `context` must also name which device is the initiator and which the
/// responder, each side filling in its own role from its own identity, or one device always
/// initiates for a given key. Otherwise a device that can take both roles can be relayed into
/// pairing with itself, and `lc_pairing_unconfirmed_confirm` succeeds.
///
/// The call consumes the exchange: a caller mistake with a pointer leaves the handle
/// unchanged, and every other outcome empties it. A later use of an emptied handle is
/// `LC_ERROR_INVALID_PARAMETER`; free it with `lc_pairing_exchange_free` all the same.
///
/// # Safety
///
/// - `exchange` must be a live exchange handle, not used by another thread during the call.
/// - `transcript_hash` must be valid for reads of `sizeof(lc_hash_sha512_digest_t)` bytes.
/// - `unconfirmed` must be valid for writes of one pointer. It is written only on success.
/// - Overlap: `unconfirmed` must not overlap `transcript_hash` or the exchange's memory.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the backend refused an export or a MAC key; neither happens with the
///   lunecrypto backend.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer, or an emptied handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_exchange_bind_transcript(
    exchange: *mut lc_pairing_exchange_t,
    transcript_hash: *const lc_hash_sha512_digest_t,
    unconfirmed: *mut *mut lc_pairing_unconfirmed_t,
) -> i32 {
    status((|| {
        let out = out_handle(unconfirmed)?;
        // SAFETY: the caller guarantees `exchange` is NULL or a live handle used only here.
        let handle = unsafe { handle_mut(exchange) }?;
        // SAFETY: the caller guarantees `transcript_hash` is NULL or readable for one struct.
        let hash = unsafe { read_struct(transcript_hash) }?;
        let taken = handle.exchange.take().ok_or(Error::InvalidParameter)?;
        let bound = taken.bind_transcript(&hash.bytes)?;
        // SAFETY: `out` is non-NULL and the caller guarantees one writable pointer.
        unsafe {
            write_handle(
                out,
                lc_pairing_unconfirmed_t {
                    unconfirmed: Some(bound),
                },
            );
        };
        Ok(())
    })())
}

/// Frees an exchange handle, emptied or not; its secrets are wiped as far as the HPKE crate
/// does. NULL is a no-op.
///
/// # Safety
///
/// `exchange` must be NULL or a live exchange handle of this library that is not used by
/// anyone during or after this call. A double free or a use after free is undefined
/// behaviour.
///
/// # Errors
///
/// None; the function returns nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_exchange_free(exchange: *mut lc_pairing_exchange_t) {
    // SAFETY: the caller guarantees `exchange` is NULL or a live handle freed only here.
    unsafe { free_handle(exchange) };
}

/// Writes this side's confirmation tag to `*tag`. Send it to the peer. It is safe to send; it
/// is no key.
///
/// # Safety
///
/// - `unconfirmed` must be a live unconfirmed handle, not used by another thread during the
///   call.
/// - `tag` must be valid for writes of `sizeof(lc_pairing_confirmation_tag_t)` bytes; it is
///   written only on success.
/// - Overlap: `tag` must not overlap the handle's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `unconfirmed` or `tag` is NULL, or the handle was emptied by
///   `lc_pairing_unconfirmed_confirm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_unconfirmed_confirmation_tag(
    unconfirmed: *const lc_pairing_unconfirmed_t,
    tag: *mut lc_pairing_confirmation_tag_t,
) -> i32 {
    status((|| {
        let out = out_struct(tag)?;
        // SAFETY: the caller guarantees `unconfirmed` is NULL or a live handle used only here.
        let handle = unsafe { handle_ref(unconfirmed) }?;
        let own = handle
            .unconfirmed
            .as_ref()
            .ok_or(Error::InvalidParameter)?
            .confirmation_tag();
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, &own) };
        Ok(())
    })())
}

/// Checks the peer's tag, in constant time, and stores the confirmed handle in `*confirmed`.
/// In a first pairing, use no key of it before the comparison code is accepted (see
/// `lc_pairing_confirmed_t`).
///
/// The call consumes the unconfirmed state, also on failure: one guess per exchange. A caller
/// mistake with a pointer leaves the handle unchanged, and every other outcome empties it. A
/// later use of an emptied handle is `LC_ERROR_INVALID_PARAMETER`; free it with
/// `lc_pairing_unconfirmed_free` all the same.
///
/// # Safety
///
/// - `unconfirmed` must be a live unconfirmed handle, not used by another thread during the
///   call.
/// - `peer_tag` must be NULL with length 0, or valid for reads of `peer_tag_len` bytes.
/// - `confirmed` must be valid for writes of one pointer. It is written only on success.
/// - Overlap: `confirmed` must not overlap `peer_tag` or the handle's memory.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: every cause: a tag of the wrong length or a wrong tag, whether the
///   two sides differ in the secret, `psk_id`, context, transcript hash or message, or the tag
///   is this side's own sent back.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, `peer_tag` NULL with a
///   non-zero length, a length above `PTRDIFF_MAX`, or an emptied handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_unconfirmed_confirm(
    unconfirmed: *mut lc_pairing_unconfirmed_t,
    peer_tag: *const u8,
    peer_tag_len: usize,
    confirmed: *mut *mut lc_pairing_confirmed_t,
) -> i32 {
    status((|| {
        let out = out_handle(confirmed)?;
        // SAFETY: the caller guarantees `unconfirmed` is NULL or a live handle used only here.
        let handle = unsafe { handle_mut(unconfirmed) }?;
        // SAFETY: the caller guarantees `peer_tag` is NULL with length 0, or readable for its
        // length and not written during the call.
        let peer_tag = unsafe { input(peer_tag, peer_tag_len) }?;
        let taken = handle.unconfirmed.take().ok_or(Error::InvalidParameter)?;
        let accepted = taken.confirm(peer_tag)?;
        // SAFETY: `out` is non-NULL and the caller guarantees one writable pointer.
        unsafe {
            write_handle(
                out,
                lc_pairing_confirmed_t {
                    confirmed: accepted,
                },
            );
        };
        Ok(())
    })())
}

/// Frees an unconfirmed handle, emptied or not; its secrets are zeroized. NULL is a no-op.
///
/// # Safety
///
/// `unconfirmed` must be NULL or a live unconfirmed handle of this library that is not used by
/// anyone during or after this call. A double free or a use after free is undefined
/// behaviour.
///
/// # Errors
///
/// None; the function returns nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_unconfirmed_free(unconfirmed: *mut lc_pairing_unconfirmed_t) {
    // SAFETY: the caller guarantees `unconfirmed` is NULL or a live handle freed only here.
    unsafe { free_handle(unconfirmed) };
}

/// Writes the XChaCha20-Poly1305 key for what this side sends, the peer's receive key, to
/// `*key`. Use it with `lc_aead_seal`. Not before the comparison code is accepted in a first
/// pairing.
///
/// # Safety
///
/// - `confirmed` must be a live confirmed handle, not used by another thread during the call.
/// - `key` must be valid for writes of `sizeof(lc_aead_key_t)` bytes; it is written only on
///   success.
/// - Overlap: `key` must not overlap the handle's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `confirmed` or `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_confirmed_send_key(
    confirmed: *const lc_pairing_confirmed_t,
    key: *mut lc_aead_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        // SAFETY: the caller guarantees `confirmed` is NULL or a live handle used only here.
        let handle = unsafe { handle_ref(confirmed) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, handle.confirmed.send_key().expose_secret()) };
        Ok(())
    })())
}

/// Writes the XChaCha20-Poly1305 key for what this side receives, the peer's send key, to
/// `*key`. Use it with `lc_aead_open`. Not before the comparison code is accepted in a first
/// pairing.
///
/// # Safety
///
/// - `confirmed` must be a live confirmed handle, not used by another thread during the call.
/// - `key` must be valid for writes of `sizeof(lc_aead_key_t)` bytes; it is written only on
///   success.
/// - Overlap: `key` must not overlap the handle's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `confirmed` or `key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_confirmed_receive_key(
    confirmed: *const lc_pairing_confirmed_t,
    key: *mut lc_aead_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(key)?;
        // SAFETY: the caller guarantees `confirmed` is NULL or a live handle used only here.
        let handle = unsafe { handle_ref(confirmed) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, handle.confirmed.receive_key().expose_secret()) };
        Ok(())
    })())
}

/// Writes the input for the application's comparison code, the same on both sides, to
/// `*secret`. Show only a code made from it, a long one.
///
/// # Safety
///
/// - `confirmed` must be a live confirmed handle, not used by another thread during the call.
/// - `secret` must be valid for writes of `sizeof(lc_pairing_comparison_secret_t)` bytes; it
///   is written only on success.
/// - Overlap: `secret` must not overlap the handle's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `confirmed` or `secret` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_confirmed_comparison_secret(
    confirmed: *const lc_pairing_confirmed_t,
    secret: *mut lc_pairing_comparison_secret_t,
) -> i32 {
    status((|| {
        let out = out_struct(secret)?;
        // SAFETY: the caller guarantees `confirmed` is NULL or a live handle used only here.
        let handle = unsafe { handle_ref(confirmed) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, handle.confirmed.comparison_secret().expose_secret()) };
        Ok(())
    })())
}

/// Writes the pre-shared key of a later reconnect, the same on both sides, to `*saved`. Store
/// it protected, and in a first pairing only after the comparison code is accepted.
///
/// # Safety
///
/// - `confirmed` must be a live confirmed handle, not used by another thread during the call.
/// - `saved` must be valid for writes of `sizeof(lc_pairing_saved_key_t)` bytes; it is written
///   only on success.
/// - Overlap: `saved` must not overlap the handle's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `confirmed` or `saved` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_confirmed_saved_key(
    confirmed: *const lc_pairing_confirmed_t,
    saved: *mut lc_pairing_saved_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(saved)?;
        // SAFETY: the caller guarantees `confirmed` is NULL or a live handle used only here.
        let handle = unsafe { handle_ref(confirmed) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, handle.confirmed.saved_key().expose_secret()) };
        Ok(())
    })())
}

/// Frees a confirmed handle; its keys and secrets are zeroized. NULL is a no-op.
///
/// # Safety
///
/// `confirmed` must be NULL or a live confirmed handle of this library that is not used by
/// anyone during or after this call. A double free or a use after free is undefined
/// behaviour.
///
/// # Errors
///
/// None; the function returns nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_pairing_confirmed_free(confirmed: *mut lc_pairing_confirmed_t) {
    // SAFETY: the caller guarantees `confirmed` is NULL or a live handle freed only here.
    unsafe { free_handle(confirmed) };
}
