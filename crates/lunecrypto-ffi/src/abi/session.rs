//! `lc_session_*`: end-to-end sessions (PQXDH, then the Olm Double Ratchet), over
//! `lunecrypto::session`. The first stateful family of the ABI: accounts and sessions are
//! opaque heap handles (D76).
//!
//! Handle rules (D76): a constructor writes `T **out` only on success and leaves the
//! caller's pointer untouched on failure (H1); `_free(NULL)` is a no-op, a double free or a
//! use after free is caller UB (H2); one handle must not be used by two threads at once,
//! distinct handles are independent and no global state exists (H3); calls that change a
//! handle take `T *`, readers take `const T *` (H4).
//!
//! Outputs whose length depends on secret state (plaintext, Olm-framed messages) follow the
//! bounded rule B3': R is an upper bound from public lengths, checked before any
//! cryptographic work, and success writes `n <= R` bytes with `*out_len = n`. Bundles have
//! exact public lengths (B3). An export's length is exact but known only once the envelope
//! is built: see `lc_session_account_export`.

use lunecrypto::aead::Key;
use lunecrypto::session::{self, Account, Bundle, IdentityKey, Session, TrustedIdentity};
use lunecrypto::{Error, SecretVec};

use super::types::{
    LC_SESSION_BUNDLE_LEN, LC_SESSION_LAST_RESORT_BUNDLE_LEN, LC_SESSION_MAX_BUNDLES,
    LC_SESSION_MESSAGE_MAX_OVERHEAD, lc_aead_key_t, lc_session_account_t, lc_session_fingerprint_t,
    lc_session_id_t, lc_session_identity_key_t, lc_session_t, lc_session_trusted_identity_t,
};
use super::{
    Fail, OutBuf, add_len, free_handle, handle_mut, handle_ref, input, out_handle, out_struct,
    read_struct, status, with_out, write_handle, write_struct,
};

/// The B3' bound of an encrypt: `plaintext_len + LC_SESSION_MESSAGE_MAX_OVERHEAD`.
fn message_bound(plaintext_len: usize) -> Result<usize, Error> {
    add_len(plaintext_len, LC_SESSION_MESSAGE_MAX_OVERHEAD)
}

/// Writes a decrypted plaintext under the B3' bound `bound` (the message length). A
/// plaintext is always shorter than the message that carried it, so this never refuses
/// after the handle changed; the check is kept so a broken proof fails closed.
fn write_plaintext(buf: &OutBuf, bound: usize, plaintext: &SecretVec) -> Result<(), Fail> {
    let bytes = plaintext.expose_secret();
    if bytes.len() > bound {
        return Err(Fail::Lib(Error::Rejected));
    }
    buf.write(bytes)
}

// ---- accounts -----------------------------------------------------------------------

/// Creates an account (an Ed25519 + X25519 identity, one signed prekey and one last-resort
/// PQ prekey) from the operating system's randomness and stores its handle in `*account`.
/// Free it with `lc_session_account_free`. NIST deprecated Ed25519 on 2026-12-30 and disallows
/// new signatures with it after 2027; ML-DSA is the replacement, which session identities do
/// not offer (`docs/guide/security.md`, "Moving sessions and groups off Ed25519").
///
/// # Safety
///
/// `account` must be valid for writes of one pointer. It is written only on success; on
/// failure `*account` keeps its value.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed.
/// - `LC_ERROR_INVALID_PARAMETER`: `account` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_generate(
    account: *mut *mut lc_session_account_t,
) -> i32 {
    status((|| {
        let out = out_handle(account)?;
        let account = Account::generate()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a pointer.
        unsafe { write_handle(out, lc_session_account_t { account }) };
        Ok(())
    })())
}

/// Frees an account handle; its private keys are zeroized. NULL is a no-op.
///
/// # Safety
///
/// `account` must be NULL or a live handle from `lc_session_account_generate` or
/// `lc_session_account_import` that is not used by anyone during or after this call. A
/// double free or a use after free is undefined behaviour.
///
/// # Errors
///
/// None; the function returns nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_free(account: *mut lc_session_account_t) {
    // SAFETY: the caller guarantees `account` is NULL or a live handle freed only here.
    unsafe { free_handle(account) };
}

/// Writes the account's identity key to `*identity_key`. Publish it, or its fingerprint,
/// for peers to verify out of band.
///
/// # Safety
///
/// - `account` must be a live account handle, not used by another thread during the call.
/// - `identity_key` must be valid for writes of `sizeof(lc_session_identity_key_t)` bytes;
///   it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `account` or `identity_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_identity_key(
    account: *const lc_session_account_t,
    identity_key: *mut lc_session_identity_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(identity_key)?;
        // SAFETY: the caller guarantees `account` is NULL or a live handle used only here.
        let account = unsafe { handle_ref(account) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, account.account.identity_key().as_bytes()) };
        Ok(())
    })())
}

/// Makes `n` one-time prekey bundles (1 to `LC_SESSION_MAX_BUNDLES`) and writes them back
/// to back to `out`: exactly `n * LC_SESSION_BUNDLE_LEN` bytes (R). Each carries the current
/// signed prekey, a fresh one-time key and a fresh one-time PQ prekey; publish them and
/// hand each out once. Store the account (`lc_session_account_export`) afterwards, or the
/// published bundles cannot be accepted after a restart.
///
/// Buffer protocol: on entry `*out_len` is the capacity of `out`. If it is below R, the
/// call returns `LC_ERROR_INVALID_PARAMETER` with `*out_len = R`, `out` untouched and the
/// account unchanged. On success exactly R bytes are written and `*out_len = R`. On any
/// other failure `out` is untouched, `*out_len = 0` and the account is unchanged.
///
/// # Safety
///
/// - `account` must be a live account handle, not used by another thread during the call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the account's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `account` or `out_len` is NULL, `n` is 0 or above
///   `LC_SESSION_MAX_BUNDLES`, the account would hold more than 2048 one-time keys of a
///   kind, `out` is NULL with a capacity of at least R, or the capacity is below R
///   (`*out_len = R`).
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is made.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_bundles(
    account: *mut lc_session_account_t,
    n: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `account` is NULL or a live handle used only here.
        let account = unsafe { handle_mut(account) }?;
        if n == 0 || n > LC_SESSION_MAX_BUNDLES {
            return Err(Fail::Lib(Error::InvalidParameter));
        }
        let needed = n
            .checked_mul(LC_SESSION_BUNDLE_LEN)
            .ok_or(Error::InvalidParameter)?;
        buf.require(needed)?;
        let bundles = account.account.bundles(n)?;
        let joined: Vec<u8> = bundles.concat();
        buf.write(&joined)
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Writes the last-resort bundle, exactly `LC_SESSION_LAST_RESORT_BUNDLE_LEN` bytes (R), to
/// `out`: the current signed prekey and the last-resort PQ prekey, no one-time key. Serve
/// it when no one-time bundle is left; messages to it are replay-checked.
///
/// Buffer protocol: as `lc_session_account_bundles` (the account is never changed).
///
/// # Safety
///
/// - `account` must be a live account handle, not used by another thread during the call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the account's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `account` or `out_len` is NULL, `out` is NULL with a
///   capacity of at least R, or the capacity is below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_last_resort_bundle(
    account: *const lc_session_account_t,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `account` is NULL or a live handle used only here.
        let account = unsafe { handle_ref(account) }?;
        buf.require(LC_SESSION_LAST_RESORT_BUNDLE_LEN)?;
        buf.write(&account.account.last_resort_bundle())
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Makes a new signed prekey and a new last-resort PQ prekey from the operating system's
/// randomness. The previous ones are kept (up to four generations) so messages to bundles
/// already handed out still arrive; publish fresh bundles afterwards. When the oldest
/// generation is dropped, the unused one-time keys of the bundles made under it go with it
/// (those bundles can no longer start a session), which frees room for new bundles.
///
/// # Safety
///
/// `account` must be a live account handle, not used by another thread during the call.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; the account is unchanged.
/// - `LC_ERROR_INVALID_PARAMETER`: `account` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_rotate_signed_prekeys(
    account: *mut lc_session_account_t,
) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `account` is NULL or a live handle used only here.
        let account = unsafe { handle_mut(account) }?;
        account.account.rotate_signed_prekeys()
    })())
}

/// Deletes every signed prekey generation but the current one (forward secrecy for the old
/// ones), and the unused one-time keys of the bundles made under them. Messages to bundles
/// of the old generations are refused from then on; one-time bundles made under the current
/// generation stay usable.
///
/// # Safety
///
/// `account` must be a live account handle, not used by another thread during the call.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `account` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_forget_previous_signed_prekeys(
    account: *mut lc_session_account_t,
) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `account` is NULL or a live handle used only here.
        let account = unsafe { handle_mut(account) }?;
        account.account.forget_previous_signed_prekeys();
        Ok(())
    })())
}

/// Writes to `*needs_rotation` whether a replay set of the current signed prekey is full:
/// last-resort messages are then refused until `lc_session_account_rotate_signed_prekeys`
/// runs.
///
/// # Safety
///
/// - `account` must be a live account handle, not used by another thread during the call.
/// - `needs_rotation` must be valid for writes of a `bool`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `account` or `needs_rotation` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_needs_rotation(
    account: *const lc_session_account_t,
    needs_rotation: *mut bool,
) -> i32 {
    status((|| {
        let out = out_struct(needs_rotation)?;
        // SAFETY: the caller guarantees `account` is NULL or a live handle used only here.
        let account = unsafe { handle_ref(account) }?;
        let value = account.account.needs_rotation();
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `bool`;
        // unaligned write, no reference to caller memory (D60 B5).
        unsafe { core::ptr::write_unaligned(out, value) };
        Ok(())
    })())
}

/// Accepts an initial message `message` sent to one of this account's bundles. On success
/// it stores the new session's handle in `*session`, the sender's identity key in `*peer`
/// and the first plaintext in `plaintext`. Check `*peer` against the identity you expect
/// before acting on the plaintext.
///
/// Accept is all-or-nothing: on any failure the account is unchanged, `*session` keeps its
/// value and `*peer` is untouched. On success the one-time keys the message used are
/// deleted (or, for a last-resort message, its ephemeral key is recorded), so the same
/// message is refused next time: replace the stored account export atomically before
/// acting on the plaintext.
///
/// Buffer protocol (D76 B3'): R = `message_len` (a plaintext is always shorter than its
/// message). On entry `*plaintext_len` is the capacity of `plaintext`. If it is below R,
/// the call returns `LC_ERROR_INVALID_PARAMETER` with `*plaintext_len = R` before any
/// cryptographic work. On success `n <= R` bytes are written and `*plaintext_len = n`. On
/// any other failure `plaintext` is untouched and `*plaintext_len = 0`.
///
/// # Safety
///
/// - `account` must be a live account handle, not used by another thread during the call.
/// - `message` must be NULL with length 0, or valid for reads of `message_len` bytes.
/// - `session` must be valid for writes of one pointer; `peer` for writes of
///   `sizeof(lc_session_identity_key_t)` bytes.
/// - `plaintext_len` must be valid for reads and writes of a `size_t`; `plaintext` must be
///   NULL or valid for writes of `*plaintext_len` bytes.
/// - Overlap: `plaintext` may overlap `message`, exactly or partially (the message is read
///   before anything is written). `session`, `peer` and `plaintext_len` must not overlap
///   each other, `plaintext`, `message` or the account's memory.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the message is malformed, not for this account, altered, a replay
///   or otherwise refused. One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `message`
///   with a non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R
///   (`*plaintext_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_accept(
    account: *mut lc_session_account_t,
    message: *const u8,
    message_len: usize,
    session: *mut *mut lc_session_t,
    peer: *mut lc_session_identity_key_t,
    plaintext: *mut u8,
    plaintext_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        let session_out = out_handle(session)?;
        let peer_out = out_struct(peer)?;
        // SAFETY: the caller guarantees `account` is NULL or a live handle used only here.
        let account = unsafe { handle_mut(account) }?;
        // SAFETY: the caller guarantees `message` is NULL with length 0, or readable for its
        // length and not written during the call except through `plaintext`.
        let message = unsafe { input(message, message_len) }?;
        let bound = message.len();
        buf.require_bound(bound)?;
        let accepted = account.account.accept(message)?;
        // Writes: the plaintext (the only one that checks anything), then the peer, then the
        // handle last (H1).
        write_plaintext(buf, bound, &accepted.plaintext)?;
        // SAFETY: `peer_out` is non-NULL and the caller guarantees one writable struct.
        unsafe { write_struct(peer_out, accepted.peer.as_bytes()) };
        // SAFETY: `session_out` is non-NULL and the caller guarantees one writable pointer.
        unsafe {
            write_handle(
                session_out,
                lc_session_t {
                    session: accepted.session,
                },
            );
        };
        Ok(())
    };
    // SAFETY: the caller guarantees the `(plaintext, plaintext_len)` rules of `with_out`.
    unsafe { with_out(plaintext, plaintext_len, body) }
}

/// Exports the account as an account envelope v1 encrypted under `key`, written to `out`
/// (R bytes, exact). Store it somewhere durable and replace the old copy atomically.
///
/// Buffer protocol: B3 with one difference. The envelope's length depends on how many keys
/// the account holds, which the ABI does not see, so the envelope is built first and its
/// length R checked after. If the capacity is below R the call returns
/// `LC_ERROR_INVALID_PARAMETER` with `*out_len = R`, `out` untouched; the account is never
/// changed by an export, so R stays the same until the account changes. On success exactly
/// R bytes are written and `*out_len = R`. On any other failure `out` is untouched and
/// `*out_len = 0`.
///
/// # Safety
///
/// - `account` must be a live account handle, not used by another thread during the call.
/// - `key` must be valid for reads of `sizeof(lc_aead_key_t)` bytes.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other, `key` or the account's
///   memory.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is written.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, or a capacity below R
///   (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_export(
    account: *const lc_session_account_t,
    key: *const lc_aead_key_t,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `account` is NULL or a live handle used only here.
        let account = unsafe { handle_ref(account) }?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let envelope = account.account.export(&Key::from_bytes(key.bytes))?;
        buf.require(envelope.len())?;
        buf.write(&envelope)
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Restores an account from an envelope made by `lc_session_account_export` under the same
/// `key` and stores its handle in `*account`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_aead_key_t)` bytes.
/// - `envelope` must be NULL with length 0, or valid for reads of `envelope_len` bytes.
/// - `account` must be valid for writes of one pointer. It is written only on success; on
///   failure `*account` keeps its value.
/// - Overlap: `account` must not overlap `key` or `envelope`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the key is wrong, or the envelope is malformed, altered or not an
///   account envelope. One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `envelope`
///   with a non-zero length, or a length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_account_import(
    key: *const lc_aead_key_t,
    envelope: *const u8,
    envelope_len: usize,
    account: *mut *mut lc_session_account_t,
) -> i32 {
    status((|| {
        let out = out_handle(account)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees `envelope` is NULL with length 0, or readable for
        // its length.
        let envelope = unsafe { input(envelope, envelope_len) }?;
        let account = Account::import(&Key::from_bytes(key.bytes), envelope)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a pointer.
        unsafe { write_handle(out, lc_session_account_t { account }) };
        Ok(())
    })())
}

// ---- identities and bundles ---------------------------------------------------------

/// Parses a bundle (checking its three signatures) and writes the identity key inside it to
/// `*identity_key`. Compare its fingerprint with the one the peer gave you out of band
/// before passing it to `lc_session_initiate` as a trusted identity.
///
/// # Safety
///
/// - `bundle` must be NULL with length 0, or valid for reads of `bundle_len` bytes.
/// - `identity_key` must be valid for writes of `sizeof(lc_session_identity_key_t)` bytes;
///   it is written only on success and must not overlap `bundle`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the bundle is malformed or a signature does not verify.
/// - `LC_ERROR_INVALID_PARAMETER`: `identity_key` is NULL, `bundle` is NULL with a non-zero
///   length, or a length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_bundle_identity_key(
    bundle: *const u8,
    bundle_len: usize,
    identity_key: *mut lc_session_identity_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(identity_key)?;
        // SAFETY: the caller guarantees `bundle` is NULL with length 0, or readable for its
        // length.
        let bundle = unsafe { input(bundle, bundle_len) }?;
        let identity = *Bundle::parse(bundle)?.identity_key();
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, identity.as_bytes()) };
        Ok(())
    })())
}

/// Writes the fingerprint of `identity_key` (`SHA-256("lunecrypto-pqxdh-v1 fingerprint" ||
/// identity key)`) to `*fingerprint`. Compare it with the peer over a channel the server
/// does not control.
///
/// # Safety
///
/// - `identity_key` must be valid for reads of `sizeof(lc_session_identity_key_t)` bytes.
/// - `fingerprint` must be valid for writes of `sizeof(lc_session_fingerprint_t)` bytes; it
///   is written only on success and must not overlap `identity_key`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `identity_key` does not start with the identity type byte `0x03`.
/// - `LC_ERROR_INVALID_PARAMETER`: `identity_key` or `fingerprint` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_identity_fingerprint(
    identity_key: *const lc_session_identity_key_t,
    fingerprint: *mut lc_session_fingerprint_t,
) -> i32 {
    status((|| {
        let out = out_struct(fingerprint)?;
        // SAFETY: the caller guarantees `identity_key` is NULL or readable for one struct.
        let key = unsafe { read_struct(identity_key) }?;
        let key = IdentityKey::from_bytes(&key.bytes)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, &session::identity_fingerprint(&key)) };
        Ok(())
    })())
}

/// Writes the session id of an initial message to `*session_id`, for routing it to an
/// existing session (`lc_session_session_id` gives the same id on both sides). The box is
/// not opened.
///
/// # Safety
///
/// - `message` must be NULL with length 0, or valid for reads of `message_len` bytes.
/// - `session_id` must be valid for writes of `sizeof(lc_session_id_t)` bytes; it is
///   written only on success and must not overlap `message`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: `message` is not a well-formed initial message (a normal message
///   carries no session id).
/// - `LC_ERROR_INVALID_PARAMETER`: `session_id` is NULL, `message` is NULL with a non-zero
///   length, or a length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_message_session_id(
    message: *const u8,
    message_len: usize,
    session_id: *mut lc_session_id_t,
) -> i32 {
    status((|| {
        let out = out_struct(session_id)?;
        // SAFETY: the caller guarantees `message` is NULL with length 0, or readable for its
        // length.
        let message = unsafe { input(message, message_len) }?;
        let id = session::message_session_id(message)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, &id) };
        Ok(())
    })())
}

// ---- sessions -----------------------------------------------------------------------

/// Starts a session with the owner of `bundle`, from `account`'s identity, and encrypts the
/// first `plaintext`. Stores the session's handle in `*session` and writes the initial
/// message to `message`. `trusted` is the peer's identity key as you verified it out of
/// band; the call is refused unless the bundle carries exactly that key. The account is not
/// changed.
///
/// Buffer protocol (D76 B3'): R = `plaintext_len + LC_SESSION_MESSAGE_MAX_OVERHEAD`. On
/// entry `*message_len` is the capacity of `message`. If it is below R, the call returns
/// `LC_ERROR_INVALID_PARAMETER` with `*message_len = R` before any cryptographic work. On
/// success `n <= R` bytes are written and `*message_len = n`. On any other failure
/// `message` is untouched, `*message_len = 0` and `*session` keeps its value.
///
/// # Safety
///
/// - `account` must be a live account handle, not used by another thread during the call.
/// - `bundle` and `plaintext` must each be NULL with length 0, or valid for reads of their
///   length.
/// - `trusted` must be valid for reads of `sizeof(lc_session_trusted_identity_t)` bytes.
/// - `session` must be valid for writes of one pointer.
/// - `message_len` must be valid for reads and writes of a `size_t`; `message` must be
///   NULL or valid for writes of `*message_len` bytes.
/// - Overlap: `message` may overlap `bundle` or `plaintext`, exactly or partially (every
///   input is read before anything is written). `session` and `message_len` must not
///   overlap each other, `message`, any input or the account's memory.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the bundle is malformed, a signature does not verify, `trusted` is
///   not a valid identity key, or the bundle's identity is not `trusted`.
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is written.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL input with a
///   non-zero length, a length above `PTRDIFF_MAX`, R overflowing, or a capacity below R
///   (`*message_len = R`).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn lc_session_initiate(
    account: *const lc_session_account_t,
    bundle: *const u8,
    bundle_len: usize,
    trusted: *const lc_session_trusted_identity_t,
    plaintext: *const u8,
    plaintext_len: usize,
    session: *mut *mut lc_session_t,
    message: *mut u8,
    message_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        let session_out = out_handle(session)?;
        // SAFETY: the caller guarantees `account` is NULL or a live handle used only here.
        let account = unsafe { handle_ref(account) }?;
        // SAFETY: the caller guarantees `trusted` is NULL or readable for one struct.
        let trusted = unsafe { read_struct(trusted) }?;
        // SAFETY: the caller guarantees each input is NULL with length 0, or readable for
        // its length and not written during the call except through `message`.
        let bundle = unsafe { input(bundle, bundle_len) }?;
        // SAFETY: as above.
        let plaintext = unsafe { input(plaintext, plaintext_len) }?;
        buf.require_bound(message_bound(plaintext.len())?)?;
        let trusted = TrustedIdentity::from_verified(IdentityKey::from_bytes(&trusted.bytes)?);
        let bundle = Bundle::parse(bundle)?;
        let (started, first) = Session::initiate(&account.account, &bundle, &trusted, plaintext)?;
        buf.write(&first)?;
        // SAFETY: `session_out` is non-NULL and the caller guarantees one writable pointer.
        unsafe { write_handle(session_out, lc_session_t { session: started }) };
        Ok(())
    };
    // SAFETY: the caller guarantees the `(message, message_len)` rules of `with_out`.
    unsafe { with_out(message, message_len, body) }
}

/// Frees a session handle; its ratchet keys are zeroized. NULL is a no-op.
///
/// # Safety
///
/// `session` must be NULL or a live handle from `lc_session_initiate`,
/// `lc_session_account_accept` or `lc_session_import` that is not used by anyone during or
/// after this call. A double free or a use after free is undefined behaviour.
///
/// # Errors
///
/// None; the function returns nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_free(session: *mut lc_session_t) {
    // SAFETY: the caller guarantees `session` is NULL or a live handle freed only here.
    unsafe { free_handle(session) };
}

/// Encrypts `plaintext` for the peer and writes the message to `message`. Until the
/// initiator has decrypted a reply, its messages are initial messages (the key-agreement
/// header and a box), so a lost first message does not break the session. Store the
/// session (`lc_session_export`) after every call.
///
/// Buffer protocol (D76 B3'): R = `plaintext_len + LC_SESSION_MESSAGE_MAX_OVERHEAD`. On
/// entry `*message_len` is the capacity of `message`. If it is below R, the call returns
/// `LC_ERROR_INVALID_PARAMETER` with `*message_len = R`, before any cryptographic work and
/// with the session unchanged. On success `n <= R` bytes are written and
/// `*message_len = n`. On any other failure `message` is untouched and `*message_len = 0`.
///
/// # Safety
///
/// - `session` must be a live session handle, not used by another thread during the call.
/// - `plaintext` must be NULL with length 0, or valid for reads of `plaintext_len` bytes.
/// - `message_len` must be valid for reads and writes of a `size_t`; `message` must be
///   NULL or valid for writes of `*message_len` bytes.
/// - Overlap: `message` may overlap `plaintext`, exactly or partially. `message_len` must
///   not overlap `message`, `plaintext` or the session's memory.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; the session is unchanged.
/// - `LC_ERROR_REJECTED`: the ratchet refused to encrypt.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `plaintext`
///   with a non-zero length, a length above `PTRDIFF_MAX`, R overflowing, or a capacity
///   below R (`*message_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_encrypt(
    session: *mut lc_session_t,
    plaintext: *const u8,
    plaintext_len: usize,
    message: *mut u8,
    message_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `session` is NULL or a live handle used only here.
        let session = unsafe { handle_mut(session) }?;
        // SAFETY: the caller guarantees `plaintext` is NULL with length 0, or readable for
        // its length and not written during the call except through `message`.
        let plaintext = unsafe { input(plaintext, plaintext_len) }?;
        buf.require_bound(message_bound(plaintext.len())?)?;
        let sent = session.session.encrypt(plaintext)?;
        buf.write(&sent)
    };
    // SAFETY: the caller guarantees the `(message, message_len)` rules of `with_out`.
    unsafe { with_out(message, message_len, body) }
}

/// Decrypts a message from the peer (an initial message of this session on the responder
/// side, or a normal message) and writes the plaintext to `plaintext`. Store the session
/// (`lc_session_export`) after every call.
///
/// Buffer protocol (D76 B3'): R = `message_len` (a plaintext is always shorter than its
/// message). On entry `*plaintext_len` is the capacity of `plaintext`. If it is below R,
/// the call returns `LC_ERROR_INVALID_PARAMETER` with `*plaintext_len = R`, before any
/// cryptographic work and with the session unchanged. On success `n <= R` bytes are
/// written and `*plaintext_len = n`. On any other failure `plaintext` is untouched and
/// `*plaintext_len = 0`.
///
/// # Safety
///
/// - `session` must be a live session handle, not used by another thread during the call.
/// - `message` must be NULL with length 0, or valid for reads of `message_len` bytes.
/// - `plaintext_len` must be valid for reads and writes of a `size_t`; `plaintext` must be
///   NULL or valid for writes of `*plaintext_len` bytes.
/// - Overlap: `plaintext` may overlap `message`, exactly or partially (decrypting in place
///   is allowed). `plaintext_len` must not overlap `plaintext`, `message` or the session's
///   memory.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the message is malformed, not for this session, altered or a
///   replay. One opaque error. Do not rely on the session being byte-for-byte unchanged
///   after a refused message (see the Rust `Session::decrypt`).
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `message`
///   with a non-zero length, a length above `PTRDIFF_MAX`, or a capacity below R
///   (`*plaintext_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_decrypt(
    session: *mut lc_session_t,
    message: *const u8,
    message_len: usize,
    plaintext: *mut u8,
    plaintext_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `session` is NULL or a live handle used only here.
        let session = unsafe { handle_mut(session) }?;
        // SAFETY: the caller guarantees `message` is NULL with length 0, or readable for its
        // length and not written during the call except through `plaintext`.
        let message = unsafe { input(message, message_len) }?;
        let bound = message.len();
        buf.require_bound(bound)?;
        let opened = session.session.decrypt(message)?;
        write_plaintext(buf, bound, &opened)
    };
    // SAFETY: the caller guarantees the `(plaintext, plaintext_len)` rules of `with_out`.
    unsafe { with_out(plaintext, plaintext_len, body) }
}

/// Writes the session id to `*session_id`; equal on both sides, and equal to
/// `lc_session_message_session_id` of the session's initial messages.
///
/// # Safety
///
/// - `session` must be a live session handle, not used by another thread during the call.
/// - `session_id` must be valid for writes of `sizeof(lc_session_id_t)` bytes; it is
///   written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `session` or `session_id` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_session_id(
    session: *const lc_session_t,
    session_id: *mut lc_session_id_t,
) -> i32 {
    status((|| {
        let out = out_struct(session_id)?;
        // SAFETY: the caller guarantees `session` is NULL or a live handle used only here.
        let session = unsafe { handle_ref(session) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, &session.session.session_id()) };
        Ok(())
    })())
}

/// Writes the peer's identity key to `*identity_key`.
///
/// # Safety
///
/// - `session` must be a live session handle, not used by another thread during the call.
/// - `identity_key` must be valid for writes of `sizeof(lc_session_identity_key_t)` bytes;
///   it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `session` or `identity_key` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_peer_identity(
    session: *const lc_session_t,
    identity_key: *mut lc_session_identity_key_t,
) -> i32 {
    status((|| {
        let out = out_struct(identity_key)?;
        // SAFETY: the caller guarantees `session` is NULL or a live handle used only here.
        let session = unsafe { handle_ref(session) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for one struct.
        unsafe { write_struct(out, session.session.peer_identity().as_bytes()) };
        Ok(())
    })())
}

/// Exports the session as a session envelope v1 encrypted under `key`, written to `out`
/// (R bytes, exact). Replace the stored copy atomically after every encrypt and decrypt:
/// restoring an older copy repeats message keys.
///
/// Buffer protocol: as `lc_session_account_export` (the envelope is built first, then its
/// length R checked; an export never changes the session, so R stays the same until the
/// session changes).
///
/// # Safety
///
/// - `session` must be a live session handle, not used by another thread during the call.
/// - `key` must be valid for reads of `sizeof(lc_aead_key_t)` bytes.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or
///   valid for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other, `key` or the session's
///   memory.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is written.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, or a capacity below R
///   (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_export(
    session: *const lc_session_t,
    key: *const lc_aead_key_t,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `session` is NULL or a live handle used only here.
        let session = unsafe { handle_ref(session) }?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let envelope = session.session.export(&Key::from_bytes(key.bytes))?;
        buf.require(envelope.len())?;
        buf.write(&envelope)
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Restores a session from an envelope made by `lc_session_export` under the same `key`
/// and stores its handle in `*session`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_aead_key_t)` bytes.
/// - `envelope` must be NULL with length 0, or valid for reads of `envelope_len` bytes.
/// - `session` must be valid for writes of one pointer. It is written only on success; on
///   failure `*session` keeps its value.
/// - Overlap: `session` must not overlap `key` or `envelope`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the key is wrong, or the envelope is malformed, altered or not a
///   session envelope. One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `envelope`
///   with a non-zero length, or a length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_session_import(
    key: *const lc_aead_key_t,
    envelope: *const u8,
    envelope_len: usize,
    session: *mut *mut lc_session_t,
) -> i32 {
    status((|| {
        let out = out_handle(session)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees `envelope` is NULL with length 0, or readable for
        // its length.
        let envelope = unsafe { input(envelope, envelope_len) }?;
        let restored = Session::import(&Key::from_bytes(key.bytes), envelope)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a pointer.
        unsafe { write_handle(out, lc_session_t { session: restored }) };
        Ok(())
    })())
}
