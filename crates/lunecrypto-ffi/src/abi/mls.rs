//! `lc_mls_*`: MLS groups (RFC 9420), over `lunecrypto::mls`. Three opaque handles (D92):
//! `lc_mls_client_t` (one identity and its unused key packages), `lc_mls_group_t` (one
//! member's state of one group) and `lc_mls_pending_join_t` (a Welcome not yet accepted).
//!
//! Handle rules (D76): a constructor writes `T **out` only on success and leaves the
//! caller's pointer untouched on failure (H1); `_free(NULL)` is a no-op, a double free or a
//! use after free is caller UB (H2); one handle must not be used by two threads at once,
//! distinct handles are independent and no global state exists (H3); calls that change a
//! handle take `T *`, readers take `const T *` (H4).
//!
//! Outbox (D92): a call that advances state and produces bytes (key packages, a commit and
//! its Welcome, an application message, a decrypted plaintext) stores them in its handle's
//! outbox and returns only a status. `lc_mls_client_output_count`/`lc_mls_group_output_count`
//! say how many items there are, and `lc_mls_client_output`/`lc_mls_group_output` copy item
//! `i` out under B3: exact length, a short capacity is `LC_ERROR_INVALID_PARAMETER` with
//! `*out_len` = the length and nothing written. Reading an item never runs cryptography, so a
//! retry with a larger buffer returns the same bytes. A producing call that succeeds replaces
//! the whole outbox; one that fails leaves it as it was. The outbox is zeroized when replaced
//! and when the handle is freed.
//!
//! Views (D92): members, the inviter, the sender of a processed message and the staged
//! commit's lists come through index getters into `lc_mls_member_t` (leaf index, fingerprint,
//! signature key), each with a B3 identity getter. Fingerprint lists are
//! `const uint8_t (*)[32]` with a count.

use core::cell::RefCell;

use lunecrypto::Error;
use lunecrypto::aead::Key;
use lunecrypto::mls::{
    self, Client, CommitView, Group, Member, Processed, Suite, TrustedKeyPackage,
};
use zeroize::Zeroizing;

use super::types::{
    LC_MLS_FINGERPRINT_LEN, LC_MLS_PROCESSED_APPLICATION, LC_MLS_PROCESSED_COMMIT,
    LC_MLS_PROCESSED_PROPOSAL, LC_MLS_SIGNATURE_KEY_LEN, LC_MLS_STAGED_ADDED,
    LC_MLS_STAGED_CHANGED, LC_MLS_STAGED_REMOVED, LC_MLS_SUITE_X25519_AES128GCM_SHA256_ED25519,
    LC_MLS_SUITE_X25519_CHACHA20POLY1305_SHA256_ED25519, Outbox, lc_aead_key_t, lc_mls_client_t,
    lc_mls_group_t, lc_mls_key_package_info_t, lc_mls_member_t, lc_mls_pending_join_t,
    lc_mls_processed_t, lc_mls_suite_t,
};
use super::{
    Fail, OutBuf, free_handle, handle_mut, handle_ref, input, input_array, input_list, out_handle,
    out_struct, read_struct, status, with_out, write_handle, write_struct, write_value,
};

/// Writes public bytes whose length is known before the write (B3, exact).
fn write_exact(buf: &OutBuf, bytes: &[u8]) -> Result<(), Fail> {
    buf.require(bytes.len())?;
    buf.write(bytes)
}

/// The suite of an RFC 9420 code point; anything but `0x0001` and `0x0003` is a caller
/// mistake.
const fn suite_of(id: lc_mls_suite_t) -> Result<Suite, Error> {
    match id {
        LC_MLS_SUITE_X25519_AES128GCM_SHA256_ED25519 => Ok(Suite::X25519Aes128GcmSha256Ed25519),
        LC_MLS_SUITE_X25519_CHACHA20POLY1305_SHA256_ED25519 => {
            Ok(Suite::X25519ChaCha20Poly1305Sha256Ed25519)
        }
        _ => Err(Error::InvalidParameter),
    }
}

/// Item `i` of a member list; out of range is a caller mistake.
fn member_at(members: &[Member], i: usize) -> Result<&Member, Error> {
    members.get(i).ok_or(Error::InvalidParameter)
}

/// Moves produced bytes into zeroizing outbox items.
fn items(produced: impl IntoIterator<Item = Vec<u8>>) -> Vec<Zeroizing<Vec<u8>>> {
    produced.into_iter().map(Zeroizing::new).collect()
}

/// The outbox items of an outgoing commit: the commit, then the Welcome if there is one.
fn outgoing_items(out: &mls::Outgoing) -> Vec<Zeroizing<Vec<u8>>> {
    let mut items = vec![Zeroizing::new(out.commit().to_vec())];
    if let Some(welcome) = out.welcome() {
        items.push(Zeroizing::new(welcome.to_vec()));
    }
    items
}

impl lc_mls_group_t {
    /// A new group handle with an empty outbox and no staged commit.
    fn new(group: Group) -> Self {
        Self {
            group,
            outbox: Outbox::default(),
            staged: None,
            members: RefCell::new(None),
        }
    }

    /// Drops the cached member list. Every call that can change the group's state (and so its
    /// members) calls this first; a refused call that changed nothing loses the cache too,
    /// which costs one recomputation and shows nothing stale.
    fn forget_members(&mut self) {
        *self.members.get_mut() = None;
    }

    /// Runs `f` over the current member list, computing it on the first read after a change
    /// (`Group::members` walks the tree and hashes every member, so the getters of one roster
    /// read share one computation).
    fn with_members<T, E: From<Error>>(
        &self,
        f: impl FnOnce(&[Member]) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut cache = self.members.borrow_mut();
        if cache.is_none() {
            *cache = Some(self.group.members()?);
        }
        match cache.as_deref() {
            Some(members) => f(members),
            None => Err(Error::InvalidParameter.into()),
        }
    }

    /// Drops the cached view once the group no longer holds a staged commit (merged,
    /// discarded, or dropped by a failed merge).
    fn sync_staged(&mut self) {
        if !self.group.has_staged_commit() {
            self.staged = None;
        }
    }

    /// The staged commit's view; no staged commit is a caller mistake.
    fn staged_view(&self) -> Result<&CommitView, Error> {
        match &self.staged {
            Some(view) if self.group.has_staged_commit() => Ok(view),
            _ => Err(Error::InvalidParameter),
        }
    }

    /// One list of the staged commit (`LC_MLS_STAGED_*`).
    fn staged_list(&self, list: u32) -> Result<&[Member], Error> {
        let view = self.staged_view()?;
        match list {
            LC_MLS_STAGED_ADDED => Ok(view.added()),
            LC_MLS_STAGED_CHANGED => Ok(view.changed()),
            LC_MLS_STAGED_REMOVED => Ok(view.removed()),
            _ => Err(Error::InvalidParameter),
        }
    }
}

// ---- outbox (D92) ------------------------------------------------------------------------

/// Writes the number of items in the client's outbox to `*count`: after
/// `lc_mls_client_key_packages`, one per key package.
///
/// # Safety
///
/// - `client` must be a live client handle, not used by another thread during the call.
/// - `count` must be valid for writes of a `size_t`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `client` or `count` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_output_count(
    client: *const lc_mls_client_t,
    count: *mut usize,
) -> i32 {
    status((|| {
        let out = out_struct(count)?;
        // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
        let client = unsafe { handle_ref(client) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `size_t`.
        unsafe { write_value(out, client.outbox.count()) };
        Ok(())
    })())
}

/// Copies item `i` of the client's outbox to `out`. The item is stored bytes: reading it
/// again, with any buffer, gives the same bytes and runs no cryptography.
///
/// Buffer protocol (B3): R is the item's length. On entry `*out_len` is the capacity of
/// `out`. If it is below R, the call returns `LC_ERROR_INVALID_PARAMETER` with
/// `*out_len = R` and `out` untouched. On success exactly R bytes are written and
/// `*out_len = R`. On any other failure `out` is untouched and `*out_len = 0`.
///
/// # Safety
///
/// - `client` must be a live client handle, not used by another thread during the call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the client's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `client` or `out_len` is NULL, `i` is not below the
///   output count, `out` is NULL with a capacity of at least R, or the capacity is below R
///   (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_output(
    client: *const lc_mls_client_t,
    i: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
        let client = unsafe { handle_ref(client) }?;
        let item = client.outbox.item(i).ok_or(Error::InvalidParameter)?;
        write_exact(buf, item)
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Writes the number of items in the group's outbox to `*count`: 1 (the commit) after
/// `lc_mls_group_remove` and `lc_mls_group_self_update`, 2 (the commit, then the Welcome)
/// after `lc_mls_group_add`, 1 (the message) after `lc_mls_group_encrypt`, and after
/// `lc_mls_group_process` 1 (the plaintext) for an application message, 0 otherwise.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `count` must be valid for writes of a `size_t`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `count` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_output_count(
    group: *const lc_mls_group_t,
    count: *mut usize,
) -> i32 {
    status((|| {
        let out = out_struct(count)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `size_t`.
        unsafe { write_value(out, group.outbox.count()) };
        Ok(())
    })())
}

/// Copies item `i` of the group's outbox to `out` (see `lc_mls_group_output_count` for what
/// each item is). The item is stored bytes: reading it again, with any buffer, gives the
/// same bytes and runs no cryptography. A plaintext item stays in the outbox, zeroized,
/// until the next producing call succeeds or the group is freed.
///
/// Buffer protocol: as `lc_mls_client_output`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the group's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `out_len` is NULL, `i` is not below the
///   output count, `out` is NULL with a capacity of at least R, or the capacity is below R
///   (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_output(
    group: *const lc_mls_group_t,
    i: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        let item = group.outbox.item(i).ok_or(Error::InvalidParameter)?;
        write_exact(buf, item)
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

// ---- free functions --------------------------------------------------------------------

/// Writes the member fingerprint of `identity` and the Ed25519 key `signature_key` to
/// `*fingerprint`: `SHA-256("lunecrypto-mls-member-v1" || u32be(len identity) || identity ||
/// u16be(0x0807) || key)`. Publish yours, or show it, so other members can pass it to the
/// trust checks.
///
/// # Safety
///
/// - `identity` must be NULL with length 0, or valid for reads of `identity_len` bytes.
/// - `signature_key` must be valid for reads of 32 bytes.
///   ISO C before C23 does not convert `uint8_t (*)[32]` to `const uint8_t (*)[32]`
///   implicitly (GCC's `-pedantic` warns): declare the array `const` or cast.
/// - `fingerprint` must be valid for writes of 32 bytes; it is written only on success and
///   must not overlap an input.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `signature_key` or `fingerprint` is NULL, `identity` is
///   NULL with a non-zero length, or a length above `PTRDIFF_MAX` (or above `UINT32_MAX`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_member_fingerprint(
    identity: *const u8,
    identity_len: usize,
    signature_key: *const [u8; LC_MLS_SIGNATURE_KEY_LEN],
    fingerprint: *mut [u8; LC_MLS_FINGERPRINT_LEN],
) -> i32 {
    status((|| {
        let out = out_struct(fingerprint)?;
        // SAFETY: the caller guarantees `signature_key` is NULL or readable for 32 bytes.
        let key = unsafe { read_struct(signature_key) }?;
        // SAFETY: the caller guarantees `identity` is NULL with length 0, or readable for
        // its length.
        let identity = unsafe { input(identity, identity_len) }?;
        let value = mls::member_fingerprint(identity, &key)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for 32 bytes.
        unsafe { write_struct(out, &value) };
        Ok(())
    })())
}

/// Parses and validates a key package (an RFC 9420 `MLSMessage`: size cap 1 MiB,
/// self-signature, leaf signature, lifetime against the clock, version, supported suite,
/// Basic credential with an Ed25519 key) and writes what it claims to `*info`. Not yet
/// trusted: compare `info->fingerprint` with one learned out of band; `lc_mls_group_add`
/// does that with the fingerprint you pass it. The identity comes from
/// `lc_mls_key_package_identity`.
///
/// # Safety
///
/// - `key_package` must be NULL with length 0, or valid for reads of `key_package_len`
///   bytes.
/// - `info` must be valid for writes of `sizeof(lc_mls_key_package_info_t)` bytes; it is
///   written only on success and must not overlap `key_package`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: any parse or validation failure. One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: `info` is NULL, `key_package` is NULL with a non-zero
///   length, or a length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_parse_key_package(
    key_package: *const u8,
    key_package_len: usize,
    info: *mut lc_mls_key_package_info_t,
) -> i32 {
    status((|| {
        let out = out_struct(info)?;
        // SAFETY: the caller guarantees `key_package` is NULL with length 0, or readable for
        // its length.
        let key_package = unsafe { input(key_package, key_package_len) }?;
        let parsed = mls::parse_key_package(key_package)?;
        let value = lc_mls_key_package_info_t {
            fingerprint: parsed.fingerprint(),
            signature_key: *parsed.signature_key(),
            suite: parsed.suite().id(),
        };
        // SAFETY: `out` is non-NULL and the caller guarantees one writable struct.
        unsafe { write_value(out, value) };
        Ok(())
    })())
}

/// Parses and validates a key package as `lc_mls_parse_key_package` does and writes its
/// identity (the Basic credential's bytes) to `out`.
///
/// Buffer protocol (B3): R is the identity's length, known once the key package is parsed.
/// If the capacity is below R the call returns `LC_ERROR_INVALID_PARAMETER` with
/// `*out_len = R`, `out` untouched. On success exactly R bytes are written and
/// `*out_len = R`. On any other failure `out` is untouched and `*out_len = 0`.
///
/// # Safety
///
/// - `key_package` must be NULL with length 0, or valid for reads of `key_package_len`
///   bytes.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` may overlap `key_package` (it is read first); `out_len` must not
///   overlap `out` or `key_package`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: any parse or validation failure. One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: `out_len` is NULL, `key_package` is NULL with a non-zero
///   length, a length above `PTRDIFF_MAX`, `out` is NULL with a capacity of at least R, or
///   the capacity is below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_key_package_identity(
    key_package: *const u8,
    key_package_len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `key_package` is NULL with length 0, or readable for
        // its length and not written during the call except through `out`.
        let key_package = unsafe { input(key_package, key_package_len) }?;
        let parsed = mls::parse_key_package(key_package)?;
        let identity = parsed.identity().to_vec();
        write_exact(buf, &identity)
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

// ---- clients ---------------------------------------------------------------------------

/// Creates a client for the application identity `identity` (1 to 1024 bytes) with a fresh
/// Ed25519 signing key from the operating system's randomness, and stores its handle in
/// `*client`. Free it with `lc_mls_client_free`. NIST deprecated Ed25519 on 2026-12-30 and
/// disallows new signatures with it after 2027; ML-DSA is the replacement, which MLS here does
/// not offer (`docs/guide/security.md`, "Moving sessions and groups off Ed25519").
///
/// # Safety
///
/// - `identity` must be NULL with length 0, or valid for reads of `identity_len` bytes.
/// - `client` must be valid for writes of one pointer. It is written only on success; on
///   failure `*client` keeps its value.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed.
/// - `LC_ERROR_INVALID_PARAMETER`: `client` is NULL, `identity` is NULL with a non-zero
///   length, or the identity is empty or longer than 1024 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_generate(
    identity: *const u8,
    identity_len: usize,
    client: *mut *mut lc_mls_client_t,
) -> i32 {
    status((|| {
        let out = out_handle(client)?;
        // SAFETY: the caller guarantees `identity` is NULL with length 0, or readable for its
        // length.
        let identity = unsafe { input(identity, identity_len) }?;
        let made = Client::generate(identity)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a pointer.
        unsafe {
            write_handle(
                out,
                lc_mls_client_t {
                    client: made,
                    outbox: Outbox::default(),
                },
            );
        };
        Ok(())
    })())
}

/// Frees a client handle; its signing key, its key packages' private keys and its outbox
/// are zeroized. NULL is a no-op.
///
/// # Safety
///
/// `client` must be NULL or a live handle from `lc_mls_client_generate` or
/// `lc_mls_client_import` that is not used by anyone during or after this call. A double
/// free or a use after free is undefined behaviour.
///
/// # Errors
///
/// None; the function returns nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_free(client: *mut lc_mls_client_t) {
    // SAFETY: the caller guarantees `client` is NULL or a live handle freed only here.
    unsafe { free_handle(client) };
}

/// Writes the client's application identity to `out`.
///
/// Buffer protocol (B3): R is the identity's length. Below R: `LC_ERROR_INVALID_PARAMETER`
/// with `*out_len = R`, `out` untouched. On success exactly R bytes and `*out_len = R`.
///
/// # Safety
///
/// - `client` must be a live client handle, not used by another thread during the call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the client's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `client` or `out_len` is NULL, `out` is NULL with a
///   capacity of at least R, or the capacity is below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_identity(
    client: *const lc_mls_client_t,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
        let client = unsafe { handle_ref(client) }?;
        write_exact(buf, client.client.identity())
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Writes the client's member fingerprint to `*fingerprint`: what the other members compare
/// before adding it or accepting a Welcome it sent. Share it out of band.
///
/// # Safety
///
/// - `client` must be a live client handle, not used by another thread during the call.
/// - `fingerprint` must be valid for writes of 32 bytes; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `client` or `fingerprint` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_fingerprint(
    client: *const lc_mls_client_t,
    fingerprint: *mut [u8; LC_MLS_FINGERPRINT_LEN],
) -> i32 {
    status((|| {
        let out = out_struct(fingerprint)?;
        // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
        let client = unsafe { handle_ref(client) }?;
        let value = client.client.fingerprint()?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for 32 bytes.
        unsafe { write_struct(out, &value) };
        Ok(())
    })())
}

/// The body of both key-package calls.
fn key_packages(client: &mut lc_mls_client_t, suite: Suite, n: usize) -> Result<(), Error> {
    if n == 0 {
        return Err(Error::InvalidParameter);
    }
    let made = client.client.key_packages_for_suite(suite, n)?;
    client.outbox.replace(items(made), None);
    Ok(())
}

/// Makes `n` (at least 1) one-time key packages in the default suite (`0x0003`) and puts
/// them in the client's outbox, one item each, as RFC 9420 `MLSMessage` bytes to publish.
/// Each stays in the client until a Welcome uses it or
/// `lc_mls_client_forget_key_packages_before` deletes it; it is valid from one hour before
/// it is made for about 84 days. Store the client (`lc_mls_client_export`) afterwards, or
/// the published key packages cannot be joined after a restart.
///
/// # Safety
///
/// `client` must be a live client handle, not used by another thread during the call.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `client` is NULL, `n` is 0, or the client would hold
///   more than 2048 unused key packages. Nothing is made; the outbox is unchanged.
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is made.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_key_packages(client: *mut lc_mls_client_t, n: usize) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
        let client = unsafe { handle_mut(client) }?;
        key_packages(client, Suite::default(), n)
    })())
}

/// `lc_mls_client_key_packages` in `suite` (`LC_MLS_SUITE_*`): only to join a group that
/// uses `0x0001`.
///
/// # Safety
///
/// `client` must be a live client handle, not used by another thread during the call.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: as `lc_mls_client_key_packages`, or `suite` is not
///   `0x0001` or `0x0003`.
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is made.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_key_packages_for_suite(
    client: *mut lc_mls_client_t,
    suite: lc_mls_suite_t,
    n: usize,
) -> i32 {
    status((|| {
        let suite = suite_of(suite)?;
        // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
        let client = unsafe { handle_mut(client) }?;
        key_packages(client, suite, n)
    })())
}

/// Writes the number of unused key packages the client holds to `*count`.
///
/// # Safety
///
/// - `client` must be a live client handle, not used by another thread during the call.
/// - `count` must be valid for writes of a `size_t`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `client` or `count` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_key_package_count(
    client: *const lc_mls_client_t,
    count: *mut usize,
) -> i32 {
    status((|| {
        let out = out_struct(count)?;
        // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
        let client = unsafe { handle_ref(client) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `size_t`.
        unsafe { write_value(out, client.client.key_package_count()) };
        Ok(())
    })())
}

/// Deletes every unused key package whose validity starts before `not_before` (seconds since
/// the Unix epoch) and writes how many to `*forgotten`. A key package made at time `t` is
/// valid from `t - 3600`; `UINT64_MAX` deletes all. A Welcome that uses a deleted key package
/// can no longer be joined. Store the client afterwards.
///
/// # Safety
///
/// - `client` must be a live client handle, not used by another thread during the call.
/// - `forgotten` must be valid for writes of a `size_t`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: a stored key package does not deserialize; nothing is deleted.
/// - `LC_ERROR_INVALID_PARAMETER`: `client` or `forgotten` is NULL, or the store failed;
///   nothing is deleted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_forget_key_packages_before(
    client: *mut lc_mls_client_t,
    not_before: u64,
    forgotten: *mut usize,
) -> i32 {
    status((|| {
        let out = out_struct(forgotten)?;
        // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
        let client = unsafe { handle_mut(client) }?;
        let n = client.client.forget_key_packages_before(not_before)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `size_t`.
        unsafe { write_value(out, n) };
        Ok(())
    })())
}

/// Processes a Welcome that adds this client through one of its key packages and stores a
/// pending-join handle in `*pending`. The client is not changed: inspect the pending join
/// (`lc_mls_pending_join_inviter`, `lc_mls_pending_join_member`), then
/// `lc_mls_pending_join_accept` with the inviter's fingerprint learned out of band.
///
/// A hostile Welcome costs memory and time before it is refused: about 57 MB and 35 ms from
/// anyone, about 176 MB and 0.1 to 0.24 s from someone who holds one of this client's key
/// packages (measured on a Mac mini; `docs/guide/security.md`, "Groups hold up to 1000
/// members").
///
/// # Safety
///
/// - `client` must be a live client handle, not used by another thread during the call.
/// - `welcome` must be NULL with length 0, or valid for reads of `welcome_len` bytes.
/// - `pending` must be valid for writes of one pointer. It is written only on success; on
///   failure `*pending` keeps its value.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the Welcome is over 2 MiB or its group information is over
///   512 KiB, does not parse, names none of this client's key packages, does not decrypt or
///   verify, is in an unsupported suite, or carries a member without a Basic credential.
///   One opaque error. A larger group made by another implementation cannot be joined.
/// - `LC_ERROR_RNG`: the randomness source failed.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `welcome` with
///   a non-zero length, or a length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_join(
    client: *const lc_mls_client_t,
    welcome: *const u8,
    welcome_len: usize,
    pending: *mut *mut lc_mls_pending_join_t,
) -> i32 {
    status((|| {
        let out = out_handle(pending)?;
        // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
        let client = unsafe { handle_ref(client) }?;
        // SAFETY: the caller guarantees `welcome` is NULL with length 0, or readable for its
        // length.
        let welcome = unsafe { input(welcome, welcome_len) }?;
        let joined = client.client.join(welcome)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a pointer.
        unsafe { write_handle(out, lc_mls_pending_join_t { pending: joined }) };
        Ok(())
    })())
}

/// Exports the client (signing key, identity, unused key packages) as an MLS client envelope
/// v1 encrypted under `key`, written to `out` (R bytes, exact). Store it somewhere durable and
/// replace the old copy atomically after every `lc_mls_client_key_packages` and every
/// `lc_mls_pending_join_accept`. The outbox is not part of the envelope.
///
/// Buffer protocol: B3 with one difference. The envelope's length depends on how many key
/// packages the client holds, so the envelope is built first and its length R checked
/// after. If the capacity is below R the call returns `LC_ERROR_INVALID_PARAMETER` with
/// `*out_len = R`, `out` untouched; an export never changes the client, so R stays the same
/// until the client changes. On success exactly R bytes are written and `*out_len = R`. On
/// any other failure `out` is untouched and `*out_len = 0`.
///
/// # Safety
///
/// - `client` must be a live client handle, not used by another thread during the call.
/// - `key` must be valid for reads of `sizeof(lc_aead_key_t)` bytes.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other, `key` or the client's memory.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is written.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, the state exceeds an
///   envelope bound, or a capacity below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_export(
    client: *const lc_mls_client_t,
    key: *const lc_aead_key_t,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
        let client = unsafe { handle_ref(client) }?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let envelope = Zeroizing::new(client.client.export(&Key::from_bytes(key.bytes))?);
        write_exact(buf, &envelope)
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Restores a client from an envelope made by `lc_mls_client_export` under the same `key`
/// and stores its handle in `*client`, with an empty outbox.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_aead_key_t)` bytes.
/// - `envelope` must be NULL with length 0, or valid for reads of `envelope_len` bytes.
/// - `client` must be valid for writes of one pointer. It is written only on success; on
///   failure `*client` keeps its value.
/// - Overlap: `client` must not overlap `key` or `envelope`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the key is wrong, or the envelope is malformed, altered or not a
///   client envelope. One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `envelope` with
///   a non-zero length, or a length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_client_import(
    key: *const lc_aead_key_t,
    envelope: *const u8,
    envelope_len: usize,
    client: *mut *mut lc_mls_client_t,
) -> i32 {
    status((|| {
        let out = out_handle(client)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees `envelope` is NULL with length 0, or readable for
        // its length.
        let envelope = unsafe { input(envelope, envelope_len) }?;
        let restored = Client::import(&Key::from_bytes(key.bytes), envelope)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a pointer.
        unsafe {
            write_handle(
                out,
                lc_mls_client_t {
                    client: restored,
                    outbox: Outbox::default(),
                },
            );
        };
        Ok(())
    })())
}

// ---- pending joins ---------------------------------------------------------------------

/// Frees a pending-join handle; its secrets are zeroized. NULL is a no-op.
///
/// # Safety
///
/// `pending` must be NULL or a live handle from `lc_mls_client_join` that is not used by
/// anyone during or after this call. A double free or a use after free is undefined
/// behaviour.
///
/// # Errors
///
/// None; the function returns nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_pending_join_free(pending: *mut lc_mls_pending_join_t) {
    // SAFETY: the caller guarantees `pending` is NULL or a live handle freed only here.
    unsafe { free_handle(pending) };
}

/// Writes the member who sent the Welcome (signed its group information) to `*member`. What
/// the Welcome says about its sender is its own claim: `lc_mls_pending_join_accept` compares
/// the fingerprint with the one you learned out of band.
///
/// # Safety
///
/// - `pending` must be a live pending-join handle, not used by another thread during the
///   call.
/// - `member` must be valid for writes of `sizeof(lc_mls_member_t)` bytes; it is written
///   only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `pending` or `member` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_pending_join_inviter(
    pending: *const lc_mls_pending_join_t,
    member: *mut lc_mls_member_t,
) -> i32 {
    status((|| {
        let out = out_struct(member)?;
        // SAFETY: the caller guarantees `pending` is NULL or a live handle used only here.
        let pending = unsafe { handle_ref(pending) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees one writable struct.
        unsafe { write_value(out, lc_mls_member_t::from(pending.pending.inviter())) };
        Ok(())
    })())
}

/// Writes the inviter's identity to `out`.
///
/// Buffer protocol (B3): as `lc_mls_client_identity`.
///
/// # Safety
///
/// - `pending` must be a live pending-join handle, not used by another thread during the
///   call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the handle's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `pending` or `out_len` is NULL, `out` is NULL with a
///   capacity of at least R, or the capacity is below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_pending_join_inviter_identity(
    pending: *const lc_mls_pending_join_t,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `pending` is NULL or a live handle used only here.
        let pending = unsafe { handle_ref(pending) }?;
        write_exact(buf, pending.pending.inviter().identity())
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Writes the number of members of the group to `*count`, the joining client included, as
/// the inviter's group information lists them. Not verified beyond the inviter's signature:
/// to check the roster, compare each member's fingerprint with your directory before
/// accepting.
///
/// # Safety
///
/// - `pending` must be a live pending-join handle, not used by another thread during the
///   call.
/// - `count` must be valid for writes of a `size_t`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `pending` or `count` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_pending_join_member_count(
    pending: *const lc_mls_pending_join_t,
    count: *mut usize,
) -> i32 {
    status((|| {
        let out = out_struct(count)?;
        // SAFETY: the caller guarantees `pending` is NULL or a live handle used only here.
        let pending = unsafe { handle_ref(pending) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `size_t`.
        unsafe { write_value(out, pending.pending.members().len()) };
        Ok(())
    })())
}

/// Writes member `i` (below `lc_mls_pending_join_member_count`) to `*member`.
///
/// # Safety
///
/// - `pending` must be a live pending-join handle, not used by another thread during the
///   call.
/// - `member` must be valid for writes of `sizeof(lc_mls_member_t)` bytes; it is written
///   only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `pending` or `member` is NULL, or `i` is out of range.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_pending_join_member(
    pending: *const lc_mls_pending_join_t,
    i: usize,
    member: *mut lc_mls_member_t,
) -> i32 {
    status((|| {
        let out = out_struct(member)?;
        // SAFETY: the caller guarantees `pending` is NULL or a live handle used only here.
        let pending = unsafe { handle_ref(pending) }?;
        let value = lc_mls_member_t::from(member_at(pending.pending.members(), i)?);
        // SAFETY: `out` is non-NULL and the caller guarantees one writable struct.
        unsafe { write_value(out, value) };
        Ok(())
    })())
}

/// Writes the identity of member `i` to `out`.
///
/// Buffer protocol (B3): as `lc_mls_client_identity`.
///
/// # Safety
///
/// - `pending` must be a live pending-join handle, not used by another thread during the
///   call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the handle's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `pending` or `out_len` is NULL, `i` is out of range, `out`
///   is NULL with a capacity of at least R, or the capacity is below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_pending_join_member_identity(
    pending: *const lc_mls_pending_join_t,
    i: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `pending` is NULL or a live handle used only here.
        let pending = unsafe { handle_ref(pending) }?;
        write_exact(buf, member_at(pending.pending.members(), i)?.identity())
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Joins the group if the inviter's fingerprint equals `*expected_inviter` (learned out of
/// band, never from the Welcome; compared in constant time) and stores the new group's
/// handle in `*group`. Only after the group is built is the key package deleted from
/// `client`: store `lc_mls_client_export` and the group's `lc_mls_group_export` before using
/// the group.
///
/// On a wrong fingerprint the pending join stays usable; on every failure `client` is
/// unchanged and `*group` keeps its value.
///
/// # Safety
///
/// - `pending` must be a live pending-join handle and `client` a live client handle, two
///   distinct handles, neither used by another thread during the call.
/// - `expected_inviter` must be valid for reads of 32 bytes.
///   ISO C before C23 does not convert `uint8_t (*)[32]` to `const uint8_t (*)[32]`
///   implicitly (GCC's `-pedantic` warns): declare the array `const` or cast.
/// - `group` must be valid for writes of one pointer and must not overlap
///   `expected_inviter`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the fingerprint differs, or the group cannot be built.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer, `client` is not the client that processed
///   the Welcome, or the join was already accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_pending_join_accept(
    pending: *mut lc_mls_pending_join_t,
    client: *mut lc_mls_client_t,
    expected_inviter: *const [u8; LC_MLS_FINGERPRINT_LEN],
    group: *mut *mut lc_mls_group_t,
) -> i32 {
    status((|| {
        let out = out_handle(group)?;
        // SAFETY: the caller guarantees `expected_inviter` is NULL or readable for 32 bytes.
        let expected: [u8; LC_MLS_FINGERPRINT_LEN] = unsafe { read_struct(expected_inviter) }?;
        // SAFETY: the caller guarantees `pending` is NULL or a live handle used only here.
        let pending = unsafe { handle_mut(pending) }?;
        // SAFETY: the caller guarantees `client` is NULL or a live handle, distinct from
        // `pending`, used only here.
        let client = unsafe { handle_mut(client) }?;
        let joined = pending.pending.accept(&mut client.client, &expected)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a pointer.
        unsafe { write_handle(out, lc_mls_group_t::new(joined)) };
        Ok(())
    })())
}

// ---- groups ----------------------------------------------------------------------------

/// The body of both group constructors.
///
/// # Safety
///
/// As `lc_mls_group_create`.
unsafe fn create(
    client: *const lc_mls_client_t,
    suite: Result<Suite, Error>,
    group: *mut *mut lc_mls_group_t,
) -> Result<(), Error> {
    let out = out_handle(group)?;
    let suite = suite?;
    // SAFETY: the caller guarantees `client` is NULL or a live handle used only here.
    let client = unsafe { handle_ref(client) }?;
    let made = Group::create_for_suite(&client.client, suite)?;
    // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a pointer.
    unsafe { write_handle(out, lc_mls_group_t::new(made)) };
    Ok(())
}

/// Creates a group in the default suite (`0x0003`) whose only member is `client` and stores
/// its handle in `*group`. Store `lc_mls_group_export` before acting on the group.
///
/// # Safety
///
/// - `client` must be a live client handle, not used by another thread during the call.
/// - `group` must be valid for writes of one pointer. It is written only on success; on
///   failure `*group` keeps its value.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed.
/// - `LC_ERROR_INVALID_PARAMETER`: `client` or `group` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_create(
    client: *const lc_mls_client_t,
    group: *mut *mut lc_mls_group_t,
) -> i32 {
    // SAFETY: the caller guarantees the rules above.
    status(unsafe { create(client, Ok(Suite::default()), group) })
}

/// `lc_mls_group_create` in `suite` (`LC_MLS_SUITE_*`): only to create a group that others
/// require in `0x0001`.
///
/// # Safety
///
/// As `lc_mls_group_create`.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed.
/// - `LC_ERROR_INVALID_PARAMETER`: `client` or `group` is NULL, or `suite` is not `0x0001`
///   or `0x0003`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_create_for_suite(
    client: *const lc_mls_client_t,
    suite: lc_mls_suite_t,
    group: *mut *mut lc_mls_group_t,
) -> i32 {
    // SAFETY: the caller guarantees the rules of `lc_mls_group_create`.
    status(unsafe { create(client, suite_of(suite), group) })
}

/// Frees a group handle; its secrets, signing key, outbox and staged view are zeroized or
/// dropped. NULL is a no-op.
///
/// # Safety
///
/// `group` must be NULL or a live handle from `lc_mls_group_create`,
/// `lc_mls_group_create_for_suite`, `lc_mls_pending_join_accept` or `lc_mls_group_import`
/// that is not used by anyone during or after this call. A double free or a use after free
/// is undefined behaviour.
///
/// # Errors
///
/// None; the function returns nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_free(group: *mut lc_mls_group_t) {
    // SAFETY: the caller guarantees `group` is NULL or a live handle freed only here.
    unsafe { free_handle(group) };
}

/// Commits adding the members of `count` key packages. Key package `i` is
/// `(key_packages[i], key_package_lens[i])` and is trusted only if its member fingerprint
/// equals `fingerprints[i]`, learned out of band (compared in constant time). On success the
/// outbox holds the commit (item 0) and the Welcome (item 1); the commit is pending. Store
/// `lc_mls_group_export`, send the commit to the group and the Welcome to the new members,
/// then `lc_mls_group_confirm_commit` (accepted) or `lc_mls_group_discard_commit` (another
/// commit won the epoch).
///
/// The group and its outbox are unchanged on every error.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `key_packages` and `key_package_lens` must each be NULL with `count` 0, or valid for
///   reads of `count` elements; each `key_packages[i]` must be NULL with
///   `key_package_lens[i]` 0, or valid for reads of `key_package_lens[i]` bytes.
/// - `fingerprints` must be NULL with `count` 0, or valid for reads of `count * 32` bytes.
///   ISO C before C23 does not convert `uint8_t (*)[32]` to `const uint8_t (*)[32]`
///   implicitly (GCC's `-pedantic` warns): declare the array `const` or cast.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: a key package does not parse or validate, or its fingerprint is
///   not the one given.
/// - `LC_ERROR_INVALID_PARAMETER`: `group` is NULL, an array is NULL with a non-zero count,
///   a length above `PTRDIFF_MAX`, `count` is 0, a key package is in another suite, has
///   expired or is already a member's, a commit is pending or staged, the group is inactive,
///   the group's members plus the new ones would be more than 1000, or the group information
///   in the Welcome would be over 512 KiB (1000 members fit with identities of up to 356
///   bytes when one member adds everyone, fewer for longer identities).
/// - `LC_ERROR_RNG`: the randomness source failed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_add(
    group: *mut lc_mls_group_t,
    key_packages: *const *const u8,
    key_package_lens: *const usize,
    fingerprints: *const [u8; LC_MLS_FINGERPRINT_LEN],
    count: usize,
) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_mut(group) }?;
        group.forget_members();
        // SAFETY: the caller guarantees both arrays hold `count` elements and each element
        // follows the byte-input rules.
        let packages = unsafe { input_list(key_packages, key_package_lens, count) }?;
        // SAFETY: the caller guarantees `fingerprints` holds `count` readable elements.
        let expected = unsafe { input_array(fingerprints, count) }?;
        let trusted = packages
            .iter()
            .zip(&expected)
            .map(|(package, fingerprint)| {
                TrustedKeyPackage::verify(mls::parse_key_package(package)?, fingerprint)
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let out = group.group.add(&trusted)?;
        group.outbox.replace(outgoing_items(&out), None);
        Ok(())
    })())
}

/// Commits removing the members at the `count` leaf indices `leaf_indices` (see
/// `lc_mls_member_t.leaf_index`). On success the outbox holds the commit (item 0), pending as
/// for `lc_mls_group_add`. A member cannot remove itself.
///
/// The group and its outbox are unchanged on every error.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `leaf_indices` must be NULL with `count` 0, or valid for reads of `count` `uint32_t`s.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` is NULL, `leaf_indices` is NULL with a non-zero
///   count, `count` is 0, an index names this member, a leaf twice or no member, a commit is
///   pending or staged, or the group is inactive.
/// - `LC_ERROR_RNG`: the randomness source failed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_remove(
    group: *mut lc_mls_group_t,
    leaf_indices: *const u32,
    count: usize,
) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_mut(group) }?;
        group.forget_members();
        // SAFETY: the caller guarantees `leaf_indices` holds `count` readable elements.
        let indices = unsafe { input_array(leaf_indices, count) }?;
        let out = group.group.remove(&indices)?;
        group.outbox.replace(outgoing_items(&out), None);
        Ok(())
    })())
}

/// Commits a fresh leaf key for this member (post-compromise security). On success the
/// outbox holds the commit (item 0), pending as for `lc_mls_group_add`.
///
/// # Safety
///
/// `group` must be a live group handle, not used by another thread during the call.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` is NULL, a commit is pending or staged, or the
///   group is inactive. The group and its outbox are unchanged.
/// - `LC_ERROR_RNG`: the randomness source failed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_self_update(group: *mut lc_mls_group_t) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_mut(group) }?;
        group.forget_members();
        let out = group.group.self_update()?;
        group.outbox.replace(outgoing_items(&out), None);
        Ok(())
    })())
}

/// Writes to `*pending` whether this member holds a commit it made and has neither
/// confirmed nor discarded. After `lc_mls_group_import` it says a commit is unresolved: ask
/// the delivery service which commit won that epoch, then confirm or discard.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `pending` must be valid for writes of a `bool`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `pending` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_has_pending_commit(
    group: *const lc_mls_group_t,
    pending: *mut bool,
) -> i32 {
    status((|| {
        let out = out_struct(pending)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `bool`.
        unsafe { write_value(out, group.group.has_pending_commit()) };
        Ok(())
    })())
}

/// Applies this member's pending commit: the delivery service accepted it. Store
/// `lc_mls_group_export` afterwards. The outbox is not changed.
///
/// # Safety
///
/// `group` must be a live group handle, not used by another thread during the call.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` is NULL or no commit is pending.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_confirm_commit(group: *mut lc_mls_group_t) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_mut(group) }?;
        group.forget_members();
        group.group.confirm_commit()
    })())
}

/// Drops this member's pending commit: another commit won the epoch, or it was never sent.
/// Process the winning commit afterwards, and store `lc_mls_group_export`. The outbox is not
/// changed.
///
/// # Safety
///
/// `group` must be a live group handle, not used by another thread during the call.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` is NULL or no commit is pending.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_discard_commit(group: *mut lc_mls_group_t) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_mut(group) }?;
        group.forget_members();
        group.group.discard_commit()
    })())
}

/// Encrypts an application message to the group. On success the outbox holds the message
/// (item 0, an RFC 9420 `MLSMessage`). Each call advances the sender's ratchet: store
/// `lc_mls_group_export` afterwards.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `plaintext` must be NULL with length 0, or valid for reads of `plaintext_len` bytes.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` is NULL, `plaintext` is NULL with a non-zero
///   length, a length above `PTRDIFF_MAX`, a commit is pending or staged, the group is
///   inactive, or the plaintext is over 15 MiB. The group and its outbox are unchanged.
/// - `LC_ERROR_RNG`: the randomness source failed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_encrypt(
    group: *mut lc_mls_group_t,
    plaintext: *const u8,
    plaintext_len: usize,
) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_mut(group) }?;
        group.forget_members();
        // SAFETY: the caller guarantees `plaintext` is NULL with length 0, or readable for
        // its length.
        let plaintext = unsafe { input(plaintext, plaintext_len) }?;
        let message = group.group.encrypt(plaintext)?;
        group.outbox.replace(items([message]), None);
        Ok(())
    })())
}

/// Processes a message from another member and writes what it was to `*kind`:
///
/// - `LC_MLS_PROCESSED_APPLICATION`: the outbox holds the plaintext (item 0);
/// - `LC_MLS_PROCESSED_PROPOSAL`: a proposal was kept; the outbox is empty;
/// - `LC_MLS_PROCESSED_COMMIT`: a commit is staged, not applied; the outbox is empty.
///   Inspect it with `lc_mls_group_staged_count`, `lc_mls_group_staged_member` and
///   `lc_mls_group_staged_removes_self`, then `lc_mls_group_merge_staged` or
///   `lc_mls_group_discard_staged`.
///
/// In every case `lc_mls_group_sender` names the member who sent it. While a commit is
/// staged this returns `LC_ERROR_INVALID_PARAMETER`; while this member's own commit is
/// pending, an incoming commit is `LC_ERROR_INVALID_PARAMETER` and left unprocessed.
///
/// The group, its outbox and `*kind` are unchanged on every error. Store
/// `lc_mls_group_export` after an application message, before acting on the plaintext.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `message` must be NULL with length 0, or valid for reads of `message_len` bytes.
/// - `kind` must be valid for writes of a `lc_mls_processed_t` and must not overlap
///   `message`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the message is over 16 MiB, does not parse, decrypt or verify, is
///   from outside the group, is this member's own message, or carries a member without a
///   Basic credential. One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `message` with
///   a non-zero length, a length above `PTRDIFF_MAX`, a staged commit, an incoming commit
///   while one's own is pending, or an inactive group.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_process(
    group: *mut lc_mls_group_t,
    message: *const u8,
    message_len: usize,
    kind: *mut lc_mls_processed_t,
) -> i32 {
    status((|| {
        let kind_out = out_struct(kind)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_mut(group) }?;
        group.forget_members();
        // SAFETY: the caller guarantees `message` is NULL with length 0, or readable for its
        // length.
        let message = unsafe { input(message, message_len) }?;
        let (value, produced, sender, staged) = match group.group.process(message)? {
            Processed::Application { sender, plaintext } => (
                LC_MLS_PROCESSED_APPLICATION,
                vec![Zeroizing::new(plaintext.expose_secret().to_vec())],
                sender,
                None,
            ),
            Processed::Proposal { sender } => (LC_MLS_PROCESSED_PROPOSAL, Vec::new(), sender, None),
            Processed::Commit(view) => (
                LC_MLS_PROCESSED_COMMIT,
                Vec::new(),
                view.sender().clone(),
                Some(view),
            ),
        };
        group.outbox.replace(produced, Some(sender));
        group.staged = staged;
        // SAFETY: `kind_out` is non-NULL and the caller guarantees it is writable.
        unsafe { write_value(kind_out, value) };
        Ok(())
    })())
}

/// Writes the member who sent the message of the last successful `lc_mls_group_process`
/// (an application message, a proposal or the staged commit) to `*member`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `member` must be valid for writes of `sizeof(lc_mls_member_t)` bytes; it is written
///   only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `member` is NULL, or the last producing call
///   was not a process (no sender).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_sender(
    group: *const lc_mls_group_t,
    member: *mut lc_mls_member_t,
) -> i32 {
    status((|| {
        let out = out_struct(member)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        let sender = group.outbox.sender().ok_or(Error::InvalidParameter)?;
        // SAFETY: `out` is non-NULL and the caller guarantees one writable struct.
        unsafe { write_value(out, lc_mls_member_t::from(sender)) };
        Ok(())
    })())
}

/// Writes the identity of the sender of the last processed message to `out`.
///
/// Buffer protocol (B3): as `lc_mls_client_identity`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the group's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `out_len` is NULL, there is no sender (see
///   `lc_mls_group_sender`), `out` is NULL with a capacity of at least R, or the capacity is
///   below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_sender_identity(
    group: *const lc_mls_group_t,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        let sender = group.outbox.sender().ok_or(Error::InvalidParameter)?;
        write_exact(buf, sender.identity())
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Applies the staged commit if every member it adds, and every member whose credential or
/// signature key it changes (the committer's own path update included), has its fingerprint
/// among the `count` fingerprints of `verified`, learned out of band (never copied from the
/// staged view). Removals and plain key updates need nothing in the list (`count` 0,
/// `verified` may be NULL). Store `lc_mls_group_export` after a successful merge.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `verified` must be NULL with `count` 0, or valid for reads of `count * 32` bytes.
///   ISO C before C23 does not convert `uint8_t (*)[32]` to `const uint8_t (*)[32]`
///   implicitly (GCC's `-pedantic` warns): declare the array `const` or cast.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: a required fingerprint is missing (the commit stays staged, the
///   epoch and the export are unchanged) or the merge fails (the commit is dropped).
/// - `LC_ERROR_INVALID_PARAMETER`: `group` is NULL, `verified` is NULL with a non-zero
///   count, or no commit is staged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_merge_staged(
    group: *mut lc_mls_group_t,
    verified: *const [u8; LC_MLS_FINGERPRINT_LEN],
    count: usize,
) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_mut(group) }?;
        group.forget_members();
        // SAFETY: the caller guarantees `verified` holds `count` readable elements.
        let verified = unsafe { input_array(verified, count) }?;
        let result = group.group.merge_staged(&verified);
        group.sync_staged();
        result
    })())
}

/// Drops the staged commit. The epoch does not advance and the commit cannot be processed
/// again. Discard only commits the delivery service did not order.
///
/// # Safety
///
/// `group` must be a live group handle, not used by another thread during the call.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` is NULL or no commit is staged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_discard_staged(group: *mut lc_mls_group_t) -> i32 {
    status((|| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_mut(group) }?;
        group.forget_members();
        let result = group.group.discard_staged();
        group.sync_staged();
        result
    })())
}

/// Writes to `*staged` whether an incoming commit is staged.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `staged` must be valid for writes of a `bool`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `staged` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_has_staged_commit(
    group: *const lc_mls_group_t,
    staged: *mut bool,
) -> i32 {
    status((|| {
        let out = out_struct(staged)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `bool`.
        unsafe { write_value(out, group.group.has_staged_commit()) };
        Ok(())
    })())
}

/// Writes the number of members on the staged commit's list `list` (`LC_MLS_STAGED_ADDED`,
/// `LC_MLS_STAGED_CHANGED` or `LC_MLS_STAGED_REMOVED`) to `*count`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `count` must be valid for writes of a `size_t`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `count` is NULL, no commit is staged, or
///   `list` is not a `LC_MLS_STAGED_*` value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_staged_count(
    group: *const lc_mls_group_t,
    list: u32,
    count: *mut usize,
) -> i32 {
    status((|| {
        let out = out_struct(count)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        let members = group.staged_list(list)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `size_t`.
        unsafe { write_value(out, members.len()) };
        Ok(())
    })())
}

/// Writes member `i` of the staged commit's list `list` to `*member`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `member` must be valid for writes of `sizeof(lc_mls_member_t)` bytes; it is written
///   only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `member` is NULL, no commit is staged, `list`
///   is not a `LC_MLS_STAGED_*` value, or `i` is out of range.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_staged_member(
    group: *const lc_mls_group_t,
    list: u32,
    i: usize,
    member: *mut lc_mls_member_t,
) -> i32 {
    status((|| {
        let out = out_struct(member)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        let value = lc_mls_member_t::from(member_at(group.staged_list(list)?, i)?);
        // SAFETY: `out` is non-NULL and the caller guarantees one writable struct.
        unsafe { write_value(out, value) };
        Ok(())
    })())
}

/// Writes the identity of member `i` of the staged commit's list `list` to `out`.
///
/// Buffer protocol (B3): as `lc_mls_client_identity`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the group's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `out_len` is NULL, no commit is staged, `list`
///   is not a `LC_MLS_STAGED_*` value, `i` is out of range, `out` is NULL with a capacity of
///   at least R, or the capacity is below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_staged_member_identity(
    group: *const lc_mls_group_t,
    list: u32,
    i: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        write_exact(buf, member_at(group.staged_list(list)?, i)?.identity())
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Writes to `*removes_self` whether the staged commit removes this member.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `removes_self` must be valid for writes of a `bool`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `removes_self` is NULL, or no commit is
///   staged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_staged_removes_self(
    group: *const lc_mls_group_t,
    removes_self: *mut bool,
) -> i32 {
    status((|| {
        let out = out_struct(removes_self)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        let value = group.staged_view()?.removes_self();
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `bool`.
        unsafe { write_value(out, value) };
        Ok(())
    })())
}

/// Writes the number of current members to `*count`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `count` must be valid for writes of a `size_t`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: a member has no Basic credential (lunecrypto never admits one).
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `count` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_member_count(
    group: *const lc_mls_group_t,
    count: *mut usize,
) -> i32 {
    status((|| {
        let out = out_struct(count)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        let n = group.with_members(|members| Ok(members.len()))?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `size_t`.
        unsafe { write_value(out, n) };
        Ok(())
    })())
}

/// Writes current member `i` (below `lc_mls_group_member_count`) to `*member`. `i` is a
/// position in the list, not a leaf index.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `member` must be valid for writes of `sizeof(lc_mls_member_t)` bytes; it is written
///   only on success.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: a member has no Basic credential.
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `member` is NULL, or `i` is out of range.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_member(
    group: *const lc_mls_group_t,
    i: usize,
    member: *mut lc_mls_member_t,
) -> i32 {
    status((|| {
        let out = out_struct(member)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        let value =
            group.with_members(|members| Ok(lc_mls_member_t::from(member_at(members, i)?)))?;
        // SAFETY: `out` is non-NULL and the caller guarantees one writable struct.
        unsafe { write_value(out, value) };
        Ok(())
    })())
}

/// Writes the identity of current member `i` to `out`.
///
/// Buffer protocol (B3): as `lc_mls_client_identity`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the group's memory.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: a member has no Basic credential.
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `out_len` is NULL, `i` is out of range, `out` is
///   NULL with a capacity of at least R, or the capacity is below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_member_identity(
    group: *const lc_mls_group_t,
    i: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        group.with_members(|members| write_exact(buf, member_at(members, i)?.identity()))
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Writes this member's leaf index (what another member passes to `lc_mls_group_remove`) to
/// `*leaf_index`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `leaf_index` must be valid for writes of a `uint32_t`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `leaf_index` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_leaf_index(
    group: *const lc_mls_group_t,
    leaf_index: *mut u32,
) -> i32 {
    status((|| {
        let out = out_struct(leaf_index)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `uint32_t`.
        unsafe { write_value(out, group.group.leaf_index()) };
        Ok(())
    })())
}

/// Writes the current epoch (0 at creation, plus one per merged commit) to `*epoch`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `epoch` must be valid for writes of a `uint64_t`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `epoch` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_epoch(group: *const lc_mls_group_t, epoch: *mut u64) -> i32 {
    status((|| {
        let out = out_struct(epoch)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `uint64_t`.
        unsafe { write_value(out, group.group.epoch()) };
        Ok(())
    })())
}

/// Writes the group id (equal for every member; what a delivery service routes by) to
/// `out`.
///
/// Buffer protocol (B3): as `lc_mls_client_identity`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the group's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `out_len` is NULL, `out` is NULL with a
///   capacity of at least R, or the capacity is below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_group_id(
    group: *const lc_mls_group_t,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        write_exact(buf, group.group.group_id())
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Writes the epoch authenticator (RFC 9420 section 8.7) to `out`: equal for every member
/// in the same epoch of the same group, for an out-of-band comparison over a channel the
/// delivery service does not control.
///
/// Buffer protocol (B3): as `lc_mls_client_identity` (32 bytes in both suites).
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other or the group's memory.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `out_len` is NULL, `out` is NULL with a
///   capacity of at least R, or the capacity is below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_epoch_authenticator(
    group: *const lc_mls_group_t,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        write_exact(buf, &group.group.epoch_authenticator())
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Writes the group's suite (`LC_MLS_SUITE_*`) to `*suite`.
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `suite` must be valid for writes of a `lc_mls_suite_t`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `suite` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_suite(
    group: *const lc_mls_group_t,
    suite: *mut lc_mls_suite_t,
) -> i32 {
    status((|| {
        let out = out_struct(suite)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable.
        unsafe { write_value(out, group.group.suite().id()) };
        Ok(())
    })())
}

/// Writes to `*active` whether this member is still in the group (false after a merged
/// commit removed it).
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `active` must be valid for writes of a `bool`; it is written only on success.
///
/// # Errors
///
/// - `LC_ERROR_INVALID_PARAMETER`: `group` or `active` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_is_active(
    group: *const lc_mls_group_t,
    active: *mut bool,
) -> i32 {
    status((|| {
        let out = out_struct(active)?;
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a `bool`.
        unsafe { write_value(out, group.group.is_active()) };
        Ok(())
    })())
}

/// Exports the group (state, signing key copy, credential) as an MLS group envelope v1
/// encrypted under `key`, written to `out` (R bytes, exact). Allowed while this member's own
/// commit is pending (it is part of the state: after an import, `lc_mls_group_has_pending_commit`
/// says so and the commit can be confirmed or discarded); refused while an incoming commit is
/// staged. The outbox and the staged view are not part of the envelope. Replace the stored
/// copy atomically after every call that changes the group, before acting on its output;
/// after add, remove and self-update store it before sending the commit.
///
/// Buffer protocol: as `lc_mls_client_export` (the envelope is built first, then its length
/// R checked; an export never changes the group).
///
/// # Safety
///
/// - `group` must be a live group handle, not used by another thread during the call.
/// - `key` must be valid for reads of `sizeof(lc_aead_key_t)` bytes.
/// - `out_len` must be valid for reads and writes of a `size_t`; `out` must be NULL or valid
///   for writes of `*out_len` bytes.
/// - Overlap: `out` and `out_len` must not overlap each other, `key` or the group's memory.
///
/// # Errors
///
/// - `LC_ERROR_RNG`: the randomness source failed; nothing is written.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, an incoming commit is
///   staged, the state exceeds an envelope bound, or a capacity below R (`*out_len = R`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_export(
    group: *const lc_mls_group_t,
    key: *const lc_aead_key_t,
    out: *mut u8,
    out_len: *mut usize,
) -> i32 {
    let body = |buf: &OutBuf| {
        // SAFETY: the caller guarantees `group` is NULL or a live handle used only here.
        let group = unsafe { handle_ref(group) }?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        let envelope = Zeroizing::new(group.group.export(&Key::from_bytes(key.bytes))?);
        write_exact(buf, &envelope)
    };
    // SAFETY: the caller guarantees the `(out, out_len)` rules of `with_out`.
    unsafe { with_out(out, out_len, body) }
}

/// Restores a group from an envelope made by `lc_mls_group_export` under the same `key` and
/// stores its handle in `*group`, with an empty outbox and no staged commit. If
/// `lc_mls_group_has_pending_commit` then says true, resolve the commit first: ask the
/// delivery service which commit won the epoch, then `lc_mls_group_confirm_commit` or
/// `lc_mls_group_discard_commit`.
///
/// # Safety
///
/// - `key` must be valid for reads of `sizeof(lc_aead_key_t)` bytes.
/// - `envelope` must be NULL with length 0, or valid for reads of `envelope_len` bytes.
/// - `group` must be valid for writes of one pointer. It is written only on success; on
///   failure `*group` keeps its value.
/// - Overlap: `group` must not overlap `key` or `envelope`.
///
/// # Errors
///
/// - `LC_ERROR_REJECTED`: the key is wrong, or the envelope is malformed, altered, not a
///   group envelope or a state that does not load. One opaque error.
/// - `LC_ERROR_INVALID_PARAMETER`: a NULL pointer that is not allowed, a NULL `envelope` with
///   a non-zero length, or a length above `PTRDIFF_MAX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_mls_group_import(
    key: *const lc_aead_key_t,
    envelope: *const u8,
    envelope_len: usize,
    group: *mut *mut lc_mls_group_t,
) -> i32 {
    status((|| {
        let out = out_handle(group)?;
        // SAFETY: the caller guarantees `key` is NULL or readable for one struct.
        let key = unsafe { read_struct(key) }?;
        // SAFETY: the caller guarantees `envelope` is NULL with length 0, or readable for
        // its length.
        let envelope = unsafe { input(envelope, envelope_len) }?;
        let restored = Group::import(&Key::from_bytes(key.bytes), envelope)?;
        // SAFETY: `out` is non-NULL and the caller guarantees it is writable for a pointer.
        unsafe { write_handle(out, lc_mls_group_t::new(restored)) };
        Ok(())
    })())
}
