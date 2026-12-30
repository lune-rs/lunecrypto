//! Every exported `lc_*` function. The only module tree in the workspace that may contain
//! `unsafe` (D15).
//!
//! Every pointer rule of the buffer protocol (D60 B1–B9) lives in the private helpers of
//! this file: `input` (byte inputs), `read_struct` (typed inputs, read by copy),
//! `out_struct` and `write_struct` (typed outputs), and `OutBuf` with `with_out`
//! (library-sized byte outputs, exact under B3 and bounded under D76 B3′). The opaque
//! handles of D76 have theirs too: `handle_ref` and `handle_mut` (H4), `out_handle` and
//! `write_handle` (H1), `free_handle` (H2). The MLS family (D92) adds `input_array` (typed
//! arrays with a count, read by copy), `input_list` (arrays of byte inputs) and
//! `write_value` (scalar outputs). Each exported function only validates through them,
//! calls the facade, then writes through them.
#![allow(unsafe_code)]

use core::ffi::{CStr, c_char};
use core::mem::{align_of, size_of};

use lunecrypto::Error;
use zeroize::Zeroize;

pub mod aead;
pub mod hash;
pub mod kdf;
pub mod kem;
pub mod kex;
pub mod mac;
pub mod mls;
pub mod pairing;
pub mod password;
pub mod sealed;
pub mod session;
pub mod sign;
pub mod types;

#[cfg(test)]
mod pairing_wipe;
#[cfg(test)]
mod tests;

/// Success status. Every other status is an error code: `LC_ERROR_REJECTED`,
/// `LC_ERROR_RNG` or `LC_ERROR_INVALID_PARAMETER`.
pub const LC_OK: i32 = 0;
/// Input from outside was refused: a failed decrypt or verify, a malformed box, key or
/// ciphertext. Deliberately carries no cause.
pub const LC_ERROR_REJECTED: i32 = 1;
/// The operating system's randomness source failed; nothing was produced.
pub const LC_ERROR_RNG: i32 = 2;
/// A caller mistake: a NULL pointer where one is not allowed, an output buffer that is
/// too small, or a caller-chosen length out of range. Never returned for bytes received
/// from a peer.
pub const LC_ERROR_INVALID_PARAMETER: i32 = 3;

/// The static message of an error code, as a NUL-terminated string. Each text equals the
/// `Display` text of the matching `lunecrypto::Error` (asserted by a test).
const fn message(error: Error) -> &'static CStr {
    match error {
        Error::Rejected => c"rejected",
        Error::Rng => c"randomness source failed",
        Error::InvalidParameter => c"invalid parameter",
        // `Error` is non-exhaustive; a code the library does not know yet has no text.
        _ => c"",
    }
}

/// The message of the status `code` as a static NUL-terminated string, or NULL when
/// `code` is 0 or not a known error code.
///
/// # Safety
///
/// No pointer arguments. The returned pointer is valid for the life of the program and
/// must not be written through or freed.
///
/// # Errors
///
/// Never fails; NULL is the "no such code" answer.
#[unsafe(no_mangle)]
pub extern "C" fn lc_error_message(code: i32) -> *const c_char {
    match Error::from_code(code) {
        Some(error) => message(error).as_ptr(),
        None => core::ptr::null(),
    }
}

/// Overwrites the `n` bytes at `p` with zeros, in a way the compiler does not remove.
/// Use it on key structs and plaintext buffers once they are no longer needed. `p` NULL
/// or `n` 0 is a no-op, and so is `n` larger than `PTRDIFF_MAX`.
///
/// # Safety
///
/// If `p` is not NULL and `n` is not 0, `p` must be valid for writes of `n` bytes, and no
/// other thread may access those bytes during the call.
///
/// # Errors
///
/// None; the function returns nothing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_wipe(p: *mut core::ffi::c_void, n: usize) {
    if p.is_null() || n == 0 || isize::try_from(n).is_err() {
        return;
    }
    // SAFETY: `p` is non-NULL, the caller guarantees `n` writable bytes not accessed by
    // anyone else during the call, and `n <= isize::MAX`.
    let bytes = unsafe { core::slice::from_raw_parts_mut(p.cast::<u8>(), n) };
    bytes.zeroize();
}

/// The status of a result: `LC_OK` or the error's code. The only way a status is made, so
/// every function returns exactly 0 or an `Error::code()` (D60).
pub(crate) const fn status(result: Result<(), Error>) -> i32 {
    match result {
        Ok(()) => LC_OK,
        Err(error) => error.code(),
    }
}

/// A byte input `(ptr, len)` (D60 B1): NULL only with `len == 0`; `len > isize::MAX` is
/// refused. The slice borrows caller memory for the call only; the caller of this helper
/// must not use it after the first write to an output.
///
/// # Safety
///
/// If `ptr` is not NULL and `len` is not 0, `ptr` must be valid for reads of `len` bytes
/// for `'a`, and no one may write those bytes while the slice is used.
pub(crate) unsafe fn input<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], Error> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() || isize::try_from(len).is_err() {
        return Err(Error::InvalidParameter);
    }
    // SAFETY: `ptr` is non-NULL, the caller guarantees `len` readable bytes not written
    // while the slice lives, and `len <= isize::MAX` (the `from_raw_parts` precondition;
    // the element size is 1).
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// A typed input struct (D60 B2), read by copy so no borrow of caller memory survives.
/// Secret struct types zeroize the copy when it drops (see `types`).
///
/// # Safety
///
/// If `p` is not NULL it must be valid for reads of `size_of::<T>()` bytes, and those
/// bytes must be a valid `T` (true for every `types` struct: a byte array).
pub(crate) unsafe fn read_struct<T>(p: *const T) -> Result<T, Error> {
    const { assert!(align_of::<T>() == 1) };
    if p.is_null() {
        return Err(Error::InvalidParameter);
    }
    // SAFETY: `p` is non-NULL and readable for `size_of::<T>()` bytes (caller); `T` has
    // alignment 1 (asserted at compile time), so `read_unaligned` is exact.
    Ok(unsafe { core::ptr::read_unaligned(p) })
}

/// A typed output struct pointer (D60 B2): must not be NULL. Checked before any work, so a
/// NULL output never costs a key generation.
pub(crate) fn out_struct<T>(p: *mut T) -> Result<*mut T, Error> {
    if p.is_null() {
        Err(Error::InvalidParameter)
    } else {
        Ok(p)
    }
}

/// Writes `bytes` into the output struct `p` (D60 B4, B5): only on success, after every
/// input is consumed, by `ptr::copy`, without forming a reference to caller memory.
///
/// # Safety
///
/// `p` must come from `out_struct` (non-NULL) and be valid for writes of
/// `size_of::<T>()` bytes.
pub(crate) unsafe fn write_struct<T, const N: usize>(p: *mut T, bytes: &[u8; N]) {
    const { assert!(size_of::<T>() == N && align_of::<T>() == 1) };
    // SAFETY: `p` is non-NULL and writable for `size_of::<T>() == N` bytes (caller, and the
    // compile-time assertion); `bytes` is a Rust array of `N` bytes; `copy` is memmove.
    unsafe { core::ptr::copy(bytes.as_ptr(), p.cast::<u8>(), N) };
}

/// Why a function with a library-sized output failed.
pub(crate) enum Fail {
    /// The capacity was below the required length R; `*out_len` already holds R.
    TooSmall,
    /// Any other failure; `*out_len` is set to 0.
    Lib(Error),
}

impl From<Error> for Fail {
    fn from(error: Error) -> Self {
        Self::Lib(error)
    }
}

/// A library-sized output `(uint8_t *out, size_t *out_len)` (D60 B3). `*out_len` is read
/// once, here, as the capacity, and written only through `write_unaligned`.
pub(crate) struct OutBuf {
    ptr: *mut u8,
    len_ptr: *mut usize,
    cap: usize,
}

impl OutBuf {
    /// Stores the length of the output.
    fn set_len(&self, n: usize) {
        // SAFETY: `len_ptr` was checked non-NULL in `with_out`, whose caller guarantees it
        // is valid for reads and writes of a `size_t` and overlaps no other argument.
        unsafe { core::ptr::write_unaligned(self.len_ptr, n) };
    }

    /// Checks the capacity against the exact required length `needed`, computed from public
    /// lengths before any cryptographic work. Too small: `*out_len = needed`, `out`
    /// untouched, `TooSmall`. `out` NULL with `needed > 0` (and enough claimed capacity):
    /// `InvalidParameter`.
    pub(crate) fn require(&self, needed: usize) -> Result<(), Fail> {
        if isize::try_from(needed).is_err() {
            return Err(Fail::Lib(Error::InvalidParameter));
        }
        if self.cap < needed {
            self.set_len(needed);
            return Err(Fail::TooSmall);
        }
        if needed > 0 && self.ptr.is_null() {
            return Err(Fail::Lib(Error::InvalidParameter));
        }
        Ok(())
    }

    /// Writes the output on success: memmove, so an output overlapping an input is still
    /// correct; skipped when `bytes` is empty; never forms a reference to caller memory.
    /// Callers have no live reference into the input bytes in the frame that calls this.
    pub(crate) fn write(&self, bytes: &[u8]) -> Result<(), Fail> {
        if bytes.len() > self.cap || (!bytes.is_empty() && self.ptr.is_null()) {
            return Err(Fail::Lib(Error::InvalidParameter));
        }
        if !bytes.is_empty() {
            // SAFETY: `ptr` is non-NULL and the caller of `with_out` guarantees it is
            // writable for `cap >= bytes.len()` bytes; `copy` is memmove, so overlap with
            // an input (consumed by now) is allowed.
            unsafe { core::ptr::copy(bytes.as_ptr(), self.ptr, bytes.len()) };
        }
        self.set_len(bytes.len());
        Ok(())
    }
}

/// Runs `body` with the library-sized output `(out, out_len)` and maps its result to a
/// status: `Ok` → `LC_OK` (`body` wrote through `OutBuf::write`); `TooSmall` →
/// `LC_ERROR_INVALID_PARAMETER` with `*out_len = R`; any other error → its code with
/// `*out_len = 0` and `out` untouched. `out_len` NULL → `LC_ERROR_INVALID_PARAMETER`,
/// nothing written.
///
/// `body` must create its input slices itself (as locals), so no reference to caller
/// memory is a protected argument while `OutBuf::write` runs.
///
/// # Safety
///
/// If `out_len` is not NULL it must be valid for reads and writes of a `size_t`; if `out`
/// is not NULL it must be valid for writes of `*out_len` bytes. `out_len` must not overlap
/// `out` or any input.
pub(crate) unsafe fn with_out(
    out: *mut u8,
    out_len: *mut usize,
    body: impl FnOnce(&OutBuf) -> Result<(), Fail>,
) -> i32 {
    if out_len.is_null() {
        return Error::InvalidParameter.code();
    }
    // SAFETY: `out_len` is non-NULL and readable for a `size_t` (caller); unaligned read
    // because C does not promise more than the caller's own alignment.
    let cap = unsafe { core::ptr::read_unaligned(out_len) };
    let buf = OutBuf {
        ptr: out,
        len_ptr: out_len,
        cap,
    };
    match body(&buf) {
        Ok(()) => LC_OK,
        Err(Fail::TooSmall) => Error::InvalidParameter.code(),
        Err(Fail::Lib(error)) => {
            buf.set_len(0);
            error.code()
        }
    }
}

impl OutBuf {
    /// The bounded-output check (D76 B3′), for outputs whose exact length depends on secret
    /// state (plaintext, Olm-framed messages): `bound` is an upper bound R computed from
    /// public lengths and constants before any cryptographic work. Too small: `*out_len = R`,
    /// `out` untouched, `TooSmall`. A later `write` of `n <= R` bytes sets `*out_len = n`.
    ///
    /// Callers must prove that the output never exceeds R: a call that changes a handle
    /// (encrypt, decrypt, accept) has changed it by the time it writes, so an output above
    /// the capacity would lose the result. The checks are the same as `require`'s; the name
    /// records which rule a call relies on.
    pub(crate) fn require_bound(&self, bound: usize) -> Result<(), Fail> {
        self.require(bound)
    }
}

// ---- opaque handles (D76 H1–H4) -------------------------------------------------------

/// A handle input that is only read (D76 H4: readers take `const T *`). NULL →
/// `InvalidParameter`.
///
/// # Safety
///
/// If `p` is not NULL it must be a live handle made by this library (`write_handle`), not
/// freed, and not used by another thread during `'a` (H3).
pub(crate) unsafe fn handle_ref<'a, T>(p: *const T) -> Result<&'a T, Error> {
    // SAFETY: the caller guarantees that a non-NULL `p` is a live, aligned `Box<T>`
    // allocation of this library that no other thread uses meanwhile.
    unsafe { p.as_ref() }.ok_or(Error::InvalidParameter)
}

/// A handle input that is changed (D76 H4: mutating calls take `T *`). NULL →
/// `InvalidParameter`.
///
/// # Safety
///
/// If `p` is not NULL it must be a live handle made by this library (`write_handle`), not
/// freed, and not used by another thread or another argument of the same call during
/// `'a` (H3).
pub(crate) unsafe fn handle_mut<'a, T>(p: *mut T) -> Result<&'a mut T, Error> {
    // SAFETY: the caller guarantees that a non-NULL `p` is a live, aligned `Box<T>`
    // allocation of this library with no other user during `'a`.
    unsafe { p.as_mut() }.ok_or(Error::InvalidParameter)
}

/// A handle output `T **out` (D76 H1): must not be NULL. Checked before any work, so a NULL
/// output never costs a key generation or a handshake.
pub(crate) fn out_handle<T>(out: *mut *mut T) -> Result<*mut *mut T, Error> {
    if out.is_null() {
        Err(Error::InvalidParameter)
    } else {
        Ok(out)
    }
}

/// Moves `value` into a new heap handle and stores its pointer in `*out` (D76 H1): called
/// only on success, as the last write of the call, so on every failure `*out` keeps the
/// caller's value. The pointer is written with `write_unaligned`, without forming a
/// reference to caller memory (D60 B5).
///
/// # Safety
///
/// `out` must come from `out_handle` (non-NULL) and be valid for writes of a pointer.
pub(crate) unsafe fn write_handle<T>(out: *mut *mut T, value: T) {
    let handle = Box::into_raw(Box::new(value));
    // SAFETY: `out` is non-NULL and writable for one pointer (caller); unaligned because C
    // promises no more than the caller's own alignment.
    unsafe { core::ptr::write_unaligned(out, handle) };
}

/// Frees a handle (D76 H2): NULL is a no-op. The value's `Drop` runs, so a handle's secrets
/// are zeroized.
///
/// # Safety
///
/// `p` must be NULL or a live handle made by `write_handle` for the same `T`, not freed
/// before and not used by anyone during or after the call (a double free or a use after
/// free is caller UB).
pub(crate) unsafe fn free_handle<T>(p: *mut T) {
    if p.is_null() {
        return;
    }
    // SAFETY: the caller guarantees `p` came from `Box::into_raw` in `write_handle` for this
    // `T` and is freed exactly once, here.
    drop(unsafe { Box::from_raw(p) });
}

/// `a + b` for a required output length; overflow or a result above `isize::MAX` is a
/// caller mistake (D60 B6).
pub(crate) fn add_len(a: usize, b: usize) -> Result<usize, Error> {
    a.checked_add(b)
        .filter(|n| isize::try_from(*n).is_ok())
        .ok_or(Error::InvalidParameter)
}

/// A typed input array `(ptr, count)` (D92: fingerprint lists `const uint8_t (*)[32]`, leaf
/// index lists `const uint32_t *`), read by copy element by element with `read_unaligned`,
/// so no borrow of caller memory survives and no alignment is assumed. NULL only with
/// `count == 0`; a byte size above `isize::MAX` is refused.
///
/// # Safety
///
/// If `ptr` is not NULL and `count` is not 0, `ptr` must be valid for reads of
/// `count * size_of::<T>()` bytes, and those bytes must be valid `T`s (true for integers and
/// byte arrays, the only element types the ABI passes).
pub(crate) unsafe fn input_array<T: Copy>(ptr: *const T, count: usize) -> Result<Vec<T>, Error> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let bytes = count
        .checked_mul(size_of::<T>())
        .ok_or(Error::InvalidParameter)?;
    if ptr.is_null() || isize::try_from(bytes).is_err() {
        return Err(Error::InvalidParameter);
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        // SAFETY: `i < count`, and the caller guarantees `count` readable elements from
        // `ptr`, whose byte size fits `isize` (checked), so `ptr.add(i)` stays inside that
        // allocation; unaligned read because C promises no alignment we rely on.
        out.push(unsafe { core::ptr::read_unaligned(ptr.add(i)) });
    }
    Ok(out)
}

/// An array of byte inputs `(ptrs, lens, count)` (D92: the key packages of an add): each
/// element `(ptrs[i], lens[i])` follows B1 (`input`). The pointer and length arrays are read
/// by copy (`input_array`); the byte slices borrow caller memory for the call only.
///
/// # Safety
///
/// `ptrs` and `lens` follow `input_array` for `count` elements; each `(ptrs[i], lens[i])`
/// follows `input` for `'a`.
pub(crate) unsafe fn input_list<'a>(
    ptrs: *const *const u8,
    lens: *const usize,
    count: usize,
) -> Result<Vec<&'a [u8]>, Error> {
    // SAFETY: the caller guarantees both arrays hold `count` readable elements (or are NULL
    // with `count == 0`).
    let ptrs = unsafe { input_array(ptrs, count) }?;
    // SAFETY: as above.
    let lens = unsafe { input_array(lens, count) }?;
    ptrs.into_iter()
        .zip(lens)
        // SAFETY: the caller guarantees each `(ptr, len)` pair follows the `input` rules.
        .map(|(ptr, len)| unsafe { input(ptr, len) })
        .collect()
}

/// Writes a scalar or fixed struct output `*p = value` (D60 B4, B5): only on success, by
/// `write_unaligned`, without forming a reference to caller memory. `p` must come from
/// `out_struct` (checked non-NULL before any work).
///
/// # Safety
///
/// `p` must be non-NULL and valid for writes of `size_of::<T>()` bytes.
pub(crate) unsafe fn write_value<T>(p: *mut T, value: T) {
    // SAFETY: `p` is non-NULL and writable for one `T` (caller); unaligned because C
    // promises no more than the caller's own alignment.
    unsafe { core::ptr::write_unaligned(p, value) };
}
