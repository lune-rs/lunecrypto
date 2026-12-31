//! Rust-side ABI tests: every export called through raw pointers, as C calls it.
// Test code: an out-of-range slice fails the test, and the family checks are one list.
#![allow(
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::too_many_lines
)]

use core::ffi::CStr;
use core::ptr::{null, null_mut};

use lunecrypto::kem::{mlkem768, mlkem1024, xwing};
use lunecrypto::mac::{hmac_sha256, hmac_sha512, legacy_hmac_sha1};
use lunecrypto::sign::{ecdsa_p256, ed25519, mldsa44, mldsa65, mldsa87};
use lunecrypto::{Error, aead, hash, kdf, kem, kex, mac, password, sealed, sign};

use super::aead::*;
use super::hash::*;
use super::kdf::*;
use super::kem::*;
use super::kex::*;
use super::mac::*;
use super::password::*;
use super::sealed::*;
use super::sign::*;
use super::types::*;
use super::*;

const CANARY: u8 = 0xA5;

/// Every status the ABI returns is 0 or an `Error::code()`.
#[track_caller]
fn code(status: i32) -> i32 {
    assert!(
        (0..=3).contains(&status),
        "status {status} outside {{0, 1, 2, 3}}"
    );
    status
}

fn text(code: i32) -> Option<String> {
    let ptr = lc_error_message(code);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: a non-NULL result of `lc_error_message` points at a static NUL-terminated
    // string.
    Some(
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned(),
    )
}

#[test]
fn error_messages_equal_display_for_every_code() {
    for c in 0..=255 {
        assert_eq!(
            text(c),
            Error::from_code(c).map(|e| e.to_string()),
            "code {c}"
        );
    }
    for c in [-1, i32::MIN, i32::MAX] {
        assert_eq!(text(c), None, "code {c}");
    }
}

#[test]
fn error_constants_match_the_library() {
    assert_eq!(LC_OK, 0);
    assert_eq!(LC_ERROR_REJECTED, Error::Rejected.code());
    assert_eq!(LC_ERROR_RNG, Error::Rng.code());
    assert_eq!(LC_ERROR_INVALID_PARAMETER, Error::InvalidParameter.code());
}

#[test]
fn length_constants_match_the_facade() -> Result<(), Error> {
    let pt = [1u8; 10];
    let k = aead::generate_key()?;
    assert_eq!(aead::seal(&k, &pt, b"")?.len() - pt.len(), LC_AEAD_OVERHEAD);
    assert_eq!(LC_AEAD_OVERHEAD, 43);
    let k = aead::xchacha20poly1305::generate_key()?;
    assert_eq!(
        aead::xchacha20poly1305::seal(&k, &pt, b"")?.len() - pt.len(),
        LC_AEAD_XCHACHA20POLY1305_OVERHEAD
    );
    assert_eq!(k.expose_secret().len(), LC_AEAD_XCHACHA20POLY1305_KEY_LEN);
    let k = aead::aes256gcm::generate_key()?;
    assert_eq!(
        aead::aes256gcm::seal(&k, &pt, b"")?.len() - pt.len(),
        LC_AEAD_AES256GCM_OVERHEAD
    );
    assert_eq!(k.expose_secret().len(), LC_AEAD_AES256GCM_KEY_LEN);
    let sk = sealed::generate_key()?;
    let pk = sealed::public_key(&sk);
    assert_eq!(
        sealed::seal(&pk, &pt, b"")?.len() - pt.len(),
        LC_SEALED_OVERHEAD
    );
    assert_eq!(LC_SEALED_OVERHEAD, 1139);
    let dk = kem::generate_key()?;
    let ek = kem::encapsulation_key(&dk);
    let (ct, ss) = kem::encapsulate(&ek)?;
    assert_eq!(ct.len(), LC_KEM_CIPHERTEXT_LEN);
    assert_eq!(ct.len(), LC_KEM_XWING_CIPHERTEXT_LEN);
    assert_eq!(dk.expose_secret().len(), LC_KEM_XWING_DECAPSULATION_KEY_LEN);
    assert_eq!(ek.as_bytes().len(), LC_KEM_XWING_ENCAPSULATION_KEY_LEN);
    assert_eq!(ss.expose_secret().len(), LC_KEM_XWING_SHARED_SECRET_LEN);
    assert_eq!(password::hash(b"x")?.len(), LC_PASSWORD_HASH_LEN);
    Ok(())
}

#[test]
fn struct_layouts_are_byte_arrays() {
    use core::mem::{align_of, size_of};
    assert_eq!(size_of::<lc_aead_key_t>(), 32);
    assert_eq!(size_of::<lc_aead_aes256gcm_key_t>(), 32);
    assert_eq!(size_of::<lc_kem_decapsulation_key_t>(), 32);
    assert_eq!(size_of::<lc_kem_encapsulation_key_t>(), 1216);
    assert_eq!(size_of::<lc_kem_shared_secret_t>(), 32);
    assert_eq!(align_of::<lc_aead_key_t>(), 1);
    assert_eq!(align_of::<lc_kem_encapsulation_key_t>(), 1);
    assert_eq!(
        format!("{:?}", lc_aead_key_t { bytes: [7; 32] }),
        "lc_aead_xchacha20poly1305_key_t([redacted])"
    );
}

// ---- helpers (no ML-KEM, no Argon2id: the set to run under Miri) ----------------------

mod helpers {
    use super::super::{Fail, OutBuf, add_len, input, lc_wipe, read_struct, with_out};
    use super::CANARY;
    use lunecrypto::Error;

    #[test]
    fn input_rules() {
        // SAFETY: NULL with length 0 is never dereferenced.
        assert_eq!(unsafe { input(core::ptr::null(), 0) }, Ok(&[][..]));
        // SAFETY: refused before any dereference.
        let got = unsafe { input(core::ptr::null(), 1) };
        assert_eq!(got, Err(Error::InvalidParameter));
        let b = [1u8, 2, 3];
        // SAFETY: refused before any dereference (len > isize::MAX).
        let got = unsafe { input(b.as_ptr(), usize::MAX) };
        assert_eq!(got, Err(Error::InvalidParameter));
        let over = isize::MAX.unsigned_abs() + 1;
        // SAFETY: refused before any dereference (len > isize::MAX).
        let got = unsafe { input(b.as_ptr(), over) };
        assert_eq!(got, Err(Error::InvalidParameter));
        // SAFETY: `b` is readable for 3 bytes.
        assert_eq!(unsafe { input(b.as_ptr(), 3) }, Ok(&b[..]));
        // A non-NULL pointer with length 0 is also the empty input.
        // SAFETY: length 0 is never dereferenced.
        assert_eq!(unsafe { input(b.as_ptr(), 0) }, Ok(&[][..]));
    }

    #[test]
    fn read_struct_rules() {
        let p: *const [u8; 4] = core::ptr::null();
        // SAFETY: NULL is refused before any read.
        let got = unsafe { read_struct(p) };
        assert!(matches!(got, Err(Error::InvalidParameter)));
        // An unaligned source: alignment 1 makes every address valid.
        let raw = [0u8, 1, 2, 3, 4];
        // SAFETY: `raw[1..]` holds 4 readable bytes.
        let v = unsafe { read_struct(raw.as_ptr().add(1).cast::<[u8; 4]>()) };
        assert_eq!(v, Ok([1, 2, 3, 4]));
    }

    #[test]
    fn add_len_rules() {
        assert_eq!(add_len(1, 2), Ok(3));
        assert_eq!(add_len(usize::MAX, 43), Err(Error::InvalidParameter));
        assert_eq!(
            add_len(isize::MAX.unsigned_abs(), 1),
            Err(Error::InvalidParameter)
        );
    }

    /// Runs `with_out` over a buffer of `cap` canary bytes with `body`.
    fn run(cap: usize, body: impl FnOnce(&OutBuf) -> Result<(), Fail>) -> (i32, usize, Vec<u8>) {
        let mut buf = vec![CANARY; cap];
        let mut len = cap;
        // SAFETY: `buf` is writable for `len` bytes; `len` is a separate local.
        let status = unsafe { with_out(buf.as_mut_ptr(), &raw mut len, body) };
        (status, len, buf)
    }

    #[test]
    fn out_buf_protocol() {
        // Too small: *out_len = R, buffer untouched.
        let (s, len, buf) = run(4, |b| {
            b.require(5)?;
            b.write(&[0; 5])
        });
        assert_eq!((s, len), (3, 5));
        assert!(buf.iter().all(|&x| x == CANARY));
        // Other failure after require: *out_len = 0, untouched.
        let (s, len, buf) = run(8, |b| {
            b.require(5)?;
            Err(Fail::Lib(Error::Rejected))
        });
        assert_eq!((s, len), (1, 0));
        assert!(buf.iter().all(|&x| x == CANARY));
        // Success: exactly R written, the rest untouched.
        let (s, len, buf) = run(8, |b| {
            b.require(5)?;
            b.write(&[9; 5])
        });
        assert_eq!((s, len), (0, 5));
        assert_eq!(buf, [9, 9, 9, 9, 9, CANARY, CANARY, CANARY]);
        // NULL out_len.
        // SAFETY: NULL `out_len` is refused before anything is touched.
        let s = unsafe { with_out(core::ptr::null_mut(), core::ptr::null_mut(), |_| Ok(())) };
        assert_eq!(s, 3);
        // NULL out with R == 0: success, nothing written.
        let mut len = 0usize;
        // SAFETY: `len` is a valid local; R == 0 never writes through `out`.
        let s = unsafe {
            with_out(core::ptr::null_mut(), &raw mut len, |b| {
                b.require(0)?;
                b.write(&[])
            })
        };
        assert_eq!((s, len), (0, 0));
        // NULL out with R > 0 and a claimed capacity: InvalidParameter, *out_len = 0.
        let mut len = 16usize;
        // SAFETY: `len` is a valid local; NULL `out` is refused before a write.
        let s = unsafe {
            with_out(core::ptr::null_mut(), &raw mut len, |b| {
                b.require(5)?;
                b.write(&[1; 5])
            })
        };
        assert_eq!((s, len), (3, 0));
        // NULL out, capacity 0: the size query answers R.
        let mut len = 0usize;
        // SAFETY: as above.
        let s = unsafe { with_out(core::ptr::null_mut(), &raw mut len, |b| b.require(7)) };
        assert_eq!((s, len), (3, 7));
    }

    #[test]
    fn out_buf_overlapping_write_is_memmove() {
        // Input at [0..6], output at [1..7]: the body reads, transforms, writes.
        let mut buf = vec![1u8, 2, 3, 4, 5, 6, 0];
        let base = buf.as_mut_ptr();
        let mut len = 6usize;
        // SAFETY: `base` is valid for 7 bytes; out = base + 1 has 6 writable bytes.
        let s = unsafe {
            with_out(base.add(1), &raw mut len, |b| {
                // SAFETY: `base` is readable for 6 bytes.
                let inp = input(base, 6)?;
                let doubled: Vec<u8> = inp.iter().map(|x| x * 2).collect();
                b.require(6)?;
                b.write(&doubled)
            })
        };
        assert_eq!((s, len), (0, 6));
        assert_eq!(buf, [1, 2, 4, 6, 8, 10, 12]);
    }

    #[test]
    fn bounded_output_protocol() {
        // D76 B3′: capacity below the bound R → 3 with *out_len = R, buffer untouched.
        let (s, len, buf) = run(9, |b| {
            b.require_bound(10)?;
            b.write(&[1; 4])
        });
        assert_eq!((s, len), (3, 10));
        assert!(buf.iter().all(|&x| x == CANARY));
        // Success writes n <= R bytes and *out_len = n; the bytes after n stay untouched.
        let (s, len, buf) = run(10, |b| {
            b.require_bound(10)?;
            b.write(&[1; 4])
        });
        assert_eq!((s, len), (0, 4));
        assert_eq!(&buf[..4], &[1; 4]);
        assert!(buf[4..].iter().all(|&x| x == CANARY));
        // n == R is allowed; n == 0 writes nothing.
        let (s, len, buf) = run(10, |b| {
            b.require_bound(10)?;
            b.write(&[2; 10])
        });
        assert_eq!((s, len, buf), (0, 10, vec![2; 10]));
        let (s, len, buf) = run(10, |b| {
            b.require_bound(10)?;
            b.write(&[])
        });
        assert_eq!((s, len), (0, 0));
        assert!(buf.iter().all(|&x| x == CANARY));
        // A failure after the check: *out_len = 0, untouched.
        let (s, len, buf) = run(10, |b| {
            b.require_bound(10)?;
            Err(Fail::Lib(Error::Rejected))
        });
        assert_eq!((s, len), (1, 0));
        assert!(buf.iter().all(|&x| x == CANARY));
        // A bound above isize::MAX is a caller mistake, *out_len = 0.
        let (s, len, _) = run(10, |b| b.require_bound(isize::MAX.unsigned_abs() + 1));
        assert_eq!((s, len), (3, 0));
        // NULL out with R > 0 and a claimed capacity: 3, *out_len = 0.
        let mut len = 16usize;
        // SAFETY: `len` is a valid local; NULL `out` is refused before a write.
        let s = unsafe {
            with_out(core::ptr::null_mut(), &raw mut len, |b| {
                b.require_bound(5)?;
                b.write(&[1; 3])
            })
        };
        assert_eq!((s, len), (3, 0));
        // The size query: NULL out, capacity 0, answers R.
        let mut len = 0usize;
        // SAFETY: as above.
        let s = unsafe { with_out(core::ptr::null_mut(), &raw mut len, |b| b.require_bound(7)) };
        assert_eq!((s, len), (3, 7));
    }

    /// A handle payload that records its drop, to observe `free_handle`.
    struct Probe<'a>(&'a core::cell::Cell<u32>, u64);

    impl Drop for Probe<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn handle_rules() {
        use super::super::{free_handle, handle_mut, handle_ref, out_handle, write_handle};
        let drops = core::cell::Cell::new(0);

        // H1: a NULL handle output is refused before any work.
        assert_eq!(
            out_handle::<Probe<'_>>(core::ptr::null_mut()).map(|_| ()),
            Err(Error::InvalidParameter)
        );
        // H1: the output is written only by `write_handle`; until then the caller's value
        // stays (a sentinel that is never dereferenced).
        let sentinel = core::ptr::NonNull::<Probe<'_>>::dangling().as_ptr();
        let mut slot = sentinel;
        let out = out_handle(&raw mut slot)
            .map_err(|_| ())
            .unwrap_or(core::ptr::null_mut());
        assert!(!out.is_null());
        assert_eq!(slot, sentinel);
        // An unaligned output slot (C promises no alignment beyond the caller's own).
        let mut raw = [0u8; 1 + size_of::<*mut Probe<'_>>()];
        // Deliberately misaligned: `write_handle` must not assume more than alignment 1.
        #[allow(clippy::cast_ptr_alignment)]
        // SAFETY: `raw` has 1 + size_of pointer bytes, so `raw + 1` is in bounds.
        let misaligned = unsafe { raw.as_mut_ptr().add(1) }.cast::<*mut Probe<'_>>();
        // SAFETY: `misaligned` is writable for one pointer; `write_handle` writes unaligned.
        unsafe { write_handle(misaligned, Probe(&drops, 9)) };
        // SAFETY: the same bytes, read back unaligned.
        let unaligned = unsafe { core::ptr::read_unaligned(misaligned) };
        // SAFETY: `out` points at `slot`, a local writable for one pointer.
        unsafe { write_handle(out, Probe(&drops, 7)) };
        assert_ne!(slot, sentinel);

        // H4: readers and writers see the value; NULL is refused.
        // SAFETY: `slot` is a live handle made by `write_handle`, used by this thread only.
        assert_eq!(unsafe { handle_ref(slot.cast_const()) }.map(|p| p.1), Ok(7));
        // SAFETY: as above, no other reference is live.
        if let Ok(p) = unsafe { handle_mut(slot) } {
            p.1 = 8;
        }
        // SAFETY: as above.
        assert_eq!(unsafe { handle_ref(slot.cast_const()) }.map(|p| p.1), Ok(8));
        // SAFETY: NULL is refused before any dereference.
        let null_ref = unsafe { handle_ref::<Probe<'_>>(core::ptr::null()) };
        assert_eq!(null_ref.map(|_| ()), Err(Error::InvalidParameter));
        // SAFETY: as above.
        let null_mut = unsafe { handle_mut::<Probe<'_>>(core::ptr::null_mut()) };
        assert_eq!(null_mut.map(|_| ()), Err(Error::InvalidParameter));

        // H2: freeing NULL is a no-op; freeing a handle runs its `Drop` exactly once.
        // SAFETY: NULL is a no-op.
        unsafe { free_handle::<Probe<'_>>(core::ptr::null_mut()) };
        assert_eq!(drops.get(), 0);
        // SAFETY: `slot` and `unaligned` are live handles of `write_handle`, freed once each.
        unsafe {
            free_handle(slot);
            free_handle(unaligned);
        }
        assert_eq!(drops.get(), 2);
    }

    #[test]
    fn wipe_rules() {
        let mut b = [7u8; 9];
        // SAFETY: `b` is writable for 9 bytes.
        unsafe { lc_wipe(b.as_mut_ptr().cast(), b.len()) };
        assert_eq!(b, [0; 9]);
        let mut b = [7u8; 3];
        // SAFETY: n == 0 is a no-op; NULL is a no-op.
        unsafe {
            lc_wipe(b.as_mut_ptr().cast(), 0);
            lc_wipe(core::ptr::null_mut(), 5);
        }
        assert_eq!(b, [7; 3]);
    }
}

// ---- seal/open families: aead (default, xchacha, aes-gcm) and sealed ------------------

type SealFn<P> =
    unsafe extern "C" fn(*const P, *const u8, usize, *const u8, usize, *mut u8, *mut usize) -> i32;
type OpenFn<S> =
    unsafe extern "C" fn(*const S, *const u8, usize, *const u8, usize, *mut u8, *mut usize) -> i32;

type FacadeSeal<'a> = dyn Fn(&[u8], &[u8]) -> Vec<u8> + 'a;
type FacadeOpen<'a> = dyn Fn(&[u8], &[u8]) -> Result<Vec<u8>, Error> + 'a;

struct Family<'a, S, P> {
    name: &'a str,
    overhead: usize,
    secret: &'a S,
    public: &'a P,
    seal: SealFn<P>,
    open: OpenFn<S>,
    facade_seal: &'a FacadeSeal<'a>,
    facade_open: &'a FacadeOpen<'a>,
}

impl<S, P> Family<'_, S, P> {
    /// Seals through the ABI into a fresh exact buffer.
    fn abi_seal(&self, pt: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut out = vec![CANARY; pt.len() + self.overhead];
        let mut len = out.len();
        // SAFETY: every pointer is valid for its length; `len` is a separate local.
        let s = code(unsafe {
            (self.seal)(
                self.public,
                pt.as_ptr(),
                pt.len(),
                aad.as_ptr(),
                aad.len(),
                out.as_mut_ptr(),
                &raw mut len,
            )
        });
        assert_eq!((s, len), (0, out.len()), "{}: seal", self.name);
        out
    }

    /// Opens through the ABI with capacity `cap` (canary-filled); returns status, length,
    /// buffer.
    fn abi_open(&self, boxed: &[u8], aad: &[u8], cap: usize) -> (i32, usize, Vec<u8>) {
        let mut out = vec![CANARY; cap];
        let mut len = cap;
        // SAFETY: every pointer is valid for its length; `len` is a separate local.
        let s = code(unsafe {
            (self.open)(
                self.secret,
                boxed.as_ptr(),
                boxed.len(),
                aad.as_ptr(),
                aad.len(),
                out.as_mut_ptr(),
                &raw mut len,
            )
        });
        (s, len, out)
    }

    fn run(&self) {
        let n = self.name;
        let pt = b"attack at dawn";
        let aad = b"header";
        let r_seal = pt.len() + self.overhead;

        // Round trip, and facade <-> ABI both ways.
        let boxed = self.abi_seal(pt, aad);
        let (s, len, out) = self.abi_open(&boxed, aad, pt.len());
        assert_eq!((s, len, &out[..]), (0, pt.len(), &pt[..]), "{n}: open");
        assert_eq!(
            (self.facade_open)(&boxed, aad),
            Ok(pt.to_vec()),
            "{n}: facade opens ABI box"
        );
        let fboxed = (self.facade_seal)(pt, aad);
        let (s, len, out) = self.abi_open(&fboxed, aad, pt.len() + 5);
        assert_eq!(
            (s, len, &out[..pt.len()]),
            (0, pt.len(), &pt[..]),
            "{n}: ABI opens facade box"
        );
        assert!(
            out[pt.len()..].iter().all(|&x| x == CANARY),
            "{n}: wrote past R"
        );

        // NULL + len 0: empty plaintext and empty AAD; open of R == 0 with out NULL.
        let mut empty = vec![0u8; self.overhead];
        let mut len = empty.len();
        // SAFETY: NULL inputs have length 0; `empty` is writable for `len` bytes.
        let s = code(unsafe {
            (self.seal)(
                self.public,
                null(),
                0,
                null(),
                0,
                empty.as_mut_ptr(),
                &raw mut len,
            )
        });
        assert_eq!((s, len), (0, self.overhead), "{n}: seal empty");
        let mut len = 0usize;
        // SAFETY: R == 0, so NULL `out` is never written.
        let s = code(unsafe {
            (self.open)(
                self.secret,
                empty.as_ptr(),
                empty.len(),
                null(),
                0,
                null_mut(),
                &raw mut len,
            )
        });
        assert_eq!((s, len), (0, 0), "{n}: open empty into NULL");

        // NULL + len > 0 -> 3 (plaintext, aad, sealed), *out_len = 0, out untouched.
        let mut out = vec![CANARY; r_seal];
        for (p, pl, a, al) in [
            (null(), 1, aad.as_ptr(), aad.len()),
            (pt.as_ptr(), pt.len(), null(), 1),
        ] {
            let mut len = out.len();
            // SAFETY: NULL inputs are refused before use; others valid.
            let s = code(unsafe {
                (self.seal)(self.public, p, pl, a, al, out.as_mut_ptr(), &raw mut len)
            });
            assert_eq!((s, len), (3, 0), "{n}: seal NULL input");
        }
        assert!(out.iter().all(|&x| x == CANARY));
        let mut len = out.len();
        // SAFETY: NULL `sealed` with a length is refused before use.
        let s = code(unsafe {
            (self.open)(
                self.secret,
                null(),
                50,
                null(),
                0,
                out.as_mut_ptr(),
                &raw mut len,
            )
        });
        assert_eq!((s, len), (3, 0), "{n}: open NULL sealed");
        // A length above isize::MAX -> 3, before any randomness or read.
        let mut len = out.len();
        // SAFETY: the length is refused before the pointer is used.
        let s = code(unsafe {
            (self.seal)(
                self.public,
                pt.as_ptr(),
                usize::MAX - 3,
                null(),
                0,
                out.as_mut_ptr(),
                &raw mut len,
            )
        });
        assert_eq!((s, len), (3, 0), "{n}: seal plaintext_len near usize::MAX");
        assert!(out.iter().all(|&x| x == CANARY));

        // NULL key -> 3.
        let mut len = out.len();
        // SAFETY: NULL key is refused.
        let s = code(unsafe {
            (self.seal)(
                null(),
                pt.as_ptr(),
                pt.len(),
                null(),
                0,
                out.as_mut_ptr(),
                &raw mut len,
            )
        });
        assert_eq!((s, len), (3, 0), "{n}: seal NULL key");
        let mut len = out.len();
        // SAFETY: NULL key is refused.
        let s = code(unsafe {
            (self.open)(
                null(),
                boxed.as_ptr(),
                boxed.len(),
                aad.as_ptr(),
                aad.len(),
                out.as_mut_ptr(),
                &raw mut len,
            )
        });
        assert_eq!((s, len), (3, 0), "{n}: open NULL key");

        // NULL out_len -> 3.
        // SAFETY: NULL `out_len` is refused before anything is touched.
        let s = code(unsafe {
            (self.seal)(
                self.public,
                pt.as_ptr(),
                pt.len(),
                null(),
                0,
                out.as_mut_ptr(),
                null_mut(),
            )
        });
        assert_eq!(s, 3, "{n}: seal NULL out_len");
        // SAFETY: as above.
        let s = code(unsafe {
            (self.open)(
                self.secret,
                boxed.as_ptr(),
                boxed.len(),
                aad.as_ptr(),
                aad.len(),
                out.as_mut_ptr(),
                null_mut(),
            )
        });
        assert_eq!(s, 3, "{n}: open NULL out_len");
        assert!(out.iter().all(|&x| x == CANARY));

        // Capacity R - 1 -> 3, *out_len = R, buffer untouched.
        let mut small = vec![CANARY; r_seal - 1];
        let mut len = small.len();
        // SAFETY: `small` is writable for `len` bytes.
        let s = code(unsafe {
            (self.seal)(
                self.public,
                pt.as_ptr(),
                pt.len(),
                aad.as_ptr(),
                aad.len(),
                small.as_mut_ptr(),
                &raw mut len,
            )
        });
        assert_eq!((s, len), (3, r_seal), "{n}: seal capacity R-1");
        assert!(small.iter().all(|&x| x == CANARY));
        let (s, len, out2) = self.abi_open(&boxed, aad, pt.len() - 1);
        assert_eq!((s, len), (3, pt.len()), "{n}: open capacity R-1");
        assert!(out2.iter().all(|&x| x == CANARY));

        // out NULL with R > 0 (capacity claimed) -> 3.
        let mut len = r_seal;
        // SAFETY: NULL `out` is refused before a write.
        let s = code(unsafe {
            (self.seal)(
                self.public,
                pt.as_ptr(),
                pt.len(),
                null(),
                0,
                null_mut(),
                &raw mut len,
            )
        });
        assert_eq!(s, 3, "{n}: seal NULL out");
        let mut len = pt.len();
        // SAFETY: as above.
        let s = code(unsafe {
            (self.open)(
                self.secret,
                boxed.as_ptr(),
                boxed.len(),
                aad.as_ptr(),
                aad.len(),
                null_mut(),
                &raw mut len,
            )
        });
        assert_eq!(s, 3, "{n}: open NULL out");

        // Shorter than the overhead -> 1, *out_len = 0.
        let (s, len, out2) = self.abi_open(&boxed[..self.overhead - 1], aad, 64);
        assert_eq!((s, len), (1, 0), "{n}: short box");
        assert!(out2.iter().all(|&x| x == CANARY));

        // Flipped tag, flipped ciphertext, wrong AAD -> 1, untouched, *out_len = 0.
        for i in [boxed.len() - 1, self.overhead - 17, 0] {
            let mut bad = boxed.clone();
            if let Some(b) = bad.get_mut(i) {
                *b ^= 1;
            }
            let (s, len, out2) = self.abi_open(&bad, aad, 64);
            assert_eq!((s, len), (1, 0), "{n}: flipped byte {i}");
            assert!(out2.iter().all(|&x| x == CANARY));
        }
        let (s, len, _) = self.abi_open(&boxed, b"other", 64);
        assert_eq!((s, len), (1, 0), "{n}: wrong aad");

        // In-place open: out == sealed.
        let mut buf = boxed.clone();
        let p = buf.as_mut_ptr();
        let mut len = buf.len();
        // SAFETY: `p` is valid for `buf.len()` bytes as input and output (B5 allows it).
        let s = code(unsafe {
            (self.open)(
                self.secret,
                p,
                buf.len(),
                aad.as_ptr(),
                aad.len(),
                p,
                &raw mut len,
            )
        });
        assert_eq!(
            (s, len, &buf[..pt.len()]),
            (0, pt.len(), &pt[..]),
            "{n}: in-place open"
        );

        // Partial overlap: out == sealed + 1, and sealed == out + 1.
        let mut buf = vec![0u8; boxed.len() + 1];
        buf[..boxed.len()].copy_from_slice(&boxed);
        let p = buf.as_mut_ptr();
        let mut len = boxed.len();
        // SAFETY: input p[0..L], output p[1..L+1], both inside `buf`.
        let s = code(unsafe {
            (self.open)(
                self.secret,
                p,
                boxed.len(),
                aad.as_ptr(),
                aad.len(),
                p.add(1),
                &raw mut len,
            )
        });
        assert_eq!(
            (s, len, &buf[1..=pt.len()]),
            (0, pt.len(), &pt[..]),
            "{n}: out = sealed + 1"
        );
        let mut buf = vec![0u8; boxed.len() + 1];
        buf[1..].copy_from_slice(&boxed);
        let p = buf.as_mut_ptr();
        let mut len = boxed.len();
        // SAFETY: input p[1..L+1], output p[0..L], both inside `buf`.
        let s = code(unsafe {
            (self.open)(
                self.secret,
                p.add(1),
                boxed.len(),
                aad.as_ptr(),
                aad.len(),
                p,
                &raw mut len,
            )
        });
        assert_eq!(
            (s, len, &buf[..pt.len()]),
            (0, pt.len(), &pt[..]),
            "{n}: sealed = out + 1"
        );

        // In-place seal: plaintext at the start of the output buffer.
        let mut buf = vec![0u8; r_seal];
        buf[..pt.len()].copy_from_slice(pt);
        let p = buf.as_mut_ptr();
        let mut len = buf.len();
        // SAFETY: input p[0..pt.len()], output p[0..R], both inside `buf`.
        let s = code(unsafe {
            (self.seal)(
                self.public,
                p,
                pt.len(),
                aad.as_ptr(),
                aad.len(),
                p,
                &raw mut len,
            )
        });
        assert_eq!((s, len), (0, r_seal), "{n}: in-place seal");
        assert_eq!(
            (self.facade_open)(&buf, aad),
            Ok(pt.to_vec()),
            "{n}: in-place seal opens"
        );
    }
}

fn aead_key<S>(generate: unsafe extern "C" fn(*mut S) -> i32, zero: S) -> S {
    let mut key = zero;
    // SAFETY: `key` is a valid struct to write.
    assert_eq!(code(unsafe { generate(&raw mut key) }), 0);
    key
}

#[test]
fn aead_default_family() {
    let key = aead_key(lc_aead_generate_key, lc_aead_key_t { bytes: [0; 32] });
    assert_ne!(key.bytes, [0; 32]);
    let fk = || aead::Key::from_bytes(key.bytes);
    Family {
        name: "aead",
        overhead: LC_AEAD_OVERHEAD,
        secret: &key,
        public: &key,
        seal: lc_aead_seal,
        open: lc_aead_open,
        facade_seal: &|p, a| aead::seal(&fk(), p, a).unwrap_or_default(),
        facade_open: &|s, a| aead::open(&fk(), s, a).map(|v| v.expose_secret().to_vec()),
    }
    .run();
}

#[test]
fn aead_xchacha20poly1305_family() {
    use aead::xchacha20poly1305 as alg;
    let key = aead_key(
        lc_aead_xchacha20poly1305_generate_key,
        lc_aead_xchacha20poly1305_key_t { bytes: [0; 32] },
    );
    let fk = || alg::Key::from_bytes(key.bytes);
    Family {
        name: "xchacha20poly1305",
        overhead: LC_AEAD_XCHACHA20POLY1305_OVERHEAD,
        secret: &key,
        public: &key,
        seal: lc_aead_xchacha20poly1305_seal,
        open: lc_aead_xchacha20poly1305_open,
        facade_seal: &|p, a| alg::seal(&fk(), p, a).unwrap_or_default(),
        facade_open: &|s, a| alg::open(&fk(), s, a).map(|v| v.expose_secret().to_vec()),
    }
    .run();
}

#[test]
fn aead_aes256gcm_family() {
    use aead::aes256gcm as alg;
    let key = aead_key(
        lc_aead_aes256gcm_generate_key,
        lc_aead_aes256gcm_key_t { bytes: [0; 32] },
    );
    let fk = || alg::Key::from_bytes(key.bytes);
    Family {
        name: "aes256gcm",
        overhead: LC_AEAD_AES256GCM_OVERHEAD,
        secret: &key,
        public: &key,
        seal: lc_aead_aes256gcm_seal,
        open: lc_aead_aes256gcm_open,
        facade_seal: &|p, a| alg::seal(&fk(), p, a).unwrap_or_default(),
        facade_open: &|s, a| alg::open(&fk(), s, a).map(|v| v.expose_secret().to_vec()),
    }
    .run();
}

#[test]
fn sealed_family() {
    let sk = aead_key(
        lc_sealed_generate_key,
        lc_sealed_secret_key_t { bytes: [0; 32] },
    );
    let mut pk = lc_sealed_public_key_t { bytes: [0; 1216] };
    // SAFETY: valid structs.
    let s = unsafe { lc_sealed_public_key(&raw const sk, &raw mut pk) };
    assert_eq!(code(s), 0);
    let fsk = || sealed::SecretKey::from_bytes(sk.bytes);
    assert_eq!(&pk.bytes, sealed::public_key(&fsk()).as_bytes());
    Family {
        name: "sealed",
        overhead: LC_SEALED_OVERHEAD,
        secret: &sk,
        public: &pk,
        seal: lc_sealed_seal,
        open: lc_sealed_open,
        facade_seal: &|p, a| {
            sealed::seal(&sealed::PublicKey::from_bytes(pk.bytes), p, a).unwrap_or_default()
        },
        facade_open: &|s, a| sealed::open(&fsk(), s, a).map(|v| v.expose_secret().to_vec()),
    }
    .run();
}

#[test]
fn struct_outputs_reject_null() {
    // SAFETY: NULL outputs are refused before any write.
    unsafe {
        assert_eq!(code(lc_aead_generate_key(null_mut())), 3);
        assert_eq!(code(lc_aead_xchacha20poly1305_generate_key(null_mut())), 3);
        assert_eq!(code(lc_aead_aes256gcm_generate_key(null_mut())), 3);
        assert_eq!(code(lc_sealed_generate_key(null_mut())), 3);
        assert_eq!(code(lc_kem_generate_key(null_mut())), 3);
    }
    let sk = lc_sealed_secret_key_t { bytes: [1; 32] };
    let mut pk = lc_sealed_public_key_t { bytes: [0; 1216] };
    // SAFETY: NULL arguments are refused; others valid.
    unsafe {
        assert_eq!(code(lc_sealed_public_key(&raw const sk, null_mut())), 3);
        assert_eq!(code(lc_sealed_public_key(null(), &raw mut pk)), 3);
        assert_eq!(code(lc_kem_encapsulation_key(&raw const sk, null_mut())), 3);
        assert_eq!(code(lc_kem_encapsulation_key(null(), &raw mut pk)), 3);
    }
    assert_eq!(pk.bytes, [0; 1216]);
}

#[test]
fn sealed_seal_rejects_an_invalid_public_key() {
    let pk = lc_sealed_public_key_t {
        bytes: [0xFF; 1216],
    };
    let mut out = vec![CANARY; 1200];
    let mut len = out.len();
    // SAFETY: valid pointers.
    let s = code(unsafe {
        lc_sealed_seal(
            &raw const pk,
            b"x".as_ptr(),
            1,
            null(),
            0,
            out.as_mut_ptr(),
            &raw mut len,
        )
    });
    assert_eq!((s, len), (1, 0));
    assert!(out.iter().all(|&x| x == CANARY));
}

// ---- kem: the two-output shape ---------------------------------------------------------

fn kem_keys() -> (lc_kem_decapsulation_key_t, lc_kem_encapsulation_key_t) {
    let dk = aead_key(
        lc_kem_generate_key,
        lc_kem_decapsulation_key_t { bytes: [0; 32] },
    );
    let mut ek = lc_kem_encapsulation_key_t { bytes: [0; 1216] };
    // SAFETY: valid structs.
    let s = unsafe { lc_kem_encapsulation_key(&raw const dk, &raw mut ek) };
    assert_eq!(code(s), 0);
    assert_eq!(
        &ek.bytes,
        kem::encapsulation_key(&kem::DecapsulationKey::from_bytes(dk.bytes)).as_bytes()
    );
    (dk, ek)
}

#[test]
fn kem_round_trip_and_two_output_rules() {
    let (dk, ek) = kem_keys();
    let r = LC_KEM_CIPHERTEXT_LEN;

    // Success: the ABI secret equals decapsulate of the ABI ciphertext (ABI and facade).
    let mut ct = vec![CANARY; r + 4];
    let mut len = ct.len();
    let mut ss = lc_kem_shared_secret_t {
        bytes: [CANARY; 32],
    };
    // SAFETY: valid, non-overlapping outputs.
    let s = code(unsafe {
        lc_kem_encapsulate(&raw const ek, ct.as_mut_ptr(), &raw mut len, &raw mut ss)
    });
    assert_eq!((s, len), (0, r));
    assert!(ct[r..].iter().all(|&x| x == CANARY));
    let mut ss2 = lc_kem_shared_secret_t { bytes: [0; 32] };
    // SAFETY: valid pointers.
    let s = code(unsafe { lc_kem_decapsulate(&raw const dk, ct.as_ptr(), r, &raw mut ss2) });
    assert_eq!(s, 0);
    assert_eq!(ss.bytes, ss2.bytes);
    let facade = kem::decapsulate(&kem::DecapsulationKey::from_bytes(dk.bytes), &ct[..r]);
    assert_eq!(facade.map(|x| *x.expose_secret()), Ok(ss.bytes));

    // A facade ciphertext decapsulates through the ABI.
    let (fct, fss) = kem::encapsulate(&kem::EncapsulationKey::from_bytes(ek.bytes))
        .unwrap_or_else(|_| (Vec::new(), lunecrypto::Secret::from_bytes([0; 32])));
    let mut ss3 = lc_kem_shared_secret_t { bytes: [0; 32] };
    // SAFETY: valid pointers.
    let s = unsafe { lc_kem_decapsulate(&raw const dk, fct.as_ptr(), fct.len(), &raw mut ss3) };
    assert_eq!(code(s), 0);
    assert_eq!(&ss3.bytes, fss.expose_secret());

    // Capacity too small: 3, *len = R, neither output written.
    let mut ct = vec![CANARY; r - 1];
    let mut len = ct.len();
    let mut ss = lc_kem_shared_secret_t {
        bytes: [CANARY; 32],
    };
    // SAFETY: valid pointers.
    let s = code(unsafe {
        lc_kem_encapsulate(&raw const ek, ct.as_mut_ptr(), &raw mut len, &raw mut ss)
    });
    assert_eq!((s, len), (3, r));
    assert!(ct.iter().all(|&x| x == CANARY));
    assert_eq!(ss.bytes, [CANARY; 32]);

    // NULL shared_secret / key / ciphertext_len / ciphertext (with capacity) -> 3.
    let mut ct = vec![CANARY; r];
    let mut len = r;
    // SAFETY: NULL arguments are refused before any write.
    unsafe {
        assert_eq!(
            code(lc_kem_encapsulate(
                &raw const ek,
                ct.as_mut_ptr(),
                &raw mut len,
                null_mut()
            )),
            3
        );
        assert_eq!(len, 0);
        let mut len = r;
        assert_eq!(
            code(lc_kem_encapsulate(
                null(),
                ct.as_mut_ptr(),
                &raw mut len,
                &raw mut ss
            )),
            3
        );
        assert_eq!(len, 0);
        assert_eq!(
            code(lc_kem_encapsulate(
                &raw const ek,
                ct.as_mut_ptr(),
                null_mut(),
                &raw mut ss
            )),
            3
        );
        let mut len = r;
        assert_eq!(
            code(lc_kem_encapsulate(
                &raw const ek,
                null_mut(),
                &raw mut len,
                &raw mut ss
            )),
            3
        );
        assert_eq!(len, 0);
    }
    assert!(ct.iter().all(|&x| x == CANARY));
    assert_eq!(ss.bytes, [CANARY; 32]);

    // An invalid encapsulation key -> 1, nothing written.
    let bad = lc_kem_encapsulation_key_t {
        bytes: [0xFF; 1216],
    };
    let mut len = r;
    // SAFETY: valid pointers.
    let s = code(unsafe {
        lc_kem_encapsulate(&raw const bad, ct.as_mut_ptr(), &raw mut len, &raw mut ss)
    });
    assert_eq!((s, len), (1, 0));
    assert!(ct.iter().all(|&x| x == CANARY));
    assert_eq!(ss.bytes, [CANARY; 32]);

    // decapsulate: wrong length -> 1; NULL key/out/ciphertext -> 3; output untouched.
    let mut out = lc_kem_shared_secret_t {
        bytes: [CANARY; 32],
    };
    let good = vec![0u8; r];
    // SAFETY: valid pointers, or NULL ones that are refused.
    unsafe {
        assert_eq!(
            code(lc_kem_decapsulate(
                &raw const dk,
                good.as_ptr(),
                r - 1,
                &raw mut out
            )),
            1
        );
        assert_eq!(
            code(lc_kem_decapsulate(
                &raw const dk,
                good.as_ptr(),
                0,
                &raw mut out
            )),
            1
        );
        assert_eq!(
            code(lc_kem_decapsulate(&raw const dk, null(), 0, &raw mut out)),
            1
        );
        assert_eq!(
            code(lc_kem_decapsulate(&raw const dk, null(), r, &raw mut out)),
            3
        );
        assert_eq!(
            code(lc_kem_decapsulate(null(), good.as_ptr(), r, &raw mut out)),
            3
        );
        assert_eq!(
            code(lc_kem_decapsulate(
                &raw const dk,
                good.as_ptr(),
                r,
                null_mut()
            )),
            3
        );
    }
    assert_eq!(out.bytes, [CANARY; 32]);
}

// ---- kdf: the caller-sized shape --------------------------------------------------------

#[test]
fn kdf_derive_matches_the_facade() {
    let ikm = b"input keying material";
    let salt = b"salt";
    let info = b"info";
    for len in [0usize, 32, 8160] {
        let expected = kdf::derive(ikm, salt, info, len).map(|v| v.expose_secret().to_vec());
        let mut out = vec![CANARY; len];
        // SAFETY: valid inputs; `out` writable for `len` bytes.
        let s = code(unsafe {
            lc_kdf_derive(
                ikm.as_ptr(),
                ikm.len(),
                salt.as_ptr(),
                salt.len(),
                info.as_ptr(),
                info.len(),
                out.as_mut_ptr(),
                len,
            )
        });
        assert_eq!(s, 0, "len {len}");
        assert_eq!(Ok(out), expected, "len {len}");
    }
    // len 0 with NULL out; empty salt and info as NULL + 0.
    // SAFETY: NULL pointers have length 0.
    let s = code(unsafe {
        lc_kdf_derive(ikm.as_ptr(), ikm.len(), null(), 0, null(), 0, null_mut(), 0)
    });
    assert_eq!(s, 0);
    let mut out = [0u8; 32];
    // SAFETY: as above; `out` writable for 32 bytes.
    let s = code(unsafe {
        lc_kdf_derive(
            ikm.as_ptr(),
            ikm.len(),
            null(),
            0,
            null(),
            0,
            out.as_mut_ptr(),
            32,
        )
    });
    assert_eq!(s, 0);
    assert_eq!(
        Ok(out.to_vec()),
        kdf::derive(ikm, b"", b"", 32).map(|v| v.expose_secret().to_vec())
    );
}

#[test]
fn kdf_derive_rules() {
    let ikm = b"ikm";
    // 8161 -> 3, out untouched.
    let mut out = vec![CANARY; 8161];
    // SAFETY: valid pointers.
    let s = code(unsafe {
        lc_kdf_derive(
            ikm.as_ptr(),
            3,
            null(),
            0,
            null(),
            0,
            out.as_mut_ptr(),
            8161,
        )
    });
    assert_eq!(s, 3);
    assert!(out.iter().all(|&x| x == CANARY));
    // NULL out with len > 0; NULL input with len > 0 -> 3.
    // SAFETY: NULL pointers are refused before use.
    unsafe {
        assert_eq!(
            code(lc_kdf_derive(
                ikm.as_ptr(),
                3,
                null(),
                0,
                null(),
                0,
                null_mut(),
                32
            )),
            3
        );
        assert_eq!(
            code(lc_kdf_derive(
                null(),
                3,
                null(),
                0,
                null(),
                0,
                out.as_mut_ptr(),
                32
            )),
            3
        );
        assert_eq!(
            code(lc_kdf_derive(
                ikm.as_ptr(),
                3,
                null(),
                1,
                null(),
                0,
                out.as_mut_ptr(),
                32
            )),
            3
        );
        assert_eq!(
            code(lc_kdf_derive(
                ikm.as_ptr(),
                3,
                null(),
                0,
                null(),
                2,
                out.as_mut_ptr(),
                32
            )),
            3
        );
    }
    assert!(out.iter().all(|&x| x == CANARY));
    // Overlap: out == ikm.
    let mut buf = *b"0123456789abcdef0123456789abcdef";
    let expected = kdf::derive(&buf, b"s", b"i", 32).map(|v| v.expose_secret().to_vec());
    let p = buf.as_mut_ptr();
    // SAFETY: `p` valid for 32 bytes as input and output (B5).
    let s = code(unsafe { lc_kdf_derive(p, 32, b"s".as_ptr(), 1, b"i".as_ptr(), 1, p, 32) });
    assert_eq!(s, 0);
    assert_eq!(Ok(buf.to_vec()), expected);
}

// ---- password: the PHC shape and status-only verify -------------------------------------

#[test]
fn password_hash_and_verify() {
    let pw = b"correct horse";
    let r = LC_PASSWORD_HASH_LEN;

    // Capacity R - 1: 3, *out_len = R, untouched (checked before Argon2id).
    let mut out = vec![CANARY; r - 1];
    let mut len = out.len();
    // SAFETY: valid pointers.
    let s =
        code(unsafe { lc_password_hash(pw.as_ptr(), pw.len(), out.as_mut_ptr(), &raw mut len) });
    assert_eq!((s, len), (3, r));
    assert!(out.iter().all(|&x| x == CANARY));

    // NULL out_len / NULL out with capacity / NULL password with length -> 3.
    let mut len = r;
    // SAFETY: NULL pointers are refused before use.
    unsafe {
        assert_eq!(
            code(lc_password_hash(
                pw.as_ptr(),
                pw.len(),
                out.as_mut_ptr(),
                null_mut()
            )),
            3
        );
        assert_eq!(
            code(lc_password_hash(
                pw.as_ptr(),
                pw.len(),
                null_mut(),
                &raw mut len
            )),
            3
        );
        assert_eq!(len, 0);
        let mut len = r;
        assert_eq!(
            code(lc_password_hash(null(), 4, out.as_mut_ptr(), &raw mut len)),
            3
        );
        assert_eq!(len, 0);
    }

    // Success: exactly R bytes, a PHC the facade and the ABI both accept.
    let mut out = vec![CANARY; r + 3];
    let mut len = out.len();
    // SAFETY: valid pointers.
    let s =
        code(unsafe { lc_password_hash(pw.as_ptr(), pw.len(), out.as_mut_ptr(), &raw mut len) });
    assert_eq!((s, len), (0, r));
    assert!(out[r..].iter().all(|&x| x == CANARY));
    let phc = out[..r].to_vec();
    let phc_str = String::from_utf8(phc.clone()).unwrap_or_default();
    assert!(phc_str.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert_eq!(password::verify(pw, &phc_str), Ok(()));
    // SAFETY: valid pointers.
    let s = unsafe { lc_password_verify(pw.as_ptr(), pw.len(), phc.as_ptr(), phc.len()) };
    assert_eq!(code(s), 0);

    // A facade-made PHC verifies through the ABI; a flipped character and non-UTF-8 -> 1.
    let fphc = password::hash(b"other").unwrap_or_default();
    // SAFETY: valid pointers.
    let s = unsafe { lc_password_verify(b"other".as_ptr(), 5, fphc.as_ptr(), fphc.len()) };
    assert_eq!(code(s), 0);
    let mut flipped = fphc.clone().into_bytes();
    if let Some(c) = flipped.last_mut() {
        *c = if *c == b'A' { b'B' } else { b'A' };
    }
    // SAFETY: valid pointers.
    let s = unsafe { lc_password_verify(b"other".as_ptr(), 5, flipped.as_ptr(), flipped.len()) };
    assert_eq!(code(s), 1);
    let mut non_utf8 = fphc.into_bytes();
    if let Some(c) = non_utf8.get_mut(40) {
        *c = 0xFF;
    }
    // SAFETY: valid pointers.
    let s = unsafe { lc_password_verify(b"other".as_ptr(), 5, non_utf8.as_ptr(), non_utf8.len()) };
    assert_eq!(code(s), 1);
    // Wrong password -> 1; empty PHC (NULL + 0) -> 1; NULL with length -> 3.
    // SAFETY: valid pointers, or NULL ones with length 0 / refused.
    unsafe {
        assert_eq!(
            code(lc_password_verify(
                b"wrong".as_ptr(),
                5,
                phc.as_ptr(),
                phc.len()
            )),
            1
        );
        assert_eq!(
            code(lc_password_verify(pw.as_ptr(), pw.len(), null(), 0)),
            1
        );
        assert_eq!(
            code(lc_password_verify(pw.as_ptr(), pw.len(), null(), 5)),
            3
        );
        assert_eq!(
            code(lc_password_verify(null(), 5, phc.as_ptr(), phc.len())),
            3
        );
    }
}

// ---- step 4: the families that copy step 3's shapes -------------------------------------

#[track_caller]
fn untouched(bytes: &[u8]) {
    assert!(
        bytes.iter().all(|&x| x == CANARY),
        "an output that must be untouched was written"
    );
}

#[test]
fn step_4_length_constants_match_the_facade() -> Result<(), Error> {
    assert_eq!(hash::digest(b"").len(), LC_HASH_DIGEST_LEN);
    assert_eq!(hash::sha256::digest(b"").len(), LC_HASH_SHA256_DIGEST_LEN);
    assert_eq!(hash::sha512::digest(b"").len(), LC_HASH_SHA512_DIGEST_LEN);
    assert_eq!(
        hash::sha3_256::digest(b"").len(),
        LC_HASH_SHA3_256_DIGEST_LEN
    );
    assert_eq!(hash::blake3::digest(b"").len(), LC_HASH_BLAKE3_DIGEST_LEN);

    assert_eq!(
        mac::generate_key()?.expose_secret().len(),
        LC_MAC_GENERATED_KEY_LEN
    );
    assert_eq!(
        hmac_sha256::generate_key()?.expose_secret().len(),
        LC_MAC_HMAC_SHA256_GENERATED_KEY_LEN
    );
    assert_eq!(
        hmac_sha512::generate_key()?.expose_secret().len(),
        LC_MAC_HMAC_SHA512_GENERATED_KEY_LEN
    );
    assert_eq!(
        hmac_sha512::compute(&hmac_sha512::Key::try_from_slice(b"k")?, b"")?
            .as_bytes()
            .len(),
        LC_MAC_HMAC_SHA512_TAG_LEN
    );
    assert_eq!(
        legacy_hmac_sha1::generate_key()?.expose_secret().len(),
        LC_MAC_LEGACY_HMAC_SHA1_GENERATED_KEY_LEN
    );
    assert_eq!(
        legacy_hmac_sha1::compute(&legacy_hmac_sha1::Key::try_from_slice(b"k")?, b"")?
            .as_bytes()
            .len(),
        LC_MAC_LEGACY_HMAC_SHA1_TAG_LEN
    );

    let key = mac::Key::try_from_slice(b"k")?;
    assert_eq!(mac::compute(&key, b"")?.as_bytes().len(), LC_MAC_TAG_LEN);
    assert_eq!(
        hmac_sha256::compute(&key, b"")?.as_bytes().len(),
        LC_MAC_HMAC_SHA256_TAG_LEN
    );

    assert_eq!(
        kdf::hkdf_sha256::extract(b"i", b"s").expose_secret().len(),
        LC_KDF_HKDF_SHA256_PRK_LEN
    );
    assert_eq!(
        kdf::derive(b"i", b"", b"", LC_KDF_MAX_OUTPUT_LEN)?.len(),
        LC_KDF_MAX_OUTPUT_LEN
    );
    assert_eq!(
        kdf::derive(b"i", b"", b"", LC_KDF_MAX_OUTPUT_LEN + 1).map(|_| ()),
        Err(Error::InvalidParameter)
    );

    macro_rules! sign_lens {
        ($m:ident, $sk:expr, $vk:expr, $sig:expr) => {{
            let key = $m::generate_key()?;
            let verifying = $m::verifying_key(&key);
            let signature = $m::sign(&key, b"m")?;
            assert_eq!(
                (
                    key.expose_secret().len(),
                    verifying.as_bytes().len(),
                    signature.len()
                ),
                ($sk, $vk, $sig)
            );
        }};
    }
    sign_lens!(
        sign,
        LC_SIGN_SIGNING_KEY_LEN,
        LC_SIGN_VERIFYING_KEY_LEN,
        LC_SIGN_SIGNATURE_LEN
    );
    sign_lens!(
        ed25519,
        LC_SIGN_ED25519_SIGNING_KEY_LEN,
        LC_SIGN_ED25519_VERIFYING_KEY_LEN,
        LC_SIGN_ED25519_SIGNATURE_LEN
    );
    sign_lens!(
        mldsa44,
        LC_SIGN_MLDSA44_SIGNING_KEY_LEN,
        LC_SIGN_MLDSA44_VERIFYING_KEY_LEN,
        LC_SIGN_MLDSA44_SIGNATURE_LEN
    );
    sign_lens!(
        mldsa65,
        LC_SIGN_MLDSA65_SIGNING_KEY_LEN,
        LC_SIGN_MLDSA65_VERIFYING_KEY_LEN,
        LC_SIGN_MLDSA65_SIGNATURE_LEN
    );
    sign_lens!(
        mldsa87,
        LC_SIGN_MLDSA87_SIGNING_KEY_LEN,
        LC_SIGN_MLDSA87_VERIFYING_KEY_LEN,
        LC_SIGN_MLDSA87_SIGNATURE_LEN
    );

    macro_rules! kem_lens {
        ($m:ident, $dk:expr, $ek:expr, $ss:expr, $ct:expr) => {{
            let dk = $m::generate_key()?;
            let ek = $m::encapsulation_key(&dk);
            let (ct, ss) = $m::encapsulate(&ek)?;
            assert_eq!(
                (
                    dk.expose_secret().len(),
                    ek.as_bytes().len(),
                    ss.expose_secret().len(),
                    ct.len()
                ),
                ($dk, $ek, $ss, $ct)
            );
        }};
    }
    kem_lens!(
        mlkem768,
        LC_KEM_MLKEM768_DECAPSULATION_KEY_LEN,
        LC_KEM_MLKEM768_ENCAPSULATION_KEY_LEN,
        LC_KEM_MLKEM768_SHARED_SECRET_LEN,
        LC_KEM_MLKEM768_CIPHERTEXT_LEN
    );
    kem_lens!(
        mlkem1024,
        LC_KEM_MLKEM1024_DECAPSULATION_KEY_LEN,
        LC_KEM_MLKEM1024_ENCAPSULATION_KEY_LEN,
        LC_KEM_MLKEM1024_SHARED_SECRET_LEN,
        LC_KEM_MLKEM1024_CIPHERTEXT_LEN
    );
    kem_lens!(
        xwing,
        LC_KEM_XWING_DECAPSULATION_KEY_LEN,
        LC_KEM_XWING_ENCAPSULATION_KEY_LEN,
        LC_KEM_XWING_SHARED_SECRET_LEN,
        LC_KEM_XWING_CIPHERTEXT_LEN
    );

    let sk = kex::generate_key()?;
    let pk = kex::public_key(&sk);
    let (message, shared) = kex::initiate(&pk, b"ctx")?;
    assert_eq!(
        (
            sk.expose_secret().len(),
            pk.as_bytes().len(),
            shared.expose_secret().len(),
            message.len()
        ),
        (
            LC_KEX_SECRET_KEY_LEN,
            LC_KEX_PUBLIC_KEY_LEN,
            LC_KEX_SHARED_KEY_LEN,
            LC_KEX_MESSAGE_LEN
        )
    );
    let xs = kex::x25519::generate_key()?;
    let xp = kex::x25519::public_key(&xs);
    assert_eq!(
        (
            xs.expose_secret().len(),
            xp.as_bytes().len(),
            kex::x25519::diffie_hellman(&xs, &xp)?.expose_secret().len()
        ),
        (
            LC_KEX_X25519_SECRET_KEY_LEN,
            LC_KEX_X25519_PUBLIC_KEY_LEN,
            LC_KEX_X25519_SHARED_SECRET_LEN
        )
    );
    Ok(())
}

#[test]
fn step_4_struct_layouts_are_byte_arrays() {
    use core::mem::{align_of, size_of};
    macro_rules! layout {
        ($($t:ty => $n:expr),* $(,)?) => {$(
            assert_eq!(size_of::<$t>(), $n, stringify!($t));
            assert_eq!(align_of::<$t>(), 1, stringify!($t));
        )*};
    }
    layout!(
        lc_hash_digest_t => 32, lc_hash_sha256_digest_t => 32, lc_hash_sha512_digest_t => 64,
        lc_hash_sha3_256_digest_t => 32, lc_hash_blake3_digest_t => 32,
        lc_mac_tag_t => 32, lc_mac_hmac_sha256_tag_t => 32, lc_mac_hmac_sha512_tag_t => 64,
        lc_mac_legacy_hmac_sha1_tag_t => 20, lc_kdf_hkdf_sha256_prk_t => 32,
        lc_sign_signing_key_t => 32, lc_sign_verifying_key_t => 1952,
        lc_sign_ed25519_signing_key_t => 32, lc_sign_ed25519_verifying_key_t => 32,
        lc_sign_mldsa44_signing_key_t => 32, lc_sign_mldsa44_verifying_key_t => 1312,
        lc_sign_mldsa65_signing_key_t => 32, lc_sign_mldsa65_verifying_key_t => 1952,
        lc_sign_mldsa87_signing_key_t => 32, lc_sign_mldsa87_verifying_key_t => 2592,
        lc_kem_mlkem768_decapsulation_key_t => 64, lc_kem_mlkem768_encapsulation_key_t => 1184,
        lc_kem_mlkem768_shared_secret_t => 32, lc_kem_mlkem1024_decapsulation_key_t => 64,
        lc_kem_mlkem1024_encapsulation_key_t => 1568, lc_kem_mlkem1024_shared_secret_t => 32,
        lc_kex_secret_key_t => 32, lc_kex_public_key_t => 1216, lc_kex_shared_key_t => 32,
        lc_kex_x25519_secret_key_t => 32, lc_kex_x25519_public_key_t => 32,
        lc_kex_x25519_shared_secret_t => 32,
    );
    assert_eq!(
        format!("{:?}", lc_kdf_hkdf_sha256_prk_t { bytes: [7; 32] }),
        "lc_kdf_hkdf_sha256_prk_t([redacted])"
    );
    assert_eq!(
        format!("{:?}", lc_kex_shared_key_t { bytes: [7; 32] }),
        "lc_kex_shared_key_t([redacted])"
    );
}

// ---- hash: a fixed output struct --------------------------------------------------------

#[test]
fn hash_family() {
    macro_rules! case {
        ($f:ident, $t:ident, $len:expr, $facade:expr) => {{
            let long = [7u8; 1000];
            for data in [&b""[..], b"abc", &long[..]] {
                let mut out = $t {
                    bytes: [CANARY; $len],
                };
                // SAFETY: valid pointers.
                let s = code(unsafe { $f(data.as_ptr(), data.len(), &raw mut out) });
                assert_eq!(s, 0);
                assert_eq!(
                    out.bytes.as_slice(),
                    $facade(data).as_slice(),
                    stringify!($f)
                );
            }
            // NULL + 0 is the empty message.
            let mut out = $t {
                bytes: [CANARY; $len],
            };
            // SAFETY: a NULL input with length 0 is allowed.
            assert_eq!(code(unsafe { $f(null(), 0, &raw mut out) }), 0);
            assert_eq!(out.bytes.as_slice(), $facade(b"").as_slice());
            // Failures: NULL out, NULL input with a length, a length above isize::MAX; the
            // output is never written.
            let mut out = $t {
                bytes: [CANARY; $len],
            };
            // SAFETY: NULL and oversized lengths are refused before any read or write.
            unsafe {
                assert_eq!(code($f(b"x".as_ptr(), 1, null_mut())), 3);
                assert_eq!(code($f(null(), 1, &raw mut out)), 3);
                assert_eq!(code($f(b"x".as_ptr(), usize::MAX, &raw mut out)), 3);
                assert_eq!(
                    code($f(b"x".as_ptr(), isize::MAX as usize + 1, &raw mut out)),
                    3
                );
            }
            untouched(&out.bytes);
        }};
    }
    case!(lc_hash_digest, lc_hash_digest_t, 32, hash::digest);
    case!(
        lc_hash_sha256_digest,
        lc_hash_sha256_digest_t,
        32,
        hash::sha256::digest
    );
    case!(
        lc_hash_sha512_digest,
        lc_hash_sha512_digest_t,
        64,
        hash::sha512::digest
    );
    case!(
        lc_hash_sha3_256_digest,
        lc_hash_sha3_256_digest_t,
        32,
        hash::sha3_256::digest
    );
    case!(
        lc_hash_blake3_digest,
        lc_hash_blake3_digest_t,
        32,
        hash::blake3::digest
    );

    // The output struct may sit anywhere in memory relative to the input as long as they do
    // not overlap: a digest of a buffer written next to it.
    let mut both = [0u8; 40];
    both[..8].copy_from_slice(b"12345678");
    let (data, rest) = both.split_at_mut(8);
    let out = rest.as_mut_ptr().cast::<lc_hash_sha256_digest_t>();
    // SAFETY: `data` is 8 readable bytes; `out` points at 32 writable bytes after it
    // (alignment 1), overlapping nothing.
    let s = unsafe { lc_hash_sha256_digest(data.as_ptr(), 8, out) };
    assert_eq!(code(s), 0);
    assert_eq!(rest[..32], hash::sha256::digest(b"12345678"));
}

// ---- mac: key as bytes, tag as a struct, status-only verify -----------------------------

macro_rules! mac_family {
    ($test:ident, $m:ident, $gen:ident, $compute:ident, $verify:ident, $tag_t:ident, $gen_len:expr, $tag_len:literal) => {
        #[test]
        fn $test() {
            let r: usize = $gen_len;
            // generate_key: library-sized, R known before randomness.
            let mut buf = vec![CANARY; r + 3];
            let mut len = buf.len();
            // SAFETY: valid pointers.
            assert_eq!(code(unsafe { $gen(buf.as_mut_ptr(), &raw mut len) }), 0);
            assert_eq!(len, r);
            untouched(&buf[r..]);
            assert!(buf[..r].iter().any(|&b| b != CANARY));
            let key = buf[..r].to_vec();
            let mut small = vec![CANARY; r - 1];
            let mut len = small.len();
            // SAFETY: valid pointers.
            assert_eq!(code(unsafe { $gen(small.as_mut_ptr(), &raw mut len) }), 3);
            assert_eq!(len, r);
            untouched(&small);
            // Asking for the length: NULL + capacity 0.
            let mut len = 0usize;
            // SAFETY: NULL `out` with capacity 0 asks for R.
            assert_eq!(code(unsafe { $gen(null_mut(), &raw mut len) }), 3);
            assert_eq!(len, r);
            let mut len = r;
            // SAFETY: NULL arguments are refused before any write.
            unsafe {
                assert_eq!(code($gen(small.as_mut_ptr(), null_mut())), 3);
                assert_eq!(code($gen(null_mut(), &raw mut len)), 3);
            }
            assert_eq!(len, 0);
            untouched(&small);

            // compute matches the facade for keys of any non-zero length.
            for key in [&b"k"[..], &key[..], &[9u8; 200][..]] {
                for data in [&b""[..], b"message", &[1u8; 5000][..]] {
                    let mut tag = $tag_t {
                        bytes: [CANARY; $tag_len],
                    };
                    // SAFETY: valid pointers.
                    let s = unsafe {
                        $compute(
                            key.as_ptr(),
                            key.len(),
                            data.as_ptr(),
                            data.len(),
                            &raw mut tag,
                        )
                    };
                    assert_eq!(code(s), 0);
                    let fkey = $m::Key::try_from_slice(key).map_err(|e| e.code());
                    let want = fkey.and_then(|k| $m::compute(&k, data).map_err(|e| e.code()));
                    assert_eq!(want.map(|t| *t.as_bytes()), Ok(tag.bytes));
                    // SAFETY: valid pointers.
                    let s = unsafe {
                        $verify(
                            key.as_ptr(),
                            key.len(),
                            data.as_ptr(),
                            data.len(),
                            tag.bytes.as_ptr(),
                            tag.bytes.len(),
                        )
                    };
                    assert_eq!(code(s), 0);
                }
            }
            // Empty message as (NULL, 0) matches the facade.
            let mut tag = $tag_t {
                bytes: [0; $tag_len],
            };
            // SAFETY: a NULL input with length 0 is allowed.
            let s = unsafe { $compute(key.as_ptr(), key.len(), null(), 0, &raw mut tag) };
            assert_eq!(code(s), 0);
            let fk = $m::Key::try_from_slice(&key);
            assert_eq!(
                fk.and_then(|k| $m::compute(&k, b"")).map(|t| *t.as_bytes()),
                Ok(tag.bytes)
            );

            // compute failures: empty key -> 1; NULL with a length / NULL tag / huge -> 3.
            let mut tag = $tag_t {
                bytes: [CANARY; $tag_len],
            };
            // SAFETY: NULL pointers and oversized lengths are refused before use.
            unsafe {
                assert_eq!(code($compute(null(), 0, b"d".as_ptr(), 1, &raw mut tag)), 1);
                assert_eq!(
                    code($compute(key.as_ptr(), 0, b"d".as_ptr(), 1, &raw mut tag)),
                    1
                );
                assert_eq!(code($compute(null(), 3, b"d".as_ptr(), 1, &raw mut tag)), 3);
                assert_eq!(
                    code($compute(key.as_ptr(), key.len(), null(), 1, &raw mut tag)),
                    3
                );
                assert_eq!(
                    code($compute(
                        key.as_ptr(),
                        key.len(),
                        b"d".as_ptr(),
                        1,
                        null_mut()
                    )),
                    3
                );
                assert_eq!(
                    code($compute(
                        key.as_ptr(),
                        usize::MAX,
                        b"d".as_ptr(),
                        1,
                        &raw mut tag
                    )),
                    3
                );
                assert_eq!(
                    code($compute(
                        key.as_ptr(),
                        key.len(),
                        b"d".as_ptr(),
                        usize::MAX,
                        &raw mut tag
                    )),
                    3
                );
            }
            untouched(&tag.bytes);

            // verify: a good tag, then every way to be wrong is 1 (never 3).
            let data = b"authenticate me";
            let mut tag = $tag_t {
                bytes: [0; $tag_len],
            };
            // SAFETY: valid pointers.
            let s = unsafe {
                $compute(
                    key.as_ptr(),
                    key.len(),
                    data.as_ptr(),
                    data.len(),
                    &raw mut tag,
                )
            };
            assert_eq!(code(s), 0);
            let check = |key: &[u8], data: &[u8], tag: &[u8]| {
                // SAFETY: valid pointers.
                code(unsafe {
                    $verify(
                        key.as_ptr(),
                        key.len(),
                        data.as_ptr(),
                        data.len(),
                        tag.as_ptr(),
                        tag.len(),
                    )
                })
            };
            assert_eq!(check(&key, data, &tag.bytes), 0);
            assert_eq!(check(&key, data, &tag.bytes[..$tag_len - 1]), 1);
            assert_eq!(check(&key, data, &[&tag.bytes[..], &[0u8][..]].concat()), 1);
            assert_eq!(check(&key, data, &[]), 1);
            for i in [0usize, $tag_len - 1] {
                let mut bad = tag.bytes;
                bad[i] ^= 1;
                assert_eq!(check(&key, data, &bad), 1);
            }
            assert_eq!(check(&key, b"authenticate mf", &tag.bytes), 1);
            assert_eq!(check(&[0u8; 32], data, &tag.bytes), 1);
            assert_eq!(check(&[], data, &tag.bytes), 1);
            // SAFETY: NULL pointers and oversized lengths are refused before use.
            unsafe {
                let (k, d, t) = (key.as_ptr(), data.as_ptr(), tag.bytes.as_ptr());
                assert_eq!(code($verify(null(), 1, d, 1, t, $tag_len)), 3);
                assert_eq!(code($verify(k, key.len(), null(), 1, t, $tag_len)), 3);
                assert_eq!(code($verify(k, key.len(), d, 1, null(), 32)), 3);
                assert_eq!(code($verify(k, key.len(), d, usize::MAX, t, $tag_len)), 3);
                // (NULL, 0) data and tag are fine: they just do not match.
                assert_eq!(code($verify(k, key.len(), null(), 0, t, $tag_len)), 1);
                assert_eq!(code($verify(k, key.len(), d, 1, null(), 0)), 1);
            }
        }
    };
}

mac_family!(
    mac_default_family,
    mac,
    lc_mac_generate_key,
    lc_mac_compute,
    lc_mac_verify,
    lc_mac_tag_t,
    LC_MAC_GENERATED_KEY_LEN,
    32
);
mac_family!(
    mac_hmac_sha256_family,
    hmac_sha256,
    lc_mac_hmac_sha256_generate_key,
    lc_mac_hmac_sha256_compute,
    lc_mac_hmac_sha256_verify,
    lc_mac_hmac_sha256_tag_t,
    LC_MAC_HMAC_SHA256_GENERATED_KEY_LEN,
    32
);
mac_family!(
    mac_hmac_sha512_family,
    hmac_sha512,
    lc_mac_hmac_sha512_generate_key,
    lc_mac_hmac_sha512_compute,
    lc_mac_hmac_sha512_verify,
    lc_mac_hmac_sha512_tag_t,
    LC_MAC_HMAC_SHA512_GENERATED_KEY_LEN,
    64
);
mac_family!(
    mac_legacy_hmac_sha1_family,
    legacy_hmac_sha1,
    lc_mac_legacy_hmac_sha1_generate_key,
    lc_mac_legacy_hmac_sha1_compute,
    lc_mac_legacy_hmac_sha1_verify,
    lc_mac_legacy_hmac_sha1_tag_t,
    LC_MAC_LEGACY_HMAC_SHA1_GENERATED_KEY_LEN,
    20
);

// ---- kdf: the other caller-sized and struct shapes --------------------------------------

#[test]
fn kdf_hkdf_family() {
    let (ikm, salt, info) = (b"input keying material", b"salt", b"info");
    // extract: a struct output equal to the facade's.
    let mut prk = lc_kdf_hkdf_sha256_prk_t {
        bytes: [CANARY; 32],
    };
    // SAFETY: valid pointers.
    let s = unsafe {
        lc_kdf_hkdf_sha256_extract(
            ikm.as_ptr(),
            ikm.len(),
            salt.as_ptr(),
            salt.len(),
            &raw mut prk,
        )
    };
    assert_eq!(code(s), 0);
    let want = kdf::hkdf_sha256::extract(ikm, salt);
    assert_eq!(&prk.bytes, want.expose_secret());
    // Empty salt as (NULL, 0) and empty ikm are allowed.
    let mut prk0 = lc_kdf_hkdf_sha256_prk_t { bytes: [0; 32] };
    // SAFETY: NULL inputs with length 0 are allowed.
    let s = unsafe { lc_kdf_hkdf_sha256_extract(null(), 0, null(), 0, &raw mut prk0) };
    assert_eq!(code(s), 0);
    assert_eq!(
        &prk0.bytes,
        kdf::hkdf_sha256::extract(b"", b"").expose_secret()
    );
    // extract failures: NULL prk, NULL input with a length; prk untouched.
    let mut canary = lc_kdf_hkdf_sha256_prk_t {
        bytes: [CANARY; 32],
    };
    // SAFETY: NULL pointers are refused before use.
    unsafe {
        assert_eq!(
            code(lc_kdf_hkdf_sha256_extract(
                ikm.as_ptr(),
                3,
                null(),
                0,
                null_mut()
            )),
            3
        );
        assert_eq!(
            code(lc_kdf_hkdf_sha256_extract(
                null(),
                3,
                null(),
                0,
                &raw mut canary
            )),
            3
        );
        assert_eq!(
            code(lc_kdf_hkdf_sha256_extract(
                ikm.as_ptr(),
                3,
                null(),
                1,
                &raw mut canary
            )),
            3
        );
    }
    untouched(&canary.bytes);

    // expand: lengths 0, 32, 8160 match the facade; 8161 -> 3 with out untouched.
    for len in [0usize, 1, 32, 8160] {
        let mut out = vec![CANARY; len + 2];
        // SAFETY: valid pointers.
        let s = unsafe {
            lc_kdf_hkdf_sha256_expand(
                &raw const prk,
                info.as_ptr(),
                info.len(),
                out.as_mut_ptr(),
                len,
            )
        };
        assert_eq!(code(s), 0);
        let fprk = kdf::hkdf_sha256::Prk::from_bytes(prk.bytes);
        let want = kdf::hkdf_sha256::expand(&fprk, info, len).map(|v| v.expose_secret().to_vec());
        assert_eq!(want, Ok(out[..len].to_vec()), "len {len}");
        untouched(&out[len..]);
    }
    let mut out = vec![CANARY; 8161];
    // SAFETY: valid pointers.
    let s = unsafe {
        lc_kdf_hkdf_sha256_expand(
            &raw const prk,
            info.as_ptr(),
            info.len(),
            out.as_mut_ptr(),
            8161,
        )
    };
    assert_eq!(code(s), 3);
    untouched(&out);
    // expand failures: NULL prk, NULL out with len, NULL info with a length -> 3; out untouched.
    // SAFETY: NULL pointers are refused before use.
    unsafe {
        let (p, i, o) = (&raw const prk, info.as_ptr(), out.as_mut_ptr());
        assert_eq!(code(lc_kdf_hkdf_sha256_expand(null(), i, 4, o, 32)), 3);
        assert_eq!(code(lc_kdf_hkdf_sha256_expand(p, i, 4, null_mut(), 32)), 3);
        assert_eq!(code(lc_kdf_hkdf_sha256_expand(p, null(), 4, o, 32)), 3);
        assert_eq!(code(lc_kdf_hkdf_sha256_expand(p, i, usize::MAX, o, 32)), 3);
        // NULL out with len 0 and empty info are fine.
        assert_eq!(
            code(lc_kdf_hkdf_sha256_expand(p, null(), 0, null_mut(), 0)),
            0
        );
    }
    untouched(&out);
    // expand in place: out overlaps info exactly.
    let mut buf = *b"0123456789abcdef0123456789abcdef";
    let fprk = kdf::hkdf_sha256::Prk::from_bytes(prk.bytes);
    let expected = kdf::hkdf_sha256::expand(&fprk, &buf, 32).map(|v| v.expose_secret().to_vec());
    let p = buf.as_mut_ptr();
    // SAFETY: `p` valid for 32 bytes as input and output (B5).
    let s = unsafe { lc_kdf_hkdf_sha256_expand(&raw const prk, p, 32, p, 32) };
    assert_eq!(code(s), 0);
    assert_eq!(Ok(buf.to_vec()), expected);

    // hkdf_sha256_derive equals lc_kdf_derive and the facade; same rules.
    for len in [0usize, 32, 8160] {
        let mut a = vec![0u8; len];
        let mut b = vec![0u8; len];
        // SAFETY: valid pointers.
        unsafe {
            let sa = lc_kdf_hkdf_sha256_derive(
                ikm.as_ptr(),
                ikm.len(),
                salt.as_ptr(),
                salt.len(),
                info.as_ptr(),
                info.len(),
                a.as_mut_ptr(),
                len,
            );
            let sb = lc_kdf_derive(
                ikm.as_ptr(),
                ikm.len(),
                salt.as_ptr(),
                salt.len(),
                info.as_ptr(),
                info.len(),
                b.as_mut_ptr(),
                len,
            );
            assert_eq!((code(sa), code(sb)), (0, 0));
        }
        assert_eq!(a, b);
        let want =
            kdf::hkdf_sha256::derive(ikm, salt, info, len).map(|v| v.expose_secret().to_vec());
        assert_eq!(want, Ok(a));
    }
    let mut out = vec![CANARY; 8161];
    // SAFETY: valid pointers; NULL ones are refused.
    unsafe {
        let s = lc_kdf_hkdf_sha256_derive(
            ikm.as_ptr(),
            3,
            null(),
            0,
            null(),
            0,
            out.as_mut_ptr(),
            8161,
        );
        assert_eq!(code(s), 3);
        let s = lc_kdf_hkdf_sha256_derive(ikm.as_ptr(), 3, null(), 0, null(), 0, null_mut(), 1);
        assert_eq!(code(s), 3);
        let s = lc_kdf_hkdf_sha256_derive(null(), 3, null(), 0, null(), 0, out.as_mut_ptr(), 32);
        assert_eq!(code(s), 3);
    }
    untouched(&out);
}

// ---- password: the Argon2id-named twins ---------------------------------------------------

#[test]
fn password_argon2id_family() {
    let pw = b"correct horse";
    let r = LC_PASSWORD_HASH_LEN;
    // Capacity R - 1: 3, *out_len = R, untouched, before any hashing.
    let mut out = vec![CANARY; r - 1];
    let mut len = out.len();
    // SAFETY: valid pointers.
    let s =
        unsafe { lc_password_argon2id_hash(pw.as_ptr(), pw.len(), out.as_mut_ptr(), &raw mut len) };
    assert_eq!((code(s), len), (3, r));
    untouched(&out);
    // NULL out_len / NULL out with capacity / NULL password with a length -> 3.
    let mut len = r;
    // SAFETY: NULL pointers are refused before use.
    unsafe {
        assert_eq!(
            code(lc_password_argon2id_hash(
                pw.as_ptr(),
                3,
                out.as_mut_ptr(),
                null_mut()
            )),
            3
        );
        assert_eq!(
            code(lc_password_argon2id_hash(
                pw.as_ptr(),
                3,
                null_mut(),
                &raw mut len
            )),
            3
        );
        assert_eq!(len, 0);
        let mut len = r;
        assert_eq!(
            code(lc_password_argon2id_hash(
                null(),
                4,
                out.as_mut_ptr(),
                &raw mut len
            )),
            3
        );
        assert_eq!(len, 0);
    }
    // Success: R bytes, accepted by the facade and by both ABI verifiers.
    let mut out = vec![CANARY; r + 2];
    let mut len = out.len();
    // SAFETY: valid pointers.
    let s =
        unsafe { lc_password_argon2id_hash(pw.as_ptr(), pw.len(), out.as_mut_ptr(), &raw mut len) };
    assert_eq!((code(s), len), (0, r));
    untouched(&out[r..]);
    let phc = out[..r].to_vec();
    let phc_str = String::from_utf8(phc.clone()).unwrap_or_default();
    assert_eq!(password::argon2id::verify(pw, &phc_str), Ok(()));
    // SAFETY: valid pointers.
    unsafe {
        assert_eq!(
            code(lc_password_argon2id_verify(
                pw.as_ptr(),
                pw.len(),
                phc.as_ptr(),
                r
            )),
            0
        );
        assert_eq!(
            code(lc_password_verify(pw.as_ptr(), pw.len(), phc.as_ptr(), r)),
            0
        );
        assert_eq!(
            code(lc_password_argon2id_verify(
                b"wrong".as_ptr(),
                5,
                phc.as_ptr(),
                r
            )),
            1
        );
    }
    // A facade-made PHC verifies; a flipped character and non-UTF-8 -> 1; NULL + length -> 3.
    let fphc = password::argon2id::hash(b"other").unwrap_or_default();
    // SAFETY: valid pointers.
    let s = unsafe { lc_password_argon2id_verify(b"other".as_ptr(), 5, fphc.as_ptr(), fphc.len()) };
    assert_eq!(code(s), 0);
    let mut flipped = fphc.clone().into_bytes();
    if let Some(c) = flipped.last_mut() {
        *c = if *c == b'A' { b'B' } else { b'A' };
    }
    let mut non_utf8 = fphc.into_bytes();
    if let Some(c) = non_utf8.get_mut(40) {
        *c = 0xFF;
    }
    // SAFETY: valid pointers, or NULL ones with length 0 / refused.
    unsafe {
        let v = |p: &[u8]| lc_password_argon2id_verify(b"other".as_ptr(), 5, p.as_ptr(), p.len());
        assert_eq!(code(v(&flipped)), 1);
        assert_eq!(code(v(&non_utf8)), 1);
        assert_eq!(code(v(b"")), 1);
        assert_eq!(code(v(b"not a PHC string")), 1);
        assert_eq!(code(v(b"$argon2id$v=19$m=19456,t=2,p=1$short$short")), 1);
        assert_eq!(
            code(lc_password_argon2id_verify(pw.as_ptr(), 3, null(), 0)),
            1
        );
        assert_eq!(
            code(lc_password_argon2id_verify(pw.as_ptr(), 3, null(), 5)),
            3
        );
        assert_eq!(
            code(lc_password_argon2id_verify(null(), 5, phc.as_ptr(), r)),
            3
        );
        assert_eq!(
            code(lc_password_argon2id_verify(
                pw.as_ptr(),
                usize::MAX,
                phc.as_ptr(),
                r
            )),
            3
        );
    }
}

// ---- sign: struct outputs, a fixed-length library-sized output, status-only verify --------

macro_rules! sign_family {
    (
        $test:ident, $m:ident, $gen:ident, $vkfn:ident, $sign:ident, $verify:ident,
        $skt:ident, $vkt:ident, $sk_len:expr, $vk_len:expr, $sig_len:expr, $deterministic:expr
    ) => {
        #[test]
        fn $test() {
            let r: usize = $sig_len;
            let sk = aead_key(
                $gen,
                $skt {
                    bytes: [0; $sk_len],
                },
            );
            assert_ne!(sk.bytes, [0; $sk_len]);
            // SAFETY: NULL is refused before any write.
            assert_eq!(code(unsafe { $gen(null_mut()) }), 3);
            let fsk = $m::SigningKey::from_bytes(sk.bytes);

            // verifying_key equals the facade's; NULL arguments -> 3, output untouched.
            let mut vk = $vkt {
                bytes: [CANARY; $vk_len],
            };
            // SAFETY: valid structs.
            assert_eq!(code(unsafe { $vkfn(&raw const sk, &raw mut vk) }), 0);
            assert_eq!(&vk.bytes, $m::verifying_key(&fsk).as_bytes());
            let mut canary = $vkt {
                bytes: [CANARY; $vk_len],
            };
            // SAFETY: NULL arguments are refused; others valid.
            unsafe {
                assert_eq!(code($vkfn(null(), &raw mut canary)), 3);
                assert_eq!(code($vkfn(&raw const sk, null_mut())), 3);
            }
            untouched(&canary.bytes);

            // sign: R is asked for with (NULL, 0); a roomy buffer gets exactly R bytes.
            let msg = b"release v1";
            let mut len = 0usize;
            // SAFETY: NULL `sig` with capacity 0 asks for R.
            let s = unsafe {
                $sign(
                    &raw const sk,
                    msg.as_ptr(),
                    msg.len(),
                    null_mut(),
                    &raw mut len,
                )
            };
            assert_eq!((code(s), len), (3, r));
            let mut sig = vec![CANARY; r + 5];
            let mut len = sig.len();
            // SAFETY: valid pointers.
            let s = unsafe {
                $sign(
                    &raw const sk,
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_mut_ptr(),
                    &raw mut len,
                )
            };
            assert_eq!((code(s), len), (0, r));
            untouched(&sig[r..]);
            let fvk = $m::VerifyingKey::from_bytes(vk.bytes);
            assert_eq!($m::verify(&fvk, msg, &sig[..r]), Ok(()));
            if $deterministic {
                assert_eq!($m::sign(&fsk, msg).map(|v| v == sig[..r]), Ok(true));
            } else {
                // Hedged signing: a second signature differs and both verify.
                let mut again = vec![0u8; r];
                let mut len = r;
                // SAFETY: valid pointers.
                let s = unsafe {
                    $sign(
                        &raw const sk,
                        msg.as_ptr(),
                        msg.len(),
                        again.as_mut_ptr(),
                        &raw mut len,
                    )
                };
                assert_eq!(code(s), 0);
                assert_ne!(again, sig[..r]);
                assert_eq!($m::verify(&fvk, msg, &again), Ok(()));
            }
            // A facade signature verifies through the ABI.
            let fsig = $m::sign(&fsk, msg).unwrap_or_default();
            assert_eq!(fsig.len(), r);
            // SAFETY: valid pointers.
            let s = unsafe {
                $verify(
                    &raw const vk,
                    msg.as_ptr(),
                    msg.len(),
                    fsig.as_ptr(),
                    fsig.len(),
                )
            };
            assert_eq!(code(s), 0);
            // An empty message as (NULL, 0) signs and verifies.
            let mut esig = vec![0u8; r];
            let mut len = r;
            // SAFETY: a NULL input with length 0 is allowed.
            let s = unsafe { $sign(&raw const sk, null(), 0, esig.as_mut_ptr(), &raw mut len) };
            assert_eq!((code(s), len), (0, r));
            assert_eq!($m::verify(&fvk, b"", &esig), Ok(()));

            // Capacity R - 1: 3, *sig_len = R, untouched. Every other failure: *sig_len = 0.
            let mut small = vec![CANARY; r - 1];
            let mut len = small.len();
            // SAFETY: valid pointers.
            let s = unsafe {
                $sign(
                    &raw const sk,
                    msg.as_ptr(),
                    msg.len(),
                    small.as_mut_ptr(),
                    &raw mut len,
                )
            };
            assert_eq!((code(s), len), (3, r));
            untouched(&small);
            let mut buf = vec![CANARY; r];
            for case in 0..6 {
                let mut len = r;
                let (k, m, ml, o, l): (*const $skt, *const u8, usize, *mut u8, *mut usize) =
                    match case {
                        0 => (
                            null(),
                            msg.as_ptr(),
                            msg.len(),
                            buf.as_mut_ptr(),
                            &raw mut len,
                        ),
                        1 => (&raw const sk, null(), 3, buf.as_mut_ptr(), &raw mut len),
                        2 => (
                            &raw const sk,
                            msg.as_ptr(),
                            usize::MAX,
                            buf.as_mut_ptr(),
                            &raw mut len,
                        ),
                        3 => (
                            &raw const sk,
                            msg.as_ptr(),
                            msg.len(),
                            null_mut(),
                            &raw mut len,
                        ),
                        4 => (
                            &raw const sk,
                            msg.as_ptr(),
                            msg.len(),
                            buf.as_mut_ptr(),
                            null_mut(),
                        ),
                        _ => (
                            &raw const sk,
                            msg.as_ptr(),
                            isize::MAX as usize + 1,
                            buf.as_mut_ptr(),
                            &raw mut len,
                        ),
                    };
                // SAFETY: NULL pointers and oversized lengths are refused before use.
                assert_eq!(code(unsafe { $sign(k, m, ml, o, l) }), 3, "case {case}");
                if case != 4 {
                    assert_eq!(len, 0, "case {case}");
                }
                untouched(&buf);
            }

            // In-place and partially overlapping signing (B5): the message sits at the start
            // of the output buffer.
            for shift in [0usize, 1] {
                let mut area = vec![0u8; r + 1];
                area[shift..shift + 5].copy_from_slice(b"hello");
                let mut len = r;
                let base = area.as_mut_ptr();
                // SAFETY: both regions lie inside `area`; the message is read before the
                // signature is written (B5).
                let s = unsafe {
                    let m = base.add(shift).cast_const();
                    let out = if shift == 0 { base.add(1) } else { base };
                    $sign(&raw const sk, m, 5, out, &raw mut len)
                };
                assert_eq!((code(s), len), (0, r));
                let out = if shift == 0 { &area[1..=r] } else { &area[..r] };
                assert_eq!($m::verify(&fvk, b"hello", out), Ok(()), "shift {shift}");
            }
            let mut area = vec![0u8; r];
            area[..5].copy_from_slice(b"hello");
            let mut len = r;
            let base = area.as_mut_ptr();
            // SAFETY: `base` valid for R bytes as both input (5) and output (B5).
            let s = unsafe { $sign(&raw const sk, base, 5, base, &raw mut len) };
            assert_eq!((code(s), len), (0, r));
            assert_eq!($m::verify(&fvk, b"hello", &area), Ok(()));

            // verify: every way a peer can be wrong is 1; caller mistakes are 3.
            let good = fsig;
            let check = |vk: &$vkt, msg: &[u8], sig: &[u8]| {
                // SAFETY: valid pointers.
                code(unsafe { $verify(vk, msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()) })
            };
            assert_eq!(check(&vk, msg, &good), 0);
            assert_eq!(check(&vk, msg, &good[..r - 1]), 1);
            assert_eq!(check(&vk, msg, &[&good[..], &[0u8][..]].concat()), 1);
            assert_eq!(check(&vk, msg, &[]), 1);
            for i in [0usize, r / 2, r - 1] {
                let mut bad = good.clone();
                bad[i] ^= 1;
                assert_eq!(check(&vk, msg, &bad), 1, "flipped byte {i}");
            }
            assert_eq!(check(&vk, b"release v2", &good), 1);
            let other = aead_key(
                $gen,
                $skt {
                    bytes: [0; $sk_len],
                },
            );
            let mut ovk = $vkt {
                bytes: [0; $vk_len],
            };
            // SAFETY: valid structs.
            assert_eq!(code(unsafe { $vkfn(&raw const other, &raw mut ovk) }), 0);
            assert_eq!(check(&ovk, msg, &good), 1);
            assert_eq!(
                check(
                    &$vkt {
                        bytes: [0xFF; $vk_len]
                    },
                    msg,
                    &good
                ),
                1
            );
            // SAFETY: NULL pointers and oversized lengths are refused before use.
            unsafe {
                let (v, m, g) = (&raw const vk, msg.as_ptr(), good.as_ptr());
                assert_eq!(code($verify(null(), m, msg.len(), g, r)), 3);
                assert_eq!(code($verify(v, null(), 1, g, r)), 3);
                assert_eq!(code($verify(v, m, msg.len(), null(), 1)), 3);
                assert_eq!(code($verify(v, m, usize::MAX, g, r)), 3);
                assert_eq!(code($verify(v, m, msg.len(), g, usize::MAX)), 3);
                // (NULL, 0) message and signature are fine: they just do not verify.
                assert_eq!(code($verify(v, null(), 0, g, r)), 1);
                assert_eq!(code($verify(v, m, msg.len(), null(), 0)), 1);
            }
        }
    };
}

sign_family!(
    sign_default_family,
    sign,
    lc_sign_generate_key,
    lc_sign_verifying_key,
    lc_sign_sign,
    lc_sign_verify,
    lc_sign_signing_key_t,
    lc_sign_verifying_key_t,
    LC_SIGN_SIGNING_KEY_LEN,
    LC_SIGN_VERIFYING_KEY_LEN,
    LC_SIGN_SIGNATURE_LEN,
    false
);
sign_family!(
    sign_ed25519_family,
    ed25519,
    lc_sign_ed25519_generate_key,
    lc_sign_ed25519_verifying_key,
    lc_sign_ed25519_sign,
    lc_sign_ed25519_verify,
    lc_sign_ed25519_signing_key_t,
    lc_sign_ed25519_verifying_key_t,
    LC_SIGN_ED25519_SIGNING_KEY_LEN,
    LC_SIGN_ED25519_VERIFYING_KEY_LEN,
    LC_SIGN_ED25519_SIGNATURE_LEN,
    true
);
sign_family!(
    sign_mldsa44_family,
    mldsa44,
    lc_sign_mldsa44_generate_key,
    lc_sign_mldsa44_verifying_key,
    lc_sign_mldsa44_sign,
    lc_sign_mldsa44_verify,
    lc_sign_mldsa44_signing_key_t,
    lc_sign_mldsa44_verifying_key_t,
    LC_SIGN_MLDSA44_SIGNING_KEY_LEN,
    LC_SIGN_MLDSA44_VERIFYING_KEY_LEN,
    LC_SIGN_MLDSA44_SIGNATURE_LEN,
    false
);
sign_family!(
    sign_mldsa65_family,
    mldsa65,
    lc_sign_mldsa65_generate_key,
    lc_sign_mldsa65_verifying_key,
    lc_sign_mldsa65_sign,
    lc_sign_mldsa65_verify,
    lc_sign_mldsa65_signing_key_t,
    lc_sign_mldsa65_verifying_key_t,
    LC_SIGN_MLDSA65_SIGNING_KEY_LEN,
    LC_SIGN_MLDSA65_VERIFYING_KEY_LEN,
    LC_SIGN_MLDSA65_SIGNATURE_LEN,
    false
);
sign_family!(
    sign_mldsa87_family,
    mldsa87,
    lc_sign_mldsa87_generate_key,
    lc_sign_mldsa87_verifying_key,
    lc_sign_mldsa87_sign,
    lc_sign_mldsa87_verify,
    lc_sign_mldsa87_signing_key_t,
    lc_sign_mldsa87_verifying_key_t,
    LC_SIGN_MLDSA87_SIGNING_KEY_LEN,
    LC_SIGN_MLDSA87_VERIFYING_KEY_LEN,
    LC_SIGN_MLDSA87_SIGNATURE_LEN,
    false
);

// ---- kem: the two-output shape for the other three algorithm names -----------------------

macro_rules! kem_family {
    (
        $test:ident, $m:ident, $gen:ident, $ekfn:ident, $encap:ident, $decap:ident,
        $dkt:ident, $ekt:ident, $sst:ident, $dk_len:expr, $ek_len:expr, $ct_len:expr
    ) => {
        #[test]
        fn $test() {
            let r: usize = $ct_len;
            let dk = aead_key(
                $gen,
                $dkt {
                    bytes: [0; $dk_len],
                },
            );
            assert_ne!(dk.bytes, [0; $dk_len]);
            // SAFETY: NULL is refused before any write.
            assert_eq!(code(unsafe { $gen(null_mut()) }), 3);
            let fdk = $m::DecapsulationKey::from_bytes(dk.bytes);
            let mut ek = $ekt {
                bytes: [CANARY; $ek_len],
            };
            // SAFETY: valid structs.
            assert_eq!(code(unsafe { $ekfn(&raw const dk, &raw mut ek) }), 0);
            assert_eq!(&ek.bytes, $m::encapsulation_key(&fdk).as_bytes());
            let mut canary = $ekt {
                bytes: [CANARY; $ek_len],
            };
            // SAFETY: NULL arguments are refused; others valid.
            unsafe {
                assert_eq!(code($ekfn(null(), &raw mut canary)), 3);
                assert_eq!(code($ekfn(&raw const dk, null_mut())), 3);
            }
            untouched(&canary.bytes);

            // Success: the ABI secret equals decapsulate of the ABI ciphertext (ABI and facade).
            let mut ct = vec![CANARY; r + 4];
            let mut len = ct.len();
            let mut ss = $sst {
                bytes: [CANARY; 32],
            };
            // SAFETY: valid, non-overlapping outputs.
            let s = unsafe { $encap(&raw const ek, ct.as_mut_ptr(), &raw mut len, &raw mut ss) };
            assert_eq!((code(s), len), (0, r));
            untouched(&ct[r..]);
            let mut ss2 = $sst { bytes: [0; 32] };
            // SAFETY: valid pointers.
            let s = unsafe { $decap(&raw const dk, ct.as_ptr(), r, &raw mut ss2) };
            assert_eq!(code(s), 0);
            assert_eq!(ss.bytes, ss2.bytes);
            assert_eq!(
                $m::decapsulate(&fdk, &ct[..r]).map(|x| *x.expose_secret()),
                Ok(ss.bytes)
            );
            // A facade ciphertext decapsulates through the ABI.
            let (fct, fss) = $m::encapsulate(&$m::EncapsulationKey::from_bytes(ek.bytes))
                .unwrap_or_else(|_| (Vec::new(), lunecrypto::Secret::from_bytes([0; 32])));
            assert_eq!(fct.len(), r);
            let mut ss3 = $sst { bytes: [0; 32] };
            // SAFETY: valid pointers.
            let s = unsafe { $decap(&raw const dk, fct.as_ptr(), fct.len(), &raw mut ss3) };
            assert_eq!(code(s), 0);
            assert_eq!(&ss3.bytes, fss.expose_secret());

            // Capacity R - 1 (and 0 to ask): 3, *len = R, neither output written.
            for cap in [r - 1, 0] {
                let mut ct = vec![CANARY; cap];
                let mut len = cap;
                let mut ss = $sst {
                    bytes: [CANARY; 32],
                };
                let out = if cap == 0 {
                    null_mut()
                } else {
                    ct.as_mut_ptr()
                };
                // SAFETY: valid pointers.
                let s = unsafe { $encap(&raw const ek, out, &raw mut len, &raw mut ss) };
                assert_eq!((code(s), len), (3, r), "capacity {cap}");
                untouched(&ct);
                assert_eq!(ss.bytes, [CANARY; 32]);
            }

            // NULL arguments -> 3 with nothing written; *len = 0 once it was read.
            let mut ct = vec![CANARY; r];
            let mut ss = $sst {
                bytes: [CANARY; 32],
            };
            for case in 0..4 {
                let mut len = r;
                let (k, o, l, s): (*const $ekt, *mut u8, *mut usize, *mut $sst) = match case {
                    0 => (&raw const ek, ct.as_mut_ptr(), &raw mut len, null_mut()),
                    1 => (null(), ct.as_mut_ptr(), &raw mut len, &raw mut ss),
                    2 => (&raw const ek, ct.as_mut_ptr(), null_mut(), &raw mut ss),
                    _ => (&raw const ek, null_mut(), &raw mut len, &raw mut ss),
                };
                // SAFETY: NULL pointers are refused before use.
                assert_eq!(code(unsafe { $encap(k, o, l, s) }), 3, "case {case}");
                if case != 2 {
                    assert_eq!(len, 0, "case {case}");
                }
                untouched(&ct);
                assert_eq!(ss.bytes, [CANARY; 32]);
            }
            // An invalid encapsulation key -> 1, nothing written.
            let bad = $ekt {
                bytes: [0xFF; $ek_len],
            };
            let mut len = r;
            // SAFETY: valid pointers.
            let s = unsafe { $encap(&raw const bad, ct.as_mut_ptr(), &raw mut len, &raw mut ss) };
            assert_eq!((code(s), len), (1, 0));
            untouched(&ct);
            assert_eq!(ss.bytes, [CANARY; 32]);

            // decapsulate: wrong length -> 1; NULL key / output / ciphertext with a length -> 3.
            let mut out = $sst {
                bytes: [CANARY; 32],
            };
            let good = vec![0u8; r];
            // SAFETY: valid pointers, or NULL ones that are refused.
            unsafe {
                let (k, g, o) = (&raw const dk, good.as_ptr(), &raw mut out);
                assert_eq!(code($decap(k, g, r - 1, o)), 1);
                assert_eq!(code($decap(k, g, r + 1, o)), 1);
                assert_eq!(code($decap(k, g, 0, o)), 1);
                assert_eq!(code($decap(k, null(), 0, o)), 1);
                assert_eq!(code($decap(k, null(), r, o)), 3);
                assert_eq!(code($decap(null(), g, r, o)), 3);
                assert_eq!(code($decap(k, g, r, null_mut())), 3);
                assert_eq!(code($decap(k, g, usize::MAX, o)), 3);
            }
            assert_eq!(out.bytes, [CANARY; 32]);

            // An altered ciphertext of the right length gives another secret, not an error
            // (implicit rejection), equal to the facade's answer.
            let mut altered = fct.clone();
            altered[0] ^= 1;
            let mut other = $sst { bytes: [0; 32] };
            // SAFETY: valid pointers.
            let s = unsafe { $decap(&raw const dk, altered.as_ptr(), r, &raw mut other) };
            assert_eq!(code(s), 0);
            assert_ne!(&other.bytes, fss.expose_secret());
            assert_eq!(
                $m::decapsulate(&fdk, &altered).map(|x| *x.expose_secret()),
                Ok(other.bytes)
            );
        }
    };
}

kem_family!(
    kem_xwing_family,
    xwing,
    lc_kem_xwing_generate_key,
    lc_kem_xwing_encapsulation_key,
    lc_kem_xwing_encapsulate,
    lc_kem_xwing_decapsulate,
    lc_kem_xwing_decapsulation_key_t,
    lc_kem_xwing_encapsulation_key_t,
    lc_kem_xwing_shared_secret_t,
    LC_KEM_XWING_DECAPSULATION_KEY_LEN,
    LC_KEM_XWING_ENCAPSULATION_KEY_LEN,
    LC_KEM_XWING_CIPHERTEXT_LEN
);
kem_family!(
    kem_mlkem768_family,
    mlkem768,
    lc_kem_mlkem768_generate_key,
    lc_kem_mlkem768_encapsulation_key,
    lc_kem_mlkem768_encapsulate,
    lc_kem_mlkem768_decapsulate,
    lc_kem_mlkem768_decapsulation_key_t,
    lc_kem_mlkem768_encapsulation_key_t,
    lc_kem_mlkem768_shared_secret_t,
    LC_KEM_MLKEM768_DECAPSULATION_KEY_LEN,
    LC_KEM_MLKEM768_ENCAPSULATION_KEY_LEN,
    LC_KEM_MLKEM768_CIPHERTEXT_LEN
);
kem_family!(
    kem_mlkem1024_family,
    mlkem1024,
    lc_kem_mlkem1024_generate_key,
    lc_kem_mlkem1024_encapsulation_key,
    lc_kem_mlkem1024_encapsulate,
    lc_kem_mlkem1024_decapsulate,
    lc_kem_mlkem1024_decapsulation_key_t,
    lc_kem_mlkem1024_encapsulation_key_t,
    lc_kem_mlkem1024_shared_secret_t,
    LC_KEM_MLKEM1024_DECAPSULATION_KEY_LEN,
    LC_KEM_MLKEM1024_ENCAPSULATION_KEY_LEN,
    LC_KEM_MLKEM1024_CIPHERTEXT_LEN
);

// ---- kex: the two-output initiate and the fixed-output respond --------------------------

#[test]
fn kex_family() {
    let r = LC_KEX_MESSAGE_LEN;
    let sk = aead_key(lc_kex_generate_key, lc_kex_secret_key_t { bytes: [0; 32] });
    // SAFETY: NULL is refused before any write.
    assert_eq!(code(unsafe { lc_kex_generate_key(null_mut()) }), 3);
    let fsk = kex::SecretKey::from_bytes(sk.bytes);
    let mut pk = lc_kex_public_key_t {
        bytes: [CANARY; 1216],
    };
    // SAFETY: valid structs.
    let s = unsafe { lc_kex_public_key(&raw const sk, &raw mut pk) };
    assert_eq!(code(s), 0);
    assert_eq!(&pk.bytes, kex::public_key(&fsk).as_bytes());
    let mut canary = lc_kex_public_key_t {
        bytes: [CANARY; 1216],
    };
    // SAFETY: NULL arguments are refused; others valid.
    unsafe {
        assert_eq!(code(lc_kex_public_key(null(), &raw mut canary)), 3);
        assert_eq!(code(lc_kex_public_key(&raw const sk, null_mut())), 3);
    }
    untouched(&canary.bytes);

    // initiate then respond: both sides derive the same key; the ABI interoperates with the
    // facade in both directions.
    let ctx = b"example protocol v1 | alice | bob";
    let mut msg = vec![CANARY; r + 4];
    let mut len = msg.len();
    let mut shared = lc_kex_shared_key_t {
        bytes: [CANARY; 32],
    };
    // SAFETY: valid, non-overlapping outputs.
    let s = unsafe {
        lc_kex_initiate(
            &raw const pk,
            ctx.as_ptr(),
            ctx.len(),
            msg.as_mut_ptr(),
            &raw mut len,
            &raw mut shared,
        )
    };
    assert_eq!((code(s), len), (0, r));
    untouched(&msg[r..]);
    let mut responded = lc_kex_shared_key_t { bytes: [0; 32] };
    // SAFETY: valid pointers.
    let s = unsafe {
        lc_kex_respond(
            &raw const sk,
            msg.as_ptr(),
            r,
            ctx.as_ptr(),
            ctx.len(),
            &raw mut responded,
        )
    };
    assert_eq!(code(s), 0);
    assert_eq!(shared.bytes, responded.bytes);
    assert_eq!(
        kex::respond(&fsk, &msg[..r], ctx).map(|k| *k.expose_secret()),
        Ok(shared.bytes)
    );
    let (fmsg, fshared) = kex::initiate(&kex::PublicKey::from_bytes(pk.bytes), ctx)
        .unwrap_or_else(|_| (Vec::new(), lunecrypto::Secret::from_bytes([0; 32])));
    assert_eq!(fmsg.len(), r);
    let mut from_facade = lc_kex_shared_key_t { bytes: [0; 32] };
    // SAFETY: valid pointers.
    let s = unsafe {
        lc_kex_respond(
            &raw const sk,
            fmsg.as_ptr(),
            r,
            ctx.as_ptr(),
            ctx.len(),
            &raw mut from_facade,
        )
    };
    assert_eq!(code(s), 0);
    assert_eq!(&from_facade.bytes, fshared.expose_secret());
    // An empty context as (NULL, 0) works on both sides.
    let mut m0 = vec![0u8; r];
    let mut len = r;
    let mut k0 = lc_kex_shared_key_t { bytes: [0; 32] };
    let mut k1 = lc_kex_shared_key_t { bytes: [1; 32] };
    // SAFETY: a NULL context with length 0 is allowed.
    unsafe {
        let s = lc_kex_initiate(
            &raw const pk,
            null(),
            0,
            m0.as_mut_ptr(),
            &raw mut len,
            &raw mut k0,
        );
        assert_eq!((code(s), len), (0, r));
        let s = lc_kex_respond(&raw const sk, m0.as_ptr(), r, null(), 0, &raw mut k1);
        assert_eq!(code(s), 0);
    }
    assert_eq!(k0.bytes, k1.bytes);

    // Another context, an altered message of the right length: a different key, status 0.
    let mut other = lc_kex_shared_key_t { bytes: [0; 32] };
    // SAFETY: valid pointers.
    let s = unsafe {
        lc_kex_respond(
            &raw const sk,
            msg.as_ptr(),
            r,
            b"other".as_ptr(),
            5,
            &raw mut other,
        )
    };
    assert_eq!(code(s), 0);
    assert_ne!(other.bytes, shared.bytes);
    let mut altered = msg[..r].to_vec();
    altered[0] ^= 1;
    // SAFETY: valid pointers.
    let s = unsafe {
        lc_kex_respond(
            &raw const sk,
            altered.as_ptr(),
            r,
            ctx.as_ptr(),
            ctx.len(),
            &raw mut other,
        )
    };
    assert_eq!(code(s), 0);
    assert_ne!(other.bytes, shared.bytes);

    // initiate: capacity R - 1 (and 0 to ask) -> 3, *len = R, neither output written.
    for cap in [r - 1, 0] {
        let mut m = vec![CANARY; cap];
        let mut len = cap;
        let mut k = lc_kex_shared_key_t {
            bytes: [CANARY; 32],
        };
        let out = if cap == 0 { null_mut() } else { m.as_mut_ptr() };
        // SAFETY: valid pointers.
        let s = unsafe {
            lc_kex_initiate(
                &raw const pk,
                ctx.as_ptr(),
                ctx.len(),
                out,
                &raw mut len,
                &raw mut k,
            )
        };
        assert_eq!((code(s), len), (3, r), "capacity {cap}");
        untouched(&m);
        assert_eq!(k.bytes, [CANARY; 32]);
    }
    // initiate: NULL arguments -> 3, nothing written.
    let mut m = vec![CANARY; r];
    let mut k = lc_kex_shared_key_t {
        bytes: [CANARY; 32],
    };
    for case in 0..6 {
        let mut len = r;
        let (p, c, cl, o, l, s): (
            *const lc_kex_public_key_t,
            *const u8,
            usize,
            *mut u8,
            *mut usize,
            *mut lc_kex_shared_key_t,
        ) = match case {
            0 => (
                null(),
                ctx.as_ptr(),
                ctx.len(),
                m.as_mut_ptr(),
                &raw mut len,
                &raw mut k,
            ),
            1 => (
                &raw const pk,
                null(),
                3,
                m.as_mut_ptr(),
                &raw mut len,
                &raw mut k,
            ),
            2 => (
                &raw const pk,
                ctx.as_ptr(),
                usize::MAX,
                m.as_mut_ptr(),
                &raw mut len,
                &raw mut k,
            ),
            3 => (
                &raw const pk,
                ctx.as_ptr(),
                ctx.len(),
                m.as_mut_ptr(),
                null_mut(),
                &raw mut k,
            ),
            4 => (
                &raw const pk,
                ctx.as_ptr(),
                ctx.len(),
                null_mut(),
                &raw mut len,
                &raw mut k,
            ),
            _ => (
                &raw const pk,
                ctx.as_ptr(),
                ctx.len(),
                m.as_mut_ptr(),
                &raw mut len,
                null_mut(),
            ),
        };
        // SAFETY: NULL pointers and oversized lengths are refused before use.
        let status = unsafe { lc_kex_initiate(p, c, cl, o, l, s) };
        assert_eq!(code(status), 3, "case {case}");
        if case != 3 {
            assert_eq!(len, 0, "case {case}");
        }
        untouched(&m);
        assert_eq!(k.bytes, [CANARY; 32]);
    }
    // initiate: an invalid peer public key -> 1, nothing written.
    let bad = lc_kex_public_key_t {
        bytes: [0xFF; 1216],
    };
    let mut len = r;
    // SAFETY: valid pointers.
    let s = unsafe {
        lc_kex_initiate(
            &raw const bad,
            ctx.as_ptr(),
            ctx.len(),
            m.as_mut_ptr(),
            &raw mut len,
            &raw mut k,
        )
    };
    assert_eq!((code(s), len), (1, 0));
    untouched(&m);
    assert_eq!(k.bytes, [CANARY; 32]);

    // respond: a message of the wrong length -> 1; NULL / huge -> 3; output untouched.
    let mut out = lc_kex_shared_key_t {
        bytes: [CANARY; 32],
    };
    let good = vec![0u8; r];
    // SAFETY: valid pointers, or NULL ones that are refused.
    unsafe {
        let (kp, g, c, o) = (&raw const sk, good.as_ptr(), ctx.as_ptr(), &raw mut out);
        assert_eq!(code(lc_kex_respond(kp, g, r - 1, c, 3, o)), 1);
        assert_eq!(code(lc_kex_respond(kp, g, r + 1, c, 3, o)), 1);
        assert_eq!(code(lc_kex_respond(kp, g, 0, c, 3, o)), 1);
        assert_eq!(code(lc_kex_respond(kp, null(), 0, null(), 0, o)), 1);
        assert_eq!(code(lc_kex_respond(kp, null(), r, c, 3, o)), 3);
        assert_eq!(code(lc_kex_respond(kp, g, r, null(), 3, o)), 3);
        assert_eq!(code(lc_kex_respond(null(), g, r, c, 3, o)), 3);
        assert_eq!(code(lc_kex_respond(kp, g, r, c, 3, null_mut())), 3);
        assert_eq!(code(lc_kex_respond(kp, g, usize::MAX, c, 3, o)), 3);
        assert_eq!(code(lc_kex_respond(kp, g, r, c, usize::MAX, o)), 3);
    }
    assert_eq!(out.bytes, [CANARY; 32]);
}

#[test]
fn kex_x25519_family() {
    let a = aead_key(
        lc_kex_x25519_generate_key,
        lc_kex_x25519_secret_key_t { bytes: [0; 32] },
    );
    let b = aead_key(
        lc_kex_x25519_generate_key,
        lc_kex_x25519_secret_key_t { bytes: [0; 32] },
    );
    // SAFETY: NULL is refused before any write.
    assert_eq!(code(unsafe { lc_kex_x25519_generate_key(null_mut()) }), 3);
    let public = |sk: &lc_kex_x25519_secret_key_t| {
        let mut pk = lc_kex_x25519_public_key_t {
            bytes: [CANARY; 32],
        };
        // SAFETY: valid structs.
        let s = unsafe { lc_kex_x25519_public_key(sk, &raw mut pk) };
        assert_eq!(code(s), 0);
        pk
    };
    let (pa, pb) = (public(&a), public(&b));
    assert_eq!(
        &pa.bytes,
        kex::x25519::public_key(&kex::x25519::SecretKey::from_bytes(a.bytes)).as_bytes()
    );
    let mut canary = lc_kex_x25519_public_key_t {
        bytes: [CANARY; 32],
    };
    // SAFETY: NULL arguments are refused; others valid.
    unsafe {
        assert_eq!(code(lc_kex_x25519_public_key(null(), &raw mut canary)), 3);
        assert_eq!(code(lc_kex_x25519_public_key(&raw const a, null_mut())), 3);
    }
    untouched(&canary.bytes);

    // Both sides agree, and the facade agrees with the ABI.
    let mut ab = lc_kex_x25519_shared_secret_t {
        bytes: [CANARY; 32],
    };
    let mut ba = lc_kex_x25519_shared_secret_t { bytes: [0; 32] };
    // SAFETY: valid structs.
    unsafe {
        assert_eq!(
            code(lc_kex_x25519_diffie_hellman(
                &raw const a,
                &raw const pb,
                &raw mut ab
            )),
            0
        );
        assert_eq!(
            code(lc_kex_x25519_diffie_hellman(
                &raw const b,
                &raw const pa,
                &raw mut ba
            )),
            0
        );
    }
    assert_eq!(ab.bytes, ba.bytes);
    let want = kex::x25519::diffie_hellman(
        &kex::x25519::SecretKey::from_bytes(a.bytes),
        &kex::x25519::PublicKey::from_bytes(pb.bytes),
    );
    assert_eq!(want.map(|s| *s.expose_secret()), Ok(ab.bytes));

    // A low-order peer point -> 1 (the facade rejects it); NULL arguments -> 3; the output
    // is never written on failure.
    let mut out = lc_kex_x25519_shared_secret_t {
        bytes: [CANARY; 32],
    };
    let zero = lc_kex_x25519_public_key_t { bytes: [0; 32] };
    let mut one = [0u8; 32];
    one[0] = 1;
    let one = lc_kex_x25519_public_key_t { bytes: one };
    // SAFETY: valid structs, or NULL ones that are refused.
    unsafe {
        assert_eq!(
            code(lc_kex_x25519_diffie_hellman(
                &raw const a,
                &raw const zero,
                &raw mut out
            )),
            1
        );
        assert_eq!(
            code(lc_kex_x25519_diffie_hellman(
                &raw const a,
                &raw const one,
                &raw mut out
            )),
            1
        );
        assert_eq!(
            code(lc_kex_x25519_diffie_hellman(
                null(),
                &raw const pb,
                &raw mut out
            )),
            3
        );
        assert_eq!(
            code(lc_kex_x25519_diffie_hellman(
                &raw const a,
                null(),
                &raw mut out
            )),
            3
        );
        assert_eq!(
            code(lc_kex_x25519_diffie_hellman(
                &raw const a,
                &raw const pb,
                null_mut()
            )),
            3
        );
    }
    untouched(&out.bytes);
}

// ---- the generated header covers exactly the C4 surface (D59, D60) ---------------------

fn repo_file(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative);
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(!text.is_empty(), "cannot read {}", path.display());
    text
}

/// The paths the index lists as facade items: every double-quoted token of the form
/// `module::...::item` (the prose fields have spaces and never match).
fn index_paths(index: &str) -> Vec<String> {
    index
        .split('"')
        .skip(1)
        .step_by(2)
        .filter(|t| {
            t.contains("::")
                && t.split("::").all(|seg| {
                    !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
        })
        .map(str::to_owned)
        .collect()
}

fn snake(segment: &str) -> String {
    let mut out = String::new();
    for (i, c) in segment.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// `(name, has # Safety, has # Errors)` of every function declared in the header: a
/// declaration is a non-comment, non-preprocessor line with `lc_` before its first `(`.
fn header_functions(header: &str) -> Vec<(String, bool, bool)> {
    let mut found = Vec::new();
    let mut comment: Vec<&str> = Vec::new();
    for line in header.lines() {
        if line.starts_with("//") {
            comment.push(line);
            continue;
        }
        if let Some(paren) = line.find('(')
            && !line.starts_with('#')
        {
            let head = &line[..paren];
            let name: String = head
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if name.starts_with("lc_") {
                let has = |h: &str| {
                    comment
                        .iter()
                        .any(|l| l.trim_start_matches('/').trim() == h)
                };
                found.push((name, has("# Safety"), has("# Errors")));
            }
        }
        comment.clear();
    }
    found
}

fn header_types(header: &str) -> std::collections::BTreeSet<String> {
    let mut set = std::collections::BTreeSet::new();
    for line in header.lines() {
        let line = line.trim_end_matches(';');
        if let Some(rest) = line.strip_prefix("typedef ") {
            if let Some(name) = rest.split_whitespace().last()
                && name.starts_with("lc_")
            {
                set.insert(name.to_owned());
            }
        } else if let Some(name) = line.strip_prefix("} ")
            && name.starts_with("lc_")
        {
            set.insert(name.to_owned());
        }
    }
    set
}

#[test]
fn the_header_covers_exactly_the_c4_surface() {
    let header = repo_file("bindings/c/include/lunecrypto.h");
    let index = repo_file("docs/api-index.toml");
    let paths = index_paths(&index);
    assert!(
        paths.len() > 100,
        "the index scan found only {} paths",
        paths.len()
    );

    // D59: the `_with_rng` twins and `rng::*` are not in the bindings; `mac::Key` is a byte
    // string (any length of at least one byte), not a struct.
    let excluded = |p: &str| p.ends_with("_with_rng") || p.starts_with("rng::");
    // `session::Bundle` is bytes in C (a bundle is parsed where it is used), and
    // `session::Accepted` is the three outputs of `lc_session_account_accept`. D92: an
    // `mls::TrustedKeyPackage` is key-package bytes plus the expected fingerprint passed to
    // `lc_mls_group_add`; an `mls::Outgoing` is the group's outbox; an `mls::CommitView` is
    // the `lc_mls_group_staged_*` getters.
    let byte_string_types = [
        "mac::Key",
        "mac::hmac_sha256::Key",
        "mac::hmac_sha512::Key",
        "mac::legacy_hmac_sha1::Key",
        "session::Bundle",
        "session::Accepted",
        "mls::TrustedKeyPackage",
        "mls::Outgoing",
        "mls::CommitView",
    ];
    // D76: the session handle is `lc_session_t`, not `lc_session_session_t`.
    let renamed_types = [("session::Session", "lc_session_t")];

    let mut want_functions = std::collections::BTreeSet::new();
    let mut want_types = std::collections::BTreeSet::new();
    let mut want_constants = std::collections::BTreeSet::new();
    for path in paths.iter().filter(|p| !excluded(p)) {
        let last = path.rsplit("::").next().unwrap_or_default();
        let flat = path.split("::").map(snake).collect::<Vec<_>>().join("_");
        if !last.contains(|c: char| c.is_ascii_lowercase()) {
            // An ALL_CAPS name is a constant; in C it is `LC_<PATH>`.
            let scope = path.strip_suffix(last).unwrap_or_default();
            let scope = scope.split("::").map(snake).collect::<Vec<_>>().join("_");
            want_constants.insert(format!("LC_{}{last}", scope.to_ascii_uppercase()));
        } else if last.starts_with(|c: char| c.is_ascii_lowercase()) {
            want_functions.insert(format!("lc_{flat}"));
        } else if let Some((_, c)) = renamed_types.iter().find(|(p, _)| p == path) {
            want_types.insert((*c).to_owned());
        } else if !byte_string_types.contains(&path.as_str()) {
            want_types.insert(format!("lc_{flat}_t"));
        }
    }
    // D60 extras.
    want_functions.insert("lc_wipe".to_owned());
    want_functions.insert("lc_error_message".to_owned());
    // D76: the index lists the session types, not their methods. Each method of the facade
    // (except the `_with_rng` twins, D59) is `lc_session_account_<method>` or
    // `lc_session_<method>`, plus the handle frees and `Bundle::parse` + `identity_key`.
    for method in [
        "generate",
        "free",
        "identity_key",
        "bundles",
        "last_resort_bundle",
        "rotate_signed_prekeys",
        "forget_previous_signed_prekeys",
        "needs_rotation",
        "accept",
        "export",
        "import",
    ] {
        want_functions.insert(format!("lc_session_account_{method}"));
    }
    for method in [
        "initiate",
        "free",
        "encrypt",
        "decrypt",
        "session_id",
        "peer_identity",
        "export",
        "import",
    ] {
        want_functions.insert(format!("lc_session_{method}"));
    }
    want_functions.insert("lc_session_bundle_identity_key".to_owned());
    // D92: the index lists the MLS types, not their methods. Each method of the facade
    // (except the `_with_rng` twins) is `lc_mls_<handle>_<method>`; the handles add their
    // frees, the outbox getters and the index getters of their views (members, the sender,
    // the staged commit's lists), each with an identity getter; `KeyPackageInfo::identity`
    // is `lc_mls_key_package_identity`.
    for method in [
        "generate",
        "free",
        "identity",
        "fingerprint",
        "key_packages",
        "key_packages_for_suite",
        "key_package_count",
        "forget_key_packages_before",
        "join",
        "export",
        "import",
        "output_count",
        "output",
    ] {
        want_functions.insert(format!("lc_mls_client_{method}"));
    }
    for method in [
        "free",
        "inviter",
        "inviter_identity",
        "member_count",
        "member",
        "member_identity",
        "accept",
    ] {
        want_functions.insert(format!("lc_mls_pending_join_{method}"));
    }
    for method in [
        "create",
        "create_for_suite",
        "free",
        "add",
        "remove",
        "self_update",
        "has_pending_commit",
        "confirm_commit",
        "discard_commit",
        "encrypt",
        "process",
        "sender",
        "sender_identity",
        "merge_staged",
        "discard_staged",
        "has_staged_commit",
        "staged_count",
        "staged_member",
        "staged_member_identity",
        "staged_removes_self",
        "member_count",
        "member",
        "member_identity",
        "leaf_index",
        "epoch",
        "group_id",
        "epoch_authenticator",
        "suite",
        "is_active",
        "export",
        "import",
        "output_count",
        "output",
    ] {
        want_functions.insert(format!("lc_mls_group_{method}"));
    }
    want_functions.insert("lc_mls_key_package_identity".to_owned());
    // ES256: not every byte string is a key and a C caller fills the structs itself, so each
    // key struct has a check, which has no C4 path (the Rust types check in their
    // constructors).
    for key in ["signing_key", "verifying_key"] {
        want_functions.insert(format!("lc_sign_ecdsa_p256_{key}_check"));
    }
    // Pairing: the index lists the types and free functions; the methods of its states are
    // `lc_pairing_<state>_<method>`, and every state handle has a free.
    for function in [
        "generate_one_time_secret",
        "initiate",
        "initiate_reconnect",
        "responder_generate",
        "responder_from_key",
        "responder_public_key",
        "responder_respond",
        "responder_respond_reconnect",
        "responder_free",
        "exchange_bind_transcript",
        "exchange_free",
        "unconfirmed_confirmation_tag",
        "unconfirmed_confirm",
        "unconfirmed_free",
        "confirmed_send_key",
        "confirmed_receive_key",
        "confirmed_comparison_secret",
        "confirmed_saved_key",
        "confirmed_free",
    ] {
        want_functions.insert(format!("lc_pairing_{function}"));
    }
    for name in [
        "one_time_secret",
        "saved_key",
        "comparison_secret",
        "confirmation_tag",
        "public_key",
        "responder",
        "exchange",
        "unconfirmed",
        "confirmed",
    ] {
        want_types.insert(format!("lc_pairing_{name}_t"));
    }

    let declared = header_functions(&header);
    let have: std::collections::BTreeSet<String> =
        declared.iter().map(|(n, _, _)| n.clone()).collect();
    assert_eq!(have.len(), declared.len(), "a function is declared twice");
    let missing: Vec<_> = want_functions.difference(&have).collect();
    let extra: Vec<_> = have.difference(&want_functions).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "header functions: missing {missing:?}, extra {extra:?}"
    );

    let types = header_types(&header);
    let missing: Vec<_> = want_types.difference(&types).collect();
    assert!(missing.is_empty(), "header types missing: {missing:?}");
    for name in &want_constants {
        assert!(
            header.contains(&format!("#define {name} ")),
            "header constant missing: {name}"
        );
    }

    // Every function documents `# Safety` and `# Errors` for C callers.
    for (name, safety, errors) in &declared {
        assert!(
            *safety && *errors,
            "{name}: Safety {safety}, Errors {errors}"
        );
    }
}

#[test]
fn the_header_scan_is_checked_on_a_known_input() {
    // Instrument check: the scanner finds what it should in a small known header.
    let sample = "// doc\n//\n// # Safety\n//\n// # Errors\nint32_t lc_a_b(const lc_x_t *k,\n                 size_t n);\n\n// no docs\nvoid lc_c(void *p);\n#define LC_X 1\ntypedef struct lc_x_t {\n  uint8_t bytes[1];\n} lc_x_t;\ntypedef lc_x_t lc_y_t;\n";
    assert_eq!(
        header_functions(sample),
        vec![
            ("lc_a_b".to_owned(), true, true),
            ("lc_c".to_owned(), false, false)
        ]
    );
    let types = header_types(sample);
    assert!(types.contains("lc_x_t") && types.contains("lc_y_t") && types.len() == 2);
    assert_eq!(snake("SharedSecret"), "shared_secret");
    assert_eq!(
        index_paths(
            "a = \"kem::xwing::generate_key\"\nb = \"no spaces::allowed here\"\nc = \"encrypt\""
        ),
        vec!["kem::xwing::generate_key".to_owned()]
    );
}

// ---- session: handles (D76 H1-H4), bounded outputs (B3'), every export ----------------

mod session_abi {
    use core::ptr::{null, null_mut};

    use lunecrypto::session::{self, Account, Bundle, IdentityKey, Session, TrustedIdentity};
    use lunecrypto::{Error, aead};

    use super::super::session::*;
    use super::super::types::*;
    use super::{CANARY, code};

    /// A pointer value that is never dereferenced: what a constructor must leave untouched.
    fn sentinel<T>() -> *mut T {
        core::ptr::NonNull::<T>::dangling().as_ptr()
    }

    fn account() -> *mut lc_session_account_t {
        let mut a = null_mut();
        // SAFETY: `a` is a local pointer slot.
        assert_eq!(code(unsafe { lc_session_account_generate(&raw mut a) }), 0);
        assert!(!a.is_null());
        a
    }

    fn identity(a: *const lc_session_account_t) -> lc_session_identity_key_t {
        let mut k = lc_session_identity_key_t { bytes: [0; 65] };
        assert_eq!(
            // SAFETY: `a` is a live handle; `k` a local struct.
            code(unsafe { lc_session_account_identity_key(a, &raw mut k) }),
            0
        );
        k
    }

    fn bundles(a: *mut lc_session_account_t, n: usize) -> Vec<u8> {
        let mut out = vec![CANARY; n * LC_SESSION_BUNDLE_LEN];
        let mut len = out.len();
        // SAFETY: `a` is a live handle; `out` is writable for `len` bytes.
        let s = code(unsafe { lc_session_account_bundles(a, n, out.as_mut_ptr(), &raw mut len) });
        assert_eq!((s, len), (0, out.len()));
        out
    }

    /// Initiates through the ABI with an exact-bound buffer; returns the session and the
    /// message.
    fn initiate(
        alice: *const lc_session_account_t,
        bundle: &[u8],
        trusted: &lc_session_trusted_identity_t,
        pt: &[u8],
    ) -> (*mut lc_session_t, Vec<u8>) {
        let mut s = null_mut();
        let mut out = vec![CANARY; pt.len() + LC_SESSION_MESSAGE_MAX_OVERHEAD];
        let mut len = out.len();
        // SAFETY: every pointer is valid for its length; outputs are separate locals.
        let st = code(unsafe {
            lc_session_initiate(
                alice,
                bundle.as_ptr(),
                bundle.len(),
                trusted,
                pt.as_ptr(),
                pt.len(),
                &raw mut s,
                out.as_mut_ptr(),
                &raw mut len,
            )
        });
        assert_eq!(st, 0);
        assert!(!s.is_null() && len <= out.len());
        out.truncate(len);
        (s, out)
    }

    struct Accepted {
        status: i32,
        session: *mut lc_session_t,
        peer: lc_session_identity_key_t,
        len: usize,
        out: Vec<u8>,
    }

    fn accept(bob: *mut lc_session_account_t, msg: &[u8], cap: usize) -> Accepted {
        let mut r = Accepted {
            status: -1,
            session: sentinel(),
            peer: lc_session_identity_key_t {
                bytes: [CANARY; 65],
            },
            len: cap,
            out: vec![CANARY; cap],
        };
        // SAFETY: every pointer is valid for its length; outputs are separate fields.
        r.status = code(unsafe {
            lc_session_account_accept(
                bob,
                msg.as_ptr(),
                msg.len(),
                &raw mut r.session,
                &raw mut r.peer,
                r.out.as_mut_ptr(),
                &raw mut r.len,
            )
        });
        r
    }

    fn encrypt(s: *mut lc_session_t, pt: &[u8]) -> Vec<u8> {
        let mut out = vec![CANARY; pt.len() + LC_SESSION_MESSAGE_MAX_OVERHEAD];
        let mut len = out.len();
        // SAFETY: `s` is a live handle; `out` is writable for `len` bytes.
        let st = code(unsafe {
            lc_session_encrypt(s, pt.as_ptr(), pt.len(), out.as_mut_ptr(), &raw mut len)
        });
        assert_eq!(st, 0);
        assert!(len <= out.len());
        out.truncate(len);
        out
    }

    fn decrypt(s: *mut lc_session_t, msg: &[u8], cap: usize) -> (i32, usize, Vec<u8>) {
        let mut out = vec![CANARY; cap];
        let mut len = cap;
        // SAFETY: `s` is a live handle; `out` is writable for `len` bytes.
        let st = code(unsafe {
            lc_session_decrypt(s, msg.as_ptr(), msg.len(), out.as_mut_ptr(), &raw mut len)
        });
        (st, len, out)
    }

    /// Exports through `f` with a two-call size query; returns the envelope.
    fn export_with<H>(
        h: *const H,
        key: &lc_aead_key_t,
        f: unsafe extern "C" fn(*const H, *const lc_aead_key_t, *mut u8, *mut usize) -> i32,
    ) -> Vec<u8> {
        let mut len = 0usize;
        // SAFETY: the size query: NULL `out` with capacity 0.
        assert_eq!(code(unsafe { f(h, key, null_mut(), &raw mut len) }), 3);
        assert!(len > 0);
        let r = len;
        let mut out = vec![CANARY; r - 1];
        let mut short = r - 1;
        assert_eq!(
            // SAFETY: `out` is writable for `short` bytes.
            code(unsafe { f(h, key, out.as_mut_ptr(), &raw mut short) }),
            3
        );
        assert_eq!(short, r, "a short capacity reports R");
        assert!(out.iter().all(|&b| b == CANARY));
        let mut out = vec![CANARY; r + 3];
        let mut len = out.len();
        assert_eq!(
            // SAFETY: `out` is writable for `len` bytes.
            code(unsafe { f(h, key, out.as_mut_ptr(), &raw mut len) }),
            0
        );
        assert_eq!(len, r, "R is stable for an unchanged handle");
        assert!(out[r..].iter().all(|&b| b == CANARY));
        out.truncate(r);
        out
    }

    /// The inner layout of an envelope (header || box with aad = header): equal inners
    /// mean equal state, whatever nonce each export drew.
    fn inner(envelope: &[u8], key: &lc_aead_key_t) -> Vec<u8> {
        let k = aead::Key::from_bytes(key.bytes);
        aead::open(&k, &envelope[4..], &envelope[..4])
            .map(|p| p.expose_secret().to_vec())
            .unwrap_or_default()
    }

    fn store_key() -> lc_aead_key_t {
        lc_aead_key_t { bytes: [0x42; 32] }
    }

    fn account_state(a: *const lc_session_account_t) -> Vec<u8> {
        let key = store_key();
        let state = inner(&export_with(a, &key, lc_session_account_export), &key);
        assert_ne!(state.len(), 0);
        state
    }

    #[test]
    fn constants_and_layouts_match_the_facade() -> Result<(), Error> {
        use core::mem::{align_of, size_of};
        assert_eq!(
            size_of::<lc_session_identity_key_t>(),
            LC_SESSION_IDENTITY_KEY_LEN
        );
        assert_eq!(
            size_of::<lc_session_fingerprint_t>(),
            LC_SESSION_FINGERPRINT_LEN
        );
        assert_eq!(size_of::<lc_session_id_t>(), LC_SESSION_ID_LEN);
        assert_eq!(align_of::<lc_session_identity_key_t>(), 1);
        let mut bob = Account::generate()?;
        assert_eq!(
            bob.identity_key().as_bytes().len(),
            LC_SESSION_IDENTITY_KEY_LEN
        );
        assert!(
            bob.bundles(3)?
                .iter()
                .all(|b| b.len() == LC_SESSION_BUNDLE_LEN)
        );
        assert_eq!(
            bob.last_resort_bundle().len(),
            LC_SESSION_LAST_RESORT_BUNDLE_LEN
        );
        assert!(bob.bundles(LC_SESSION_MAX_BUNDLES).is_ok());
        assert_eq!(
            bob.bundles(LC_SESSION_MAX_BUNDLES + 1).map(|_| ()),
            Err(Error::InvalidParameter)
        );
        // The overhead constant is the sum the docs state.
        assert_eq!(
            LC_SESSION_MESSAGE_MAX_OVERHEAD,
            1747 + LC_AEAD_OVERHEAD + 81
        );
        assert_eq!(
            format!("{:?}", lc_session_identity_key_t { bytes: [1; 65] }),
            "lc_session_identity_key_t(..)"
        );
        Ok(())
    }

    /// B3': every message is within its bound, for initial and normal messages, with and
    /// without a one-time prekey, at every padding boundary and with long plaintexts (the
    /// ciphertext-length varint grows), and with a chain index past one varint byte.
    #[test]
    fn messages_stay_within_the_bound() -> Result<(), Error> {
        let alice = Account::generate()?;
        let mut bob = Account::generate()?;
        let one_time = Bundle::parse(&bob.bundles(1)?[0])?;
        let last_resort = Bundle::parse(&bob.last_resort_bundle())?;
        let trusted = TrustedIdentity::from_verified(*one_time.identity_key());
        let lengths: Vec<usize> = (0..=48)
            .chain([255, 256, 1000, 16_383, 16_384, 70_000])
            .collect();
        for bundle in [&one_time, &last_resort] {
            let (mut a, first) = Session::initiate(&alice, bundle, &trusted, b"x")?;
            assert!(first.len() <= 1 + LC_SESSION_MESSAGE_MAX_OVERHEAD);
            for &n in &lengths {
                let pt = vec![7u8; n];
                let m = a.encrypt(&pt)?;
                assert!(
                    m.len() <= n + LC_SESSION_MESSAGE_MAX_OVERHEAD,
                    "initial, {n}"
                );
            }
        }
        // Normal messages on both sides, chain index past 127 (a two-byte varint).
        let (mut a, first) = Session::initiate(&alice, &one_time, &trusted, b"x")?;
        let mut b = bob.accept(&first)?.session;
        for i in 0..200usize {
            let m = b.encrypt(&vec![1u8; i % 40])?;
            assert!(m.len() <= i % 40 + LC_SESSION_MESSAGE_MAX_OVERHEAD);
            assert!(
                m.len() <= i % 40 + 85,
                "a normal message adds at most 85 bytes"
            );
            let p = a.decrypt(&m)?;
            assert!(
                p.expose_secret().len() < m.len(),
                "a plaintext is shorter than its message"
            );
        }
        for &n in &lengths {
            let m = a.encrypt(&vec![2u8; n])?;
            assert!(m.len() <= n + 85, "normal, {n}");
            assert!(b.decrypt(&m)?.expose_secret().len() < m.len());
        }
        Ok(())
    }

    #[test]
    fn handle_lifecycle_and_null_frees() {
        // H2: freeing NULL is a no-op for both handle types.
        // SAFETY: NULL is a no-op.
        unsafe {
            lc_session_account_free(null_mut());
            lc_session_free(null_mut());
        }
        // H1: a NULL handle output is refused, nothing is made.
        // SAFETY: NULL is refused before any work.
        assert_eq!(code(unsafe { lc_session_account_generate(null_mut()) }), 3);
        let a = account();
        let b = account();
        assert_ne!(a, b, "distinct handles (H3)");
        assert_ne!(identity(a), identity(b));
        // SAFETY: `a` and `b` are live handles, freed once each.
        unsafe {
            lc_session_account_free(a);
            lc_session_account_free(b);
        }
    }

    #[test]
    fn null_handles_and_structs_are_refused() {
        let mut k = lc_session_identity_key_t {
            bytes: [CANARY; 65],
        };
        let mut id = lc_session_id_t {
            bytes: [CANARY; 32],
        };
        let mut flag = true;
        let mut len = 64usize;
        let mut buf = [CANARY; 64];
        // SAFETY: every NULL handle or struct is refused before any dereference; the other
        // pointers are valid locals.
        unsafe {
            assert_eq!(code(lc_session_account_identity_key(null(), &raw mut k)), 3);
            assert_eq!(
                code(lc_session_account_rotate_signed_prekeys(null_mut())),
                3
            );
            assert_eq!(
                code(lc_session_account_forget_previous_signed_prekeys(null_mut())),
                3
            );
            assert_eq!(
                code(lc_session_account_needs_rotation(null(), &raw mut flag)),
                3
            );
            assert_eq!(code(lc_session_session_id(null(), &raw mut id)), 3);
            assert_eq!(code(lc_session_peer_identity(null(), &raw mut k)), 3);
            assert_eq!(
                code(lc_session_account_bundles(
                    null_mut(),
                    1,
                    buf.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            assert_eq!(len, 0);
            len = 64;
            assert_eq!(
                code(lc_session_account_last_resort_bundle(
                    null(),
                    buf.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            assert_eq!(len, 0);
            len = 64;
            assert_eq!(
                code(lc_session_encrypt(
                    null_mut(),
                    null(),
                    0,
                    buf.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            len = 64;
            assert_eq!(
                code(lc_session_decrypt(
                    null_mut(),
                    buf.as_ptr(),
                    4,
                    buf.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            let key = store_key();
            len = 64;
            assert_eq!(
                code(lc_session_account_export(
                    null(),
                    &raw const key,
                    buf.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            len = 64;
            assert_eq!(
                code(lc_session_export(
                    null(),
                    &raw const key,
                    buf.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
        }
        assert!(buf.iter().all(|&b| b == CANARY));
        assert!(k.bytes.iter().all(|&b| b == CANARY) && id.bytes.iter().all(|&b| b == CANARY));
        assert!(flag, "needs_rotation output untouched");

        let a = account();
        // SAFETY: `a` is live; NULL struct outputs are refused before any write.
        unsafe {
            assert_eq!(code(lc_session_account_identity_key(a, null_mut())), 3);
            assert_eq!(code(lc_session_account_needs_rotation(a, null_mut())), 3);
            assert_eq!(code(lc_session_account_needs_rotation(a, &raw mut flag)), 0);
            assert!(!flag);
            assert_eq!(code(lc_session_account_rotate_signed_prekeys(a)), 0);
            assert_eq!(
                code(lc_session_account_forget_previous_signed_prekeys(a)),
                0
            );
            lc_session_account_free(a);
        }
    }

    #[test]
    fn bundles_buffer_protocol() {
        let a = account();
        let r = 2 * LC_SESSION_BUNDLE_LEN;
        let before = account_state(a);
        // Short capacity: R, untouched, account unchanged (no key drawn).
        let mut out = vec![CANARY; r];
        let mut len = r - 1;
        // SAFETY: `out` is writable for `len` bytes.
        let s = code(unsafe { lc_session_account_bundles(a, 2, out.as_mut_ptr(), &raw mut len) });
        assert_eq!((s, len), (3, r));
        assert!(out.iter().all(|&b| b == CANARY));
        assert_eq!(account_state(a), before);
        // The size query.
        let mut len = 0usize;
        // SAFETY: NULL `out` with capacity 0.
        let s = code(unsafe { lc_session_account_bundles(a, 2, null_mut(), &raw mut len) });
        assert_eq!((s, len), (3, r));
        // NULL out with a claimed capacity: 3, *out_len = 0.
        let mut len = r;
        // SAFETY: NULL `out` is refused before a write.
        let s = code(unsafe { lc_session_account_bundles(a, 2, null_mut(), &raw mut len) });
        assert_eq!((s, len), (3, 0));
        // NULL out_len.
        // SAFETY: NULL `out_len` is refused before anything is touched.
        let s = code(unsafe { lc_session_account_bundles(a, 2, out.as_mut_ptr(), null_mut()) });
        assert_eq!(s, 3);
        // n out of range: 3 with *out_len = 0, account unchanged; n huge never overflows.
        for n in [0, LC_SESSION_MAX_BUNDLES + 1, usize::MAX] {
            let mut len = r;
            // SAFETY: `out` is writable for `len` bytes.
            let s =
                code(unsafe { lc_session_account_bundles(a, n, out.as_mut_ptr(), &raw mut len) });
            assert_eq!((s, len), (3, 0), "n = {n}");
        }
        assert!(out.iter().all(|&b| b == CANARY));
        assert_eq!(account_state(a), before);
        // Success: exactly R, each bundle parses and carries the account's identity.
        let joined = bundles(a, 2);
        let id = identity(a);
        for chunk in joined.chunks(LC_SESSION_BUNDLE_LEN) {
            let mut k = lc_session_identity_key_t { bytes: [0; 65] };
            // SAFETY: `chunk` is readable; `k` a local.
            let s = code(unsafe {
                lc_session_bundle_identity_key(chunk.as_ptr(), chunk.len(), &raw mut k)
            });
            assert_eq!(s, 0);
            assert_eq!(k, id);
        }
        assert_ne!(account_state(a), before, "the one-time keys were stored");
        // The last-resort bundle: exact R, short capacity reports it.
        let mut out = vec![CANARY; LC_SESSION_LAST_RESORT_BUNDLE_LEN];
        let mut len = out.len() - 1;
        // SAFETY: `out` is writable for `len` bytes.
        let s = code(unsafe {
            lc_session_account_last_resort_bundle(a, out.as_mut_ptr(), &raw mut len)
        });
        assert_eq!((s, len), (3, LC_SESSION_LAST_RESORT_BUNDLE_LEN));
        assert!(out.iter().all(|&b| b == CANARY));
        let mut len = out.len();
        // SAFETY: as above.
        let s = code(unsafe {
            lc_session_account_last_resort_bundle(a, out.as_mut_ptr(), &raw mut len)
        });
        assert_eq!((s, len), (0, LC_SESSION_LAST_RESORT_BUNDLE_LEN));
        assert!(Bundle::parse(&out).is_ok());
        // SAFETY: `a` is live, freed once.
        unsafe { lc_session_account_free(a) };
    }

    #[test]
    fn identities_fingerprints_and_session_ids() -> Result<(), Error> {
        let a = account();
        let id = identity(a);
        let mut fp = lc_session_fingerprint_t { bytes: [0; 32] };
        assert_eq!(
            // SAFETY: valid locals.
            code(unsafe { lc_session_identity_fingerprint(&raw const id, &raw mut fp) }),
            0
        );
        let key = IdentityKey::from_bytes(&id.bytes)?;
        assert_eq!(fp.bytes, session::identity_fingerprint(&key));
        // A wrong type byte is Rejected and the output untouched; NULLs are 3.
        let mut bad = id;
        bad.bytes[0] = 0x02;
        let mut out = lc_session_fingerprint_t {
            bytes: [CANARY; 32],
        };
        // SAFETY: valid locals; NULL is refused before any access.
        unsafe {
            assert_eq!(
                code(lc_session_identity_fingerprint(
                    &raw const bad,
                    &raw mut out
                )),
                1
            );
            assert_eq!(
                code(lc_session_identity_fingerprint(null(), &raw mut out)),
                3
            );
            assert_eq!(
                code(lc_session_identity_fingerprint(&raw const id, null_mut())),
                3
            );
        }
        assert!(out.bytes.iter().all(|&b| b == CANARY));

        // Bundle identity: a flipped byte is Rejected; NULL with a length is 3; empty is 1.
        let mut bundle = bundles(a, 1);
        let mut k = lc_session_identity_key_t {
            bytes: [CANARY; 65],
        };
        bundle[10] ^= 1;
        // SAFETY: `bundle` is readable; `k` a local; NULL with a length is refused.
        unsafe {
            assert_eq!(
                code(lc_session_bundle_identity_key(
                    bundle.as_ptr(),
                    bundle.len(),
                    &raw mut k
                )),
                1
            );
            assert_eq!(
                code(lc_session_bundle_identity_key(null(), 5, &raw mut k)),
                3
            );
            assert_eq!(
                code(lc_session_bundle_identity_key(null(), 0, &raw mut k)),
                1
            );
            assert_eq!(
                code(lc_session_bundle_identity_key(
                    bundle.as_ptr(),
                    bundle.len(),
                    null_mut()
                )),
                3
            );
        }
        assert!(k.bytes.iter().all(|&b| b == CANARY));
        bundle[10] ^= 1;

        // Session ids: the message's id equals both sessions' ids; a normal message is 1.
        let alice = account();
        let (s, first) = initiate(alice, &bundle, &id, b"hi");
        let mut mid = lc_session_id_t { bytes: [0; 32] };
        let mut sid = lc_session_id_t { bytes: [1; 32] };
        let mut peer = lc_session_identity_key_t { bytes: [0; 65] };
        // SAFETY: valid pointers; `s` is live.
        unsafe {
            assert_eq!(
                code(lc_session_message_session_id(
                    first.as_ptr(),
                    first.len(),
                    &raw mut mid
                )),
                0
            );
            assert_eq!(code(lc_session_session_id(s, &raw mut sid)), 0);
            assert_eq!(code(lc_session_peer_identity(s, &raw mut peer)), 0);
            assert_eq!(code(lc_session_session_id(s, null_mut())), 3);
            assert_eq!(code(lc_session_peer_identity(s, null_mut())), 3);
            assert_eq!(
                code(lc_session_message_session_id(
                    first.as_ptr(),
                    first.len(),
                    null_mut()
                )),
                3
            );
            assert_eq!(
                code(lc_session_message_session_id(null(), 1, &raw mut mid)),
                3
            );
        }
        assert_eq!(mid, sid);
        assert_eq!(peer, id);
        assert_eq!(Some(mid.bytes), session::message_session_id(&first).ok());
        let r = accept(a, &first, first.len());
        assert_eq!(r.status, 0);
        let b = r.session;
        let mut bid = lc_session_id_t { bytes: [2; 32] };
        // SAFETY: `b` is live.
        assert_eq!(code(unsafe { lc_session_session_id(b, &raw mut bid) }), 0);
        assert_eq!(bid, sid);
        let reply = encrypt(b, b"normal");
        let mut untouched = lc_session_id_t {
            bytes: [CANARY; 32],
        };
        assert_eq!(
            // SAFETY: `reply` is readable.
            code(unsafe {
                lc_session_message_session_id(reply.as_ptr(), reply.len(), &raw mut untouched)
            }),
            1
        );
        assert!(untouched.bytes.iter().all(|&x| x == CANARY));
        // SAFETY: live handles, freed once each.
        unsafe {
            lc_session_free(s);
            lc_session_free(b);
            lc_session_account_free(a);
            lc_session_account_free(alice);
        }
        Ok(())
    }

    #[test]
    fn initiate_rules() {
        let alice = account();
        let bob = account();
        let bundle = bundles(bob, 1);
        let trusted = identity(bob);
        let pt = b"first message";
        let r = pt.len() + LC_SESSION_MESSAGE_MAX_OVERHEAD;
        let call = |a: *const lc_session_account_t,
                    bundle: &[u8],
                    t: *const lc_session_trusted_identity_t,
                    s: *mut *mut lc_session_t,
                    out: *mut u8,
                    len: *mut usize| {
            // SAFETY: the test passes valid pointers or the NULLs under test.
            code(unsafe {
                lc_session_initiate(
                    a,
                    bundle.as_ptr(),
                    bundle.len(),
                    t,
                    pt.as_ptr(),
                    pt.len(),
                    s,
                    out,
                    len,
                )
            })
        };
        let mut out = vec![CANARY; r];
        // Short capacity: R reported, the handle slot and buffer untouched.
        let mut s = sentinel();
        let mut len = r - 1;
        assert_eq!(
            call(
                alice,
                &bundle,
                &raw const trusted,
                &raw mut s,
                out.as_mut_ptr(),
                &raw mut len
            ),
            3
        );
        assert_eq!((len, s), (r, sentinel()));
        assert!(out.iter().all(|&b| b == CANARY));
        // Rejections: a flipped bundle, an untrusted identity, a malformed trusted key.
        let mut flipped = bundle.clone();
        flipped[100] ^= 1;
        let other = identity(alice);
        let mut malformed = trusted;
        malformed.bytes[0] = 0;
        for (b, t) in [
            (&flipped, &trusted),
            (&bundle, &other),
            (&bundle, &malformed),
        ] {
            let mut len = r;
            assert_eq!(
                call(alice, b, t, &raw mut s, out.as_mut_ptr(), &raw mut len),
                1
            );
            assert_eq!((len, s), (0, sentinel()));
        }
        assert!(out.iter().all(|&b| b == CANARY));
        // NULLs: account, trusted, session slot, out_len, out with capacity.
        let mut len = r;
        assert_eq!(
            call(
                null(),
                &bundle,
                &raw const trusted,
                &raw mut s,
                out.as_mut_ptr(),
                &raw mut len
            ),
            3
        );
        let mut len = r;
        assert_eq!(
            call(
                alice,
                &bundle,
                null(),
                &raw mut s,
                out.as_mut_ptr(),
                &raw mut len
            ),
            3
        );
        let mut len = r;
        assert_eq!(
            call(
                alice,
                &bundle,
                &raw const trusted,
                null_mut(),
                out.as_mut_ptr(),
                &raw mut len
            ),
            3
        );
        assert_eq!(
            call(
                alice,
                &bundle,
                &raw const trusted,
                &raw mut s,
                out.as_mut_ptr(),
                null_mut()
            ),
            3
        );
        let mut len = r;
        assert_eq!(
            call(
                alice,
                &bundle,
                &raw const trusted,
                &raw mut s,
                null_mut(),
                &raw mut len
            ),
            3
        );
        assert_eq!((len, s), (0, sentinel()));
        // A plaintext length near usize::MAX overflows R: 3 before any work.
        let mut len = r;
        // SAFETY: the length is refused before any read of `pt`.
        let st = code(unsafe {
            lc_session_initiate(
                alice,
                bundle.as_ptr(),
                bundle.len(),
                &raw const trusted,
                pt.as_ptr(),
                usize::MAX - 10,
                &raw mut s,
                out.as_mut_ptr(),
                &raw mut len,
            )
        });
        assert_eq!((st, len, s), (3, 0, sentinel()));
        // In place: the message overwrites the buffer that held the plaintext (B5).
        let mut buf = vec![0u8; r];
        buf[..pt.len()].copy_from_slice(pt);
        let mut len = r;
        let base = buf.as_mut_ptr();
        // SAFETY: `base` is readable for `pt.len()` and writable for `r` bytes.
        let st = code(unsafe {
            lc_session_initiate(
                alice,
                bundle.as_ptr(),
                bundle.len(),
                &raw const trusted,
                base,
                pt.len(),
                &raw mut s,
                base,
                &raw mut len,
            )
        });
        assert_eq!(st, 0);
        assert!(len <= r && s != sentinel());
        let got = accept(bob, &buf[..len], len);
        assert_eq!(got.status, 0);
        assert_eq!(&got.out[..got.len], pt);
        // SAFETY: live handles, freed once each.
        unsafe {
            lc_session_free(s);
            lc_session_free(got.session);
            lc_session_account_free(alice);
            lc_session_account_free(bob);
        }
    }

    /// Accept is all-or-nothing through the ABI: on every failure the account's export is
    /// unchanged (inner layout equality), the handle slot keeps its value and the outputs
    /// are untouched.
    #[test]
    fn accept_leaves_the_account_unchanged_on_failure() {
        let alice = account();
        let bob = account();
        let bundle = bundles(bob, 1);
        let (s, first) = initiate(alice, &bundle, &identity(bob), b"hello bob");
        let before = account_state(bob);

        let unchanged = |r: &Accepted, status: i32, len: usize| {
            assert_eq!(r.status, status);
            assert_eq!(r.len, len);
            assert_eq!(
                r.session,
                sentinel(),
                "H1: the slot keeps the caller's value"
            );
            assert!(r.peer.bytes.iter().all(|&b| b == CANARY));
            assert!(r.out.iter().all(|&b| b == CANARY));
        };
        // Short capacity: R = message_len reported before any work.
        let r = accept(bob, &first, first.len() - 1);
        unchanged(&r, 3, first.len());
        assert_eq!(account_state(bob), before);
        // Every byte position class altered: Rejected, account unchanged.
        for i in [0, 3, 4, 200, 1700, first.len() - 20, first.len() - 1] {
            let mut m = first.clone();
            m[i] ^= 1;
            let r = accept(bob, &m, m.len());
            unchanged(&r, 1, 0);
            assert_eq!(account_state(bob), before, "byte {i}");
        }
        for m in [&first[..first.len() - 1], &[][..], &first[..10]] {
            let r = accept(bob, m, first.len());
            unchanged(&r, 1, 0);
        }
        assert_eq!(account_state(bob), before);
        // NULLs: session slot, peer, out_len, account, message with a length.
        let mut out = vec![CANARY; first.len()];
        let mut peer = lc_session_identity_key_t {
            bytes: [CANARY; 65],
        };
        let mut slot = sentinel();
        let mut len = first.len();
        // SAFETY: valid pointers or the NULLs under test, each refused before any work.
        unsafe {
            assert_eq!(
                code(lc_session_account_accept(
                    bob,
                    first.as_ptr(),
                    first.len(),
                    null_mut(),
                    &raw mut peer,
                    out.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            assert_eq!(len, 0);
            len = first.len();
            assert_eq!(
                code(lc_session_account_accept(
                    bob,
                    first.as_ptr(),
                    first.len(),
                    &raw mut slot,
                    null_mut(),
                    out.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            assert_eq!(
                code(lc_session_account_accept(
                    bob,
                    first.as_ptr(),
                    first.len(),
                    &raw mut slot,
                    &raw mut peer,
                    out.as_mut_ptr(),
                    null_mut()
                )),
                3
            );
            len = first.len();
            assert_eq!(
                code(lc_session_account_accept(
                    null_mut(),
                    first.as_ptr(),
                    first.len(),
                    &raw mut slot,
                    &raw mut peer,
                    out.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            len = first.len();
            assert_eq!(
                code(lc_session_account_accept(
                    bob,
                    null(),
                    4,
                    &raw mut slot,
                    &raw mut peer,
                    out.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
        }
        assert_eq!(slot, sentinel());
        assert!(out.iter().all(|&b| b == CANARY) && peer.bytes.iter().all(|&b| b == CANARY));
        assert_eq!(account_state(bob), before);

        // Success, in place (B5): the plaintext overwrites the message buffer.
        let mut buf = first.clone();
        let mut len = buf.len();
        let mut b = sentinel();
        let (base, n) = (buf.as_mut_ptr(), buf.len());
        // SAFETY: `base` is readable and writable for `n` bytes; the other outputs are locals.
        let st = code(unsafe {
            lc_session_account_accept(bob, base, n, &raw mut b, &raw mut peer, base, &raw mut len)
        });
        assert_eq!(st, 0);
        assert_eq!(&buf[..len], b"hello bob");
        assert_eq!(peer, identity(alice));
        assert_ne!(b, sentinel());
        assert_ne!(
            account_state(bob),
            before,
            "the one-time keys were consumed"
        );
        // A replay is refused and changes nothing.
        let after = account_state(bob);
        let r = accept(bob, &first, first.len());
        unchanged(&r, 1, 0);
        assert_eq!(account_state(bob), after);
        // SAFETY: live handles, freed once each.
        unsafe {
            lc_session_free(s);
            lc_session_free(b);
            lc_session_account_free(alice);
            lc_session_account_free(bob);
        }
    }

    #[test]
    fn encrypt_decrypt_rules_and_round_trip() {
        let alice = account();
        let bob = account();
        let bundle = bundles(bob, 1);
        let (a, first) = initiate(alice, &bundle, &identity(bob), b"one");
        let second = encrypt(a, b"two");
        let got = accept(bob, &second, second.len());
        assert_eq!(got.status, 0);
        assert_eq!(&got.out[..got.len], b"two");
        let b = got.session;
        // Decrypt: short capacity reports R = message_len with the session unchanged, so the
        // same message still decrypts afterwards.
        let (st, len, out) = decrypt(b, &first, first.len() - 1);
        assert_eq!((st, len), (3, first.len()));
        assert!(out.iter().all(|&x| x == CANARY));
        let (st, len, out) = decrypt(b, &first, first.len());
        assert_eq!((st, &out[..len]), (0, &b"one"[..]));
        assert!(
            out[len..].iter().all(|&x| x == CANARY),
            "B3': only n bytes written"
        );
        // A replay and a flipped message: 1, *out_len = 0, untouched.
        let (st, len, out) = decrypt(b, &first, first.len());
        assert_eq!((st, len), (1, 0));
        assert!(out.iter().all(|&x| x == CANARY));
        // Encrypt: short capacity reports R and leaves the session unchanged.
        let pt = b"reply";
        let r = pt.len() + LC_SESSION_MESSAGE_MAX_OVERHEAD;
        let mut out = vec![CANARY; r];
        let mut len = r - 1;
        // SAFETY: `out` is writable for `len` bytes.
        let st = code(unsafe {
            lc_session_encrypt(b, pt.as_ptr(), pt.len(), out.as_mut_ptr(), &raw mut len)
        });
        assert_eq!((st, len), (3, r));
        assert!(out.iter().all(|&x| x == CANARY));
        // NULL plaintext with length 0 is the empty plaintext; with a length it is 3.
        let mut len = r;
        // SAFETY: NULL with length 0 is never read; NULL with a length is refused.
        unsafe {
            assert_eq!(
                code(lc_session_encrypt(
                    b,
                    null(),
                    0,
                    out.as_mut_ptr(),
                    &raw mut len
                )),
                0
            );
            let empty = out[..len].to_vec();
            let (st, n, _) = decrypt(a, &empty, empty.len());
            assert_eq!((st, n), (0, 0));
            len = r;
            assert_eq!(
                code(lc_session_encrypt(
                    b,
                    null(),
                    3,
                    out.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            assert_eq!(len, 0);
            len = r;
            assert_eq!(
                code(lc_session_encrypt(
                    b,
                    pt.as_ptr(),
                    usize::MAX,
                    out.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            assert_eq!(len, 0);
        }
        // A reply, decrypted in place (B5), then a partially overlapping decrypt.
        let reply = encrypt(b, pt);
        let mut buf = reply.clone();
        let mut len = buf.len();
        let (base, n) = (buf.as_mut_ptr(), buf.len());
        // SAFETY: `base` is readable and writable for `n` bytes.
        let st = code(unsafe { lc_session_decrypt(a, base, n, base, &raw mut len) });
        assert_eq!((st, &buf[..len]), (0, &pt[..]));
        let next = encrypt(a, b"overlap");
        let mut buf = vec![0u8; next.len() + 1];
        buf[1..].copy_from_slice(&next);
        let mut len = next.len();
        let base = buf.as_mut_ptr();
        // SAFETY: the message is at `base + 1`, the output at `base`; both in bounds.
        let st =
            code(unsafe { lc_session_decrypt(b, base.add(1), next.len(), base, &raw mut len) });
        assert_eq!((st, &buf[..len]), (0, &b"overlap"[..]));
        // A flipped normal message: 1, untouched.
        let mut bad = encrypt(b, b"x");
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let (st, len, mut out) = decrypt(a, &bad, bad.len());
        assert_eq!((st, len), (1, 0));
        assert!(out.iter().all(|&x| x == CANARY));
        // SAFETY: NULL `out_len`, then NULL `out` with a claimed capacity.
        unsafe {
            assert_eq!(
                code(lc_session_decrypt(
                    a,
                    bad.as_ptr(),
                    bad.len(),
                    out.as_mut_ptr(),
                    null_mut()
                )),
                3
            );
            let mut len = bad.len();
            assert_eq!(
                code(lc_session_decrypt(
                    a,
                    bad.as_ptr(),
                    bad.len(),
                    null_mut(),
                    &raw mut len
                )),
                3
            );
            assert_eq!(len, 0);
        }
        // SAFETY: live handles, freed once each.
        unsafe {
            lc_session_free(a);
            lc_session_free(b);
            lc_session_account_free(alice);
            lc_session_account_free(bob);
        }
    }

    #[test]
    fn export_import_rules() {
        let alice = account();
        let bob = account();
        let bundle = bundles(bob, 1);
        let (a, first) = initiate(alice, &bundle, &identity(bob), b"hi");
        let key = store_key();
        // Account and session: the size query, a short capacity, R stable.
        let account_env = export_with(bob, &key, lc_session_account_export);
        let session_env = export_with(a, &key, lc_session_export);
        // Import: a restored account accepts the message; a restored session continues.
        let mut restored = sentinel();
        assert_eq!(
            // SAFETY: valid pointers.
            code(unsafe {
                lc_session_account_import(
                    &raw const key,
                    account_env.as_ptr(),
                    account_env.len(),
                    &raw mut restored,
                )
            }),
            0
        );
        assert_ne!(restored, sentinel());
        assert_eq!(account_state(restored), account_state(bob));
        let got = accept(restored, &first, first.len());
        assert_eq!((got.status, &got.out[..got.len]), (0, &b"hi"[..]));
        let mut a2 = sentinel();
        assert_eq!(
            // SAFETY: valid pointers.
            code(unsafe {
                lc_session_import(
                    &raw const key,
                    session_env.as_ptr(),
                    session_env.len(),
                    &raw mut a2,
                )
            }),
            0
        );
        let m = encrypt(a2, b"again");
        let (st, len, out) = decrypt(got.session, &m, m.len());
        assert_eq!((st, &out[..len]), (0, &b"again"[..]));
        // Failures: wrong key, flipped byte, the other kind, empty, NULL: slot untouched.
        let wrong = lc_aead_key_t { bytes: [0x43; 32] };
        let mut flipped = account_env.clone();
        flipped[20] ^= 1;
        let mut slot = sentinel();
        let mut session_slot = sentinel();
        // SAFETY: valid pointers or the NULLs under test.
        unsafe {
            assert_eq!(
                code(lc_session_account_import(
                    &raw const wrong,
                    account_env.as_ptr(),
                    account_env.len(),
                    &raw mut slot
                )),
                1
            );
            assert_eq!(
                code(lc_session_account_import(
                    &raw const key,
                    flipped.as_ptr(),
                    flipped.len(),
                    &raw mut slot
                )),
                1
            );
            assert_eq!(
                code(lc_session_account_import(
                    &raw const key,
                    session_env.as_ptr(),
                    session_env.len(),
                    &raw mut slot
                )),
                1
            );
            assert_eq!(
                code(lc_session_account_import(
                    &raw const key,
                    null(),
                    0,
                    &raw mut slot
                )),
                1
            );
            assert_eq!(
                code(lc_session_account_import(
                    &raw const key,
                    null(),
                    9,
                    &raw mut slot
                )),
                3
            );
            assert_eq!(
                code(lc_session_account_import(
                    null(),
                    account_env.as_ptr(),
                    account_env.len(),
                    &raw mut slot
                )),
                3
            );
            assert_eq!(
                code(lc_session_account_import(
                    &raw const key,
                    account_env.as_ptr(),
                    account_env.len(),
                    null_mut()
                )),
                3
            );
            assert_eq!(
                code(lc_session_import(
                    &raw const wrong,
                    session_env.as_ptr(),
                    session_env.len(),
                    &raw mut session_slot
                )),
                1
            );
            assert_eq!(
                code(lc_session_import(
                    &raw const key,
                    account_env.as_ptr(),
                    account_env.len(),
                    &raw mut session_slot
                )),
                1
            );
            assert_eq!(
                code(lc_session_import(
                    &raw const key,
                    null(),
                    0,
                    &raw mut session_slot
                )),
                1
            );
            assert_eq!(
                code(lc_session_import(
                    null(),
                    session_env.as_ptr(),
                    session_env.len(),
                    &raw mut session_slot
                )),
                3
            );
            assert_eq!(
                code(lc_session_import(
                    &raw const key,
                    session_env.as_ptr(),
                    session_env.len(),
                    null_mut()
                )),
                3
            );
            // Export with a NULL key, and NULL out_len.
            let mut len = 4096usize;
            let mut out = vec![CANARY; 4096];
            assert_eq!(
                code(lc_session_account_export(
                    bob,
                    null(),
                    out.as_mut_ptr(),
                    &raw mut len
                )),
                3
            );
            assert_eq!(len, 0);
            assert_eq!(
                code(lc_session_export(
                    a,
                    &raw const key,
                    out.as_mut_ptr(),
                    null_mut()
                )),
                3
            );
            assert!(out.iter().all(|&x| x == CANARY));
        }
        assert_eq!((slot, session_slot), (sentinel(), sentinel()));
        // The Rust facade opens what the ABI exported.
        let k = aead::Key::from_bytes(key.bytes);
        assert!(Account::import(&k, &account_env).is_ok());
        assert!(Session::import(&k, &session_env).is_ok());
        // SAFETY: live handles, freed once each.
        unsafe {
            lc_session_free(a);
            lc_session_free(a2);
            lc_session_free(got.session);
            lc_session_account_free(restored);
            lc_session_account_free(alice);
            lc_session_account_free(bob);
        }
    }

    /// Facade and ABI interoperate: a facade initiator, an ABI responder, and back.
    #[test]
    fn the_abi_and_the_facade_interoperate() -> Result<(), Error> {
        let alice = Account::generate()?;
        let bob = account();
        let bundle = Bundle::parse(&bundles(bob, 1))?;
        let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
        let (mut a, first) = Session::initiate(&alice, &bundle, &trusted, b"from rust")?;
        let got = accept(bob, &first, first.len());
        assert_eq!((got.status, &got.out[..got.len]), (0, &b"from rust"[..]));
        assert_eq!(&got.peer.bytes, alice.identity_key().as_bytes());
        let reply = encrypt(got.session, b"from the abi");
        assert_eq!(a.decrypt(&reply)?.expose_secret(), b"from the abi");
        // SAFETY: live handles, freed once each.
        unsafe {
            lc_session_free(got.session);
            lc_session_account_free(bob);
        }
        Ok(())
    }
}

// ---- mls: handles (D76 H1-H4), the outbox and views (D92), every export ----------------

mod mls_abi {
    use core::ptr::{NonNull, null, null_mut};

    use lunecrypto::Error;
    use lunecrypto::mls;
    use lunecrypto::rng::Rng;

    use super::super::mls::*;
    use super::super::types::*;
    use super::super::{input_array, input_list};
    use super::{CANARY, code};

    type Fp = [u8; LC_MLS_FINGERPRINT_LEN];
    type Getter<H> = unsafe extern "C" fn(*const H, usize, *mut u8, *mut usize) -> i32;
    type Bytes<H> = unsafe extern "C" fn(*const H, *mut u8, *mut usize) -> i32;

    /// A pointer value that is never dereferenced: what a constructor must leave untouched.
    fn sentinel<T>() -> *mut T {
        NonNull::<T>::dangling().as_ptr()
    }

    /// A constant Rng: the export of equal state under it is equal bytes (the snapshot).
    struct Fixed;
    impl Rng for Fixed {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            dest.fill(9);
            Ok(())
        }
    }

    fn store_key() -> lc_aead_key_t {
        lc_aead_key_t { bytes: [0x42; 32] }
    }

    fn facade_key() -> lunecrypto::aead::Key {
        lunecrypto::aead::Key::from_bytes([0x42; 32])
    }

    fn client(id: &[u8]) -> *mut lc_mls_client_t {
        let mut c = null_mut();
        // SAFETY: `id` is readable for its length; `c` is a local pointer slot.
        let s = code(unsafe { lc_mls_client_generate(id.as_ptr(), id.len(), &raw mut c) });
        assert_eq!(s, 0);
        assert!(!c.is_null());
        c
    }

    fn fingerprint(c: *const lc_mls_client_t) -> Fp {
        let mut fp = [CANARY; 32];
        // SAFETY: `c` is a live handle; `fp` a local array.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_fingerprint(c, &raw mut fp) }),
            0
        );
        fp
    }

    /// Reads one byte output through the full B3 protocol: a size query (NULL, capacity 0),
    /// a short buffer that must stay untouched, then the exact buffer.
    fn read_b3(call: &mut dyn FnMut(*mut u8, *mut usize) -> i32) -> Result<Vec<u8>, i32> {
        let mut len = 0usize;
        let s = code(call(null_mut(), &raw mut len));
        if s != 0 && len == 0 {
            return Err(s);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        assert_eq!(s, 3, "a size query with capacity 0 must report the length");
        let mut short = vec![CANARY; len - 1];
        let mut short_len = len - 1;
        assert_eq!(code(call(short.as_mut_ptr(), &raw mut short_len)), 3);
        assert_eq!(short_len, len, "a short capacity reports the exact length");
        assert!(
            short.iter().all(|&b| b == CANARY),
            "no write on a short capacity"
        );
        let mut out = vec![CANARY; len + 7];
        let mut out_len = out.len();
        assert_eq!(code(call(out.as_mut_ptr(), &raw mut out_len)), 0);
        assert_eq!(out_len, len);
        assert!(out[len..].iter().all(|&b| b == CANARY), "no write past R");
        out.truncate(len);
        Ok(out)
    }

    fn item<H>(h: *const H, i: usize, f: Getter<H>) -> Result<Vec<u8>, i32> {
        // SAFETY: `h` is a live handle; every buffer `read_b3` passes is valid for its length.
        read_b3(&mut |out, len| unsafe { f(h, i, out, len) })
    }

    fn bytes_of<H>(h: *const H, f: Bytes<H>) -> Result<Vec<u8>, i32> {
        // SAFETY: as `item`.
        read_b3(&mut |out, len| unsafe { f(h, out, len) })
    }

    fn client_outputs(c: *const lc_mls_client_t) -> Vec<Vec<u8>> {
        let mut n = usize::MAX;
        // SAFETY: `c` is a live handle; `n` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_output_count(c, &raw mut n) }),
            0
        );
        (0..n)
            .map(|i| item(c, i, lc_mls_client_output).unwrap_or_default())
            .collect()
    }

    fn group_outputs(g: *const lc_mls_group_t) -> Vec<Vec<u8>> {
        let mut n = usize::MAX;
        // SAFETY: `g` is a live handle; `n` a local.
        assert_eq!(code(unsafe { lc_mls_group_output_count(g, &raw mut n) }), 0);
        (0..n)
            .map(|i| item(g, i, lc_mls_group_output).unwrap_or_default())
            .collect()
    }

    fn key_package(c: *mut lc_mls_client_t) -> Vec<u8> {
        // SAFETY: `c` is a live handle.
        assert_eq!(code(unsafe { lc_mls_client_key_packages(c, 1) }), 0);
        client_outputs(c).remove(0)
    }

    fn create(c: *const lc_mls_client_t) -> *mut lc_mls_group_t {
        let mut g = null_mut();
        // SAFETY: `c` is a live handle; `g` a local pointer slot.
        assert_eq!(code(unsafe { lc_mls_group_create(c, &raw mut g) }), 0);
        g
    }

    fn add(g: *mut lc_mls_group_t, packages: &[&[u8]], fps: &[Fp]) -> i32 {
        let ptrs: Vec<*const u8> = packages.iter().map(|p| p.as_ptr()).collect();
        let lens: Vec<usize> = packages.iter().map(|p| p.len()).collect();
        assert_eq!(ptrs.len(), fps.len());
        // SAFETY: the three arrays hold `count` elements, each package readable for its
        // length.
        code(unsafe { lc_mls_group_add(g, ptrs.as_ptr(), lens.as_ptr(), fps.as_ptr(), fps.len()) })
    }

    fn join(c: *const lc_mls_client_t, welcome: &[u8]) -> (i32, *mut lc_mls_pending_join_t) {
        let mut p = sentinel();
        // SAFETY: `c` is a live handle; `welcome` readable; `p` a local slot.
        let s = code(unsafe { lc_mls_client_join(c, welcome.as_ptr(), welcome.len(), &raw mut p) });
        (s, p)
    }

    fn accept(
        p: *mut lc_mls_pending_join_t,
        c: *mut lc_mls_client_t,
        fp: &Fp,
    ) -> (i32, *mut lc_mls_group_t) {
        let mut g = sentinel();
        // SAFETY: `p` and `c` are distinct live handles; `fp` and `g` locals.
        let s = code(unsafe { lc_mls_pending_join_accept(p, c, fp, &raw mut g) });
        (s, g)
    }

    fn process(g: *mut lc_mls_group_t, message: &[u8]) -> (i32, lc_mls_processed_t) {
        let mut kind: lc_mls_processed_t = 0xA5A5;
        // SAFETY: `g` is a live handle; `message` readable; `kind` a local.
        let s = code(unsafe {
            lc_mls_group_process(g, message.as_ptr(), message.len(), &raw mut kind)
        });
        (s, kind)
    }

    fn epoch(g: *const lc_mls_group_t) -> u64 {
        let mut e = u64::MAX;
        // SAFETY: `g` is a live handle; `e` a local.
        assert_eq!(code(unsafe { lc_mls_group_epoch(g, &raw mut e) }), 0);
        e
    }

    fn flag(
        g: *const lc_mls_group_t,
        f: unsafe extern "C" fn(*const lc_mls_group_t, *mut bool) -> i32,
    ) -> bool {
        let mut b = false;
        // SAFETY: `g` is a live handle; `b` a local.
        assert_eq!(code(unsafe { f(g, &raw mut b) }), 0);
        b
    }

    fn authenticator(g: *const lc_mls_group_t) -> Vec<u8> {
        bytes_of(g, lc_mls_group_epoch_authenticator).unwrap_or_default()
    }

    fn export_group(g: *const lc_mls_group_t) -> Result<Vec<u8>, i32> {
        let key = store_key();
        // SAFETY: `g` is a live handle; `key` a local struct; buffers as `read_b3`.
        read_b3(&mut |out, len| unsafe { lc_mls_group_export(g, &raw const key, out, len) })
    }

    fn import_group(envelope: &[u8]) -> (i32, *mut lc_mls_group_t) {
        let key = store_key();
        let mut g = sentinel();
        // SAFETY: `key` and `envelope` are readable; `g` a local slot.
        let s = code(unsafe {
            lc_mls_group_import(
                &raw const key,
                envelope.as_ptr(),
                envelope.len(),
                &raw mut g,
            )
        });
        (s, g)
    }

    /// The client's export under a constant nonce: equal bytes iff equal state.
    fn client_snapshot(c: *const lc_mls_client_t) -> Vec<u8> {
        // SAFETY: `c` is a live handle, read only.
        let c = unsafe { &*c };
        c.client
            .export_with_rng(&mut Fixed, &facade_key())
            .unwrap_or_default()
    }

    /// The group's export under a constant nonce: equal bytes iff equal state.
    fn group_snapshot(g: *const lc_mls_group_t) -> Vec<u8> {
        // SAFETY: `g` is a live handle, read only.
        let g = unsafe { &*g };
        g.group
            .export_with_rng(&mut Fixed, &facade_key())
            .unwrap_or_default()
    }

    fn free_all(clients: &[*mut lc_mls_client_t], groups: &[*mut lc_mls_group_t]) {
        for &c in clients {
            // SAFETY: each is a live handle freed once.
            unsafe { lc_mls_client_free(c) };
        }
        for &g in groups {
            // SAFETY: as above.
            unsafe { lc_mls_group_free(g) };
        }
    }

    /// Alice's group with Bob joined through the ABI: (alice, bob, alice's group, bob's
    /// group, alice's fingerprint, bob's fingerprint).
    struct Two {
        alice: *mut lc_mls_client_t,
        bob: *mut lc_mls_client_t,
        ga: *mut lc_mls_group_t,
        gb: *mut lc_mls_group_t,
        alice_fp: Fp,
    }

    fn two() -> Two {
        let alice = client(b"alice");
        let bob = client(b"bob");
        let (alice_fp, bob_fp) = (fingerprint(alice), fingerprint(bob));
        let kp = key_package(bob);
        let ga = create(alice);
        assert_eq!(add(ga, &[&kp], &[bob_fp]), 0);
        let out = group_outputs(ga);
        assert_eq!(out.len(), 2, "add leaves the commit and the Welcome");
        // SAFETY: `ga` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_confirm_commit(ga) }), 0);
        let (s, p) = join(bob, &out[1]);
        assert_eq!(s, 0);
        let (s, gb) = accept(p, bob, &alice_fp);
        assert_eq!(s, 0);
        // SAFETY: `p` is a live handle freed once.
        unsafe { lc_mls_pending_join_free(p) };
        assert_eq!(authenticator(ga), authenticator(gb));
        Two {
            alice,
            bob,
            ga,
            gb,
            alice_fp,
        }
    }

    // -- helpers of mod.rs added for D92 --

    #[test]
    fn input_array_and_input_list_rules() {
        // SAFETY: NULL with count 0 is never dereferenced.
        assert_eq!(unsafe { input_array::<u32>(null(), 0) }, Ok(vec![]));
        // SAFETY: NULL with a non-zero count is refused before any read.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            unsafe { input_array::<u32>(null(), 1) },
            Err(Error::InvalidParameter)
        );
        let one = [1u32];
        // SAFETY: a byte size overflowing `isize` is refused before any read.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            unsafe { input_array(one.as_ptr(), usize::MAX / 2) },
            Err(Error::InvalidParameter)
        );
        // An unaligned array of `uint32_t` is read by copy, element by element.
        let raw = [0u8, 1, 0, 0, 0, 2, 0, 0, 0];
        #[allow(clippy::cast_ptr_alignment)] // the point: an unaligned `uint32_t` array
        let unaligned = raw.as_ptr().wrapping_add(1).cast::<u32>();
        // SAFETY: 8 readable bytes start at `unaligned`; `read_unaligned` needs no alignment.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            unsafe { input_array(unaligned, 2) },
            Ok(vec![
                u32::from_ne_bytes([1, 0, 0, 0]),
                u32::from_ne_bytes([2, 0, 0, 0])
            ])
        );
        let a = [1u8, 2];
        let ptrs = [a.as_ptr(), null()];
        let lens = [2usize, 0];
        // SAFETY: both arrays hold two elements; element 1 is NULL with length 0.
        let list = unsafe { input_list(ptrs.as_ptr(), lens.as_ptr(), 2) };
        assert_eq!(list, Ok(vec![&a[..], &[][..]]));
        let lens = [2usize, 1];
        // SAFETY: element 1 is NULL with a non-zero length: refused before any read.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            unsafe { input_list(ptrs.as_ptr(), lens.as_ptr(), 2) },
            Err(Error::InvalidParameter)
        );
    }

    #[test]
    fn the_outbox_is_replaced_whole_and_redacted() {
        let mut outbox = Outbox::default();
        assert_eq!((outbox.count(), outbox.item(0)), (0, None));
        outbox.replace(
            vec![zeroize::Zeroizing::new(b"SENTINEL-plaintext".to_vec())],
            None,
        );
        assert_eq!(outbox.item(0), Some(&b"SENTINEL-plaintext"[..]));
        assert!(!format!("{outbox:?}").contains("SENTINEL"));
        outbox.replace(Vec::new(), None);
        assert_eq!((outbox.count(), outbox.item(0)), (0, None));
        assert!(outbox.sender().is_none());
    }

    #[test]
    fn struct_layouts() {
        use core::mem::size_of;
        assert_eq!(size_of::<lc_mls_member_t>(), 4 + 32 + 32);
        assert_eq!(size_of::<lc_mls_key_package_info_t>(), 32 + 32 + 2);
    }

    // -- D92 outbox --

    #[test]
    fn outbox_reads_are_exact_repeatable_and_bounded() {
        let c = client(b"carol");
        // SAFETY: `c` is a live handle.
        assert_eq!(code(unsafe { lc_mls_client_key_packages(c, 2) }), 0);
        let first = client_outputs(c);
        assert_eq!(first.len(), 2);
        // A retry runs no cryptography: the same bytes, the same key-package count.
        assert_eq!(client_outputs(c), first);
        let mut n = 0usize;
        // SAFETY: `c` is a live handle; `n` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_key_package_count(c, &raw mut n) }),
            0
        );
        assert_eq!(n, 2);
        for kp in &first {
            assert!(mls::parse_key_package(kp).is_ok());
        }
        // Out of range: InvalidParameter, `*out_len = 0`, nothing written.
        let mut out = [CANARY; 8];
        let mut len = out.len();
        // SAFETY: `out` is writable for `len` bytes.
        let s = code(unsafe { lc_mls_client_output(c, 2, out.as_mut_ptr(), &raw mut len) });
        assert_eq!((s, len), (3, 0));
        assert!(out.iter().all(|&b| b == CANARY));
        // NULL handle and NULL `out_len`.
        // SAFETY: NULL handle: refused before any read; `out` writable.
        let s = code(unsafe { lc_mls_client_output(null(), 0, out.as_mut_ptr(), &raw mut len) });
        assert_eq!(s, 3);
        // SAFETY: NULL `out_len`: refused before any read or write.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_output(c, 0, out.as_mut_ptr(), null_mut()) }),
            3
        );
        // SAFETY: NULL handle or count: refused.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_output_count(null(), &raw mut n) }),
            3
        );
        // SAFETY: as above.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_output_count(c, null_mut()) }),
            3
        );
        free_all(&[c], &[]);
    }

    #[test]
    fn a_producing_call_replaces_the_outbox_and_a_failed_one_keeps_it() {
        let c = client(b"carol");
        // SAFETY: `c` is a live handle.
        assert_eq!(code(unsafe { lc_mls_client_key_packages(c, 2) }), 0);
        let before = client_outputs(c);
        // Failures: n = 0, an unknown suite, a NULL handle. The outbox is unchanged.
        // SAFETY: `c` is a live handle.
        assert_eq!(code(unsafe { lc_mls_client_key_packages(c, 0) }), 3);
        // SAFETY: as above.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_key_packages_for_suite(c, 2, 1) }),
            3
        );
        // SAFETY: NULL handle: refused.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_key_packages(null_mut(), 1) }),
            3
        );
        assert_eq!(client_outputs(c), before);
        // Success replaces the whole outbox.
        // SAFETY: `c` is a live handle.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe {
                lc_mls_client_key_packages_for_suite(
                    c,
                    LC_MLS_SUITE_X25519_AES128GCM_SHA256_ED25519,
                    1,
                )
            }),
            0
        );
        let after = client_outputs(c);
        assert_eq!(after.len(), 1);
        assert!(!before.contains(&after[0]));
        let mut info = lc_mls_key_package_info_t {
            fingerprint: [0; 32],
            signature_key: [0; 32],
            suite: 0,
        };
        // SAFETY: `after[0]` is readable; `info` a local struct.
        let s = code(unsafe {
            lc_mls_parse_key_package(after[0].as_ptr(), after[0].len(), &raw mut info)
        });
        assert_eq!((s, info.suite), (0, 0x0001));
        assert_eq!(info.fingerprint, fingerprint(c));
        free_all(&[c], &[]);
    }

    #[test]
    fn group_outbox_follows_each_producing_call() {
        let Two {
            alice,
            bob,
            ga,
            gb,
            alice_fp,
        } = two();
        // Encrypt: one message; a refused encrypt (staged commit on Bob's side later) keeps it.
        // SAFETY: `ga` is a live handle; the plaintext is readable.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_encrypt(ga, b"hi bob".as_ptr(), 6) }),
            0
        );
        let message = group_outputs(ga);
        assert_eq!(message.len(), 1);
        assert_eq!(group_outputs(ga), message, "a retry returns the same bytes");
        let (s, kind) = process(gb, &message[0]);
        assert_eq!((s, kind), (0, LC_MLS_PROCESSED_APPLICATION));
        let plaintext = group_outputs(gb);
        assert_eq!(plaintext, vec![b"hi bob".to_vec()]);
        let mut sender = lc_mls_member_t {
            leaf_index: 9,
            fingerprint: [0; 32],
            signature_key: [0; 32],
        };
        // SAFETY: `gb` is a live handle; `sender` a local.
        assert_eq!(code(unsafe { lc_mls_group_sender(gb, &raw mut sender) }), 0);
        assert_eq!((sender.leaf_index, sender.fingerprint), (0, alice_fp));
        assert_eq!(
            bytes_of(gb, lc_mls_group_sender_identity),
            Ok(b"alice".to_vec())
        );
        // A refused process (a one-bit change) keeps the plaintext, the sender and `kind`.
        let mut bad = message[0].clone();
        if let Some(last) = bad.last_mut() {
            *last ^= 1;
        }
        let (s, kind) = process(gb, &bad);
        assert_eq!((s, kind), (1, 0xA5A5));
        assert_eq!(group_outputs(gb), plaintext);
        // SAFETY: as above.
        assert_eq!(code(unsafe { lc_mls_group_sender(gb, &raw mut sender) }), 0);
        // The next producing call replaces the outbox and clears the sender.
        // SAFETY: `gb` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_self_update(gb) }), 0);
        let update = group_outputs(gb);
        assert_eq!(update.len(), 1, "a self-update leaves the commit only");
        // SAFETY: as above.
        assert_eq!(code(unsafe { lc_mls_group_sender(gb, &raw mut sender) }), 3);
        assert_eq!(bytes_of(gb, lc_mls_group_sender_identity), Err(3));
        // While the own commit is pending, encrypt is refused and the outbox kept.
        // SAFETY: `gb` is a live handle.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_encrypt(gb, b"x".as_ptr(), 1) }),
            3
        );
        assert_eq!(group_outputs(gb), update);
        // SAFETY: `gb` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_confirm_commit(gb) }), 0);
        let (s, kind) = process(ga, &update[0]);
        assert_eq!((s, kind), (0, LC_MLS_PROCESSED_COMMIT));
        assert_eq!(group_outputs(ga).len(), 0);
        // SAFETY: `ga` is a live handle; a plain key update needs no fingerprint (NULL, 0).
        assert_eq!(code(unsafe { lc_mls_group_merge_staged(ga, null(), 0) }), 0);
        assert_eq!(authenticator(ga), authenticator(gb));
        free_all(&[alice, bob], &[ga, gb]);
    }

    // -- views --

    #[test]
    fn member_views_and_fixed_getters() {
        let Two {
            alice,
            bob,
            ga,
            gb,
            alice_fp,
        } = two();
        let bob_fp = fingerprint(bob);
        let mut n = 0usize;
        // SAFETY: `gb` is a live handle; `n` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_member_count(gb, &raw mut n) }),
            0
        );
        assert_eq!(n, 2);
        let mut seen = Vec::new();
        for i in 0..n {
            let mut m = lc_mls_member_t {
                leaf_index: 9,
                fingerprint: [0; 32],
                signature_key: [0; 32],
            };
            // SAFETY: `gb` is a live handle; `m` a local.
            assert_eq!(code(unsafe { lc_mls_group_member(gb, i, &raw mut m) }), 0);
            let id = item(gb, i, lc_mls_group_member_identity).unwrap_or_default();
            assert_eq!(
                mls::member_fingerprint(&id, &m.signature_key),
                Ok(m.fingerprint)
            );
            seen.push((m.leaf_index, m.fingerprint, id));
        }
        seen.sort();
        assert_eq!(
            seen,
            vec![
                (0, alice_fp, b"alice".to_vec()),
                (1, bob_fp, b"bob".to_vec())
            ]
        );
        let mut m = lc_mls_member_t {
            leaf_index: 9,
            fingerprint: [CANARY; 32],
            signature_key: [CANARY; 32],
        };
        // SAFETY: out of range: refused, `m` untouched.
        assert_eq!(code(unsafe { lc_mls_group_member(gb, 2, &raw mut m) }), 3);
        assert_eq!((m.leaf_index, m.fingerprint), (9, [CANARY; 32]));
        assert_eq!(item(gb, 2, lc_mls_group_member_identity), Err(3));
        let mut leaf = u32::MAX;
        // SAFETY: `gb` is a live handle; `leaf` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_leaf_index(gb, &raw mut leaf) }),
            0
        );
        assert_eq!(leaf, 1);
        let mut suite: lc_mls_suite_t = 0;
        // SAFETY: as above.
        assert_eq!(code(unsafe { lc_mls_group_suite(gb, &raw mut suite) }), 0);
        assert_eq!(suite, LC_MLS_SUITE_X25519_CHACHA20POLY1305_SHA256_ED25519);
        assert_eq!(epoch(gb), 1);
        assert!(flag(gb, lc_mls_group_is_active));
        assert!(!flag(gb, lc_mls_group_has_pending_commit));
        assert!(!flag(gb, lc_mls_group_has_staged_commit));
        assert_eq!(
            bytes_of(ga, lc_mls_group_group_id),
            bytes_of(gb, lc_mls_group_group_id)
        );
        assert_eq!(authenticator(ga).len(), 32);
        assert_eq!(
            bytes_of(alice, lc_mls_client_identity),
            Ok(b"alice".to_vec())
        );
        // Staged-view getters without a staged commit: refused.
        // SAFETY: `gb` is a live handle; `n` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_staged_count(gb, LC_MLS_STAGED_ADDED, &raw mut n) }),
            3
        );
        let mut b = false;
        // SAFETY: as above.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_staged_removes_self(gb, &raw mut b) }),
            3
        );
        // A NULL output of every scalar getter is refused.
        // SAFETY: NULL outputs are refused before any write.
        unsafe {
            assert_eq!(code(lc_mls_group_epoch(gb, null_mut())), 3);
            assert_eq!(code(lc_mls_group_leaf_index(gb, null_mut())), 3);
            assert_eq!(code(lc_mls_group_suite(gb, null_mut())), 3);
            assert_eq!(code(lc_mls_group_is_active(gb, null_mut())), 3);
            assert_eq!(code(lc_mls_group_member_count(gb, null_mut())), 3);
            let mut e = 0u64;
            assert_eq!(code(lc_mls_group_epoch(null(), &raw mut e)), 3);
        }
        free_all(&[alice, bob], &[ga, gb]);
    }

    #[test]
    fn a_staged_add_shows_its_lists_and_merges_only_with_the_fingerprint() {
        let Two {
            alice, bob, ga, gb, ..
        } = two();
        let carol = client(b"carol");
        let carol_fp = fingerprint(carol);
        let kp = key_package(carol);
        assert_eq!(add(ga, &[&kp], &[carol_fp]), 0);
        let out = group_outputs(ga);
        let (s, kind) = process(gb, &out[0]);
        assert_eq!((s, kind), (0, LC_MLS_PROCESSED_COMMIT));
        assert!(flag(gb, lc_mls_group_has_staged_commit));
        for (list, want) in [
            (LC_MLS_STAGED_ADDED, 1usize),
            (LC_MLS_STAGED_CHANGED, 0),
            (LC_MLS_STAGED_REMOVED, 0),
        ] {
            let mut n = usize::MAX;
            // SAFETY: `gb` is a live handle; `n` a local.
            assert_eq!(
                // SAFETY: every pointer is a live handle, a local or NULL where refused.
                code(unsafe { lc_mls_group_staged_count(gb, list, &raw mut n) }),
                0
            );
            assert_eq!(n, want);
        }
        let mut m = lc_mls_member_t {
            leaf_index: 9,
            fingerprint: [0; 32],
            signature_key: [0; 32],
        };
        // SAFETY: `gb` is a live handle; `m` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_staged_member(gb, LC_MLS_STAGED_ADDED, 0, &raw mut m) }),
            0
        );
        assert_eq!(m.fingerprint, carol_fp);
        // SAFETY: as above, with an unknown list and an index out of range.
        unsafe {
            assert_eq!(code(lc_mls_group_staged_member(gb, 4, 0, &raw mut m)), 3);
            assert_eq!(
                code(lc_mls_group_staged_member(
                    gb,
                    LC_MLS_STAGED_ADDED,
                    1,
                    &raw mut m
                )),
                3
            );
        }
        assert_eq!(
            // SAFETY: `gb` is a live handle; buffers as `read_b3`.
            read_b3(&mut |o, l| unsafe {
                lc_mls_group_staged_member_identity(gb, LC_MLS_STAGED_ADDED, 0, o, l)
            }),
            Ok(b"carol".to_vec())
        );
        let mut b = true;
        // SAFETY: `gb` is a live handle; `b` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_staged_removes_self(gb, &raw mut b) }),
            0
        );
        assert!(!b);
        // Export is refused while staged.
        assert_eq!(export_group(gb), Err(3));
        // A refused merge: Rejected, still staged, same epoch.
        let wrong = [[7u8; 32]];
        // SAFETY: `gb` is a live handle; `wrong` holds one fingerprint.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_merge_staged(gb, wrong.as_ptr(), 1) }),
            1
        );
        // SAFETY: as above, with no fingerprint at all.
        assert_eq!(code(unsafe { lc_mls_group_merge_staged(gb, null(), 0) }), 1);
        // SAFETY: NULL with a non-zero count is a caller mistake.
        assert_eq!(code(unsafe { lc_mls_group_merge_staged(gb, null(), 1) }), 3);
        assert!(flag(gb, lc_mls_group_has_staged_commit));
        assert_eq!(epoch(gb), 1);
        // SAFETY: `gb` is a live handle; one fingerprint.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            // SAFETY: `gb` is live; `carol_fp` is one readable fingerprint.
            code(unsafe { lc_mls_group_merge_staged(gb, &raw const carol_fp, 1) }),
            0
        );
        assert!(!flag(gb, lc_mls_group_has_staged_commit));
        // SAFETY: after the merge the view is gone.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_staged_member(gb, LC_MLS_STAGED_ADDED, 0, &raw mut m) }),
            3
        );
        // SAFETY: `ga` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_confirm_commit(ga) }), 0);
        assert_eq!(authenticator(ga), authenticator(gb));
        free_all(&[alice, bob, carol], &[ga, gb]);
    }

    #[test]
    fn a_refused_merge_leaves_the_state_unchanged() {
        // Two copies of Bob's state process the same commit; one refuses merges first. After
        // both discard the staged commit, their exports under a constant nonce are equal.
        let Two {
            alice, bob, ga, gb, ..
        } = two();
        let envelope = export_group(gb).unwrap_or_default();
        let (s, twin) = import_group(&envelope);
        assert_eq!(s, 0);
        let carol = client(b"carol");
        let carol_fp = fingerprint(carol);
        let kp = key_package(carol);
        assert_eq!(add(ga, &[&kp], &[carol_fp]), 0);
        let commit = group_outputs(ga).remove(0);
        assert_eq!(process(gb, &commit).0, 0);
        assert_eq!(process(twin, &commit).0, 0);
        for verified in [&[][..], &[[7u8; 32]][..], &[fingerprint(alice)][..]] {
            // SAFETY: `gb` is a live handle; `verified` holds its length of fingerprints.
            let s =
                code(unsafe { lc_mls_group_merge_staged(gb, verified.as_ptr(), verified.len()) });
            assert_eq!(s, 1);
        }
        // SAFETY: both are live handles.
        unsafe {
            assert_eq!(code(lc_mls_group_discard_staged(gb)), 0);
            assert_eq!(code(lc_mls_group_discard_staged(twin)), 0);
            assert_eq!(code(lc_mls_group_discard_staged(twin)), 3);
        }
        assert_eq!(group_snapshot(gb), group_snapshot(twin));
        // Instrument check: the snapshot sees state a process changed (the consumed
        // secret-tree entries), so equality above means something.
        let (s, fresh) = import_group(&envelope);
        assert_eq!(s, 0);
        assert_ne!(group_snapshot(gb).len(), 0);
        assert_ne!(group_snapshot(fresh), group_snapshot(gb));
        free_all(&[alice, bob, carol], &[ga, gb, twin, fresh]);
    }

    // -- trust gates through C --

    #[test]
    fn add_with_a_wrong_fingerprint_is_refused_and_changes_nothing() {
        let alice = client(b"alice");
        let bob = client(b"bob");
        let bob_fp = fingerprint(bob);
        let kp = key_package(bob);
        let ga = create(alice);
        // SAFETY: `ga` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_self_update(ga) }), 0);
        // SAFETY: `ga` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_confirm_commit(ga) }), 0);
        let outbox = group_outputs(ga);
        let before = group_snapshot(ga);
        assert_eq!(add(ga, &[&kp], &[[0u8; 32]]), 1);
        assert_eq!(add(ga, &[&kp[..kp.len() - 1]], &[bob_fp]), 1);
        assert_eq!(add(ga, &[], &[]), 3);
        // SAFETY: NULL arrays with a non-zero count are refused before any read.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_add(ga, null(), null(), null(), 1) }),
            3
        );
        assert_eq!(group_snapshot(ga), before);
        assert_eq!(group_outputs(ga), outbox);
        assert!(!flag(ga, lc_mls_group_has_pending_commit));
        assert_eq!(add(ga, &[&kp], &[bob_fp]), 0);
        assert_eq!(group_outputs(ga).len(), 2);
        free_all(&[alice, bob], &[ga]);
    }

    #[test]
    fn accept_with_the_wrong_inviter_is_refused_and_changes_nothing() {
        let alice = client(b"alice");
        let bob = client(b"bob");
        let (alice_fp, bob_fp) = (fingerprint(alice), fingerprint(bob));
        let kp = key_package(bob);
        let ga = create(alice);
        assert_eq!(add(ga, &[&kp], &[bob_fp]), 0);
        let welcome = group_outputs(ga).remove(1);
        let (s, p) = join(bob, &welcome);
        assert_eq!(s, 0);
        // The pending join's views.
        let mut inviter = lc_mls_member_t {
            leaf_index: 9,
            fingerprint: [0; 32],
            signature_key: [0; 32],
        };
        // SAFETY: `p` is a live handle; `inviter` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_pending_join_inviter(p, &raw mut inviter) }),
            0
        );
        assert_eq!(inviter.fingerprint, alice_fp);
        assert_eq!(
            bytes_of(p, lc_mls_pending_join_inviter_identity),
            Ok(b"alice".to_vec())
        );
        let mut n = 0usize;
        // SAFETY: as above.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_pending_join_member_count(p, &raw mut n) }),
            0
        );
        assert_eq!(n, 2);
        let mut fps = Vec::new();
        for i in 0..n {
            let mut m = inviter;
            // SAFETY: as above.
            assert_eq!(
                // SAFETY: every pointer is a live handle, a local or NULL where refused.
                code(unsafe { lc_mls_pending_join_member(p, i, &raw mut m) }),
                0
            );
            fps.push(m.fingerprint);
            assert!(item(p, i, lc_mls_pending_join_member_identity).is_ok());
        }
        fps.sort_unstable();
        let mut want = [alice_fp, bob_fp];
        want.sort_unstable();
        assert_eq!(fps, want);
        // SAFETY: out of range.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_pending_join_member(p, 2, &raw mut inviter) }),
            3
        );
        // The refusal: Rejected, `*group` untouched, the client unchanged, the join usable.
        let before = client_snapshot(bob);
        let (s, g) = accept(p, bob, &[0u8; 32]);
        assert_eq!((s, g), (1, sentinel()));
        assert_eq!(client_snapshot(bob), before);
        let (s, g) = accept(p, bob, &bob_fp);
        assert_eq!((s, g), (1, sentinel()));
        assert_eq!(client_snapshot(bob), before);
        // SAFETY: NULL arguments are refused before any read or write.
        unsafe {
            let mut g = sentinel();
            assert_eq!(
                code(lc_mls_pending_join_accept(p, bob, null(), &raw mut g)),
                3
            );
            assert_eq!(
                code(lc_mls_pending_join_accept(
                    null_mut(),
                    bob,
                    &raw const alice_fp,
                    &raw mut g
                )),
                3
            );
            assert_eq!(
                code(lc_mls_pending_join_accept(
                    p,
                    null_mut(),
                    &raw const alice_fp,
                    &raw mut g
                )),
                3
            );
            assert_eq!(
                code(lc_mls_pending_join_accept(
                    p,
                    bob,
                    &raw const alice_fp,
                    null_mut()
                )),
                3
            );
            assert_eq!(g, sentinel());
        }
        let (s, gb) = accept(p, bob, &alice_fp);
        assert_eq!(s, 0);
        assert_ne!(
            client_snapshot(bob),
            before,
            "the join spent the key package"
        );
        // Accepted once: a second accept is a caller mistake.
        let (s, g) = accept(p, bob, &alice_fp);
        assert_eq!((s, g), (3, sentinel()));
        // SAFETY: `p` is a live handle freed once.
        unsafe { lc_mls_pending_join_free(p) };
        free_all(&[alice, bob], &[ga, gb]);
    }

    // -- crash recovery (D88 rev 1) --

    #[test]
    fn export_with_a_pending_commit_survives_free_and_import_then_confirms() {
        let Two {
            alice, bob, ga, gb, ..
        } = two();
        // SAFETY: `ga` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_self_update(ga) }), 0);
        let commit = group_outputs(ga).remove(0);
        assert!(flag(ga, lc_mls_group_has_pending_commit));
        let envelope = export_group(ga).unwrap_or_default();
        assert!(
            !envelope.is_empty(),
            "export succeeds with a pending commit"
        );
        // The crash: the handle is gone.
        // SAFETY: `ga` is a live handle freed once.
        unsafe { lc_mls_group_free(ga) };
        let (s, restored) = import_group(&envelope);
        assert_eq!(s, 0);
        assert!(flag(restored, lc_mls_group_has_pending_commit));
        assert!(
            group_outputs(restored).is_empty(),
            "the outbox is not in the envelope"
        );
        assert_eq!(epoch(restored), 1);
        // The delivery service accepted it: confirm, and Bob merges the same commit.
        // SAFETY: `restored` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_confirm_commit(restored) }), 0);
        assert!(!flag(restored, lc_mls_group_has_pending_commit));
        assert_eq!(epoch(restored), 2);
        assert_eq!(process(gb, &commit).0, 0);
        // SAFETY: `gb` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_merge_staged(gb, null(), 0) }), 0);
        assert_eq!(authenticator(restored), authenticator(gb));
        // SAFETY: confirm again: nothing pending.
        assert_eq!(code(unsafe { lc_mls_group_confirm_commit(restored) }), 3);
        // The other branch: a second import of the same envelope discards instead.
        let (s, other) = import_group(&envelope);
        assert_eq!(s, 0);
        // SAFETY: `other` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_discard_commit(other) }), 0);
        assert_eq!(epoch(other), 1);
        free_all(&[alice, bob], &[restored, gb, other]);
    }

    // -- H1-H4 and the B rules on every constructor --

    #[test]
    fn constructors_leave_the_out_handle_untouched_on_failure() {
        let alice = client(b"alice");
        let key = store_key();
        // SAFETY: every pointer below is a local or a live handle; NULL where tested.
        unsafe {
            let mut c = sentinel();
            assert_eq!(code(lc_mls_client_generate(null(), 0, &raw mut c)), 3);
            let long = [b'a'; 1025];
            assert_eq!(
                code(lc_mls_client_generate(
                    long.as_ptr(),
                    long.len(),
                    &raw mut c
                )),
                3
            );
            assert_eq!(code(lc_mls_client_generate(null(), 1, &raw mut c)), 3);
            assert_eq!(
                code(lc_mls_client_generate(b"a".as_ptr(), 1, null_mut())),
                3
            );
            assert_eq!(
                code(lc_mls_client_import(
                    &raw const key,
                    b"xx".as_ptr(),
                    2,
                    &raw mut c
                )),
                1
            );
            assert_eq!(
                code(lc_mls_client_import(null(), b"xx".as_ptr(), 2, &raw mut c)),
                3
            );
            assert_eq!(c, sentinel());
            let mut g = sentinel();
            assert_eq!(code(lc_mls_group_create(null(), &raw mut g)), 3);
            assert_eq!(code(lc_mls_group_create_for_suite(alice, 2, &raw mut g)), 3);
            assert_eq!(code(lc_mls_group_create(alice, null_mut())), 3);
            assert_eq!(
                code(lc_mls_group_import(
                    &raw const key,
                    b"xx".as_ptr(),
                    2,
                    &raw mut g
                )),
                1
            );
            assert_eq!(
                code(lc_mls_group_import(&raw const key, null(), 2, &raw mut g)),
                3
            );
            assert_eq!(g, sentinel());
            let mut p = sentinel();
            assert_eq!(
                code(lc_mls_client_join(alice, b"xx".as_ptr(), 2, &raw mut p)),
                1
            );
            assert_eq!(
                code(lc_mls_client_join(null(), b"xx".as_ptr(), 2, &raw mut p)),
                3
            );
            assert_eq!(
                code(lc_mls_client_join(alice, b"xx".as_ptr(), 2, null_mut())),
                3
            );
            assert_eq!(p, sentinel());
        }
        // A wrong key for a real client envelope: Rejected, out-handle untouched.
        let envelope =
            // SAFETY: `alice` is a live handle; buffers as `read_b3`.
            read_b3(&mut |o, l| unsafe { lc_mls_client_export(alice, &raw const key, o, l) }).unwrap_or_default();
        let other = lc_aead_key_t { bytes: [1; 32] };
        let mut c = sentinel();
        // SAFETY: `other` and `envelope` are readable; `c` a local slot.
        let s = code(unsafe {
            lc_mls_client_import(
                &raw const other,
                envelope.as_ptr(),
                envelope.len(),
                &raw mut c,
            )
        });
        assert_eq!((s, c), (1, sentinel()));
        // SAFETY: as above with the right key.
        let s = code(unsafe {
            lc_mls_client_import(
                &raw const key,
                envelope.as_ptr(),
                envelope.len(),
                &raw mut c,
            )
        });
        assert_eq!(s, 0);
        assert_eq!(fingerprint(c), fingerprint(alice));
        let mut n = usize::MAX;
        // SAFETY: `c` is a live handle; `n` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_output_count(c, &raw mut n) }),
            0
        );
        assert_eq!(n, 0, "an imported client starts with an empty outbox");
        free_all(&[alice, c], &[]);
    }

    #[test]
    fn free_null_is_a_no_op() {
        // SAFETY: NULL is a no-op for every free.
        unsafe {
            lc_mls_client_free(null_mut());
            lc_mls_group_free(null_mut());
            lc_mls_pending_join_free(null_mut());
        }
    }

    #[test]
    fn free_functions_match_the_facade() {
        let key = [3u8; 32];
        let mut fp = [CANARY; 32];
        // SAFETY: the identity, key and output are locals.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe {
                lc_mls_member_fingerprint(b"alice".as_ptr(), 5, &raw const key, &raw mut fp)
            }),
            0
        );
        assert_eq!(Ok(fp), mls::member_fingerprint(b"alice", &key));
        let mut untouched = [CANARY; 32];
        // SAFETY: NULL key or output: refused, nothing written.
        unsafe {
            assert_eq!(
                code(lc_mls_member_fingerprint(
                    b"a".as_ptr(),
                    1,
                    null(),
                    &raw mut untouched
                )),
                3
            );
            assert_eq!(
                code(lc_mls_member_fingerprint(
                    b"a".as_ptr(),
                    1,
                    &raw const key,
                    null_mut()
                )),
                3
            );
            assert_eq!(
                code(lc_mls_member_fingerprint(
                    null(),
                    1,
                    &raw const key,
                    &raw mut untouched
                )),
                3
            );
        }
        assert_eq!(untouched, [CANARY; 32]);
        let bob = client(b"bob");
        let kp = key_package(bob);
        let facade = mls::parse_key_package(&kp).unwrap_or_else(|_| unreachable!());
        let mut info = lc_mls_key_package_info_t {
            fingerprint: [CANARY; 32],
            signature_key: [CANARY; 32],
            suite: 7,
        };
        // SAFETY: `kp` readable; `info` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_parse_key_package(kp.as_ptr(), kp.len(), &raw mut info) }),
            0
        );
        assert_eq!(info.fingerprint, facade.fingerprint());
        assert_eq!(&info.signature_key, facade.signature_key());
        assert_eq!(info.suite, 0x0003);
        assert_eq!(
            // SAFETY: `kp` is readable; buffers as `read_b3`.
            read_b3(&mut |o, l| unsafe {
                lc_mls_key_package_identity(kp.as_ptr(), kp.len(), o, l)
            }),
            Ok(b"bob".to_vec())
        );
        let short = &kp[..kp.len() - 1];
        let before = info;
        // SAFETY: `short` readable; `info` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_parse_key_package(short.as_ptr(), short.len(), &raw mut info) }),
            1
        );
        assert_eq!(info, before);
        let mut out = [CANARY; 8];
        let mut len = out.len();
        // SAFETY: `short` readable; `out` writable for `len` bytes.
        let s = code(unsafe {
            lc_mls_key_package_identity(short.as_ptr(), short.len(), out.as_mut_ptr(), &raw mut len)
        });
        assert_eq!((s, len), (1, 0));
        assert!(out.iter().all(|&b| b == CANARY));
        free_all(&[bob], &[]);
    }

    #[test]
    fn remove_takes_leaf_indices_and_a_removed_member_learns_it() {
        let Two {
            alice, bob, ga, gb, ..
        } = two();
        // SAFETY: `ga` is a live handle; NULL with a count, its own leaf, an empty list.
        unsafe {
            assert_eq!(code(lc_mls_group_remove(ga, null(), 1)), 3);
            assert_eq!(code(lc_mls_group_remove(ga, &0u32, 1)), 3);
            assert_eq!(code(lc_mls_group_remove(ga, null(), 0)), 3);
            assert_eq!(code(lc_mls_group_remove(ga, &1u32, 1)), 0);
        }
        let commit = group_outputs(ga);
        assert_eq!(commit.len(), 1, "a removal has no Welcome");
        assert_eq!(process(gb, &commit[0]), (0, LC_MLS_PROCESSED_COMMIT));
        let mut b = false;
        // SAFETY: `gb` is a live handle; `b` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_staged_removes_self(gb, &raw mut b) }),
            0
        );
        assert!(b);
        // SAFETY: as above.
        assert_eq!(code(unsafe { lc_mls_group_merge_staged(gb, null(), 0) }), 0);
        assert!(!flag(gb, lc_mls_group_is_active));
        // SAFETY: `ga` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_confirm_commit(ga) }), 0);
        let mut n = 0usize;
        // SAFETY: as above.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_group_member_count(ga, &raw mut n) }),
            0
        );
        assert_eq!(n, 1);
        free_all(&[alice, bob], &[ga, gb]);
    }

    /// The member list is cached between reads and dropped by every call that can change it
    /// (F2): a read before and a read after a change must show the change, on both sides of
    /// the commit (merge on the receiver, confirm on the committer) and after a removal.
    #[test]
    fn the_member_getters_follow_the_group_after_every_change() {
        let Two {
            alice, bob, ga, gb, ..
        } = two();
        let count = |g: *const lc_mls_group_t| {
            let mut n = 0usize;
            // SAFETY: `g` is a live handle; `n` a local.
            assert_eq!(code(unsafe { lc_mls_group_member_count(g, &raw mut n) }), 0);
            n
        };
        let identity = |g: *const lc_mls_group_t, i: usize| {
            // SAFETY: `g` is a live handle; buffers as `read_b3`.
            read_b3(&mut |o, l| unsafe { lc_mls_group_member_identity(g, i, o, l) })
        };
        // Warm the caches of both groups, then read again from the cache.
        assert_eq!((count(ga), count(gb), count(ga)), (2, 2, 2));
        assert!(identity(ga, 0).is_ok() && identity(ga, 1).is_ok());
        assert_eq!(identity(ga, 2), Err(3));
        // Alice adds Carol: the committer's list changes at confirm, the receiver's at merge.
        let carol = client(b"carol");
        let carol_fp = fingerprint(carol);
        let kp = key_package(carol);
        assert_eq!(add(ga, &[&kp], &[carol_fp]), 0);
        let commit = group_outputs(ga);
        assert_eq!(process(gb, &commit[0]), (0, LC_MLS_PROCESSED_COMMIT));
        assert_eq!(count(gb), 2, "a staged commit changes nobody yet");
        assert_eq!(
            // SAFETY: `gb` is a live handle; the verified list is one fingerprint.
            code(unsafe { lc_mls_group_merge_staged(gb, &raw const carol_fp, 1) }),
            0
        );
        assert_eq!(count(gb), 3, "the receiver's list after the merge");
        // SAFETY: `ga` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_confirm_commit(ga) }), 0);
        assert_eq!(count(ga), 3, "the committer's list after the confirm");
        let names: Vec<Vec<u8>> = (0..3)
            .map(|i| identity(ga, i).unwrap_or_default())
            .collect();
        assert!(names.contains(&b"carol".to_vec()));
        // Alice removes Bob (leaf 1): the committer's list drops him at confirm.
        // SAFETY: `ga` is a live handle; one leaf index.
        assert_eq!(code(unsafe { lc_mls_group_remove(ga, &1u32, 1) }), 0);
        assert_eq!(count(ga), 3, "a pending removal changes nobody yet");
        // SAFETY: `ga` is a live handle.
        assert_eq!(code(unsafe { lc_mls_group_confirm_commit(ga) }), 0);
        assert_eq!(count(ga), 2, "the committer's list after the removal");
        free_all(&[alice, bob, carol], &[ga, gb]);
    }

    #[test]
    fn forget_key_packages_through_c() {
        let c = client(b"carol");
        // SAFETY: `c` is a live handle.
        assert_eq!(code(unsafe { lc_mls_client_key_packages(c, 3) }), 0);
        let mut n = usize::MAX;
        // SAFETY: `c` is a live handle; `n` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_forget_key_packages_before(c, 0, &raw mut n) }),
            0
        );
        assert_eq!(n, 0);
        // SAFETY: as above.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_forget_key_packages_before(c, u64::MAX, &raw mut n) }),
            0
        );
        assert_eq!(n, 3);
        // SAFETY: NULL output: refused, nothing deleted.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_forget_key_packages_before(c, u64::MAX, null_mut()) }),
            3
        );
        // SAFETY: `c` is a live handle; `n` a local.
        assert_eq!(
            // SAFETY: every pointer is a live handle, a local or NULL where refused.
            code(unsafe { lc_mls_client_key_package_count(c, &raw mut n) }),
            0
        );
        assert_eq!(n, 0);
        free_all(&[c], &[]);
    }
}

// ---- pairing: the four states as handles, every export ----------------------------------

mod pairing_abi {
    use core::ptr::{null, null_mut};

    use lunecrypto::kem::mlkem1024;
    use lunecrypto::{Error, hash, pairing};

    use super::super::pairing::*;
    use super::super::types::*;
    use super::{CANARY, code};

    const R: usize = LC_PAIRING_MESSAGE_LEN;
    const ID: &[u8] = b"device-1";
    const CONTEXT: &[u8] = b"pairing test";

    /// A pointer value that is never dereferenced: what a constructor must leave untouched.
    fn sentinel<T>() -> *mut T {
        core::ptr::NonNull::<T>::dangling().as_ptr()
    }

    fn secret() -> lc_pairing_one_time_secret_t {
        let mut s = lc_pairing_one_time_secret_t { bytes: [0; 48] };
        // SAFETY: `s` is a local struct.
        let status = unsafe { lc_pairing_generate_one_time_secret(&raw mut s) };
        assert_eq!(code(status), 0);
        assert_ne!(s.bytes, [0; 48]);
        s
    }

    fn responder() -> *mut lc_pairing_responder_t {
        let mut r = null_mut();
        // SAFETY: `r` is a local pointer slot.
        let status = unsafe { lc_pairing_responder_generate(&raw mut r) };
        assert_eq!(code(status), 0);
        assert!(!r.is_null());
        r
    }

    fn public_key(r: *const lc_pairing_responder_t) -> lc_pairing_public_key_t {
        let mut p = lc_pairing_public_key_t { bytes: [0; 1568] };
        // SAFETY: `r` is a live handle and `p` a local struct.
        let status = unsafe { lc_pairing_responder_public_key(r, &raw mut p) };
        assert_eq!(code(status), 0);
        p
    }

    fn initiate(
        peer: &lc_pairing_public_key_t,
        s: &lc_pairing_one_time_secret_t,
    ) -> (Vec<u8>, *mut lc_pairing_exchange_t) {
        let mut x = null_mut();
        let mut message = vec![0; R];
        let mut len = R;
        // SAFETY: every pointer is a live local of the stated size.
        let status = unsafe {
            lc_pairing_initiate(
                peer,
                s,
                ID.as_ptr(),
                ID.len(),
                CONTEXT.as_ptr(),
                CONTEXT.len(),
                &raw mut x,
                message.as_mut_ptr(),
                &raw mut len,
            )
        };
        assert_eq!((code(status), len), (0, R));
        assert!(!x.is_null());
        (message, x)
    }

    fn initiate_reconnect(
        peer: &lc_pairing_public_key_t,
        saved: &lc_pairing_saved_key_t,
    ) -> (Vec<u8>, *mut lc_pairing_exchange_t) {
        let mut x = null_mut();
        let mut message = vec![0; R];
        let mut len = R;
        // SAFETY: every pointer is a live local of the stated size.
        let status = unsafe {
            lc_pairing_initiate_reconnect(
                peer,
                saved,
                ID.as_ptr(),
                ID.len(),
                CONTEXT.as_ptr(),
                CONTEXT.len(),
                &raw mut x,
                message.as_mut_ptr(),
                &raw mut len,
            )
        };
        assert_eq!((code(status), len), (0, R));
        assert!(!x.is_null());
        (message, x)
    }

    fn respond(
        r: *mut lc_pairing_responder_t,
        message: &[u8],
        s: &lc_pairing_one_time_secret_t,
    ) -> (i32, *mut lc_pairing_exchange_t) {
        let mut x = sentinel();
        // SAFETY: `r` is a live handle or NULL; the other pointers are live locals.
        let status = unsafe {
            lc_pairing_responder_respond(
                r,
                message.as_ptr(),
                message.len(),
                s,
                ID.as_ptr(),
                ID.len(),
                CONTEXT.as_ptr(),
                CONTEXT.len(),
                &raw mut x,
            )
        };
        (code(status), x)
    }

    fn respond_reconnect(
        r: *mut lc_pairing_responder_t,
        message: &[u8],
        saved: &lc_pairing_saved_key_t,
    ) -> (i32, *mut lc_pairing_exchange_t) {
        let mut x = sentinel();
        // SAFETY: `r` is a live handle or NULL; the other pointers are live locals.
        let status = unsafe {
            lc_pairing_responder_respond_reconnect(
                r,
                message.as_ptr(),
                message.len(),
                saved,
                ID.as_ptr(),
                ID.len(),
                CONTEXT.as_ptr(),
                CONTEXT.len(),
                &raw mut x,
            )
        };
        (code(status), x)
    }

    fn transcript(message: &[u8]) -> lc_hash_sha512_digest_t {
        lc_hash_sha512_digest_t {
            bytes: hash::sha512::digest(message),
        }
    }

    fn bind(
        x: *mut lc_pairing_exchange_t,
        hash: &lc_hash_sha512_digest_t,
    ) -> (i32, *mut lc_pairing_unconfirmed_t) {
        let mut u = sentinel();
        // SAFETY: `x` is a live handle or NULL; `u` is a local slot.
        let status = unsafe { lc_pairing_exchange_bind_transcript(x, hash, &raw mut u) };
        (code(status), u)
    }

    fn tag(u: *const lc_pairing_unconfirmed_t) -> lc_pairing_confirmation_tag_t {
        let mut t = lc_pairing_confirmation_tag_t { bytes: [0; 32] };
        // SAFETY: `u` is a live handle and `t` a local struct.
        let status = unsafe { lc_pairing_unconfirmed_confirmation_tag(u, &raw mut t) };
        assert_eq!(code(status), 0);
        t
    }

    fn confirm(
        u: *mut lc_pairing_unconfirmed_t,
        peer_tag: &[u8],
    ) -> (i32, *mut lc_pairing_confirmed_t) {
        let mut c = sentinel();
        // SAFETY: `u` is a live handle or NULL; `c` is a local slot.
        let status = unsafe {
            lc_pairing_unconfirmed_confirm(u, peer_tag.as_ptr(), peer_tag.len(), &raw mut c)
        };
        (code(status), c)
    }

    /// What a confirmed side reads: send, receive, comparison secret, saved key.
    fn outputs(c: *const lc_pairing_confirmed_t) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 48]) {
        let mut send = lc_aead_key_t { bytes: [0; 32] };
        let mut receive = lc_aead_key_t { bytes: [0; 32] };
        let mut comparison = lc_pairing_comparison_secret_t { bytes: [0; 32] };
        let mut saved = lc_pairing_saved_key_t { bytes: [0; 48] };
        // SAFETY: `c` is a live handle and every output a local struct.
        unsafe {
            assert_eq!(code(lc_pairing_confirmed_send_key(c, &raw mut send)), 0);
            assert_eq!(
                code(lc_pairing_confirmed_receive_key(c, &raw mut receive)),
                0
            );
            assert_eq!(
                code(lc_pairing_confirmed_comparison_secret(
                    c,
                    &raw mut comparison
                )),
                0
            );
            assert_eq!(code(lc_pairing_confirmed_saved_key(c, &raw mut saved)), 0);
        }
        (send.bytes, receive.bytes, comparison.bytes, saved.bytes)
    }

    /// Both sides through the ABI, from two exchange handles to two confirmed handles. Every
    /// consumed handle is checked empty and freed.
    fn finish(
        message: &[u8],
        a: *mut lc_pairing_exchange_t,
        b: *mut lc_pairing_exchange_t,
    ) -> (*mut lc_pairing_confirmed_t, *mut lc_pairing_confirmed_t) {
        let hash = transcript(message);
        let (status_a, ua) = bind(a, &hash);
        let (status_b, ub) = bind(b, &hash);
        assert_eq!((status_a, status_b), (0, 0));
        assert_eq!(bind(a, &hash), (3, sentinel()));
        let (tag_a, tag_b) = (tag(ua), tag(ub));
        assert_ne!(tag_a.bytes, tag_b.bytes);
        let (status_a, ca) = confirm(ua, &tag_b.bytes);
        let (status_b, cb) = confirm(ub, &tag_a.bytes);
        assert_eq!((status_a, status_b), (0, 0));
        assert_eq!(confirm(ua, &tag_b.bytes), (3, sentinel()));
        let mut t = lc_pairing_confirmation_tag_t {
            bytes: [CANARY; 32],
        };
        // SAFETY: `ua` is an emptied, live handle and `t` a local struct.
        let status = unsafe { lc_pairing_unconfirmed_confirmation_tag(ua, &raw mut t) };
        assert_eq!(code(status), 3);
        assert_eq!(t.bytes, [CANARY; 32]);
        // SAFETY: each handle is live and freed once.
        unsafe {
            lc_pairing_exchange_free(a);
            lc_pairing_exchange_free(b);
            lc_pairing_unconfirmed_free(ua);
            lc_pairing_unconfirmed_free(ub);
        }
        let (x, y) = (outputs(ca), outputs(cb));
        assert_eq!((x.0, x.1), (y.1, y.0));
        assert_ne!(x.0, x.1);
        assert_eq!((x.2, x.3), (y.2, y.3));
        (ca, cb)
    }

    /// Frees a responder and two confirmed handles.
    fn free(r: *mut lc_pairing_responder_t, c: &[*mut lc_pairing_confirmed_t]) {
        // SAFETY: each handle is live or NULL and freed once.
        unsafe {
            lc_pairing_responder_free(r);
            for c in c {
                lc_pairing_confirmed_free(*c);
            }
        }
    }

    #[test]
    fn layouts_lengths_and_redaction() -> Result<(), Error> {
        use core::mem::{align_of, size_of};
        assert_eq!(size_of::<lc_pairing_one_time_secret_t>(), 48);
        assert_eq!(size_of::<lc_pairing_saved_key_t>(), 48);
        assert_eq!(size_of::<lc_pairing_comparison_secret_t>(), 32);
        assert_eq!(size_of::<lc_pairing_confirmation_tag_t>(), 32);
        assert_eq!(
            size_of::<lc_pairing_public_key_t>(),
            LC_PAIRING_PUBLIC_KEY_LEN
        );
        assert_eq!(align_of::<lc_pairing_saved_key_t>(), 1);
        let s = pairing::generate_one_time_secret()?;
        assert_eq!(s.expose_secret().len(), LC_PAIRING_ONE_TIME_SECRET_LEN);
        let r = pairing::Responder::generate()?;
        let public = r.public_key();
        assert_eq!(public.as_bytes().len(), LC_PAIRING_PUBLIC_KEY_LEN);
        let (message, _) = pairing::initiate(&public, &s, ID, b"")?;
        assert_eq!(message.len(), R);
        assert_eq!(
            format!("{:?}", lc_pairing_one_time_secret_t { bytes: [7; 48] }),
            "lc_pairing_one_time_secret_t([redacted])"
        );
        assert_eq!(
            format!("{:?}", lc_pairing_saved_key_t { bytes: [7; 48] }),
            "lc_pairing_saved_key_t([redacted])"
        );
        assert_eq!(
            format!("{:?}", lc_pairing_comparison_secret_t { bytes: [7; 32] }),
            "lc_pairing_comparison_secret_t([redacted])"
        );
        Ok(())
    }

    #[test]
    fn first_pairing_then_two_reconnects_with_one_unchanged_saved_key() {
        let s = secret();
        let r = responder();
        let (message, a) = initiate(&public_key(r), &s);
        let (status, b) = respond(r, &message, &s);
        assert_eq!(status, 0);
        let (ca, cb) = finish(&message, a, b);
        let (mine, theirs) = (outputs(ca), outputs(cb));
        let saved = lc_pairing_saved_key_t { bytes: mine.3 };
        let peer_saved = lc_pairing_saved_key_t { bytes: theirs.3 };
        let mut previous = vec![mine];
        free(r, &[ca, cb]);
        for _ in 0..2 {
            let r = responder();
            let (message, a) = initiate_reconnect(&public_key(r), &saved);
            let (status, b) = respond_reconnect(r, &message, &peer_saved);
            assert_eq!(status, 0);
            let (ca, cb) = finish(&message, a, b);
            let next = outputs(ca);
            for old in &previous {
                assert_ne!(old.0, next.0);
                assert_ne!(old.3, next.3);
            }
            previous.push(next);
            free(r, &[ca, cb]);
        }
        assert_eq!(saved.bytes, mine.3);
        assert_eq!(peer_saved.bytes, mine.3);
    }

    #[test]
    fn a_c_initiator_against_the_rust_responder() -> Result<(), Error> {
        let s = secret();
        let rust = pairing::Responder::generate()?;
        let public = lc_pairing_public_key_t {
            bytes: *rust.public_key().as_bytes(),
        };
        let (message, a) = initiate(&public, &s);
        let rust = rust.respond(
            &message,
            &pairing::OneTimeSecret::from_bytes(s.bytes),
            ID,
            CONTEXT,
        )?;
        let hash = transcript(&message);
        let (status, u) = bind(a, &hash);
        assert_eq!(status, 0);
        let rust = rust.bind_transcript(&hash.bytes)?;
        let rust_tag = rust.confirmation_tag();
        let rust = rust.confirm(&tag(u).bytes)?;
        let (status, c) = confirm(u, &rust_tag);
        assert_eq!(status, 0);
        let got = outputs(c);
        assert_eq!(&got.0, rust.receive_key().expose_secret());
        assert_eq!(&got.1, rust.send_key().expose_secret());
        assert_eq!(&got.2, rust.comparison_secret().expose_secret());
        assert_eq!(&got.3, rust.saved_key().expose_secret());
        // SAFETY: each handle is live and freed once.
        unsafe {
            lc_pairing_exchange_free(a);
            lc_pairing_unconfirmed_free(u);
            lc_pairing_confirmed_free(c);
        }
        Ok(())
    }

    #[test]
    fn a_rust_initiator_against_the_c_responder() -> Result<(), Error> {
        let s = secret();
        // `from_key`: the C responder over a key the caller holds.
        let dk = mlkem1024::generate_key()?;
        let bytes = *dk.expose_secret();
        let key = lc_kem_mlkem1024_decapsulation_key_t { bytes }; // gitleaks:allow (run time)
        let mut r = null_mut();
        // SAFETY: `key` and `r` are live locals.
        let status = unsafe { lc_pairing_responder_from_key(&raw const key, &raw mut r) };
        assert_eq!(code(status), 0);
        let public = public_key(r);
        assert_eq!(&public.bytes, mlkem1024::encapsulation_key(&dk).as_bytes());
        let (message, rust) = pairing::initiate(
            &pairing::PublicKey::from_bytes(public.bytes),
            &pairing::OneTimeSecret::from_bytes(s.bytes),
            ID,
            CONTEXT,
        )?;
        let (status, b) = respond(r, &message, &s);
        assert_eq!(status, 0);
        let hash = transcript(&message);
        let (status, u) = bind(b, &hash);
        assert_eq!(status, 0);
        let rust = rust.bind_transcript(&hash.bytes)?;
        let rust_tag = rust.confirmation_tag();
        let rust = rust.confirm(&tag(u).bytes)?;
        let (status, c) = confirm(u, &rust_tag);
        assert_eq!(status, 0);
        let got = outputs(c);
        assert_eq!(&got.0, rust.receive_key().expose_secret());
        assert_eq!(&got.1, rust.send_key().expose_secret());
        assert_eq!(&got.2, rust.comparison_secret().expose_secret());
        assert_eq!(&got.3, rust.saved_key().expose_secret());
        // SAFETY: each handle is live and freed once.
        unsafe {
            lc_pairing_exchange_free(b);
            lc_pairing_unconfirmed_free(u);
        }
        free(r, &[c]);
        Ok(())
    }

    #[test]
    fn a_failed_call_empties_the_handle_and_a_caller_mistake_does_not() {
        let s = secret();
        let r = responder();
        let public = public_key(r);
        let (message, a) = initiate(&public, &s);

        // A NULL or a NULL input with a length is a caller mistake: the handle survives.
        let mut x = sentinel();
        // SAFETY: `r` is live; NULL inputs are refused before anything is read.
        unsafe {
            assert_eq!(
                code(lc_pairing_responder_respond(
                    r,
                    null(),
                    R,
                    &raw const s,
                    ID.as_ptr(),
                    ID.len(),
                    null(),
                    0,
                    &raw mut x,
                )),
                3
            );
        }
        assert_eq!(x, sentinel());
        assert_eq!(public_key(r).bytes, public.bytes);

        // A message that is not a first-pairing message is `Rejected` and consumes.
        let (status, x) = respond(r, &message[..R - 1], &s);
        assert_eq!((status, x), (1, sentinel()));
        assert_eq!(respond(r, &message, &s), (3, sentinel()));
        let saved = lc_pairing_saved_key_t { bytes: s.bytes };
        assert_eq!(respond_reconnect(r, &message, &saved), (3, sentinel()));
        let mut k = lc_pairing_public_key_t {
            bytes: [CANARY; 1568],
        };
        // SAFETY: `r` is an emptied, live handle and `k` a local struct.
        let status = unsafe { lc_pairing_responder_public_key(r, &raw mut k) };
        assert_eq!(code(status), 3);
        assert_eq!(k.bytes, [CANARY; 1568]);
        free(r, &[]);

        // A first-pairing message in the reconnect call is `Rejected`, and the reverse.
        let r = responder();
        let (first, b) = initiate(&public_key(r), &s);
        assert_eq!(respond_reconnect(r, &first, &saved), (1, sentinel()));
        free(r, &[]);
        let r = responder();
        let (again, d) = initiate_reconnect(&public_key(r), &saved);
        assert_eq!(respond(r, &again, &s), (1, sentinel()));
        free(r, &[]);

        // A wrong tag, of any length, is `Rejected` and consumes; so is a side's own tag.
        let hash = transcript(&message);
        let (status, u) = bind(a, &hash);
        assert_eq!(status, 0);
        let own = tag(u);
        assert_eq!(confirm(u, &own.bytes), (1, sentinel()));
        assert_eq!(confirm(u, &own.bytes), (3, sentinel()));
        for (handle, bytes) in [(b, &[0u8; 31][..]), (d, &[][..])] {
            let (status, u) = bind(handle, &hash);
            assert_eq!(status, 0);
            assert_eq!(confirm(u, bytes), (1, sentinel()));
            assert_eq!(confirm(u, bytes), (3, sentinel()));
            // SAFETY: `u` is live and freed once.
            unsafe { lc_pairing_unconfirmed_free(u) };
        }
        // SAFETY: each handle is live and freed once.
        unsafe {
            lc_pairing_unconfirmed_free(u);
            lc_pairing_exchange_free(a);
            lc_pairing_exchange_free(b);
            lc_pairing_exchange_free(d);
        }
    }

    /// Every state can be freed without being used, and NULL is a no-op.
    #[test]
    fn every_state_frees() {
        let s = secret();
        let (r, spare) = (responder(), responder());
        let (message, a) = initiate(&public_key(r), &s);
        let (status, b) = respond(r, &message, &s);
        assert_eq!(status, 0);
        let (ca, cb) = finish(&message, a, b);
        let (second, a2) = initiate(&public_key(spare), &s);
        let (status, u) = bind(a2, &transcript(&second));
        assert_eq!(status, 0);
        let third = responder();
        let (_, a3) = initiate(&public_key(third), &s);
        // SAFETY: each handle is live or NULL and freed once.
        unsafe {
            lc_pairing_responder_free(null_mut());
            lc_pairing_exchange_free(null_mut());
            lc_pairing_unconfirmed_free(null_mut());
            lc_pairing_confirmed_free(null_mut());
            lc_pairing_responder_free(spare);
            lc_pairing_responder_free(third);
            lc_pairing_exchange_free(a2);
            lc_pairing_exchange_free(a3);
            lc_pairing_unconfirmed_free(u);
        }
        free(r, &[ca, cb]);
    }

    #[test]
    fn initiate_bounds_the_message_and_writes_nothing_on_failure() {
        let s = secret();
        let saved = lc_pairing_saved_key_t { bytes: s.bytes };
        let r = responder();
        let public = public_key(r);
        let bad = lc_pairing_public_key_t {
            bytes: [0xFF; 1568],
        };
        let long = vec![0u8; 65_001];
        // Both initiate calls, over (peer, psk_id, context, capacity).
        let call = |reconnect: bool,
                    peer: &lc_pairing_public_key_t,
                    id: &[u8],
                    context: &[u8],
                    cap: usize| {
            let mut x: *mut lc_pairing_exchange_t = sentinel();
            let mut message = vec![CANARY; R];
            let mut len = cap;
            // SAFETY: every pointer is a live local and `cap` is at most the buffer.
            let status = unsafe {
                if reconnect {
                    lc_pairing_initiate_reconnect(
                        peer,
                        &raw const saved,
                        id.as_ptr(),
                        id.len(),
                        context.as_ptr(),
                        context.len(),
                        &raw mut x,
                        message.as_mut_ptr(),
                        &raw mut len,
                    )
                } else {
                    lc_pairing_initiate(
                        peer,
                        &raw const s,
                        id.as_ptr(),
                        id.len(),
                        context.as_ptr(),
                        context.len(),
                        &raw mut x,
                        message.as_mut_ptr(),
                        &raw mut len,
                    )
                }
            };
            assert_eq!(x, sentinel(), "a handle written on failure");
            assert_eq!(message, vec![CANARY; R], "a message written on failure");
            (code(status), len)
        };
        for reconnect in [false, true] {
            assert_eq!(call(reconnect, &public, ID, CONTEXT, R - 1), (3, R));
            assert_eq!(call(reconnect, &public, ID, CONTEXT, 0), (3, R));
            assert_eq!(call(reconnect, &public, b"", CONTEXT, R), (3, 0));
            assert_eq!(call(reconnect, &public, &[1; 256], CONTEXT, R), (3, 0));
            assert_eq!(call(reconnect, &public, ID, &long, R), (3, 0));
            assert_eq!(call(reconnect, &bad, ID, CONTEXT, R), (1, 0));
        }
        free(r, &[]);
    }

    #[test]
    fn every_pointer_rejects_null() {
        let s = secret();
        let saved = lc_pairing_saved_key_t { bytes: s.bytes };
        let r = responder();
        let public = public_key(r);
        let (message, x) = initiate(&public, &s);
        let hash = transcript(&message);
        let key = lc_kem_mlkem1024_decapsulation_key_t { bytes: [1; 64] }; // gitleaks:allow (filler)

        let mut out_r: *mut lc_pairing_responder_t = sentinel();
        let mut out_x: *mut lc_pairing_exchange_t = sentinel();
        let mut out_u: *mut lc_pairing_unconfirmed_t = sentinel();
        let mut out_c: *mut lc_pairing_confirmed_t = sentinel();
        let mut out_public = lc_pairing_public_key_t {
            bytes: [CANARY; 1568],
        };
        let mut out_tag = lc_pairing_confirmation_tag_t {
            bytes: [CANARY; 32],
        };
        let mut out_key = lc_aead_key_t {
            bytes: [CANARY; 32],
        };
        let mut out_comparison = lc_pairing_comparison_secret_t {
            bytes: [CANARY; 32],
        };
        let mut out_saved = lc_pairing_saved_key_t {
            bytes: [CANARY; 48],
        };
        let mut buffer = vec![CANARY; R];
        let mut len = R;

        // SAFETY: each call has exactly the NULL it tests; every other pointer is live.
        unsafe {
            assert_eq!(code(lc_pairing_generate_one_time_secret(null_mut())), 3);
            assert_eq!(code(lc_pairing_responder_generate(null_mut())), 3);
            assert_eq!(
                code(lc_pairing_responder_from_key(null(), &raw mut out_r)),
                3
            );
            assert_eq!(
                code(lc_pairing_responder_from_key(&raw const key, null_mut())),
                3
            );
            assert_eq!(
                code(lc_pairing_responder_public_key(null(), &raw mut out_public)),
                3
            );
            assert_eq!(code(lc_pairing_responder_public_key(r, null_mut())), 3);

            // (handle, message, secret, psk_id, context, output), one NULL at a time.
            let m = message.as_ptr();
            let sp = &raw const s;
            let sv = &raw const saved;
            let id = ID.as_ptr();
            let cx = CONTEXT.as_ptr();
            let cxn = CONTEXT.len();
            let idn = ID.len();
            let ox = &raw mut out_x;
            for status in [
                lc_pairing_responder_respond(null_mut(), m, R, sp, id, idn, cx, cxn, ox),
                lc_pairing_responder_respond(r, null(), R, sp, id, idn, cx, cxn, ox),
                lc_pairing_responder_respond(r, m, R, null(), id, idn, cx, cxn, ox),
                lc_pairing_responder_respond(r, m, R, sp, null(), idn, cx, cxn, ox),
                lc_pairing_responder_respond(r, m, R, sp, id, idn, null(), cxn, ox),
                lc_pairing_responder_respond(r, m, R, sp, id, idn, cx, cxn, null_mut()),
                lc_pairing_responder_respond_reconnect(null_mut(), m, R, sv, id, idn, cx, cxn, ox),
                lc_pairing_responder_respond_reconnect(r, null(), R, sv, id, idn, cx, cxn, ox),
                lc_pairing_responder_respond_reconnect(r, m, R, null(), id, idn, cx, cxn, ox),
                lc_pairing_responder_respond_reconnect(r, m, R, sv, null(), idn, cx, cxn, ox),
                lc_pairing_responder_respond_reconnect(r, m, R, sv, id, idn, null(), cxn, ox),
                lc_pairing_responder_respond_reconnect(r, m, R, sv, id, idn, cx, cxn, null_mut()),
            ] {
                assert_eq!(code(status), 3);
            }

            let pk = &raw const public;
            let b = buffer.as_mut_ptr();
            let l = &raw mut len;
            // A failing call resets `*message_len`, so each one gets a full capacity again:
            // otherwise the next would be refused for the capacity and prove nothing.
            macro_rules! refused {
                ($($call:expr),+ $(,)?) => {
                    $(
                        l.write(R);
                        assert_eq!(code($call), 3, stringify!($call));
                    )+
                };
            }
            refused!(
                lc_pairing_initiate(null(), sp, id, idn, cx, cxn, ox, b, l),
                lc_pairing_initiate(pk, null(), id, idn, cx, cxn, ox, b, l),
                lc_pairing_initiate(pk, sp, null(), idn, cx, cxn, ox, b, l),
                lc_pairing_initiate(pk, sp, id, idn, null(), cxn, ox, b, l),
                lc_pairing_initiate(pk, sp, id, idn, cx, cxn, null_mut(), b, l),
                lc_pairing_initiate(pk, sp, id, idn, cx, cxn, ox, null_mut(), l),
                lc_pairing_initiate(pk, sp, id, idn, cx, cxn, ox, b, null_mut()),
                lc_pairing_initiate_reconnect(null(), sv, id, idn, cx, cxn, ox, b, l),
                lc_pairing_initiate_reconnect(pk, null(), id, idn, cx, cxn, ox, b, l),
                lc_pairing_initiate_reconnect(pk, sv, null(), idn, cx, cxn, ox, b, l),
                lc_pairing_initiate_reconnect(pk, sv, id, idn, null(), cxn, ox, b, l),
                lc_pairing_initiate_reconnect(pk, sv, id, idn, cx, cxn, null_mut(), b, l),
                lc_pairing_initiate_reconnect(pk, sv, id, idn, cx, cxn, ox, null_mut(), l),
                lc_pairing_initiate_reconnect(pk, sv, id, idn, cx, cxn, ox, b, null_mut()),
            );

            let ou = &raw mut out_u;
            assert_eq!(
                code(lc_pairing_exchange_bind_transcript(
                    null_mut(),
                    &raw const hash,
                    ou
                )),
                3
            );
            assert_eq!(code(lc_pairing_exchange_bind_transcript(x, null(), ou)), 3);
            assert_eq!(
                code(lc_pairing_exchange_bind_transcript(
                    x,
                    &raw const hash,
                    null_mut()
                )),
                3
            );
        }
        // The caller mistakes above left both handles usable.
        let (status, u) = bind(x, &hash);
        assert_eq!(status, 0);
        let (status, peer) = respond(r, &message, &s);
        assert_eq!(status, 0);
        let (status, peer_u) = bind(peer, &hash);
        assert_eq!(status, 0);
        let peer_tag = tag(peer_u);

        // SAFETY: as above.
        unsafe {
            let ot = &raw mut out_tag;
            assert_eq!(code(lc_pairing_unconfirmed_confirmation_tag(null(), ot)), 3);
            assert_eq!(
                code(lc_pairing_unconfirmed_confirmation_tag(u, null_mut())),
                3
            );
            let oc = &raw mut out_c;
            let t = peer_tag.bytes.as_ptr();
            assert_eq!(
                code(lc_pairing_unconfirmed_confirm(null_mut(), t, 32, oc)),
                3
            );
            assert_eq!(code(lc_pairing_unconfirmed_confirm(u, null(), 32, oc)), 3);
            assert_eq!(
                code(lc_pairing_unconfirmed_confirm(u, t, 32, null_mut())),
                3
            );
        }
        let (status, c) = confirm(u, &peer_tag.bytes);
        assert_eq!(status, 0);

        // SAFETY: as above.
        unsafe {
            let ok = &raw mut out_key;
            let os = &raw mut out_comparison;
            let ov = &raw mut out_saved;
            for status in [
                lc_pairing_confirmed_send_key(null(), ok),
                lc_pairing_confirmed_send_key(c, null_mut()),
                lc_pairing_confirmed_receive_key(null(), ok),
                lc_pairing_confirmed_receive_key(c, null_mut()),
                lc_pairing_confirmed_comparison_secret(null(), os),
                lc_pairing_confirmed_comparison_secret(c, null_mut()),
                lc_pairing_confirmed_saved_key(null(), ov),
                lc_pairing_confirmed_saved_key(c, null_mut()),
            ] {
                assert_eq!(code(status), 3);
            }
            lc_pairing_exchange_free(x);
            lc_pairing_exchange_free(peer);
            lc_pairing_unconfirmed_free(u);
            lc_pairing_unconfirmed_free(peer_u);
        }
        // Nothing was written by any refused call.
        assert_eq!(out_r, sentinel());
        assert_eq!(out_x, sentinel());
        assert_eq!(out_u, sentinel());
        assert_eq!(out_c, sentinel());
        assert_eq!(out_public.bytes, [CANARY; 1568]);
        assert_eq!(out_tag.bytes, [CANARY; 32]);
        assert_eq!(out_key.bytes, [CANARY; 32]);
        assert_eq!(out_comparison.bytes, [CANARY; 32]);
        assert_eq!(out_saved.bytes, [CANARY; 48]);
        assert_eq!(buffer, vec![CANARY; R]);
        free(r, &[c]);
    }
}

// ---- sign: ES256, keys that are checked and signatures of a varying length ------------------

type EcdsaSk = lc_sign_ecdsa_p256_signing_key_t;
type EcdsaVk = lc_sign_ecdsa_p256_verifying_key_t;

/// A key pair made through the ABI.
fn ecdsa_keys() -> (EcdsaSk, EcdsaVk) {
    let sk = aead_key(lc_sign_ecdsa_p256_generate_key, EcdsaSk { bytes: [0; 32] });
    let mut vk = EcdsaVk { bytes: [0; 65] };
    // SAFETY: valid structs.
    let s = unsafe { lc_sign_ecdsa_p256_verifying_key(&raw const sk, &raw mut vk) };
    assert_eq!(code(s), 0);
    (sk, vk)
}

/// Signs into a buffer of `capacity` bytes filled with the canary: the status, `*sig_len`
/// and the buffer.
fn ecdsa_sign(sk: &EcdsaSk, msg: &[u8], capacity: usize) -> (i32, usize, Vec<u8>) {
    let mut sig = vec![CANARY; capacity];
    let mut len = capacity;
    // SAFETY: valid pointers of the given lengths.
    let s = unsafe {
        lc_sign_ecdsa_p256_sign(sk, msg.as_ptr(), msg.len(), sig.as_mut_ptr(), &raw mut len)
    };
    (code(s), len, sig)
}

fn ecdsa_verify(vk: &EcdsaVk, msg: &[u8], sig: &[u8]) -> i32 {
    // SAFETY: valid pointers of the given lengths.
    code(unsafe { lc_sign_ecdsa_p256_verify(vk, msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()) })
}

#[test]
fn ecdsa_p256_constants_and_layouts() {
    assert_eq!(LC_SIGN_ECDSA_P256_SIGNING_KEY_LEN, 32);
    assert_eq!(LC_SIGN_ECDSA_P256_VERIFYING_KEY_LEN, 65);
    assert_eq!(
        LC_SIGN_ECDSA_P256_MAX_SIGNATURE_LEN,
        ecdsa_p256::MAX_SIGNATURE_LEN
    );
    assert_eq!(
        (LC_SIGN_ECDSA_P256_X_OFFSET, LC_SIGN_ECDSA_P256_Y_OFFSET),
        (1, 33)
    );
    assert_eq!((size_of::<EcdsaSk>(), align_of::<EcdsaSk>()), (32, 1));
    assert_eq!((size_of::<EcdsaVk>(), align_of::<EcdsaVk>()), (65, 1));
}

#[test]
fn ecdsa_p256_keys_match_the_facade() -> Result<(), Error> {
    let (sk, vk) = ecdsa_keys();
    let fsk = ecdsa_p256::SigningKey::try_from_slice(&sk.bytes)?;
    let fvk = ecdsa_p256::verifying_key(&fsk)?;
    assert_eq!(&vk.bytes, fvk.as_bytes());
    assert_eq!(vk.bytes[0], 0x04);
    assert_eq!(vk.bytes[LC_SIGN_ECDSA_P256_X_OFFSET..][..32], fvk.x());
    assert_eq!(vk.bytes[LC_SIGN_ECDSA_P256_Y_OFFSET..][..32], fvk.y());
    // SAFETY: valid structs.
    unsafe {
        assert_eq!(code(lc_sign_ecdsa_p256_signing_key_check(&raw const sk)), 0);
        assert_eq!(
            code(lc_sign_ecdsa_p256_verifying_key_check(&raw const vk)),
            0
        );
    }

    // NULL arguments are 3, and a refused call writes nothing.
    let mut canary = EcdsaVk {
        bytes: [CANARY; 65],
    };
    // SAFETY: NULL arguments are refused; the others are valid.
    unsafe {
        assert_eq!(code(lc_sign_ecdsa_p256_generate_key(null_mut())), 3);
        assert_eq!(code(lc_sign_ecdsa_p256_signing_key_check(null())), 3);
        assert_eq!(code(lc_sign_ecdsa_p256_verifying_key_check(null())), 3);
        assert_eq!(
            code(lc_sign_ecdsa_p256_verifying_key(null(), &raw mut canary)),
            3
        );
        assert_eq!(
            code(lc_sign_ecdsa_p256_verifying_key(&raw const sk, null_mut())),
            3
        );
    }
    untouched(&canary.bytes);
    Ok(())
}

#[test]
fn ecdsa_p256_an_invalid_struct_is_rejected_wherever_it_is_read() {
    let (sk, vk) = ecdsa_keys();
    let msg = b"challenge";
    let (status, len, sig) = ecdsa_sign(&sk, msg, 72);
    assert_eq!(status, 0);
    let sig = &sig[..len];

    // Zero and a value above the group order.
    for bytes in [[0u8; 32], [0xFF; 32]] {
        let bad = EcdsaSk { bytes };
        let mut canary = EcdsaVk {
            bytes: [CANARY; 65],
        };
        // SAFETY: valid structs.
        unsafe {
            assert_eq!(
                code(lc_sign_ecdsa_p256_signing_key_check(&raw const bad)),
                1
            );
            assert_eq!(
                code(lc_sign_ecdsa_p256_verifying_key(
                    &raw const bad,
                    &raw mut canary
                )),
                1
            );
        }
        untouched(&canary.bytes);
        let (status, len, out) = ecdsa_sign(&bad, msg, 72);
        assert_eq!((status, len), (1, 0));
        untouched(&out);
        // The capacity is checked before the key and before any randomness.
        let (status, len, out) = ecdsa_sign(&bad, msg, 71);
        assert_eq!((status, len), (3, 72));
        untouched(&out);
    }

    // A wrong first byte (compressed, hybrid), a point off the curve and all zero.
    let mut compressed = vk;
    compressed.bytes[0] = 0x02;
    let mut hybrid = vk;
    hybrid.bytes[0] = 0x06;
    let mut off_curve = vk;
    off_curve.bytes[64] ^= 1;
    for bad in [compressed, hybrid, off_curve, EcdsaVk { bytes: [0; 65] }] {
        // SAFETY: a valid struct.
        let s = unsafe { lc_sign_ecdsa_p256_verifying_key_check(&raw const bad) };
        assert_eq!(code(s), 1);
        assert_eq!(ecdsa_verify(&bad, msg, sig), 1);
    }
}

#[test]
fn ecdsa_p256_sign_and_the_buffer_rules() -> Result<(), Error> {
    let (sk, vk) = ecdsa_keys();
    let fsk = ecdsa_p256::SigningKey::try_from_slice(&sk.bytes)?;
    let fvk = ecdsa_p256::verifying_key(&fsk)?;
    let msg = b"release v1";

    // (NULL, 0) asks for the capacity; anything below 72 is refused the same way.
    let mut len = 0usize;
    // SAFETY: NULL `sig` with capacity 0 asks for the capacity.
    let s = unsafe {
        lc_sign_ecdsa_p256_sign(
            &raw const sk,
            msg.as_ptr(),
            msg.len(),
            null_mut(),
            &raw mut len,
        )
    };
    assert_eq!((code(s), len), (3, 72));
    let (status, len, out) = ecdsa_sign(&sk, msg, 71);
    assert_eq!((status, len), (3, 72));
    untouched(&out);

    // Success sets the real length and writes no further; the length varies.
    let mut lengths = std::collections::HashSet::new();
    let mut previous = Vec::new();
    for _ in 0..64 {
        let (status, len, out) = ecdsa_sign(&sk, msg, 80);
        assert_eq!(status, 0);
        assert!(len <= 72);
        assert_eq!(len, usize::from(out[1]) + 2, "the DER length");
        untouched(&out[len..]);
        assert_eq!(ecdsa_p256::verify(&fvk, msg, &out[..len]), Ok(()));
        assert_eq!(ecdsa_verify(&vk, msg, &out[..len]), 0);
        assert_ne!(previous, out[..len], "signing is hedged");
        previous = out[..len].to_vec();
        lengths.insert(len);
    }
    assert!(lengths.len() > 1, "64 signatures of one length");
    // A facade signature verifies through the ABI.
    assert_eq!(ecdsa_verify(&vk, msg, &ecdsa_p256::sign(&fsk, msg)?), 0);
    // An empty message as (NULL, 0) signs.
    let mut esig = [0u8; 72];
    let mut len = esig.len();
    // SAFETY: a NULL input with length 0 is allowed.
    let s = unsafe {
        lc_sign_ecdsa_p256_sign(&raw const sk, null(), 0, esig.as_mut_ptr(), &raw mut len)
    };
    assert_eq!(code(s), 0);
    assert_eq!(ecdsa_p256::verify(&fvk, b"", &esig[..len]), Ok(()));

    // Caller mistakes are 3 with `*sig_len = 0`, and nothing is written.
    let mut buf = vec![CANARY; 72];
    let out = buf.as_mut_ptr();
    let (k, m, n) = (&raw const sk, msg.as_ptr(), msg.len());
    for (case, (key, msg_ptr, msg_len, sig)) in [
        (null(), m, n, out),
        (k, null(), 3, out),
        (k, m, usize::MAX, out),
        (k, m, n, null_mut()),
        (k, m, isize::MAX as usize + 1, out),
    ]
    .into_iter()
    .enumerate()
    {
        let mut len = 72usize;
        // SAFETY: NULL pointers and oversized lengths are refused before use.
        let s = unsafe { lc_sign_ecdsa_p256_sign(key, msg_ptr, msg_len, sig, &raw mut len) };
        assert_eq!((code(s), len), (3, 0), "case {case}");
    }
    // SAFETY: a NULL `sig_len` is refused before any use.
    let s = unsafe { lc_sign_ecdsa_p256_sign(k, m, n, out, null_mut()) };
    assert_eq!(code(s), 3);
    untouched(&buf);

    // In-place signing: the message sits at the start of the output buffer.
    let mut area = vec![0u8; 72];
    area[..5].copy_from_slice(b"hello");
    let mut len = 72usize;
    let base = area.as_mut_ptr();
    // SAFETY: `base` is valid for 72 bytes as both input (5) and output.
    let s = unsafe { lc_sign_ecdsa_p256_sign(&raw const sk, base, 5, base, &raw mut len) };
    assert_eq!(code(s), 0);
    assert_eq!(ecdsa_p256::verify(&fvk, b"hello", &area[..len]), Ok(()));
    Ok(())
}

#[test]
fn ecdsa_p256_verify_refusals() {
    let (sk, vk) = ecdsa_keys();
    let msg = b"release v1";
    let (status, len, sig) = ecdsa_sign(&sk, msg, 72);
    assert_eq!(status, 0);
    let good = &sig[..len];
    assert_eq!(ecdsa_verify(&vk, msg, good), 0);
    assert_eq!(ecdsa_verify(&vk, b"release v2", good), 1);
    assert_eq!(ecdsa_verify(&vk, msg, &good[..len - 1]), 1);
    assert_eq!(ecdsa_verify(&vk, msg, &[good, &[0u8][..]].concat()), 1);
    assert_eq!(ecdsa_verify(&vk, msg, &[]), 1);
    let mut flipped = good.to_vec();
    flipped[len - 1] ^= 1;
    assert_eq!(ecdsa_verify(&vk, msg, &flipped), 1);
    assert_eq!(ecdsa_verify(&ecdsa_keys().1, msg, good), 1);
    // SAFETY: NULL pointers and oversized lengths are refused before use.
    unsafe {
        let (v, m, g) = (&raw const vk, msg.as_ptr(), good.as_ptr());
        let verify = |key, msg, msg_len, sig, sig_len| {
            code(lc_sign_ecdsa_p256_verify(key, msg, msg_len, sig, sig_len))
        };
        assert_eq!(verify(null(), m, msg.len(), g, len), 3);
        assert_eq!(verify(v, null(), 1, g, len), 3);
        assert_eq!(verify(v, m, msg.len(), null(), 1), 3);
        assert_eq!(verify(v, m, usize::MAX, g, len), 3);
        assert_eq!(verify(v, m, msg.len(), g, usize::MAX), 3);
        // (NULL, 0) message and signature are fine: they just do not verify.
        assert_eq!(verify(v, null(), 0, g, len), 1);
        assert_eq!(verify(v, m, msg.len(), null(), 0), 1);
    }
}
