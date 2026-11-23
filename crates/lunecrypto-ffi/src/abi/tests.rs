//! Rust-side ABI tests: every export called through raw pointers, as C calls it.
// Test code: an out-of-range slice fails the test, and the family checks are one list.
#![allow(clippy::indexing_slicing, clippy::too_many_lines)]

use core::ffi::CStr;
use core::ptr::{null, null_mut};

use lunecrypto::{Error, aead, kdf, kem, password, sealed};

use super::aead::*;
use super::kdf::lc_kdf_derive;
use super::kem::*;
use super::password::{lc_password_hash, lc_password_verify};
use super::sealed::*;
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
