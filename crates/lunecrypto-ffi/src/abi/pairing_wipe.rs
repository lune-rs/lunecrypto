//! A pairing handle that was consumed or freed keeps none of its state's secrets, and an ES256
//! signing key that was moved out of its slot and dropped keeps none of its scalar.
//!
//! The second test is here because it needs the same allocator: the ES256 key of the Rust and
//! JavaScript APIs is this facade type, whose scalar is on the heap.
//!
//! The consuming calls move the state out of the handle, and a move leaves the old bytes
//! behind, so this only holds while the states keep their secrets on the heap. An optimized
//! build is the one that shows it (a debug build also passes with secrets inline):
//! `cargo test -p lunecrypto-ffi --release --lib pairing_wipe`, which
//! `scripts/check-bindings.sh ffi` runs. It is a unit test because only this module tree may
//! contain `unsafe` (D15).
//!
//! The instrument is an allocator that records, for the blocks made by the calls under test,
//! which are live and what each held when it was freed. What a handle holds before a call is
//! read from its block and every block it points to; after the call the emptied handle (still
//! live) and every freed block are searched for it. No block is read after it was freed.
//! Secrets the test can name (the seed, the keys) are searched for by value. The others (the
//! HPKE exporter secret, the peer's MAC key) are covered by every 32-byte run of the state
//! that looks random. Copies on the stack are outside what this measures.
//!
//! The allocator serves every unit test of this crate. It records per thread, and outside a
//! recorded call it only passes each request on to the system allocator.

// A test: a failed expectation panics.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::ptr::null_mut;

use lunecrypto::sign::ecdsa_p256;

use super::pairing::*;
use super::types::*;

/// The blocks of this thread's recorded calls.
struct Heap {
    live: Vec<(*const u8, usize)>,
    freed: Vec<Vec<u8>>,
}

thread_local! {
    static RECORDING: Cell<bool> = const { Cell::new(false) };
    static HEAP: RefCell<Heap> = const {
        RefCell::new(Heap { live: Vec::new(), freed: Vec::new() })
    };
}

struct Recorder;

// SAFETY: every request goes to `System`; the records change nothing the caller sees.
unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if recording() {
            // Zeroed, so that every byte of a recorded block can be read.
            // SAFETY: the caller upholds `alloc`'s contract, which is `alloc_zeroed`'s.
            unsafe { self.alloc_zeroed(layout) }
        } else {
            // SAFETY: the caller upholds `alloc`'s contract.
            unsafe { System.alloc(layout) }
        }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `alloc_zeroed`'s contract.
        let block = unsafe { System.alloc_zeroed(layout) };
        if !block.is_null() {
            note(|heap| heap.live.push((block, layout.size())));
        }
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        note(|heap| {
            if let Some(at) = heap.live.iter().position(|b| b.0 == block.cast_const()) {
                heap.live.swap_remove(at);
                // SAFETY: the block is not freed yet and is `layout.size()` bytes.
                let held = unsafe { read(block, layout.size()) };
                heap.freed.push(held);
            }
        });
        // SAFETY: the caller upholds `dealloc`'s contract.
        unsafe { System.dealloc(block, layout) };
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !recording() {
            // SAFETY: the caller upholds `realloc`'s contract.
            return unsafe { System.realloc(block, layout, new_size) };
        }
        // A new block and a free of the old one, so that both are recorded.
        // SAFETY: the caller guarantees that `new_size` is not 0 and fits a layout of this
        // alignment.
        let grown =
            unsafe { self.alloc(Layout::from_size_align_unchecked(new_size, layout.align())) };
        if !grown.is_null() {
            // SAFETY: both blocks are live, distinct and at least this long; the caller gives
            // up the old one, which came from this allocator with `layout`.
            unsafe {
                block.copy_to_nonoverlapping(grown, layout.size().min(new_size));
                self.dealloc(block, layout);
            }
        }
        grown
    }
}

#[global_allocator]
static ALLOCATOR: Recorder = Recorder;

/// Whether this thread is inside a recorded call.
fn recording() -> bool {
    RECORDING.try_with(Cell::get).unwrap_or(false)
}

/// Runs `f` on the records, with recording off so that its own allocations are not in them.
fn note(f: impl FnOnce(&mut Heap)) {
    let _ = RECORDING.try_with(|on| {
        if on.replace(false) {
            HEAP.with_borrow_mut(f);
            on.set(true);
        }
    });
}

/// The bytes of a block.
///
/// # Safety
///
/// `block` must be a live allocation of at least `len` initialized bytes.
unsafe fn read(block: *const u8, len: usize) -> Vec<u8> {
    (0..len)
        // SAFETY: the caller guarantees `at < len` is readable.
        .map(|at| unsafe { block.add(at).read_volatile() })
        .collect()
}

/// Runs one call under test, recording what it allocates and frees.
fn recorded<T>(call: impl FnOnce() -> T) -> T {
    HEAP.with_borrow(|_| ());
    RECORDING.set(true);
    let result = call();
    RECORDING.set(false);
    result
}

/// What the blocks freed since the last call of this held.
fn take_freed() -> Vec<Vec<u8>> {
    HEAP.with_borrow_mut(|heap| std::mem::take(&mut heap.freed))
}

/// The bytes of the live block that starts at `handle`.
fn block_of<T>(handle: *const T) -> Vec<u8> {
    let (start, len) = HEAP
        .with_borrow(|heap| {
            heap.live
                .iter()
                .find(|b| b.0 == handle.cast::<u8>())
                .copied()
        })
        .expect("a live recorded block");
    // SAFETY: the block is in the live records, so it was zero-filled and not freed.
    unsafe { read(start, len) }
}

/// The handle's block and every recorded block it points to, directly or not.
fn state_of<T>(handle: *const T) -> Vec<Vec<u8>> {
    let live = HEAP.with_borrow(|heap| heap.live.clone());
    let mut queue = vec![handle.cast::<u8>()];
    let mut seen = HashSet::new();
    let mut blocks = Vec::new();
    while let Some(start) = queue.pop() {
        if !seen.insert(start) {
            continue;
        }
        let held = block_of(start);
        for word in held.chunks_exact(size_of::<usize>()) {
            let address = usize::from_ne_bytes(word.try_into().unwrap());
            if let Some(child) = live.iter().find(|b| b.0.addr() == address) {
                queue.push(child.0);
            }
        }
        blocks.push(held);
    }
    blocks
}

const RUN: usize = 32;

/// The 32-byte runs of `blocks` that look like key material: at least 20 different values,
/// and no byte of a value in `public`.
fn random_runs(blocks: &[Vec<u8>], public: &[&[u8]]) -> HashSet<Vec<u8>> {
    let mut runs = HashSet::new();
    for block in blocks {
        let mut shown = vec![false; block.len()];
        for value in public {
            for (at, window) in block.windows(value.len()).enumerate() {
                if window == *value {
                    shown[at..at + value.len()].fill(true);
                }
            }
        }
        for (at, run) in block.windows(RUN).enumerate() {
            let distinct = run.iter().collect::<HashSet<_>>().len();
            if distinct >= 20 && !shown[at..at + RUN].contains(&true) {
                runs.insert(run.to_vec());
            }
        }
    }
    runs
}

fn found(blocks: &[Vec<u8>], needle: &[u8]) -> bool {
    blocks
        .iter()
        .any(|block| block.windows(needle.len()).any(|w| w == needle))
}

/// Fails if a block holds one of the named secrets or one of the runs.
#[track_caller]
fn assert_gone(blocks: &[Vec<u8>], named: &[(&str, &[u8])], runs: &HashSet<Vec<u8>>, after: &str) {
    for (name, secret) in named {
        assert!(!found(blocks, secret), "{after}: the {name} is still there");
    }
    let left = blocks
        .iter()
        .flat_map(|block| block.windows(RUN))
        .filter(|run| runs.contains(*run))
        .count();
    assert_eq!(left, 0, "{after}: bytes of the state are still there");
}

/// The emptied handle and what the call freed.
fn left_behind<T>(handle: *const T) -> Vec<Vec<u8>> {
    let mut blocks = take_freed();
    blocks.push(block_of(handle));
    blocks
}

/// `N` bytes (no repeat below 256), a different string for each `start`.
fn pattern<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|at| {
        u8::try_from(at % 256)
            .unwrap()
            .wrapping_mul(149)
            .wrapping_add(start)
    })
}

const SEED_START: u8 = 11;
const PSK_ID: &[u8] = b"psk id";
const CONTEXT: &[u8] = b"context";

fn responder() -> *mut lc_pairing_responder_t {
    let stored = lc_kem_mlkem1024_decapsulation_key_t {
        bytes: pattern(SEED_START),
    };
    let mut handle = null_mut();
    // SAFETY: a readable key and a writable pointer.
    let status =
        recorded(|| unsafe { lc_pairing_responder_from_key(&raw const stored, &raw mut handle) });
    assert_eq!(status, 0);
    handle
}

fn secret() -> lc_pairing_one_time_secret_t {
    lc_pairing_one_time_secret_t { bytes: pattern(77) }
}

/// The initiator's side up to the message.
fn initiate(peer: *mut lc_pairing_responder_t) -> (*mut lc_pairing_exchange_t, Vec<u8>) {
    let mut public = lc_pairing_public_key_t { bytes: [0; 1568] };
    // SAFETY: a live handle and a writable struct.
    let status = unsafe { lc_pairing_responder_public_key(peer, &raw mut public) };
    assert_eq!(status, 0);
    let secret = secret();
    let mut exchange = null_mut();
    let mut message = vec![0u8; LC_PAIRING_MESSAGE_LEN];
    let mut len = message.len();
    // SAFETY: readable inputs of the given lengths and writable outputs.
    let status = recorded(|| unsafe {
        lc_pairing_initiate(
            &raw const public,
            &raw const secret,
            PSK_ID.as_ptr(),
            PSK_ID.len(),
            CONTEXT.as_ptr(),
            CONTEXT.len(),
            &raw mut exchange,
            message.as_mut_ptr(),
            &raw mut len,
        )
    });
    assert_eq!(status, 0);
    (exchange, message)
}

fn respond(
    responder: *mut lc_pairing_responder_t,
    message: &[u8],
    exchange: &mut *mut lc_pairing_exchange_t,
) -> i32 {
    let secret = secret();
    // SAFETY: a live handle, readable inputs of the given lengths and a writable pointer.
    recorded(|| unsafe {
        lc_pairing_responder_respond(
            responder,
            message.as_ptr(),
            message.len(),
            &raw const secret,
            PSK_ID.as_ptr(),
            PSK_ID.len(),
            CONTEXT.as_ptr(),
            CONTEXT.len(),
            exchange,
        )
    })
}

fn bind(
    exchange: *mut lc_pairing_exchange_t,
    hash: &lc_hash_sha512_digest_t,
) -> *mut lc_pairing_unconfirmed_t {
    let mut unconfirmed = null_mut();
    // SAFETY: a live handle, a readable struct and a writable pointer.
    let status = recorded(|| unsafe {
        lc_pairing_exchange_bind_transcript(exchange, hash, &raw mut unconfirmed)
    });
    assert_eq!(status, 0);
    unconfirmed
}

fn tag(unconfirmed: *mut lc_pairing_unconfirmed_t) -> lc_pairing_confirmation_tag_t {
    let mut tag = lc_pairing_confirmation_tag_t { bytes: [0; 32] };
    // SAFETY: a live handle and a writable struct.
    let status = unsafe { lc_pairing_unconfirmed_confirmation_tag(unconfirmed, &raw mut tag) };
    assert_eq!(status, 0);
    tag
}

fn confirm(
    unconfirmed: *mut lc_pairing_unconfirmed_t,
    peer_tag: &[u8],
    confirmed: &mut *mut lc_pairing_confirmed_t,
) -> i32 {
    // SAFETY: a live handle, a readable tag of the given length and a writable pointer.
    recorded(|| unsafe {
        lc_pairing_unconfirmed_confirm(unconfirmed, peer_tag.as_ptr(), peer_tag.len(), confirmed)
    })
}

/// Both exchanges of a fresh pairing, with the responder handle they used up.
fn exchanges() -> (*mut lc_pairing_responder_t, [*mut lc_pairing_exchange_t; 2]) {
    let peer = responder();
    let (initiator, message) = initiate(peer);
    let mut answered = null_mut();
    assert_eq!(respond(peer, &message, &mut answered), 0);
    (peer, [initiator, answered])
}

/// Frees a handle of the type the function belongs to, recorded.
fn free<T>(handle: *mut T, free: unsafe extern "C" fn(*mut T)) {
    // SAFETY: a handle of this type, freed once and not used again.
    recorded(|| unsafe { free(handle) });
}

#[test]
fn a_taken_and_dropped_es256_key_leaves_no_scalar_behind() {
    let scalar: [u8; 32] = pattern(5);

    // Control: a scalar stored inline in such a slot stays in the emptied slot, so the
    // search finds what a move leaves behind. Only an optimized build shows that: a debug
    // `take` overwrites the slot.
    let mut inline: Box<Option<[u8; 32]>> =
        recorded(|| Box::new(Some(std::hint::black_box(scalar))));
    let slot = &raw const *inline;
    assert!(
        found(&[block_of(slot)], &scalar),
        "control: the inline slot"
    );
    take_freed();
    let moved = recorded(|| inline.take().unwrap());
    if !cfg!(debug_assertions) {
        assert!(
            found(&left_behind(slot), &scalar),
            "control: an inline scalar stays in the emptied slot"
        );
    }
    std::hint::black_box(&moved);
    drop(inline);

    let mut key: Box<Option<ecdsa_p256::SigningKey>> = recorded(|| {
        Box::new(Some(
            ecdsa_p256::SigningKey::try_from_slice(&scalar).unwrap(),
        ))
    });
    let slot = &raw const *key;
    assert!(
        found(&state_of(slot), &scalar),
        "control: the key holds the scalar on the heap"
    );
    take_freed();
    recorded(|| {
        let taken = key.take().unwrap();
        let signature = ecdsa_p256::sign(&taken, b"message").unwrap();
        std::hint::black_box(&signature);
        drop(taken);
    });
    let blocks = left_behind(slot);
    assert!(blocks.len() > 1, "control: the drop was recorded");
    assert!(
        !found(&blocks, &scalar),
        "the scalar is left in the slot or in freed memory"
    );
}

#[test]
fn a_consumed_or_freed_handle_keeps_no_secret() {
    let seed: [u8; 64] = pattern(SEED_START);
    let seed: &[(&str, &[u8])] = &[("ML-KEM seed", &seed)];
    let none = HashSet::new();

    // The responder, consumed by a refused message.
    let peer = responder();
    assert!(found(&state_of(peer), seed[0].1), "control: the seed");
    let runs = random_runs(&state_of(peer), &[]);
    let mut answered = null_mut();
    take_freed();
    assert_eq!(respond(peer, &[0; 4], &mut answered), 1);
    assert_gone(&left_behind(peer), seed, &runs, "a refused respond");
    free(peer, lc_pairing_responder_free);

    // The responder, consumed by a good message.
    let peer = responder();
    let (initiator, message) = initiate(peer);
    assert!(found(&state_of(peer), seed[0].1), "control: the seed");
    let runs = random_runs(&state_of(peer), &[]);
    take_freed();
    assert_eq!(respond(peer, &message, &mut answered), 0);
    assert_gone(&left_behind(peer), seed, &runs, "respond");

    // Both exchanges, consumed by the transcript step.
    let hash = lc_hash_sha512_digest_t { bytes: pattern(3) };
    let [first, second] = [initiator, answered].map(|exchange| {
        let runs = random_runs(&state_of(exchange), &[]);
        assert!(!runs.is_empty(), "control: the exchange holds secrets");
        take_freed();
        let unconfirmed = bind(exchange, &hash);
        assert_gone(&left_behind(exchange), &[], &runs, "bind_transcript");
        free(exchange, lc_pairing_exchange_free);
        unconfirmed
    });
    free(peer, lc_pairing_responder_free);

    // Both unconfirmed states: the initiator's confirm is accepted, the responder's refused.
    let tags = [tag(first), tag(second)];
    let before = [(first, &tags[0]), (second, &tags[1])].map(|(handle, own)| {
        let state = state_of(handle);
        let runs = random_runs(&state, &[&hash.bytes, &own.bytes]);
        assert!(
            !runs.is_empty(),
            "control: the unconfirmed state holds secrets"
        );
        (state, runs)
    });

    let mut confirmed = null_mut();
    take_freed();
    assert_eq!(confirm(first, &tags[1].bytes, &mut confirmed), 0);

    let mut send = lc_aead_key_t { bytes: [0; 32] };
    let mut receive = lc_aead_key_t { bytes: [0; 32] };
    let mut comparison = lc_pairing_comparison_secret_t { bytes: [0; 32] };
    let mut saved = lc_pairing_saved_key_t { bytes: [0; 48] };
    // SAFETY: a live handle and writable structs.
    unsafe {
        assert_eq!(lc_pairing_confirmed_send_key(confirmed, &raw mut send), 0);
        assert_eq!(
            lc_pairing_confirmed_receive_key(confirmed, &raw mut receive),
            0
        );
        assert_eq!(
            lc_pairing_confirmed_comparison_secret(confirmed, &raw mut comparison),
            0
        );
        assert_eq!(lc_pairing_confirmed_saved_key(confirmed, &raw mut saved), 0);
    }
    let keys: &[(&str, &[u8])] = &[
        ("send key", &send.bytes),
        ("receive key", &receive.bytes),
        ("comparison secret", &comparison.bytes),
        ("saved key", &saved.bytes),
    ];
    for (state, _) in &before {
        for (name, key) in keys {
            assert!(found(state, key), "control: the {name}");
        }
    }

    // What the accepted side moved on to the confirmed state is live there, so only the
    // emptied handle and the freed blocks (the peer's MAC key) are searched.
    assert_gone(&left_behind(first), keys, &before[0].1, "confirm");

    let mut refused = null_mut();
    take_freed();
    assert_eq!(confirm(second, &[0; 32], &mut refused), 1);
    assert!(refused.is_null());
    assert_gone(
        &left_behind(second),
        keys,
        &before[1].1,
        "a refused confirm",
    );
    free(first, lc_pairing_unconfirmed_free);
    free(second, lc_pairing_unconfirmed_free);

    // The confirmed state, freed.
    assert!(found(&state_of(confirmed), &saved.bytes), "control");
    take_freed();
    free(confirmed, lc_pairing_confirmed_free);
    let freed = take_freed();
    assert!(!freed.is_empty(), "control: the free was recorded");
    assert_gone(&freed, keys, &before[0].1, "confirmed_free");

    // The other states, freed without being consumed.
    let peer = responder();
    take_freed();
    free(peer, lc_pairing_responder_free);
    assert_gone(&take_freed(), seed, &none, "responder_free");

    let (peer, [first, second]) = exchanges();
    let runs = random_runs(&state_of(first), &[]);
    take_freed();
    free(first, lc_pairing_exchange_free);
    assert_gone(&take_freed(), &[], &runs, "exchange_free");

    let unconfirmed = bind(second, &hash);
    let own = tag(unconfirmed);
    let runs = random_runs(&state_of(unconfirmed), &[&hash.bytes, &own.bytes]);
    take_freed();
    free(unconfirmed, lc_pairing_unconfirmed_free);
    assert_gone(&take_freed(), &[], &runs, "unconfirmed_free");
    free(second, lc_pairing_exchange_free);
    free(peer, lc_pairing_responder_free);
}
