//! Inner-layout tests: canonical round trips, bounds, ordering, consistency, truncation and
//! trailing bytes, each re-sealed under the right key so only the layout parser decides.

use lunecrypto_core::Error;
use lunecrypto_core::aead::XChaCha20Poly1305Key;
use lunecrypto_testkit::rng::FixedRng;

use super::{AD_PREFIX_LEN, IDENTITY_LEN, MAX_PICKLE_LEN, open, seal};
use crate::account::{Account, MAX_GENERATIONS, MAX_ONE_TIME_KEYS, MAX_REPLAY_ENTRIES};
use crate::pqxdh::{Bundle, TrustedIdentity};
use crate::session::Session;
use crate::test_backend::Rustcrypto;
use crate::wire;

type A = Account<Rustcrypto>;
type S = Session<Rustcrypto>;
type B = Bundle<Rustcrypto>;

const GEN_COUNT_AT: usize = IDENTITY_LEN;
/// In an account with one generation and an empty replay set.
const REPLAY_COUNT_AT: usize = GEN_COUNT_AT + 2 + 4 + 32 + 64 + 4 + 64 + 64;
const OPK_COUNT_AT: usize = REPLAY_COUNT_AT + 2;
const NEXT_ID_AT: usize = 32 + 32 + 64;

fn rng(tag: u8) -> FixedRng {
    FixedRng::new([tag; 32])
}

fn key() -> XChaCha20Poly1305Key {
    XChaCha20Poly1305Key::from_bytes([0x5A; 32])
}

fn account_inner(account: &A) -> Result<Vec<u8>, Error> {
    let envelope = account.export(&mut rng(1), &key())?;
    Ok(
        open::<Rustcrypto>(&key(), wire::KIND_ACCOUNT_ENVELOPE, &envelope)?
            .expose_secret()
            .to_vec(),
    )
}

fn session_inner(session: &S) -> Result<Vec<u8>, Error> {
    let envelope = session.export(&mut rng(1), &key())?;
    Ok(
        open::<Rustcrypto>(&key(), wire::KIND_SESSION_ENVELOPE, &envelope)?
            .expose_secret()
            .to_vec(),
    )
}

fn import_account(inner: &[u8]) -> Result<A, Error> {
    let envelope = seal::<Rustcrypto>(&mut rng(2), &key(), wire::KIND_ACCOUNT_ENVELOPE, inner)?;
    A::import(&key(), &envelope)
}

fn import_session(inner: &[u8]) -> Result<S, Error> {
    let envelope = seal::<Rustcrypto>(&mut rng(2), &key(), wire::KIND_SESSION_ENVELOPE, inner)?;
    S::import(&key(), &envelope)
}

fn put(bytes: &[u8], at: usize, value: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(dst) = out.get_mut(at..at + value.len()) {
        dst.copy_from_slice(value);
    }
    out
}

fn rejected<T>(got: Result<T, Error>, what: &str) {
    assert_eq!(got.map(|_| ()), Err(Error::Rejected), "{what}");
}

/// An account with every section populated: two generations, replay entries, one-time keys.
fn busy_account() -> Result<(A, A), Error> {
    let mut brng = rng(0x41);
    let mut arng = rng(0x42);
    let mut bob = A::generate(&mut brng)?;
    let alice = A::generate(&mut arng)?;
    bob.bundles(&mut brng, 3)?;
    for _ in 0..2 {
        let bundle = B::parse(&bob.last_resort_bundle())?;
        let trusted = TrustedIdentity::from_verified(*bob.identity_key());
        let (_s, m) = S::initiate(&mut arng, &alice, &bundle, &trusted, b"x")?;
        bob.accept(&m)?;
    }
    bob.rotate_signed_prekeys(&mut brng)?;
    Ok((bob, alice))
}

#[test]
fn account_layout_is_canonical_and_round_trips() -> Result<(), Error> {
    let (bob, _) = busy_account()?;
    assert_eq!(bob.generations.len(), 2);
    assert_eq!(bob.generations.first().map(|g| g.replay.len()), Some(2));
    let inner = account_inner(&bob)?;
    let again = import_account(&inner)?;
    assert!(again.snapshot() == bob.snapshot(), "every field survives");
    assert_eq!(account_inner(&again)?, inner, "encode(decode(x)) == x");
    Ok(())
}

#[test]
fn account_layout_fails_closed() -> Result<(), Error> {
    let fresh = A::generate(&mut rng(0x43))?;
    let inner = account_inner(&fresh)?;
    assert!(import_account(&inner).is_ok());

    // Counts over their bounds, zero generations, and counts past the data.
    for (what, at, value) in [
        ("zero generations", GEN_COUNT_AT, 0usize),
        ("five generations", GEN_COUNT_AT, MAX_GENERATIONS + 1),
        ("replay over bound", REPLAY_COUNT_AT, MAX_REPLAY_ENTRIES + 1),
        ("replay past the data", REPLAY_COUNT_AT, 1),
        ("opk over bound", OPK_COUNT_AT, MAX_ONE_TIME_KEYS + 1),
        ("opk past the data", OPK_COUNT_AT, 1),
        ("pq over bound", OPK_COUNT_AT + 2, MAX_ONE_TIME_KEYS + 1),
        ("pq past the data", OPK_COUNT_AT + 2, 1),
        ("u16 max", OPK_COUNT_AT, usize::from(u16::MAX)),
    ] {
        let value = u16::try_from(value).unwrap_or(u16::MAX).to_be_bytes();
        rejected(import_account(&put(&inner, at, &value)), what);
    }
    // A stored self-signature that is not this identity's.
    let mut bad_sig = inner.clone();
    if let Some(b) = bad_sig.get_mut(64 + 5) {
        *b ^= 1;
    }
    rejected(import_account(&bad_sig), "identity signature");
    // A secret that no longer matches the signature (another Ed25519 key).
    rejected(
        import_account(&put(&inner, 0, &[9u8; 32])),
        "identity key swapped",
    );
    // next_id not above every id in use.
    rejected(
        import_account(&put(&inner, NEXT_ID_AT, &[0, 0, 0, 0])),
        "next_id",
    );
    // Trailing bytes and every truncation.
    rejected(
        import_account(&[inner.as_slice(), &[0]].concat()),
        "trailing byte",
    );
    for len in 0..inner.len() {
        rejected(
            import_account(inner.get(..len).unwrap_or_default()),
            "truncation",
        );
    }
    Ok(())
}

#[test]
fn account_ids_must_be_ordered_and_unique() -> Result<(), Error> {
    let (bob, _) = busy_account()?;
    let inner = account_inner(&bob)?;
    // Locate the one-time OPK section: after both generations.
    let g0_replay = bob.generations.first().map_or(0, |g| g.replay.len());
    let g1_replay = bob.generations.get(1).map_or(0, |g| g.replay.len());
    let gen_len = 4 + 32 + 64 + 4 + 64 + 64 + 2;
    let opk_at = GEN_COUNT_AT + 2 + 2 * gen_len + 32 * (g0_replay + g1_replay) + 2;
    let ids: Vec<u32> = bob.one_time_ec.keys().copied().collect();
    let (Some(first), Some(second)) = (ids.first(), ids.get(1)) else {
        return Err(Error::Rejected);
    };
    assert_eq!(
        inner.get(opk_at..opk_at + 4),
        Some(&first.to_be_bytes()[..])
    );
    // Swap order (second id first) and duplicate.
    rejected(
        import_account(&put(&inner, opk_at, &second.to_be_bytes())),
        "duplicate",
    );
    rejected(
        import_account(&put(&inner, opk_at + 36, &first.to_be_bytes())),
        "out of order",
    );
    // An OPK id equal to a generation's SPK id.
    let spk_id = bob.generations.first().map_or(0, |g| g.spk_id);
    rejected(
        import_account(&put(&inner, opk_at, &spk_id.to_be_bytes())),
        "id reused",
    );
    // Replay entries out of order.
    let replay_at = GEN_COUNT_AT + 2 + gen_len;
    let e0 = inner
        .get(replay_at..replay_at + 32)
        .unwrap_or_default()
        .to_vec();
    let e1 = inner
        .get(replay_at + 32..replay_at + 64)
        .unwrap_or_default()
        .to_vec();
    let swapped = put(&put(&inner, replay_at, &e1), replay_at + 32, &e0);
    rejected(import_account(&swapped), "replay order");
    Ok(())
}

fn conversation() -> Result<(S, S), Error> {
    let mut brng = rng(0x44);
    let mut arng = rng(0x45);
    let mut bob = A::generate(&mut brng)?;
    let alice = A::generate(&mut arng)?;
    let bundle = B::parse(&bob.bundles(&mut brng, 1)?.pop().ok_or(Error::Rejected)?)?;
    let trusted = TrustedIdentity::from_verified(*bob.identity_key());
    let (a, m) = S::initiate(&mut arng, &alice, &bundle, &trusted, b"x")?;
    let b = bob.accept(&m)?.session;
    Ok((a, b))
}

#[test]
fn session_layout_is_canonical_and_round_trips() -> Result<(), Error> {
    let (a, b) = conversation()?;
    for s in [&a, &b] {
        let inner = session_inner(s)?;
        let again = import_session(&inner)?;
        assert_eq!(again.session_id(), s.session_id());
        assert_eq!(again.peer_identity(), s.peer_identity());
        assert_eq!(session_inner(&again)?, inner, "encode(decode(x)) == x");
    }
    Ok(())
}

#[test]
fn session_layout_fails_closed() -> Result<(), Error> {
    let (a, b) = conversation()?;
    for s in [&a, &b] {
        let inner = session_inner(s)?;
        let header_len_at = 1 + 32 + AD_PREFIX_LEN;
        let header_len = usize::from(u16::from_be_bytes([
            inner.get(header_len_at).copied().unwrap_or(0),
            inner.get(header_len_at + 1).copied().unwrap_or(0),
        ]));
        let pickle_len_at = header_len_at + 2 + header_len;
        for role in [0u8, 3, 0xFF] {
            rejected(import_session(&put(&inner, 0, &[role])), "role");
        }
        for (what, at) in [
            ("initiator identity type", 1 + 32),
            ("responder identity type", 1 + 32 + wire::IDENTITY_KEY_LEN),
            ("kem type", 1 + 32 + 2 * wire::IDENTITY_KEY_LEN),
            ("header kind", header_len_at + 2 + 3),
            (
                "header ek type",
                header_len_at + 2 + 4 + wire::SIGNED_IDENTITY_LEN,
            ),
        ] {
            rejected(import_session(&put(&inner, at, &[0x7F])), what);
        }
        // The header's sender is not the aad's initiator.
        rejected(
            import_session(&put(&inner, 1 + 32 + 1, &[0x55; 4])),
            "aad initiator differs from the header sender",
        );
        for len in [0u16, 1742, 1744, 1746, 1748, u16::MAX] {
            rejected(
                import_session(&put(&inner, header_len_at, &len.to_be_bytes())),
                "header length",
            );
        }
        let over = u32::try_from(MAX_PICKLE_LEN + 1).unwrap_or(u32::MAX);
        rejected(
            import_session(&put(&inner, pickle_len_at, &over.to_be_bytes())),
            "pickle over bound",
        );
        // A pickle vodozemac refuses (valid JSON, wrong shape; and not JSON).
        let prefix = inner.get(..pickle_len_at).unwrap_or_default();
        for pickle in [&b"{}"[..], b"[1,2,3]", b"not json", b""] {
            let len = u32::try_from(pickle.len()).unwrap_or(0).to_be_bytes();
            rejected(
                import_session(&[prefix, &len, pickle].concat()),
                "bad pickle",
            );
        }
        rejected(
            import_session(&[inner.as_slice(), &[0]].concat()),
            "trailing byte",
        );
        for len in 0..inner.len() {
            rejected(
                import_session(inner.get(..len).unwrap_or_default()),
                "truncation",
            );
        }
    }
    Ok(())
}

#[test]
fn envelopes_differ_per_export_and_only_by_the_nonce() -> Result<(), Error> {
    let bob = A::generate(&mut rng(0x46))?;
    let one = bob.export(&mut rng(7), &key())?;
    let two = bob.export(&mut rng(8), &key())?;
    assert_ne!(one, two);
    assert_eq!(one.len(), two.len());
    assert_eq!(
        one.get(..4),
        Some(&wire::header(wire::KIND_ACCOUNT_ENVELOPE)[..])
    );
    Ok(())
}

/// Splices `count` entries made by `entry(i)` in place of an empty section's u16 count at
/// `at`.
fn with_entries(
    inner: &[u8],
    at: usize,
    count: usize,
    entry: impl Fn(usize) -> Vec<u8>,
) -> Vec<u8> {
    let mut out = inner.get(..at).unwrap_or_default().to_vec();
    out.extend_from_slice(&u16::try_from(count).unwrap_or(u16::MAX).to_be_bytes());
    for i in 0..count {
        out.extend_from_slice(&entry(i));
    }
    out.extend_from_slice(inner.get(at + 2..).unwrap_or_default());
    out
}

#[test]
fn counts_over_bounds_are_rejected_even_with_the_data_present() -> Result<(), Error> {
    let fresh = A::generate(&mut rng(0x47))?;
    let inner = account_inner(&fresh)?;
    let ascending32 = |i: usize| {
        let mut e = [0u8; 32];
        if let Some(dst) = e.get_mut(..8) {
            dst.copy_from_slice(&(i as u64).to_be_bytes());
        }
        e.to_vec()
    };
    // Entries well above next_id would also fail; keep ids below it by raising next_id.
    let raised = put(&inner, NEXT_ID_AT, &u32::MAX.to_be_bytes());
    let id_entry = |len: usize| {
        move |i: usize| {
            let mut e = (0x4000_0000 + u32::try_from(i).unwrap_or(0))
                .to_be_bytes()
                .to_vec();
            e.extend(std::iter::repeat_n(7u8, len));
            e
        }
    };
    for (what, at, max, entry) in [
        (
            "replay",
            REPLAY_COUNT_AT,
            MAX_REPLAY_ENTRIES,
            Box::new(ascending32) as Box<dyn Fn(usize) -> Vec<u8>>,
        ),
        (
            "opk",
            OPK_COUNT_AT,
            MAX_ONE_TIME_KEYS,
            Box::new(id_entry(32)),
        ),
        (
            "pq",
            OPK_COUNT_AT + 2,
            MAX_ONE_TIME_KEYS,
            Box::new(id_entry(64)),
        ),
    ] {
        // At the bound the data is accepted; one over it is not.
        assert!(
            import_account(&with_entries(&raised, at, max, &entry)).is_ok(),
            "{what} at bound"
        );
        rejected(
            import_account(&with_entries(&raised, at, max + 1, &entry)),
            what,
        );
    }
    Ok(())
}
