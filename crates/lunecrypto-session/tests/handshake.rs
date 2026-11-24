//! PQXDH handshake and session behaviour through the crate's public API (step 3).
//!
//! State-preservation (snapshot), low-order, replay-bound, rotation and determinism tests
//! are unit tests in `src/account.rs`, because they need crate-private state.

mod support;

use std::fmt::Write as _;

use lunecrypto_core::Error;
use lunecrypto_session::{
    Account, Bundle, IdentityKey, Primitives, Session, TrustedIdentity, identity_fingerprint,
    message_session_id,
};
use lunecrypto_testkit::rng::FixedRng;
use support::{FailAfter, Rustcrypto};

type A = Account<Rustcrypto>;
type S = Session<Rustcrypto>;
type B = Bundle<Rustcrypto>;

const KIND_AT: usize = 3;
const SPK_ID_AT: usize = 4 + 129 + 33 + 1568;
const PQ_ID_AT: usize = SPK_ID_AT + 4;
const OPK_ID_AT: usize = PQ_ID_AT + 5;

fn rng(tag: u8) -> FixedRng {
    FixedRng::new([tag; 32])
}

fn trusted(account: &A) -> TrustedIdentity {
    TrustedIdentity::from_verified(*account.identity_key())
}

fn flip(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(b) = out.get_mut(at) {
        *b ^= 0x01;
    }
    out
}

fn kind(message: &[u8]) -> Option<u8> {
    message.get(KIND_AT).copied()
}

fn bundle_bytes(bob: &mut A, brng: &mut FixedRng, one_time: bool) -> Result<Vec<u8>, Error> {
    if one_time {
        bob.bundles(brng, 1)?.pop().ok_or(Error::Rejected)
    } else {
        Ok(bob.last_resort_bundle())
    }
}

#[test]
fn out_of_order_first_messages_then_reply() -> Result<(), Error> {
    for one_time in [true, false] {
        let (mut arng, mut brng) = (rng(0x21), rng(0x22));
        let alice = A::generate(&mut arng)?;
        let mut bob = A::generate(&mut brng)?;
        let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, one_time)?)?;
        assert_eq!(bundle.identity_key(), bob.identity_key());

        let (mut a, m1) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"m1")?;
        let m2 = a.encrypt(&mut arng, b"m2")?;
        let m3 = a.encrypt(&mut arng, b"m3")?;
        assert!([&m1, &m2, &m3].iter().all(|m| kind(m) == Some(0x02)));
        assert!(m1 != m2 && m2 != m3, "a fresh box per message");

        // Bob receives 2, then 1 and 3.
        let accepted = bob.accept(&m2)?;
        assert_eq!(accepted.plaintext.expose_secret(), b"m2");
        assert_eq!(accepted.peer, *alice.identity_key());
        let mut b = accepted.session;
        assert_eq!(b.decrypt(&m1)?.expose_secret(), b"m1");
        assert_eq!(b.decrypt(&m3)?.expose_secret(), b"m3");
        assert_eq!(b.peer_identity(), alice.identity_key());
        assert_eq!(a.peer_identity(), bob.identity_key());

        // The reply is normal-kind; after decrypting it Alice sends normal-kind too.
        let r1 = b.encrypt(&mut brng, b"r1")?;
        assert_eq!(kind(&r1), Some(0x03));
        assert_eq!(a.decrypt(&r1)?.expose_secret(), b"r1");
        let m4 = a.encrypt(&mut arng, b"m4")?;
        assert_eq!(kind(&m4), Some(0x03));
        assert_eq!(b.decrypt(&m4)?.expose_secret(), b"m4");
        let r2 = b.encrypt(&mut brng, b"r2")?;
        assert_eq!(a.decrypt(&r2)?.expose_secret(), b"r2");

        // A duplicate is refused by the ratchet; the initiator never takes initial-kind.
        assert_eq!(b.decrypt(&m1).map(|_| ()), Err(Error::Rejected));
        assert_eq!(a.decrypt(&m1).map(|_| ()), Err(Error::Rejected));
    }
    Ok(())
}

#[test]
fn message_session_id_matches_both_sides() -> Result<(), Error> {
    let (mut arng, mut brng) = (rng(0x23), rng(0x24));
    let alice = A::generate(&mut arng)?;
    let mut bob = A::generate(&mut brng)?;
    let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, true)?)?;
    let (mut a, m1) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"m1")?;
    let m2 = a.encrypt(&mut arng, b"m2")?;
    let mut b = bob.accept(&m1)?.session;
    let id = message_session_id::<Rustcrypto>(&m1)?;
    assert_eq!(id, a.session_id());
    assert_eq!(id, b.session_id());
    assert_eq!(message_session_id::<Rustcrypto>(&m2)?, id);
    let reply = b.encrypt(&mut brng, b"r")?;
    assert_eq!(
        message_session_id::<Rustcrypto>(&reply).map(|_| ()),
        Err(Error::Rejected),
        "a normal message carries no session id"
    );
    // A second session from the same parties has another id.
    let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, true)?)?;
    let (other, _) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"x")?;
    assert_ne!(other.session_id(), id);
    Ok(())
}

#[test]
fn initiate_rejects_an_untrusted_identity() -> Result<(), Error> {
    let (mut arng, mut brng) = (rng(0x25), rng(0x26));
    let alice = A::generate(&mut arng)?;
    let mut bob = A::generate(&mut brng)?;
    let carol = A::generate(&mut rng(0x27))?;
    let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, true)?)?;
    for wrong in [trusted(&carol), trusted(&alice)] {
        assert_eq!(
            S::initiate(&mut arng, &alice, &bundle, &wrong, b"x").map(|_| ()),
            Err(Error::Rejected)
        );
    }
    Ok(())
}

#[test]
fn bundle_signatures_are_mandatory() -> Result<(), Error> {
    let mut brng = rng(0x28);
    let mut bob = A::generate(&mut brng)?;
    for one_time in [true, false] {
        let good = bundle_bytes(&mut bob, &mut brng, one_time)?;
        assert!(B::parse(&good).is_ok());
        let spk_at = 4 + 129 + 4;
        let pq_at = spk_at + 33 + 64 + 4;
        let cases = [
            ("identity self-signature", 4 + 65 + 3),
            ("identity ed25519 key", 4 + 1 + 3),
            ("identity x25519 key", 4 + 33 + 3),
            ("spk id", spk_at - 1),
            ("spk bytes", spk_at + 5),
            ("spk signature", spk_at + 33 + 5),
            ("pq id", pq_at - 1),
            ("pq key bytes", pq_at + 700),
            ("pq signature", pq_at + 1569 + 5),
        ];
        for (what, at) in cases {
            assert_eq!(
                B::parse(&flip(&good, at)).map(|_| ()),
                Err(Error::Rejected),
                "{what}"
            );
        }
        if one_time {
            // The OPK is not signed (Signal's shape); its id and key are bound by the
            // initial message instead. Its type byte and flag are still checked.
            assert_eq!(
                B::parse(&flip(&good, 1872 + 4)).map(|_| ()),
                Err(Error::Rejected)
            );
        }
        let mut extended = good.clone();
        extended.push(0);
        assert_eq!(B::parse(&extended).map(|_| ()), Err(Error::Rejected));
        for len in 0..good.len() {
            assert_eq!(
                B::parse(good.get(..len).unwrap_or_default()).map(|_| ()),
                Err(Error::Rejected)
            );
        }
    }
    Ok(())
}

#[test]
fn replay_after_the_session_was_dropped_is_rejected() -> Result<(), Error> {
    for one_time in [true, false] {
        let (mut arng, mut brng) = (rng(0x29), rng(0x2A));
        let alice = A::generate(&mut arng)?;
        let mut bob = A::generate(&mut brng)?;
        let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, one_time)?)?;
        let (mut a, m1) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"m1")?;
        let m2 = a.encrypt(&mut arng, b"m2")?;
        drop(bob.accept(&m1)?);
        // The same message, and another message of the same handshake (same EK_A), are
        // refused: the one-time keys are gone, or EK_A is in the replay set.
        assert_eq!(bob.accept(&m1).map(|_| ()), Err(Error::Rejected), "replay");
        assert_eq!(
            bob.accept(&m2).map(|_| ()),
            Err(Error::Rejected),
            "same EK_A"
        );
        // A fresh handshake still works.
        let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, one_time)?)?;
        let (_a, m) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"fresh")?;
        assert_eq!(bob.accept(&m)?.plaintext.expose_secret(), b"fresh");
    }
    Ok(())
}

#[test]
fn unknown_ids_are_rejected() -> Result<(), Error> {
    let (mut arng, mut brng) = (rng(0x2B), rng(0x2C));
    let alice = A::generate(&mut arng)?;
    let mut bob = A::generate(&mut brng)?;
    let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, true)?)?;
    let (_a, m) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"x")?;
    for (what, at) in [
        ("SPK id", SPK_ID_AT + 3),
        ("PQ id", PQ_ID_AT + 3),
        ("OPK id", OPK_ID_AT + 3),
    ] {
        assert_eq!(
            bob.accept(&flip(&m, at)).map(|_| ()),
            Err(Error::Rejected),
            "{what}"
        );
    }
    // The one-time message with valid ids is still accepted.
    assert_eq!(bob.accept(&m)?.plaintext.expose_secret(), b"x");
    // A forgotten signed prekey.
    let old = B::parse(&bob.last_resort_bundle())?;
    bob.rotate_signed_prekeys(&mut brng)?;
    bob.forget_previous_signed_prekeys();
    let (_a, late) = S::initiate(&mut arng, &alice, &old, &trusted(&bob), b"late")?;
    assert_eq!(bob.accept(&late).map(|_| ()), Err(Error::Rejected));
    Ok(())
}

#[test]
fn trailing_bytes_and_box_cuts_are_rejected_end_to_end() -> Result<(), Error> {
    let (mut arng, mut brng) = (rng(0x2D), rng(0x2E));
    let alice = A::generate(&mut arng)?;
    let mut bob = A::generate(&mut brng)?;
    let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, true)?)?;
    let (mut a, m1) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"m1")?;
    let m2 = a.encrypt(&mut arng, b"m2")?;
    let n = m1.len();
    let mut bad: Vec<Vec<u8>> = vec![[m1.as_slice(), &[0]].concat()];
    for cut in 1..=(n - (4 + 129 + 33 + 1568 + 4 + 4 + 5)) {
        bad.push(m1.get(..n - cut).unwrap_or_default().to_vec());
    }
    for b in &bad {
        assert_eq!(bob.accept(b).map(|_| ()), Err(Error::Rejected));
    }
    let mut b = bob.accept(&m1)?.session;
    // The same on a responder session's decrypt of a later initial-kind message.
    let m2_long = [m2.as_slice(), &[0]].concat();
    let m2_cut = m2.get(..m2.len() - 1).unwrap_or_default().to_vec();
    assert_eq!(b.decrypt(&m2_long).map(|_| ()), Err(Error::Rejected));
    assert_eq!(b.decrypt(&m2_cut).map(|_| ()), Err(Error::Rejected));
    assert_eq!(b.decrypt(&m2)?.expose_secret(), b"m2");
    // And on a normal message.
    let r = b.encrypt(&mut brng, b"r")?;
    assert_eq!(
        a.decrypt(&[r.as_slice(), &[0]].concat()).map(|_| ()),
        Err(Error::Rejected)
    );
    assert_eq!(
        a.decrypt(r.get(..r.len() - 1).unwrap_or_default())
            .map(|_| ()),
        Err(Error::Rejected)
    );
    assert_eq!(a.decrypt(&r)?.expose_secret(), b"r");
    Ok(())
}

#[test]
fn decrypt_failures_leave_the_session_usable() -> Result<(), Error> {
    let (mut arng, mut brng) = (rng(0x2F), rng(0x30));
    let alice = A::generate(&mut arng)?;
    let mut bob = A::generate(&mut brng)?;
    let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, true)?)?;
    let (mut a, m1) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"m1")?;
    let mut b = bob.accept(&m1)?.session;
    let r = b.encrypt(&mut brng, b"r")?;
    for at in [4, 10, r.len() / 2, r.len() - 1] {
        assert_eq!(a.decrypt(&flip(&r, at)).map(|_| ()), Err(Error::Rejected));
    }
    for garbage in [
        &b""[..],
        &[1, 0, 4],
        &[1, 0, 4, 3],
        &[1, 0, 4, 9, 0],
        &[2, 0, 4, 3, 0],
    ] {
        assert_eq!(a.decrypt(garbage).map(|_| ()), Err(Error::Rejected));
        assert_eq!(b.decrypt(garbage).map(|_| ()), Err(Error::Rejected));
    }
    assert_eq!(a.decrypt(&r)?.expose_secret(), b"r");
    // An initial-kind message of another session is refused by the responder.
    let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, true)?)?;
    let (_other, foreign) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"f")?;
    assert_eq!(b.decrypt(&foreign).map(|_| ()), Err(Error::Rejected));
    Ok(())
}

#[test]
fn a_failing_rng_gives_rng_error_and_changes_nothing() -> Result<(), Error> {
    let mut brng = rng(0x31);
    let mut bob = A::generate(&mut brng)?;
    let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, true)?)?;
    let alice = A::generate(&mut rng(0x32))?;
    // Account::generate draws 4 + 32 + 32 + 32 + 64 bytes.
    for budget in [0, 3, 4, 50, 100, 163] {
        let mut failing = FailAfter {
            budget,
            inner: rng(0x33),
        };
        assert_eq!(
            A::generate(&mut failing).map(|_| ()),
            Err(Error::Rng),
            "{budget}"
        );
    }
    // initiate draws EK_A (32), the ML-KEM randomness (32), `a` (32) and the nonce (24).
    for budget in [0, 31, 32, 63, 64, 95, 96, 119] {
        let mut failing = FailAfter {
            budget,
            inner: rng(0x34),
        };
        assert_eq!(
            S::initiate(&mut failing, &alice, &bundle, &trusted(&bob), b"x").map(|_| ()),
            Err(Error::Rng),
            "budget {budget}"
        );
    }
    let mut enough = FailAfter {
        budget: 120,
        inner: rng(0x34),
    };
    let (_a, m) = S::initiate(&mut enough, &alice, &bundle, &trusted(&bob), b"x")?;
    // Nothing was consumed on Bob's side by the failed attempts.
    assert_eq!(bob.accept(&m)?.plaintext.expose_secret(), b"x");
    Ok(())
}

#[test]
fn identity_keys_and_fingerprints() -> Result<(), Error> {
    let bob = A::generate(&mut rng(0x35))?;
    let key = *bob.identity_key();
    assert_eq!(IdentityKey::from_bytes(key.as_bytes()), Ok(key));
    assert_eq!(key.as_bytes().first(), Some(&0x03));
    assert_eq!(
        IdentityKey::from_bytes(&[0u8; 65]).map(|_| ()),
        Err(Error::Rejected)
    );
    assert_eq!(
        IdentityKey::from_bytes(&key.as_bytes()[..64]).map(|_| ()),
        Err(Error::Rejected)
    );
    let fp = identity_fingerprint::<Rustcrypto>(&key);
    let mut input = b"lunecrypto-pqxdh-v1 fingerprint".to_vec();
    input.extend_from_slice(key.as_bytes());
    assert_eq!(
        fp,
        <<Rustcrypto as Primitives>::Sha256 as lunecrypto_core::hash::Hash>::digest(&input)
    );
    let other = A::generate(&mut rng(0x36))?;
    assert_ne!(identity_fingerprint::<Rustcrypto>(other.identity_key()), fp);
    Ok(())
}

#[test]
fn debug_output_never_shows_the_plaintext() -> Result<(), Error> {
    const SENTINEL: &[u8] = b"SENTINEL-PLAINTEXT-7f3a";
    let (mut arng, mut brng) = (rng(0x37), rng(0x38));
    let alice = A::generate(&mut arng)?;
    let mut bob = A::generate(&mut brng)?;
    let bundle = B::parse(&bundle_bytes(&mut bob, &mut brng, true)?)?;
    let (a, m) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), SENTINEL)?;
    let accepted = bob.accept(&m)?;
    assert_eq!(accepted.plaintext.expose_secret(), SENTINEL);
    let log = format!("{accepted:?} {a:?} {bob:?} {alice:?} {bundle:?}");
    assert!(!log.contains("SENTINEL"));
    let hex = SENTINEL.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    });
    assert!(!log.contains(&hex));
    assert!(log.contains("[redacted]"));
    Ok(())
}
