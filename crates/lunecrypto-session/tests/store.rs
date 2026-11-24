//! Account and session envelopes v1 (step 4, D74) through the public API: round trips that
//! keep working, and every envelope-level failure is `Rejected`.

mod support;

use lunecrypto_core::Error;
use lunecrypto_core::aead::XChaCha20Poly1305Key;
use lunecrypto_session::{Account, Bundle, Session, TrustedIdentity};
use lunecrypto_testkit::rng::FixedRng;
use support::{FailAfter, Rustcrypto};

type A = Account<Rustcrypto>;
type S = Session<Rustcrypto>;
type B = Bundle<Rustcrypto>;

fn rng(tag: u8) -> FixedRng {
    FixedRng::new([tag; 32])
}

fn key(tag: u8) -> XChaCha20Poly1305Key {
    XChaCha20Poly1305Key::from_bytes([tag; 32])
}

fn trusted(account: &A) -> TrustedIdentity {
    TrustedIdentity::from_verified(*account.identity_key())
}

fn rejected<T>(got: Result<T, Error>, what: &str) {
    assert_eq!(got.map(|_| ()), Err(Error::Rejected), "{what}");
}

/// Every single-bit flip, every truncation, a trailing byte and a wrong key are refused.
fn assert_envelope_tamper_rejected<T>(
    envelope: &[u8],
    import: impl Fn(&XChaCha20Poly1305Key, &[u8]) -> Result<T, Error>,
) {
    let k = key(0x11);
    assert!(import(&k, envelope).is_ok());
    rejected(import(&key(0x12), envelope), "wrong key");
    rejected(import(&k, &[envelope, &[0]].concat()), "trailing byte");
    for len in 0..envelope.len() {
        rejected(
            import(&k, envelope.get(..len).unwrap_or_default()),
            "truncation",
        );
    }
    for at in 0..envelope.len() {
        for bit in [0x01u8, 0x80] {
            let mut bad = envelope.to_vec();
            if let Some(b) = bad.get_mut(at) {
                *b ^= bit;
            }
            rejected(import(&k, &bad), "flipped bit");
        }
    }
}

#[test]
fn envelope_tampering_and_kind_confusion_are_rejected() -> Result<(), Error> {
    let k = key(0x11);
    let mut brng = rng(0x51);
    let mut arng = rng(0x52);
    let mut bob = A::generate(&mut brng)?;
    let alice = A::generate(&mut arng)?;
    let bundle = B::parse(&bob.bundles(&mut brng, 1)?.pop().ok_or(Error::Rejected)?)?;
    let (a, m) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"x")?;
    let b = bob.accept(&m)?.session;

    let account_envelope = bob.export(&mut brng, &k)?;
    let session_envelope = a.export(&mut arng, &k)?;
    assert_envelope_tamper_rejected(&account_envelope, A::import);
    assert_envelope_tamper_rejected(&session_envelope, S::import);
    assert_envelope_tamper_rejected(&b.export(&mut brng, &k)?, S::import);

    // An account envelope is not a session envelope and the reverse, with the kind byte as
    // written or relabelled (the header is the box's aad, so a relabel fails the tag).
    rejected(
        S::import(&k, &account_envelope),
        "account given to Session::import",
    );
    rejected(
        A::import(&k, &session_envelope),
        "session given to Account::import",
    );
    let mut relabelled = account_envelope.clone();
    if let Some(b) = relabelled.get_mut(3) {
        *b = 0x04;
    }
    rejected(S::import(&k, &relabelled), "relabelled account");
    let mut relabelled = session_envelope.clone();
    if let Some(b) = relabelled.get_mut(3) {
        *b = 0x05;
    }
    rejected(A::import(&k, &relabelled), "relabelled session");
    // Other session objects are not envelopes either.
    rejected(A::import(&k, &m), "an initial message");
    rejected(S::import(&k, &bob.last_resort_bundle()), "a bundle");
    Ok(())
}

#[test]
fn an_imported_account_accepts_against_the_same_bundles() -> Result<(), Error> {
    let k = key(0x11);
    let mut brng = rng(0x53);
    let mut arng = rng(0x54);
    let mut bob = A::generate(&mut brng)?;
    let alice = A::generate(&mut arng)?;
    let bundles = bob.bundles(&mut brng, 3)?;
    let last_resort = bob.last_resort_bundle();
    bob.rotate_signed_prekeys(&mut brng)?;

    // One one-time and one last-resort message accepted before the export.
    let mut messages = Vec::new();
    for bytes in bundles.iter().chain(std::iter::once(&last_resort)) {
        let bundle = B::parse(bytes)?;
        let (_s, m) = S::initiate(
            &mut arng,
            &alice,
            &bundle,
            &trusted(&bob),
            bytes.get(..8).unwrap_or_default(),
        )?;
        messages.push(m);
    }
    let (first, rest) = messages.split_first().ok_or(Error::Rejected)?;
    let last = rest.last().ok_or(Error::Rejected)?;
    bob.accept(first)?;
    bob.accept(last)?;

    let mut restored = A::import(&k, &bob.export(&mut brng, &k)?)?;
    assert_eq!(restored.identity_key(), bob.identity_key());
    assert_eq!(
        restored.last_resort_bundle(),
        bob.last_resort_bundle(),
        "generations and signatures"
    );
    assert_eq!(restored.needs_rotation(), bob.needs_rotation());
    // Consumed keys and the replay set survived: both replays are refused.
    rejected(restored.accept(first), "consumed one-time keys");
    rejected(
        restored.accept(last),
        "replay set of the previous generation",
    );
    // The unused one-time bundles still work, under the restored account.
    for m in rest.iter().take(2) {
        restored.accept(m)?;
    }
    // New bundles continue the id sequence (no id reuse after import).
    let fresh = restored.bundles(&mut brng, 1)?;
    let fresh = B::parse(fresh.first().ok_or(Error::Rejected)?)?;
    let (_s, m) = S::initiate(&mut arng, &alice, &fresh, &trusted(&restored), b"new")?;
    assert_eq!(restored.accept(&m)?.plaintext.expose_secret(), b"new");
    Ok(())
}

#[test]
fn sessions_exported_mid_conversation_continue_on_both_sides() -> Result<(), Error> {
    let k = key(0x11);
    for one_time in [true, false] {
        let mut brng = rng(0x55);
        let mut arng = rng(0x56);
        let mut bob = A::generate(&mut brng)?;
        let alice = A::generate(&mut arng)?;
        let bytes = if one_time {
            bob.bundles(&mut brng, 1)?.pop().ok_or(Error::Rejected)?
        } else {
            bob.last_resort_bundle()
        };
        let bundle = B::parse(&bytes)?;
        let (mut a, m1) = S::initiate(&mut arng, &alice, &bundle, &trusted(&bob), b"m1")?;
        let m2 = a.encrypt(&mut arng, b"m2")?;
        let m3 = a.encrypt(&mut arng, b"m3")?;

        // Alice before she receives; Bob right after accept.
        let mut a = S::import(&k, &a.export(&mut arng, &k)?)?;
        let mut b = S::import(&k, &bob.accept(&m2)?.session.export(&mut brng, &k)?)?;
        assert_eq!(a.session_id(), b.session_id());
        assert_eq!(b.peer_identity(), alice.identity_key());
        assert_eq!(a.peer_identity(), bob.identity_key());
        assert_eq!(b.decrypt(&m1)?.expose_secret(), b"m1");
        let m4 = a.encrypt(&mut arng, b"m4")?;
        assert_eq!(m4.get(3), Some(&0x02), "still initial-kind after import");

        // Mid-conversation, after the reply.
        let r1 = b.encrypt(&mut brng, b"r1")?;
        let mut b = S::import(&k, &b.export(&mut brng, &k)?)?;
        assert_eq!(b.decrypt(&m3)?.expose_secret(), b"m3");
        assert_eq!(b.decrypt(&m4)?.expose_secret(), b"m4");
        assert_eq!(a.decrypt(&r1)?.expose_secret(), b"r1");
        let mut a = S::import(&k, &a.export(&mut arng, &k)?)?;
        let m5 = a.encrypt(&mut arng, b"m5")?;
        assert_eq!(m5.get(3), Some(&0x03));
        assert_eq!(b.decrypt(&m5)?.expose_secret(), b"m5");
        let r2 = b.encrypt(&mut brng, b"r2")?;
        assert_eq!(a.decrypt(&r2)?.expose_secret(), b"r2");
        // A duplicate is still refused after import.
        rejected(b.decrypt(&m5), "duplicate after import");
    }
    Ok(())
}

#[test]
fn export_with_a_failing_rng_is_an_rng_error() -> Result<(), Error> {
    let k = key(0x11);
    let bob = A::generate(&mut rng(0x57))?;
    let mut failing = FailAfter {
        budget: 0,
        inner: rng(0x58),
    };
    assert_eq!(bob.export(&mut failing, &k).map(|_| ()), Err(Error::Rng));
    Ok(())
}
