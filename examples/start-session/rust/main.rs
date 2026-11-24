//! Task `start-session`: PQXDH from a prekey bundle, then a Double Ratchet conversation.

use lunecrypto::Error;
use lunecrypto::session::{
    Account, Bundle, Session, TrustedIdentity, identity_fingerprint, message_session_id,
};

fn main() -> Result<(), Error> {
    let alice = Account::generate()?;
    let mut bob = Account::generate()?;
    let published = bob.bundles(3)?;
    // Bob's fingerprint, as Alice got it out of band (see task `publish-prekeys`).
    let expected = identity_fingerprint(bob.identity_key());

    // Alice parses a bundle from the server and trusts its identity only once its
    // fingerprint matches the one she verified; otherwise she stops.
    let first_bundle = published.first().ok_or(Error::Rejected)?;
    let bundle = Bundle::parse(first_bundle)?;
    if identity_fingerprint(bundle.identity_key()) != expected {
        return Err(Error::Rejected);
    }
    let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    let (mut alice_session, first) = Session::initiate(&alice, &bundle, &trusted, b"hello bob")?;

    // Until Alice has heard back, each message she sends is an initial message: it carries the
    // key-agreement header, so any of them can start the session at Bob's end, in any order.
    let second = alice_session.encrypt(b"are you there?")?;
    assert_eq!(message_session_id(&first)?, alice_session.session_id());

    // Bob accepts the second message first. Accepting spends the one-time keys.
    let accepted = bob.accept(&second)?;
    assert_eq!(accepted.plaintext.expose_secret(), b"are you there?");
    // He checks who wrote it before acting on it.
    assert_eq!(&accepted.peer, alice.identity_key());
    let mut bob_session = accepted.session;
    // The late first message still decrypts, on the session he just got.
    assert_eq!(bob_session.decrypt(&first)?.expose_secret(), b"hello bob");

    // Bob replies; from Alice's first decrypt on, both sides send normal messages.
    let reply = bob_session.encrypt(b"yes")?;
    assert_eq!(alice_session.decrypt(&reply)?.expose_secret(), b"yes");
    let next = alice_session.encrypt(b"great")?;
    assert_eq!(bob_session.decrypt(&next)?.expose_secret(), b"great");

    // A modified message, or a replay of one, gives `Rejected` and nothing more.
    assert_eq!(bob_session.decrypt(&next).map(|_| ()), Err(Error::Rejected));
    println!("start-session: ok");
    Ok(())
}
