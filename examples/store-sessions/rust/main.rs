//! Task `store-sessions`: persist an account and a session as encrypted envelopes.

use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity, identity_fingerprint};
use lunecrypto::{Error, aead};

fn main() -> Result<(), Error> {
    // The storage key is the application's. Keep it apart from the envelopes.
    let storage_key = aead::generate_key()?;

    let alice = Account::generate()?;
    let mut bob = Account::generate()?;
    let published = bob.bundles(1)?;
    // Bob's fingerprint, as Alice got it out of band (see task `publish-prekeys`).
    let expected = identity_fingerprint(bob.identity_key());
    let bundle = Bundle::parse(published.first().ok_or(Error::Rejected)?)?;
    // Trust the bundle's identity only once its fingerprint matches the verified one.
    if identity_fingerprint(bundle.identity_key()) != expected {
        return Err(Error::Rejected);
    }
    let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
    let (alice_session, first) = Session::initiate(&alice, &bundle, &trusted, b"hello")?;

    // Bob's accept spends one-time keys in his account. Store the account (replacing the old
    // copy atomically) before acting on the plaintext: a crash in between would let the same
    // message be accepted again.
    let accepted = bob.accept(&first)?;
    let account_envelope = bob.export(&storage_key)?;
    let mut bob_session = accepted.session;
    // A session is stored after every encrypt and decrypt, so a restored copy never repeats
    // message keys.
    let reply = bob_session.encrypt(b"hi")?;
    let bob_envelope = bob_session.export(&storage_key)?;

    // After a restart both come back from their envelopes and the conversation goes on.
    let restored_bob = Account::import(&storage_key, &account_envelope)?;
    assert_eq!(restored_bob.identity_key(), bob.identity_key());
    let mut restored_alice = Session::import(&storage_key, &alice_session.export(&storage_key)?)?;
    assert_eq!(restored_alice.decrypt(&reply)?.expose_secret(), b"hi");
    let mut restored_bob_session = Session::import(&storage_key, &bob_envelope)?;
    let next = restored_alice.encrypt(b"welcome back")?;
    assert_eq!(
        restored_bob_session.decrypt(&next)?.expose_secret(),
        b"welcome back"
    );

    // A wrong key, a modified envelope, or an account envelope given to `Session::import`
    // (and the reverse) gives `Rejected` and nothing more.
    let other_key = aead::generate_key()?;
    assert_eq!(
        Account::import(&other_key, &account_envelope).map(|_| ()),
        Err(Error::Rejected)
    );
    assert_eq!(
        Session::import(&storage_key, &account_envelope).map(|_| ()),
        Err(Error::Rejected)
    );
    println!("store-sessions: ok");
    Ok(())
}
