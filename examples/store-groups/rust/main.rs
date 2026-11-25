//! Task `store-groups`: persist a client and a group as encrypted envelopes, and recover from
//! a crash that left a commit unresolved.

use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};
use lunecrypto::{Error, aead};

fn main() -> Result<(), Error> {
    // The storage key is the application's. Keep it apart from the envelopes.
    let storage_key = aead::generate_key()?;

    let alice = Client::generate(b"alice")?;
    let mut bob = Client::generate(b"bob")?;
    // Fingerprints as each member got them from the directory (see task `create-group`).
    let (alice_fp, bob_fp) = (alice.fingerprint()?, bob.fingerprint()?);

    // Bob stores his client after making key packages, so they survive a restart.
    let bob_package = bob
        .key_packages(1)?
        .into_iter()
        .next()
        .ok_or(Error::Rejected)?;
    let bob_client_envelope = bob.export(&storage_key)?;

    let mut alice_group = Group::create(&alice)?;
    let out = alice_group.add(&[TrustedKeyPackage::verify(
        parse_key_package(&bob_package)?,
        &bob_fp,
    )?])?;
    // Alice stores the group before she sends the commit and the Welcome. The commit is part
    // of the stored state while it is pending.
    let alice_envelope = alice_group.export(&storage_key)?;
    // -- crash here: Alice's process dies after storing and before she heard from the server --
    let mut alice_group = Group::import(&storage_key, &alice_envelope)?;
    // On reload, a pending commit means "ask the delivery service which commit won this epoch".
    assert!(alice_group.has_pending_commit());
    // It accepted hers, so she confirms, and Bob (who got the Welcome) joins at the same epoch.
    alice_group.confirm_commit()?;
    let mut bob = Client::import(&storage_key, &bob_client_envelope)?;
    let mut pending = bob.join(out.welcome().ok_or(Error::Rejected)?)?;
    let bob_group = pending.accept(&mut bob, &alice_fp)?;
    // Bob stores the client (the key package is spent) and the new group.
    let bob_client_envelope = bob.export(&storage_key)?;
    let bob_envelope = bob_group.export(&storage_key)?;
    assert_eq!(
        bob_group.epoch_authenticator(),
        alice_group.epoch_authenticator()
    );

    // After a restart both come back and the group goes on.
    let mut bob_group = Group::import(&storage_key, &bob_envelope)?;
    let message = alice_group.encrypt(b"welcome back")?;
    // Store after every encrypt and process, so a restored copy never repeats message keys.
    let alice_envelope = alice_group.export(&storage_key)?;
    let Processed::Application { plaintext, .. } = bob_group.process(&message)? else {
        return Err(Error::Rejected);
    };
    assert_eq!(plaintext.expose_secret(), b"welcome back");
    let bob_envelope = bob_group.export(&storage_key)?;

    // A conflict and a crash: both commit from the same epoch, the delivery service accepts
    // Alice's, and Bob crashes with his own commit pending.
    let mut alice_group = Group::import(&storage_key, &alice_envelope)?;
    let alice_commit = alice_group.self_update()?;
    let mut bob_group = Group::import(&storage_key, &bob_envelope)?;
    bob_group.self_update()?;
    let bob_envelope = bob_group.export(&storage_key)?;
    let mut bob_group = Group::import(&storage_key, &bob_envelope)?;
    // Bob asks which commit won: not his. He discards it and processes the winner.
    assert!(bob_group.has_pending_commit());
    bob_group.discard_commit()?;
    let Processed::Commit(_view) = bob_group.process(alice_commit.commit())? else {
        return Err(Error::Rejected);
    };
    // A staged commit is not stored: export refuses until it is merged or discarded. After a
    // crash here, the previous export plus the same message from the delivery service is the
    // recovery.
    assert_eq!(
        bob_group.export(&storage_key).map(|_| ()),
        Err(Error::InvalidParameter)
    );
    bob_group.merge_staged(&[])?;
    alice_group.confirm_commit()?;
    assert_eq!(
        bob_group.epoch_authenticator(),
        alice_group.epoch_authenticator()
    );

    // A wrong key, a modified envelope, or a group envelope given to `Client::import` (and the
    // reverse) gives `Rejected` and nothing more.
    let other_key = aead::generate_key()?;
    assert_eq!(
        Group::import(&other_key, &bob_envelope).map(|_| ()),
        Err(Error::Rejected)
    );
    assert_eq!(
        Client::import(&storage_key, &bob_envelope).map(|_| ()),
        Err(Error::Rejected)
    );
    assert_eq!(
        Group::import(&storage_key, &bob_client_envelope).map(|_| ()),
        Err(Error::Rejected)
    );
    println!("store-groups: ok");
    Ok(())
}
