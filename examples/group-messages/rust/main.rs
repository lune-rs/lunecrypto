//! Task `group-messages`: send and receive in a group, add a member through the merge gate,
//! rotate keys, remove a member and resolve a conflicting commit.

use lunecrypto::Error;
use lunecrypto::mls::{Client, Group, Member, Processed, TrustedKeyPackage, parse_key_package};

/// Receives one commit, which must be a commit.
fn receive_commit(group: &mut Group, commit: &[u8]) -> Result<lunecrypto::mls::CommitView, Error> {
    match group.process(commit)? {
        Processed::Commit(view) => Ok(view),
        Processed::Application { .. } | Processed::Proposal { .. } => Err(Error::Rejected),
    }
}

fn main() -> Result<(), Error> {
    let alice = Client::generate(b"alice")?;
    let mut bob = Client::generate(b"bob")?;
    let mut carol = Client::generate(b"carol")?;
    // Fingerprints as each member got them from the directory (see task `create-group`).
    let (alice_fp, bob_fp, carol_fp) = (
        alice.fingerprint()?,
        bob.fingerprint()?,
        carol.fingerprint()?,
    );

    // Alice and Bob form a group.
    let bob_package = bob
        .key_packages(1)?
        .into_iter()
        .next()
        .ok_or(Error::Rejected)?;
    let mut alice_group = Group::create(&alice)?;
    let out = alice_group.add(&[TrustedKeyPackage::verify(
        parse_key_package(&bob_package)?,
        &bob_fp,
    )?])?;
    alice_group.confirm_commit()?;
    let mut pending = bob.join(out.welcome().ok_or(Error::Rejected)?)?;
    let mut bob_group = pending.accept(&mut bob, &alice_fp)?;

    // Messages go both ways. Each member stores its state after every call that changes it.
    let message = alice_group.encrypt(b"hello bob")?;
    let Processed::Application { sender, plaintext } = bob_group.process(&message)? else {
        return Err(Error::Rejected);
    };
    assert_eq!(sender.fingerprint(), alice_fp);
    assert_eq!(plaintext.expose_secret(), b"hello bob");
    let reply = bob_group.encrypt(b"hello alice")?;
    let Processed::Application { plaintext, .. } = alice_group.process(&reply)? else {
        return Err(Error::Rejected);
    };
    assert_eq!(plaintext.expose_secret(), b"hello alice");

    // Bob adds Carol. Alice stages the commit, sees that it adds a member, and merges it only
    // with Carol's fingerprint from the directory. Without it, the commit stays staged.
    let carol_package = carol
        .key_packages(1)?
        .into_iter()
        .next()
        .ok_or(Error::Rejected)?;
    let add = bob_group.add(&[TrustedKeyPackage::verify(
        parse_key_package(&carol_package)?,
        &carol_fp,
    )?])?;
    let view = receive_commit(&mut alice_group, add.commit())?;
    assert_eq!(view.added().len(), 1);
    assert_eq!(alice_group.merge_staged(&[]), Err(Error::Rejected));
    alice_group.merge_staged(&[carol_fp])?;
    bob_group.confirm_commit()?;
    let mut pending = carol.join(add.welcome().ok_or(Error::Rejected)?)?;
    let mut carol_group = pending.accept(&mut carol, &bob_fp)?;
    assert_eq!(
        carol_group.epoch_authenticator(),
        alice_group.epoch_authenticator()
    );

    // Alice rotates her keys. Bob and Carol merge the update; no list is needed for a plain
    // key update.
    let update = alice_group.self_update()?;
    for group in [&mut bob_group, &mut carol_group] {
        receive_commit(group, update.commit())?;
        group.merge_staged(&[])?;
    }
    alice_group.confirm_commit()?;
    assert_eq!(bob_group.epoch(), alice_group.epoch());

    // Two members commit from the same epoch. The delivery service accepted Alice's; Bob's
    // commit lost, so he discards it and processes the winner.
    let alice_commit = alice_group.self_update()?;
    let _bob_commit = bob_group.self_update()?;
    bob_group.discard_commit()?;
    for group in [&mut bob_group, &mut carol_group] {
        receive_commit(group, alice_commit.commit())?;
        group.merge_staged(&[])?;
    }
    alice_group.confirm_commit()?;
    assert_eq!(bob_group.epoch(), alice_group.epoch());

    // Alice removes Carol, whose leaf index the member list shows. Carol learns it from the
    // commit and is out; Bob merges it too.
    let carol_leaf = alice_group
        .members()?
        .iter()
        .find(|member| member.fingerprint() == carol_fp)
        .map(Member::leaf_index)
        .ok_or(Error::Rejected)?;
    let removal = alice_group.remove(&[carol_leaf])?;
    let view = receive_commit(&mut carol_group, removal.commit())?;
    assert!(view.removes_self());
    carol_group.merge_staged(&[])?;
    assert!(!carol_group.is_active());
    receive_commit(&mut bob_group, removal.commit())?;
    bob_group.merge_staged(&[])?;
    alice_group.confirm_commit()?;
    assert_eq!(alice_group.members()?.len(), 2);
    assert_eq!(
        bob_group.epoch_authenticator(),
        alice_group.epoch_authenticator()
    );
    println!("group-messages: ok");
    Ok(())
}
