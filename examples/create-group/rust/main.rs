//! Task `create-group`: create an MLS group, add two members whose key packages were checked
//! against a directory, and join through a Welcome after checking the inviter and the roster.

use std::collections::BTreeMap;

use lunecrypto::Error;
use lunecrypto::mls::{Client, Group, Member, TrustedKeyPackage, parse_key_package};

/// A stand-in for the directory the members trust: identity to fingerprint, filled when each
/// person enrolls and read through a channel the delivery service cannot change (in person, a
/// signed list, a verified profile). It is never filled from the key packages and Welcomes
/// that arrive over the network.
type Directory = BTreeMap<Vec<u8>, [u8; 32]>;

fn lookup(directory: &Directory, identity: &[u8]) -> Result<[u8; 32], Error> {
    directory.get(identity).copied().ok_or(Error::Rejected)
}

/// Whether every member a Welcome lists is in the directory with that very fingerprint.
fn roster_matches(directory: &Directory, members: &[Member]) -> bool {
    members.iter().all(|member| {
        lookup(directory, member.identity()).is_ok_and(|expected| expected == member.fingerprint())
    })
}

fn main() -> Result<(), Error> {
    let alice = Client::generate(b"alice")?;
    let mut bob = Client::generate(b"bob")?;
    let mut carol = Client::generate(b"carol")?;

    // Enrollment: each person's fingerprint goes into the directory (here, read off their own
    // client at the moment they sign up).
    let mut directory = Directory::new();
    for client in [&alice, &bob, &carol] {
        directory.insert(client.identity().to_vec(), client.fingerprint()?);
    }

    // Bob and Carol publish key packages to a server, which hands each out once. Store each
    // client's `export` after making key packages (see task `store-groups`).
    let bob_package = bob
        .key_packages(1)?
        .into_iter()
        .next()
        .ok_or(Error::Rejected)?;
    let carol_package = carol
        .key_packages(1)?
        .into_iter()
        .next()
        .ok_or(Error::Rejected)?;

    // Alice creates the group. She trusts a key package only when its fingerprint matches the
    // directory's; a key package a server swapped in has another fingerprint and is refused.
    let mut group = Group::create(&alice)?;
    assert_eq!(
        TrustedKeyPackage::verify(
            parse_key_package(&bob_package)?,
            &lookup(&directory, b"carol")?
        )
        .map(|_| ()),
        Err(Error::Rejected)
    );
    let bob_trusted = TrustedKeyPackage::verify(
        parse_key_package(&bob_package)?,
        &lookup(&directory, b"bob")?,
    )?;
    let carol_trusted = TrustedKeyPackage::verify(
        parse_key_package(&carol_package)?,
        &lookup(&directory, b"carol")?,
    )?;

    // One commit adds both. It is pending: Alice stores her state, sends `commit` to the
    // existing members (none yet) and `welcome` to the new ones, and applies the commit once
    // the delivery service accepted it.
    let out = group.add(&[bob_trusted, carol_trusted])?;
    group.confirm_commit()?;
    let welcome = out.welcome().ok_or(Error::Rejected)?;

    // Each joiner processes the Welcome, compares the whole roster with the directory, and
    // accepts only the inviter it expects. A joiner that checked only the inviter would trust
    // the other member on Alice's word.
    for (name, client) in [(&b"bob"[..], &mut bob), (&b"carol"[..], &mut carol)] {
        let mut pending = client.join(welcome)?;
        if !roster_matches(&directory, pending.members()) {
            return Err(Error::Rejected);
        }
        // A fingerprint that is not the inviter's is refused, and the pending join stays usable.
        let other = lookup(&directory, name)?;
        assert_eq!(
            pending.accept(client, &other).map(|_| ()),
            Err(Error::Rejected)
        );
        let joined = pending.accept(client, &lookup(&directory, b"alice")?)?;
        assert_eq!(joined.epoch_authenticator(), group.epoch_authenticator());
        assert_eq!(joined.members()?.len(), 3);
        // The joiner stores its client (the key package is spent) and the new group now.
    }
    println!("create-group: ok");
    Ok(())
}
