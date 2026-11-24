//! Task `publish-prekeys`: a responder creates an account and publishes prekey bundles, and
//! an initiator checks one before trusting it.

use lunecrypto::Error;
use lunecrypto::session::{Account, Bundle, TrustedIdentity, identity_fingerprint};

fn main() -> Result<(), Error> {
    // Bob creates his account once and keeps it (see task `store-sessions`).
    let mut bob = Account::generate()?;

    // He publishes a batch of one-time bundles. A server stores them as opaque bytes and hands
    // out each one once; every bundle uses a fresh one-time key, spent when its message arrives.
    let one_time = bob.bundles(10)?;
    assert_eq!(one_time.len(), 10);
    let [first, second, ..] = one_time.as_slice() else {
        return Err(Error::Rejected);
    };
    // And one last-resort bundle for when the one-time ones run out. It has no one-time key, so
    // messages to it are replay-checked by the account instead.
    let last_resort = bob.last_resort_bundle();
    assert!(last_resort.len() < first.len());

    // Bob's fingerprint travels out of band: read aloud, scanned from a screen, ...
    let fingerprint = identity_fingerprint(bob.identity_key());

    // Alice fetched a bundle from the server. Parsing checks its three signatures, not whose
    // they are.
    let bundle = Bundle::parse(first)?;
    assert_eq!(identity_fingerprint(bundle.identity_key()), fingerprint);
    // Only after that comparison does she mark the identity as verified.
    let _trusted = TrustedIdentity::from_verified(*bundle.identity_key());

    // A modified bundle is refused, with no detail.
    let mut modified = second.clone();
    if let Some(byte) = modified.get_mut(10) {
        *byte ^= 1;
    }
    assert_eq!(Bundle::parse(&modified).map(|_| ()), Err(Error::Rejected));

    // Rotate the signed prekey now and then, and when `needs_rotation` says so.
    assert!(!bob.needs_rotation());
    bob.rotate_signed_prekeys()?;
    println!("publish-prekeys: ok");
    Ok(())
}
