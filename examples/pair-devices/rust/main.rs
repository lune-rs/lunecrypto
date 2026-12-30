//! Task `pair-devices`: two devices that share a 48-byte secret agree on keys, confirm each
//! other and reconnect later (HPKE PSK mode, ML-KEM-1024).

use lunecrypto::pairing::{self, Confirmed, Exchange, Responder};
use lunecrypto::{Error, aead, hash};

/// The application's transcript: the public key, the message, the names of the initiating
/// and the responding device (in that order), both sides' nonces and `psk_id`, each with its
/// length. Its hash is what both sides bind. Without the names, a device that can take both
/// roles can be relayed into pairing with itself.
fn transcript(
    public: &[u8],
    message: &[u8],
    devices: [&[u8]; 2],
    nonces: [&[u8]; 2],
    psk_id: &[u8],
) -> [u8; 64] {
    let [initiator, responder] = devices;
    let mut bytes = b"example pairing v1".to_vec();
    for part in [
        public, message, initiator, responder, nonces[0], nonces[1], psk_id,
    ] {
        bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    hash::sha512::digest(&bytes)
}

/// Both sides bind the hash, send each other their tag and check it.
fn confirm(
    initiator: Exchange,
    responder: Exchange,
    transcript_hash: &[u8; 64],
) -> Result<(Confirmed, Confirmed), Error> {
    let initiator = initiator.bind_transcript(transcript_hash)?;
    let responder = responder.bind_transcript(transcript_hash)?;
    let initiator_tag = initiator.confirmation_tag();
    let responder_tag = responder.confirmation_tag();
    Ok((
        initiator.confirm(&responder_tag)?,
        responder.confirm(&initiator_tag)?,
    ))
}

fn main() -> Result<(), Error> {
    let psk_id = b"desktop-1";
    let context = b"example protocol v1";

    // The responder shows its public key and a one-time secret (a QR code); the initiator
    // reads both. The nonces are the application's.
    let secret = pairing::generate_one_time_secret()?;
    let responder = Responder::generate()?;
    let public = responder.public_key();
    let nonces: [&[u8]; 2] = [b"initiator nonce", b"responder nonce"];
    // The initiating and the responding device. Each side fills in its own role from its own
    // identity, and the other from the device it expects.
    let devices: [&[u8]; 2] = [b"phone-7", b"desktop-1"];

    // The initiator sends one message of 1572 bytes; the responder reads it once.
    let (message, initiator) = pairing::initiate(&public, &secret, psk_id, context)?;
    assert_eq!(message.len(), 1572);
    let responder = responder.respond(&message, &secret, psk_id, context)?;

    let hash = transcript(public.as_bytes(), &message, devices, nonces, psk_id);
    let (initiator, responder) = confirm(initiator, responder, &hash)?;

    // In a first pairing, both sides show a code made from the comparison secret, and use
    // no key until the user accepted it.
    assert_eq!(initiator.comparison_secret(), responder.comparison_secret());

    // Then the direction keys protect data.
    let sealed = aead::seal(initiator.send_key(), b"hello", b"")?;
    let opened = aead::open(responder.receive_key(), &sealed, b"")?;
    assert_eq!(opened.expose_secret(), b"hello");

    // Later: a reconnect, with a new responder and the saved key both kept.
    let again = Responder::generate()?;
    let public = again.public_key();
    let (message, initiator_again) =
        pairing::initiate_reconnect(&public, initiator.saved_key(), psk_id, context)?;
    let responder_again =
        again.respond_reconnect(&message, responder.saved_key(), psk_id, context)?;
    let hash = transcript(public.as_bytes(), &message, devices, nonces, psk_id);
    let (initiator_again, responder_again) = confirm(initiator_again, responder_again, &hash)?;
    assert_eq!(initiator_again.send_key(), responder_again.receive_key());

    // A wrong secret is no error when the message is read: it fails at `confirm`.
    let responder = Responder::generate()?;
    let public = responder.public_key();
    let (message, initiator) = pairing::initiate(&public, &secret, psk_id, context)?;
    let wrong = pairing::generate_one_time_secret()?;
    let responder = responder.respond(&message, &wrong, psk_id, context)?;
    let hash = transcript(public.as_bytes(), &message, devices, nonces, psk_id);
    assert_eq!(
        confirm(initiator, responder, &hash).map(|_| ()),
        Err(Error::Rejected)
    );
    println!("pair-devices: ok");
    Ok(())
}
