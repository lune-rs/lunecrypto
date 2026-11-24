//! The only module that names the ratchet crate (boundary table, vendor row `vodozemac`).
//!
//! The adapter takes and returns plain byte arrays and lunecrypto types; no vodozemac type
//! leaves this module. Every vodozemac error becomes the one opaque `Error::Rejected`
//! (hard rule 6). The Olm configuration is `version_1` (D67: AES-256-CBC, HMAC-SHA-256
//! truncated to 8 bytes).
//!
//! Only the inner Olm `Message` bytes travel. vodozemac's PreKey envelope (which carries
//! unauthenticated `SessionKeys`) is never put on the wire: [`Ratchet::encrypt`] unwraps it,
//! and [`Ratchet::decrypt`] always decodes a normal `Message`.

use lunecrypto_core::kex::X25519SecretKey;
use lunecrypto_core::{Error, Secret, SecretVec};
use vodozemac::Curve25519PublicKey;
use vodozemac::olm::{Message, OlmMessage, Session, SessionConfig, SessionKeys, SessionPickle};
use zeroize::Zeroizing;

/// The three public keys vodozemac files a session under (D72). They feed only vodozemac's
/// internal session id; both sides build them locally, never from the wire.
#[derive(Clone, Copy)]
pub(crate) struct LocalKeys {
    /// `IK_A.x`, the initiator's X25519 identity key.
    pub(crate) identity: [u8; 32],
    /// `EK_A`, the initiator's ephemeral key.
    pub(crate) base: [u8; 32],
    /// `OPK_B`, or `SPK_B` when the bundle had no one-time prekey.
    pub(crate) one_time: [u8; 32],
}

impl LocalKeys {
    fn session_keys(&self) -> SessionKeys {
        SessionKeys {
            identity_key: Curve25519PublicKey::from_bytes(self.identity),
            base_key: Curve25519PublicKey::from_bytes(self.base),
            one_time_key: Curve25519PublicKey::from_bytes(self.one_time),
        }
    }
}

/// A writer that only counts the bytes written (sizes the pickle buffer).
struct Counter(usize);

impl std::io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// An outgoing Olm message: the inner `Message` bytes, and whether vodozemac would have
/// wrapped them as a PreKey message (the session has not yet received anything).
pub(crate) enum Outgoing {
    /// Sent before the first decrypt: the caller wraps it in the PQXDH header and box.
    Initial(Vec<u8>),
    /// Sent after the first decrypt: framed as a normal message.
    Normal(Vec<u8>),
}

/// A Double Ratchet session (vodozemac `Session`), opaque to the rest of the crate.
pub(crate) struct Ratchet(Session);

/// Alice's session after PQXDH (D25 B): her own `KDF_RK` step gave `(R1, C1)` and her
/// ratchet key `a`; this is the published RatchetInitAlice.
pub(crate) fn alice(
    root: &Secret<32>,
    chain: &Secret<32>,
    ratchet_secret: &X25519SecretKey,
    keys: &LocalKeys,
) -> Ratchet {
    Ratchet(Session::from_root_key_material(
        SessionConfig::version_1(),
        keys.session_keys(),
        *root.expose_secret(),
        *chain.expose_secret(),
        *ratchet_secret.expose_secret(),
    ))
}

/// Bob's session, built and used for the first inner decrypt in one call (D25 B).
///
/// Bob starts with root `R`, a placeholder all-zero chain and `SPK_B` as his ratchet key;
/// the first decrypt runs vodozemac's `advance`, which derives `(R1, C1)` from
/// `DH(SPK_B, a)` and drops the placeholder. The pre-advance session never leaves this
/// function: on any failure it is dropped here.
pub(crate) fn bob_first(
    root: &Secret<32>,
    spk_secret: &X25519SecretKey,
    keys: &LocalKeys,
    inner: &[u8],
) -> Result<(Ratchet, SecretVec), Error> {
    let placeholder = Zeroizing::new([0u8; 32]);
    let mut session = Session::from_root_key_material(
        SessionConfig::version_1(),
        keys.session_keys(),
        *root.expose_secret(),
        *placeholder,
        *spk_secret.expose_secret(),
    );
    let message = Message::from_bytes(inner).map_err(|_| Error::Rejected)?;
    let plaintext = session
        .decrypt(&OlmMessage::Normal(message))
        .map(SecretVec::from_vec)
        .map_err(|_| Error::Rejected)?;
    if !session.has_received_message() {
        return Err(Error::Rejected);
    }
    Ok((Ratchet(session), plaintext))
}

impl Ratchet {
    /// Whether the session has decrypted a message (vodozemac sends normal messages from
    /// then on).
    pub(crate) fn has_received(&self) -> bool {
        self.0.has_received_message()
    }

    /// Encrypts `plaintext` and returns the inner Olm `Message` bytes.
    pub(crate) fn encrypt(&mut self, plaintext: &[u8]) -> Result<Outgoing, Error> {
        match self.0.encrypt(plaintext).map_err(|_| Error::Rejected)? {
            OlmMessage::PreKey(m) => Ok(Outgoing::Initial(m.message().to_bytes())),
            OlmMessage::Normal(m) => Ok(Outgoing::Normal(m.to_bytes())),
        }
    }

    /// Decrypts inner Olm `Message` bytes. vodozemac commits the ratchet only on success,
    /// so a failure leaves the session unchanged.
    pub(crate) fn decrypt(&mut self, inner: &[u8]) -> Result<SecretVec, Error> {
        let message = Message::from_bytes(inner).map_err(|_| Error::Rejected)?;
        self.0
            .decrypt(&OlmMessage::Normal(message))
            .map(SecretVec::from_vec)
            .map_err(|_| Error::Rejected)
    }

    /// The session as vodozemac's `SessionPickle` serialized to JSON, for the session
    /// envelope (D74). The buffer is zeroized on drop and sized exactly before the JSON is
    /// written (a first pass counts the bytes), so it never reallocates and leaves no
    /// unwiped copy behind. serde_json's own internal buffers are outside this guarantee.
    pub(crate) fn pickle_json(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let pickle = self.0.pickle();
        let mut counter = Counter(0);
        serde_json::to_writer(&mut counter, &pickle).map_err(|_| Error::Rejected)?;
        let mut out = Zeroizing::new(Vec::with_capacity(counter.0));
        serde_json::to_writer(&mut *out, &pickle).map_err(|_| Error::Rejected)?;
        if out.len() != counter.0 {
            return Err(Error::Rejected);
        }
        Ok(out)
    }

    /// The inverse of [`Ratchet::pickle_json`]; anything vodozemac does not accept is
    /// `Rejected`.
    pub(crate) fn from_pickle_json(json: &[u8]) -> Result<Self, Error> {
        let pickle: SessionPickle = serde_json::from_slice(json).map_err(|_| Error::Rejected)?;
        Ok(Self(Session::from_pickle(pickle)))
    }
}
