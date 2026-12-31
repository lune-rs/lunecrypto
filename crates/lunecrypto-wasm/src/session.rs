//! End-to-end sessions (M5): PQXDH to start a conversation from a published prekey bundle, then
//! the Double Ratchet. The classes own their state in wasm memory and zeroize it on `free()`:
//! `SessionAccount` (a party's long-term keys and prekeys), `Session` (one conversation),
//! `SessionIdentityKey` (a public identity) and `SessionBundle` (a verified prekey bundle).
//! Nothing here decides anything cryptographic: it marshals bytes to `lunecrypto::session`.
//!
//! Using an object after `free()` throws wasm-bindgen's own `Error: null pointer passed to
//! rust` (it is not a `LunecryptoError` and has no `code`); a second `free()` throws it too.
//! A call made while another call on the same object is still running (re-entrant use) is
//! refused by wasm-bindgen's borrow check with an `Error` as well.

use js_sys::{Array, Object, Reflect, Uint8Array};
use lunecrypto::session::{
    Account, Bundle, IdentityKey, Session, TrustedIdentity, identity_fingerprint,
    message_session_id,
};
use wasm_bindgen::prelude::*;

use crate::aead::XChaCha20Poly1305Key;
use crate::bytes::{input, output};
use crate::error::{js_error, length};

#[wasm_bindgen(typescript_custom_section)]
const SESSION_RESULTS: &str = r#"
/**
 * The result of `SessionAccount.accept`: the new session, the sender's identity key and the
 * first plaintext. Check `peer` against the identity you expect before acting on the
 * plaintext. The plaintext is a copy in JS memory: overwrite it (`fill(0)`) when done.
 */
export interface SessionAccepted {
  /** The new session. Free it when done. */
  session: Session;
  /** The sender's identity key. It is signed by itself: it proves nothing until compared. */
  peer: SessionIdentityKey;
  /** The first message's content (secret). */
  plaintext: Uint8Array;
}

/**
 * The result of `Session.initiate`: the new session and the first message to send to the
 * peer.
 */
export interface SessionInitiation {
  /** The new session. Free it when done. */
  session: Session;
  /** The first message, an initial message carrying the plaintext. */
  message: Uint8Array;
}
"#;

/// A party's public identity: an Ed25519 signing key and an X25519 key (65 bytes, the first
/// one `0x03`). Public data. NIST deprecated Ed25519 on 2026-12-30 and disallows new
/// signatures with it after 2027; ML-DSA is the replacement, which session identities do not
/// offer (`docs/guide/security.md`, "Moving sessions and groups off Ed25519").
#[wasm_bindgen(js_name = SessionIdentityKey)]
#[derive(Debug)]
pub struct SessionIdentityKey {
    inner: IdentityKey,
}

#[wasm_bindgen(js_class = SessionIdentityKey)]
impl SessionIdentityKey {
    /// The identity key with these bytes (copied). Throws `LunecryptoError` with code 1 when
    /// `bytes` is not exactly 65 bytes starting with `0x03`.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for anything but a well-formed identity key.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &Uint8Array) -> Result<SessionIdentityKey, JsValue> {
        let bytes = input(bytes)?;
        IdentityKey::from_bytes(bytes.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// A copy of the 65 bytes. Public data.
    #[wasm_bindgen(js_name = toBytes)]
    #[must_use]
    pub fn to_bytes(&self) -> Uint8Array {
        output(self.inner.as_bytes().as_slice())
    }
}

/// A peer's prekey bundle whose three signatures have been verified. Parsing proves only
/// that the bundle is well formed and signed by the identity key inside it: compare
/// `identityKey()`'s fingerprint with the peer's out of band before trusting it.
#[wasm_bindgen(js_name = SessionBundle)]
#[derive(Debug)]
pub struct SessionBundle {
    inner: Bundle,
}

#[wasm_bindgen(js_class = SessionBundle)]
impl SessionBundle {
    /// Parses and verifies bundle bytes received from a server (1909 bytes with a one-time
    /// key, 1872 without).
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for any malformed bundle or bad signature; the error never says
    /// which.
    pub fn parse(bytes: &Uint8Array) -> Result<SessionBundle, JsValue> {
        let bytes = input(bytes)?;
        Bundle::parse(bytes.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// The identity key inside the bundle (not yet trusted).
    #[wasm_bindgen(js_name = identityKey)]
    #[must_use]
    pub fn identity_key(&self) -> SessionIdentityKey {
        SessionIdentityKey {
            inner: *self.inner.identity_key(),
        }
    }
}

/// The fingerprint of an identity key: 32 bytes, SHA-256 over a label and the key. It covers
/// the keys only, so a re-signed bundle keeps it. Show it to the peer, or have them show
/// theirs, over a channel the server does not control.
#[wasm_bindgen(js_name = sessionIdentityFingerprint)]
#[must_use]
pub fn session_identity_fingerprint(key: &SessionIdentityKey) -> Uint8Array {
    output(&identity_fingerprint(&key.inner))
}

/// The id of the session an initial message belongs to, for routing it to an existing
/// `Session`; it equals `Session.id()` on both sides. A normal message carries no session id.
///
/// # Errors
///
/// `Rejected` (code 1) for anything but a well-formed initial message.
#[wasm_bindgen(js_name = sessionMessageSessionId)]
pub fn session_message_session_id(message: &Uint8Array) -> Result<Uint8Array, JsValue> {
    let message = input(message)?;
    message_session_id(message.expose_secret())
        .map(|id| output(&id))
        .map_err(js_error)
}

/// A party's long-term state: its identity, signed prekeys, one-time prekeys and replay sets.
/// Bob accepts sessions with it; Alice initiates with its identity. It holds private keys in
/// wasm memory, zeroized on `free()`. Persist it with `export` and restore it with `import`;
/// never keep two live copies. Using it after `free()` throws wasm-bindgen's `Error: null
/// pointer passed to rust`, not a `LunecryptoError`.
#[wasm_bindgen(js_name = SessionAccount)]
#[derive(Debug)]
pub struct SessionAccount {
    inner: Account,
}

#[wasm_bindgen(js_class = SessionAccount)]
impl SessionAccount {
    /// Creates an account (an Ed25519 + X25519 identity, one signed prekey and one
    /// last-resort PQ prekey) from the platform's randomness. NIST deprecated Ed25519 on
    /// 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement,
    /// which session identities do not offer (`docs/guide/security.md`, "Moving sessions and
    /// groups off Ed25519").
    ///
    /// # Errors
    ///
    /// `Rng` (code 2) if the randomness source failed.
    pub fn generate() -> Result<SessionAccount, JsValue> {
        Account::generate()
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// Restores an account from an envelope made by `export` under the same key.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for a wrong key, a modified or truncated envelope and anything
    /// that is not an account envelope; the error never says which.
    #[wasm_bindgen(js_name = import)]
    pub fn import_envelope(
        key: &XChaCha20Poly1305Key,
        envelope: &Uint8Array,
    ) -> Result<SessionAccount, JsValue> {
        let envelope = input(envelope)?;
        Account::import(&key.inner, envelope.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// The account's identity key. Publish it, or its fingerprint, for peers to verify out of
    /// band.
    #[wasm_bindgen(js_name = identityKey)]
    #[must_use]
    pub fn identity_key(&self) -> SessionIdentityKey {
        SessionIdentityKey {
            inner: *self.inner.identity_key(),
        }
    }

    /// Makes `n` one-time prekey bundles (a whole number from 1 to 100), each 1909 bytes.
    /// Each carries the current signed prekey, a fresh one-time key and a fresh one-time PQ
    /// prekey; publish them and hand each out once. Export the account afterwards, or the
    /// published bundles cannot be accepted after a restart.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) for `n` outside 1 to 100 or one that is not a whole
    /// number, or when the account would hold more than 2048 one-time keys of a kind; `Rng`
    /// (code 2) if the randomness source failed.
    #[wasm_bindgen(unchecked_return_type = "Uint8Array[]")]
    pub fn bundles(&mut self, n: f64) -> Result<Array, JsValue> {
        let n = length(n)?;
        let bundles = self.inner.bundles(n).map_err(js_error)?;
        let array = Array::new_with_length(u32::try_from(bundles.len()).unwrap_or(0));
        for (i, bundle) in (0u32..).zip(&bundles) {
            array.set(i, output(bundle).into());
        }
        Ok(array)
    }

    /// The last-resort bundle (1872 bytes): the current signed prekey and the last-resort PQ
    /// prekey, no one-time key. Serve it when no one-time bundle is left; messages to it are
    /// replay-checked.
    #[wasm_bindgen(js_name = lastResortBundle)]
    #[must_use]
    pub fn last_resort_bundle(&self) -> Uint8Array {
        output(&self.inner.last_resort_bundle())
    }

    /// Makes a new signed prekey and a new last-resort PQ prekey. The previous ones are kept
    /// (up to four generations) so messages to bundles already handed out still arrive;
    /// publish fresh bundles afterwards. When the oldest generation is dropped, the unused
    /// one-time keys of the bundles made under it go with it (those bundles can no longer
    /// start a session), which frees room for new bundles.
    ///
    /// # Errors
    ///
    /// `Rng` (code 2) if the randomness source failed; the account is unchanged.
    #[wasm_bindgen(js_name = rotateSignedPrekeys)]
    pub fn rotate_signed_prekeys(&mut self) -> Result<(), JsValue> {
        self.inner.rotate_signed_prekeys().map_err(js_error)
    }

    /// Deletes every signed prekey generation but the current one (forward secrecy for the
    /// old ones), and the unused one-time keys of the bundles made under them. Messages to
    /// bundles of the old generations are refused from then on; one-time bundles made under
    /// the current generation stay usable.
    #[wasm_bindgen(js_name = forgetPreviousSignedPrekeys)]
    pub fn forget_previous_signed_prekeys(&mut self) {
        self.inner.forget_previous_signed_prekeys();
    }

    /// Whether a replay set of the current signed prekey is full: last-resort messages are
    /// then refused until `rotateSignedPrekeys` runs.
    #[wasm_bindgen(js_name = needsRotation)]
    #[must_use]
    pub fn needs_rotation(&self) -> bool {
        self.inner.needs_rotation()
    }

    /// Accepts an initial message sent to one of this account's bundles. Check `peer`
    /// against the identity you expect before acting on the plaintext.
    ///
    /// All-or-nothing: on any failure the account is unchanged. On success the one-time keys
    /// the message used are deleted (or, for a last-resort message, its ephemeral key is
    /// recorded), so the same message is refused next time: replace the stored account export
    /// atomically before acting on the plaintext.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) if the message is malformed, not for this account, altered, a
    /// replay or otherwise refused; the error never says which.
    #[wasm_bindgen(unchecked_return_type = "SessionAccepted")]
    pub fn accept(&mut self, message: &Uint8Array) -> Result<JsValue, JsValue> {
        let message = input(message)?;
        let accepted = self
            .inner
            .accept(message.expose_secret())
            .map_err(js_error)?;
        let object = Object::new();
        Reflect::set(
            &object,
            &"session".into(),
            &SessionObject {
                inner: accepted.session,
            }
            .into(),
        )?;
        Reflect::set(
            &object,
            &"peer".into(),
            &SessionIdentityKey {
                inner: accepted.peer,
            }
            .into(),
        )?;
        Reflect::set(
            &object,
            &"plaintext".into(),
            &output(accepted.plaintext.expose_secret()),
        )?;
        Ok(object.into())
    }

    /// The account as an account envelope v1 encrypted under `key`. Store it somewhere
    /// durable and replace the old copy atomically.
    ///
    /// # Errors
    ///
    /// `Rng` (code 2) if the randomness source failed.
    pub fn export(&self, key: &XChaCha20Poly1305Key) -> Result<Uint8Array, JsValue> {
        self.inner
            .export(&key.inner)
            .map(|envelope| output(&envelope))
            .map_err(js_error)
    }
}

/// One Double Ratchet conversation. It holds message keys in wasm memory, zeroized on
/// `free()`. Persist it with `export`; never keep two live copies of one session. Using it
/// after `free()` throws wasm-bindgen's `Error: null pointer passed to rust`, not a
/// `LunecryptoError`.
#[wasm_bindgen(js_name = Session)]
#[derive(Debug)]
pub struct SessionObject {
    inner: Session,
}

#[wasm_bindgen(js_class = Session)]
impl SessionObject {
    /// Starts a session with the owner of `bundle` and returns it with the first message,
    /// which carries `plaintext`. Send that message to the peer; until the first reply is
    /// decrypted, every message of this session is a full initial message, so a lost or late
    /// first message does not break the session.
    ///
    /// `trusted` must be the identity key you verified out of band (compare its
    /// `sessionIdentityFingerprint` with the peer's over a channel the server does not
    /// control); without that check a server can substitute its own keys.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) if the bundle's identity key is not `trusted` or a key in the
    /// bundle is unusable; `Rng` (code 2) if the randomness source failed.
    #[wasm_bindgen(unchecked_return_type = "SessionInitiation")]
    pub fn initiate(
        account: &SessionAccount,
        bundle: &SessionBundle,
        trusted: &SessionIdentityKey,
        plaintext: &Uint8Array,
    ) -> Result<JsValue, JsValue> {
        let plaintext = input(plaintext)?;
        let trusted = TrustedIdentity::from_verified(trusted.inner);
        let (session, message) = Session::initiate(
            &account.inner,
            &bundle.inner,
            &trusted,
            plaintext.expose_secret(),
        )
        .map_err(js_error)?;
        let object = Object::new();
        Reflect::set(
            &object,
            &"session".into(),
            &SessionObject { inner: session }.into(),
        )?;
        Reflect::set(&object, &"message".into(), &output(&message))?;
        Ok(object.into())
    }

    /// Restores a session from an envelope made by `export` under the same key.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for a wrong key, a modified or truncated envelope and anything
    /// that is not a session envelope; the error never says which.
    #[wasm_bindgen(js_name = import)]
    pub fn import_envelope(
        key: &XChaCha20Poly1305Key,
        envelope: &Uint8Array,
    ) -> Result<SessionObject, JsValue> {
        let envelope = input(envelope)?;
        Session::import(&key.inner, envelope.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// Encrypts `plaintext` for the peer and returns the message (at most 1871 bytes longer
    /// than the plaintext). Until the session has decrypted its first message, the message is
    /// a full initial message (a session started by `initiate`); afterwards it is a normal
    /// ratchet message. Persist the session (`export`) before sending.
    ///
    /// # Errors
    ///
    /// `Rng` (code 2) if the randomness source failed.
    pub fn encrypt(&mut self, plaintext: &Uint8Array) -> Result<Uint8Array, JsValue> {
        let plaintext = input(plaintext)?;
        self.inner
            .encrypt(plaintext.expose_secret())
            .map(|message| output(&message))
            .map_err(js_error)
    }

    /// Decrypts a message from the peer and returns the plaintext (secret: overwrite it with
    /// `fill(0)` when done). Messages may arrive in any order and a gap is tolerated up to a
    /// bound. Persist the session (`export`) afterwards. Message bytes are not canonical:
    /// never use them as an identifier or a deduplication key.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for any message that is malformed, altered, a repeat, too old or
    /// not for this session; the error never says which.
    pub fn decrypt(&mut self, message: &Uint8Array) -> Result<Uint8Array, JsValue> {
        let message = input(message)?;
        self.inner
            .decrypt(message.expose_secret())
            .map(|plaintext| output(plaintext.expose_secret()))
            .map_err(js_error)
    }

    /// The session id (32 bytes): equal on both sides, and equal to `sessionMessageSessionId`
    /// of the initial messages.
    #[must_use]
    pub fn id(&self) -> Uint8Array {
        output(&self.inner.session_id())
    }

    /// The peer's identity key, as it was trusted (initiator) or as the initial message
    /// carried it (responder).
    #[wasm_bindgen(js_name = peerIdentity)]
    #[must_use]
    pub fn peer_identity(&self) -> SessionIdentityKey {
        SessionIdentityKey {
            inner: *self.inner.peer_identity(),
        }
    }

    /// The session as a session envelope v1 encrypted under `key`. Store it somewhere
    /// durable and replace the old copy atomically.
    ///
    /// # Errors
    ///
    /// `Rng` (code 2) if the randomness source failed.
    pub fn export(&self, key: &XChaCha20Poly1305Key) -> Result<Uint8Array, JsValue> {
        self.inner
            .export(&key.inner)
            .map(|envelope| output(&envelope))
            .map_err(js_error)
    }
}
