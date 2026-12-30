//! Pairing: two devices that share a 48-byte random secret agree on keys through ML-KEM-1024,
//! confirm each other and keep a key for reconnecting, over `lunecrypto::pairing`.
//!
//! The responder makes a `PairingResponder` and shows its public key; both sides know a
//! `PairingOneTimeSecret` (from a QR code, say) and agree on a `psk_id` and a `context`. The
//! initiator calls `pairingInitiate` and sends the message; the responder calls `respond`. Each
//! side then holds a `PairingExchange`, hashes the transcript (SHA-512, 64 bytes), calls
//! `bindTranscript`, sends its `confirmationTag()` to the peer and passes the peer's to
//! `confirm`, which gives `PairingConfirmed`.
//!
//! The transcript or the `context` must also name which device is the initiator and which the
//! responder, each side filling in its own role from its own identity, or one device always
//! initiates for a given key. Otherwise a device that can take both roles can be relayed into
//! pairing with itself, and `confirm` succeeds.
//!
//! The state classes keep their state in wasm memory and have no method that returns secret
//! bytes. `respond`, `respondReconnect`, `bindTranscript` and `confirm` consume the object:
//! it is emptied whatever the result, a later method call throws `LunecryptoError` code 3 and
//! `free()` still has to be called once. A call refused by wasm-bindgen itself (an argument of
//! the wrong class, a freed argument) never reaches the library.

use js_sys::{Object, Reflect, Uint8Array};
use lunecrypto::aead::xchacha20poly1305;
use lunecrypto::kem::mlkem1024;
use lunecrypto::{Error, pairing};
use wasm_bindgen::prelude::*;

use crate::aead::XChaCha20Poly1305Key;
use crate::bytes::{input, output};
use crate::error::js_error;
use crate::kem::{MlKem1024DecapsulationKey, MlKem1024EncapsulationKey};

secret_key! {
    "The secret of a first pairing: 48 random bytes both devices learn over a channel an attacker cannot read, such as a QR code one shows and the other scans. Use it for one pairing only; the responder accepts one message per one-time secret, and does so before it reveals its nonce.\n\nCall `free()` when the pairing is done or has failed: it wipes the object's copy of the secret. The bytes you pass to `fromBytes` and get from `exposeSecret()` stay in JS memory until you overwrite them (`fill(0)`).",
    PairingOneTimeSecret, pairing::OneTimeSecret
}

secret_key! {
    "The 48-byte key both sides keep after a confirmed exchange, the pre-shared key of a later reconnect. Store it somewhere protected.\n\nIt may be used for many reconnects: the application either keeps one and ignores the new ones, or rotates to the new one after each reconnect. Both ways use fresh ML-KEM keys each time (a new `PairingResponder` per reconnect), so a saved key stolen later does not open recorded earlier connections. Keeping one is simple and the two sides cannot get out of step, but a stolen key lets the thief pose as either device until the devices pair again. Rotating makes an old copy useless once both sides have moved on, but if a connection drops at the end one side may hold the new key and the other the old one, so the application must keep the old key until a reconnect with the new one is confirmed. A one-time secret stays limited to one pairing.\n\nCall `free()` when you no longer need the object: it wipes the object's copy of the key. The bytes you pass to `fromBytes` and get from `exposeSecret()` stay in JS memory until you overwrite them (`fill(0)`).",
    PairingSavedKey, pairing::SavedKey
}

/// The 32-byte input for the application's comparison code: both sides derive the same one.
/// Secret: show only a code made from it. A short code can be ground by an attacker who knows
/// the one-time secret, so use a long code or a commitment to nonces.
///
/// Call `free()` when the code has been compared: it wipes the object's copy of the secret. The
/// bytes returned by `exposeSecret()` stay in JS memory until you overwrite them (`fill(0)`).
#[wasm_bindgen]
#[derive(Debug)]
pub struct PairingComparisonSecret {
    inner: pairing::ComparisonSecret,
}

#[wasm_bindgen]
impl PairingComparisonSecret {
    /// A copy of the secret in JS memory. `free()` wipes the object's secret but
    /// not this copy: overwrite it (`fill(0)`) when done, and never log it.
    #[wasm_bindgen(js_name = exposeSecret)]
    #[must_use]
    pub fn expose_secret(&self) -> Uint8Array {
        output(self.inner.expose_secret())
    }
}

/// A fresh one-time secret from the platform's randomness.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = pairingGenerateOneTimeSecret)]
pub fn pairing_generate_one_time_secret() -> Result<PairingOneTimeSecret, JsValue> {
    pairing::generate_one_time_secret()
        .map(|inner| PairingOneTimeSecret { inner })
        .map_err(js_error)
}

/// The state inside a state object, taken out of it: the object is empty from then on.
fn take<T>(state: &mut Option<T>) -> Result<T, JsValue> {
    state
        .take()
        .ok_or_else(|| js_error(Error::InvalidParameter))
}

/// The state inside a state object that has not been consumed.
fn live<T>(state: Option<&T>) -> Result<&T, JsValue> {
    state.ok_or_else(|| js_error(Error::InvalidParameter))
}

/// The responder of one exchange: an ML-KEM-1024 key pair whose public key the initiator
/// encapsulates to. `respond` and `respondReconnect` consume it, so one object reads one
/// message. Make a new one for every pairing and every reconnect.
///
/// Call `free()` once, also after it was consumed or a call failed. The secret key the object
/// holds is wiped when the object is consumed or freed. It never enters JS memory, unless you
/// made the object with `fromKey` from a key whose bytes you hold.
#[wasm_bindgen(js_name = PairingResponder)]
#[derive(Debug)]
pub struct PairingResponder {
    inner: Option<pairing::Responder>,
}

#[wasm_bindgen(js_class = PairingResponder)]
impl PairingResponder {
    /// A responder with a fresh key pair from the platform's randomness.
    ///
    /// # Errors
    ///
    /// `Rng` (code 2) if the randomness source failed.
    pub fn generate() -> Result<PairingResponder, JsValue> {
        pairing::Responder::generate()
            .map(|responder| Self {
                inner: Some(responder),
            })
            .map_err(js_error)
    }

    /// A responder with a key you hold, for an application that must survive a restart
    /// between showing the public key and reading the message. Use the key for one pairing
    /// only, and never also for the raw `kem`. The key object is copied and stays yours to
    /// `free()`.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) cannot happen for a key object made by this package.
    #[wasm_bindgen(js_name = fromKey)]
    pub fn from_key(key: &MlKem1024DecapsulationKey) -> Result<PairingResponder, JsValue> {
        mlkem1024::DecapsulationKey::try_from_slice(key.inner.expose_secret())
            .map(|key| Self {
                inner: Some(pairing::Responder::from_key(key)),
            })
            .map_err(js_error)
    }

    /// The public key to give the initiator (public data).
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if the responder was consumed.
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Result<MlKem1024EncapsulationKey, JsValue> {
        live(self.inner.as_ref()).map(|responder| MlKem1024EncapsulationKey {
            inner: responder.public_key(),
        })
    }

    /// Reads the initiator's first-pairing message and consumes the responder, on failure too.
    /// A wrong `secret`, `psk_id` or `context`, or a modified message of the right shape, gives
    /// no error here: it fails at `confirm`.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if the responder was consumed, if `psk_id` is not 1 to 255
    /// bytes or `context` is over 65,000 bytes; `Rejected` (code 1) if `message` is not a
    /// first-pairing message of 1572 bytes.
    pub fn respond(
        &mut self,
        message: &Uint8Array,
        secret: &PairingOneTimeSecret,
        psk_id: &Uint8Array,
        context: &Uint8Array,
    ) -> Result<PairingExchange, JsValue> {
        let responder = take(&mut self.inner)?;
        let message = input(message)?;
        let psk_id = input(psk_id)?;
        let context = input(context)?;
        responder
            .respond(
                message.expose_secret(),
                &secret.inner,
                psk_id.expose_secret(),
                context.expose_secret(),
            )
            .map(PairingExchange::new)
            .map_err(js_error)
    }

    /// Reads the initiator's reconnect message, with the saved key of an earlier confirmed
    /// exchange (which stays usable), and consumes the responder, on failure too. A wrong
    /// `saved` key, `psk_id` or `context` fails at `confirm`, not here.
    ///
    /// # Errors
    ///
    /// As `respond`; `Rejected` (code 1) if `message` is not a reconnect message of 1572 bytes.
    #[wasm_bindgen(js_name = respondReconnect)]
    pub fn respond_reconnect(
        &mut self,
        message: &Uint8Array,
        saved: &PairingSavedKey,
        psk_id: &Uint8Array,
        context: &Uint8Array,
    ) -> Result<PairingExchange, JsValue> {
        let responder = take(&mut self.inner)?;
        let message = input(message)?;
        let psk_id = input(psk_id)?;
        let context = input(context)?;
        responder
            .respond_reconnect(
                message.expose_secret(),
                &saved.inner,
                psk_id.expose_secret(),
                context.expose_secret(),
            )
            .map(PairingExchange::new)
            .map_err(js_error)
    }
}

#[wasm_bindgen(typescript_custom_section)]
const PAIRING_RESULTS: &str = r#"
/**
 * The result of `pairingInitiate` and `pairingInitiateReconnect`: the initiator's state and
 * the message to send to the responder. Call `exchange.free()` when done with the state. The
 * message is public data.
 */
export interface PairingInitiation {
  /** The initiator's state. It has no keys until `bindTranscript` and `confirm`. */
  exchange: PairingExchange;
  /** The message (1572 bytes). */
  message: Uint8Array;
}
"#;

/// Builds the `{ exchange, message }` object of an initiation.
fn initiation(message: &[u8], exchange: pairing::Exchange) -> Result<JsValue, JsValue> {
    let object = Object::new();
    Reflect::set(
        &object,
        &"exchange".into(),
        &PairingExchange::new(exchange).into(),
    )?;
    Reflect::set(&object, &"message".into(), &output(message))?;
    Ok(object.into())
}

/// Starts a first pairing with the owner of `peer`: returns the initiator's state and the
/// message to send. `secret` is the one-time secret both sides know, `psk_id` (1 to 255 bytes)
/// its public name and `context` (up to 65,000 bytes) the protocol.
///
/// # Errors
///
/// `InvalidParameter` (code 3) if `psk_id` or `context` is out of bounds; `Rejected` (code 1)
/// if `peer` is not a valid public key; `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = pairingInitiate, unchecked_return_type = "PairingInitiation")]
pub fn pairing_initiate(
    peer: &MlKem1024EncapsulationKey,
    secret: &PairingOneTimeSecret,
    psk_id: &Uint8Array,
    context: &Uint8Array,
) -> Result<JsValue, JsValue> {
    let psk_id = input(psk_id)?;
    let context = input(context)?;
    let (message, exchange) = pairing::initiate(
        &peer.inner,
        &secret.inner,
        psk_id.expose_secret(),
        context.expose_secret(),
    )
    .map_err(js_error)?;
    initiation(&message, exchange)
}

/// Starts a reconnect with the saved key of an earlier confirmed exchange (which stays
/// usable), as `pairingInitiate`. The responder needs a new `PairingResponder`.
///
/// # Errors
///
/// As `pairingInitiate`.
#[wasm_bindgen(js_name = pairingInitiateReconnect, unchecked_return_type = "PairingInitiation")]
pub fn pairing_initiate_reconnect(
    peer: &MlKem1024EncapsulationKey,
    saved: &PairingSavedKey,
    psk_id: &Uint8Array,
    context: &Uint8Array,
) -> Result<JsValue, JsValue> {
    let psk_id = input(psk_id)?;
    let context = input(context)?;
    let (message, exchange) = pairing::initiate_reconnect(
        &peer.inner,
        &saved.inner,
        psk_id.expose_secret(),
        context.expose_secret(),
    )
    .map_err(js_error)?;
    initiation(&message, exchange)
}

/// One side of an exchange before the transcript step: it has no keys. `bindTranscript`
/// consumes it.
///
/// Call `free()` once, also after it was consumed or a call failed. The secrets the object
/// holds are wiped when it is consumed or freed. None of them enters JS memory.
#[wasm_bindgen(js_name = PairingExchange)]
#[derive(Debug)]
pub struct PairingExchange {
    inner: Option<pairing::Exchange>,
}

impl PairingExchange {
    fn new(exchange: pairing::Exchange) -> Self {
        Self {
            inner: Some(exchange),
        }
    }
}

#[wasm_bindgen(js_class = PairingExchange)]
impl PairingExchange {
    /// Binds the hash of the transcript (64 bytes, SHA-512 of the public key, the message,
    /// both sides' nonces and `psk_id`) and consumes the exchange, on failure too. Both sides
    /// must use the same bytes, or `confirm` fails.
    ///
    /// The transcript or the `context` must also name which device is the initiator and which
    /// the responder, each side filling in its own role from its own identity, or one device
    /// always initiates for a given key. Otherwise a device that can take both roles can be
    /// relayed into pairing with itself, and `confirm` succeeds.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if the exchange was consumed or `transcript_hash` is not
    /// 64 bytes.
    #[wasm_bindgen(js_name = bindTranscript)]
    pub fn bind_transcript(
        &mut self,
        transcript_hash: &Uint8Array,
    ) -> Result<PairingUnconfirmed, JsValue> {
        let exchange = take(&mut self.inner)?;
        let hash = input(transcript_hash)?;
        let hash = <&[u8; 64]>::try_from(hash.expose_secret())
            .map_err(|_| js_error(Error::InvalidParameter))?;
        exchange
            .bind_transcript(hash)
            .map(|unconfirmed| PairingUnconfirmed {
                inner: Some(unconfirmed),
            })
            .map_err(js_error)
    }
}

/// One side of an exchange that has bound the transcript and waits for the peer's
/// confirmation tag. It has no keys. `confirm` consumes it.
///
/// Call `free()` once, also after it was consumed or a call failed. The secrets the object
/// holds are wiped when it is freed or `confirm` refuses; a successful `confirm` hands the keys
/// to the `PairingConfirmed`, which wipes them on its `free()`. Only the tag, which is sent to
/// the peer, enters JS memory.
#[wasm_bindgen(js_name = PairingUnconfirmed)]
#[derive(Debug)]
pub struct PairingUnconfirmed {
    inner: Option<pairing::Unconfirmed>,
}

#[wasm_bindgen(js_class = PairingUnconfirmed)]
impl PairingUnconfirmed {
    /// This side's confirmation tag (32 bytes), to send to the peer.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if the object was consumed.
    #[wasm_bindgen(js_name = confirmationTag)]
    pub fn confirmation_tag(&self) -> Result<Uint8Array, JsValue> {
        live(self.inner.as_ref()).map(|unconfirmed| output(&unconfirmed.confirmation_tag()))
    }

    /// Checks the peer's tag and consumes the object, on failure too. A wrong secret, `psk_id`,
    /// context or transcript, a modified message and a wrong tag all fail here.
    ///
    /// # Errors
    ///
    /// `InvalidParameter` (code 3) if the object was consumed; `Rejected` (code 1) for a tag
    /// that does not match, of any length.
    pub fn confirm(&mut self, peer_tag: &Uint8Array) -> Result<PairingConfirmed, JsValue> {
        let unconfirmed = take(&mut self.inner)?;
        let peer_tag = input(peer_tag)?;
        unconfirmed
            .confirm(peer_tag.expose_secret())
            .map(|inner| PairingConfirmed { inner })
            .map_err(js_error)
    }
}

/// A confirmed exchange: the key of each direction, the comparison secret and the saved key.
/// Each method returns a new object that you own and `free()`.
///
/// **No key before the code is accepted.** In a first pairing, a responder that reaches this
/// state may be talking to someone who saw the QR code. Until the user accepts the comparison
/// code, use only the comparison secret, and neither use nor store the send, receive or saved
/// key.
///
/// Call `free()` when you have taken what you need: it wipes the keys the object holds. Secret
/// bytes reach JS memory only through `exposeSecret()` of the returned objects; overwrite those
/// copies (`fill(0)`).
#[wasm_bindgen(js_name = PairingConfirmed)]
#[derive(Debug)]
pub struct PairingConfirmed {
    inner: pairing::Confirmed,
}

#[wasm_bindgen(js_class = PairingConfirmed)]
impl PairingConfirmed {
    /// The key for data this side sends: the peer's receive key.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) cannot happen: the key has the right length.
    #[wasm_bindgen(js_name = sendKey)]
    pub fn send_key(&self) -> Result<XChaCha20Poly1305Key, JsValue> {
        aead_key(self.inner.send_key())
    }

    /// The key for data this side receives: the peer's send key.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) cannot happen: the key has the right length.
    #[wasm_bindgen(js_name = receiveKey)]
    pub fn receive_key(&self) -> Result<XChaCha20Poly1305Key, JsValue> {
        aead_key(self.inner.receive_key())
    }

    /// The input for the application's comparison code, equal on both sides.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) cannot happen: the secret has the right length.
    #[wasm_bindgen(js_name = comparisonSecret)]
    pub fn comparison_secret(&self) -> Result<PairingComparisonSecret, JsValue> {
        pairing::ComparisonSecret::try_from_slice(self.inner.comparison_secret().expose_secret())
            .map(|inner| PairingComparisonSecret { inner })
            .map_err(js_error)
    }

    /// The key to keep for a later reconnect, equal on both sides. Read the warning on the
    /// class before storing it.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) cannot happen: the key has the right length.
    #[wasm_bindgen(js_name = savedKey)]
    pub fn saved_key(&self) -> Result<PairingSavedKey, JsValue> {
        pairing::SavedKey::try_from_slice(self.inner.saved_key().expose_secret())
            .map(|inner| PairingSavedKey { inner })
            .map_err(js_error)
    }
}

/// A copy of a direction key in a key object of its own.
fn aead_key(key: &xchacha20poly1305::Key) -> Result<XChaCha20Poly1305Key, JsValue> {
    xchacha20poly1305::Key::try_from_slice(key.expose_secret())
        .map(|inner| XChaCha20Poly1305Key { inner })
        .map_err(js_error)
}
