//! Key exchange: `kex` (HPKE with X-Wing) and `kex::x25519` (the raw function). The `kex`
//! key classes are the X-Wing ones of `kem`, as in the Rust API.

use js_sys::{Object, Reflect, Uint8Array};
use lunecrypto::kex::{self, x25519};
use wasm_bindgen::prelude::*;

use crate::bytes::{input, output};
use crate::error::js_error;
use crate::kem::{XWingDecapsulationKey, XWingEncapsulationKey};

secret_key! {
    "An X25519 secret key (32 bytes). Zeroized in wasm memory when freed.",
    X25519SecretKey, x25519::SecretKey
}
public_key! {
    "An X25519 public key (32 bytes). Public data.",
    X25519PublicKey, x25519::PublicKey
}

#[wasm_bindgen(typescript_custom_section)]
const KEX_INITIATION: &str = r#"
/**
 * The result of `kexInitiate`: the message to send to the responder and the shared key. The
 * shared key is a copy in JS memory: derive keys from it (`kdfDerive`) and overwrite it
 * (`fill(0)`) when done.
 */
export interface KexInitiation {
  /** The message for the responder (1120 bytes). */
  message: Uint8Array;
  /** The 32-byte shared key. */
  sharedKey: Uint8Array;
}
"#;

/// Generates a fresh key-exchange secret key (an `XWingDecapsulationKey`) from the
/// platform's randomness.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = kexGenerateKey)]
pub fn kex_generate_key() -> Result<XWingDecapsulationKey, JsValue> {
    kex::generate_key()
        .map(|inner| XWingDecapsulationKey { inner })
        .map_err(js_error)
}

/// The public key that matches a key-exchange secret key; it cannot fail. Publish it.
#[wasm_bindgen(js_name = kexPublicKey)]
#[must_use]
pub fn kex_public_key(key: &XWingDecapsulationKey) -> XWingEncapsulationKey {
    XWingEncapsulationKey {
        inner: kex::public_key(&key.inner),
    }
}

/// The initiator's step: for the responder's public key and a `context` (protocol name,
/// version and both identities: it is bound into the key), returns the message to send
/// (1120 bytes) and the 32-byte shared key. It authenticates neither side and gives no key
/// confirmation.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = kexInitiate, unchecked_return_type = "KexInitiation")]
pub fn kex_initiate(
    peer: &XWingEncapsulationKey,
    context: &Uint8Array,
) -> Result<JsValue, JsValue> {
    let context = input(context)?;
    let (message, key) = kex::initiate(&peer.inner, context.expose_secret()).map_err(js_error)?;
    let object = Object::new();
    Reflect::set(&object, &"message".into(), &output(&message))?;
    Reflect::set(
        &object,
        &"sharedKey".into(),
        &output(key.expose_secret().as_slice()),
    )?;
    Ok(object.into())
}

/// The responder's step: the shared key for a `message` from `kexInitiate` and the same
/// `context`. A modified message of the right length, another context or another key gives
/// a different key, not an error; the mismatch shows when the key is first used.
///
/// # Errors
///
/// `Rejected` (code 1) for a message of the wrong length.
#[wasm_bindgen(js_name = kexRespond)]
pub fn kex_respond(
    key: &XWingDecapsulationKey,
    message: &Uint8Array,
    context: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let message = input(message)?;
    let context = input(context)?;
    kex::respond(&key.inner, message.expose_secret(), context.expose_secret())
        .map(|shared| output(shared.expose_secret().as_slice()))
        .map_err(js_error)
}

/// Generates a fresh X25519 secret key from the platform's randomness.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = kexX25519GenerateKey)]
pub fn kex_x25519_generate_key() -> Result<X25519SecretKey, JsValue> {
    x25519::generate_key()
        .map(|inner| X25519SecretKey { inner })
        .map_err(js_error)
}

/// The X25519 public key that matches a secret key; it cannot fail.
#[wasm_bindgen(js_name = kexX25519PublicKey)]
#[must_use]
pub fn kex_x25519_public_key(key: &X25519SecretKey) -> X25519PublicKey {
    X25519PublicKey {
        inner: x25519::public_key(&key.inner),
    }
}

/// The raw X25519 function: the 32-byte shared secret of a secret key and the peer's public
/// key. Do not use it directly as a key: derive keys from it with `kdfDerive`. The secret is
/// a copy in JS memory: overwrite it (`fill(0)`) when done.
///
/// # Errors
///
/// `Rejected` (code 1) for a low-order peer key.
#[wasm_bindgen(js_name = kexX25519DiffieHellman)]
pub fn kex_x25519_diffie_hellman(
    key: &X25519SecretKey,
    peer: &X25519PublicKey,
) -> Result<Uint8Array, JsValue> {
    x25519::diffie_hellman(&key.inner, &peer.inner)
        .map(|shared| output(shared.expose_secret().as_slice()))
        .map_err(js_error)
}
