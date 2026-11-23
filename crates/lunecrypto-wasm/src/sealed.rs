//! Sealed boxes: encrypt to a public key (HPKE with X-Wing). The key classes are the X-Wing
//! ones of `kem` (`sealed::SecretKey` is `kem::xwing::DecapsulationKey` in Rust too).

use js_sys::Uint8Array;
use lunecrypto::sealed;
use wasm_bindgen::prelude::*;

use crate::bytes::{input, output};
use crate::error::js_error;
use crate::kem::{XWingDecapsulationKey, XWingEncapsulationKey};

/// Generates a fresh sealed-box secret key (an `XWingDecapsulationKey`) from the platform's
/// randomness.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = sealedGenerateKey)]
pub fn sealed_generate_key() -> Result<XWingDecapsulationKey, JsValue> {
    sealed::generate_key()
        .map(|inner| XWingDecapsulationKey { inner })
        .map_err(js_error)
}

/// The public key that matches a sealed-box secret key; it cannot fail. Publish it so that
/// others can seal to you.
#[wasm_bindgen(js_name = sealedPublicKey)]
#[must_use]
pub fn sealed_public_key(key: &XWingDecapsulationKey) -> XWingEncapsulationKey {
    XWingEncapsulationKey {
        inner: sealed::public_key(&key.inner),
    }
}

/// Encrypts `plaintext` to the holder of the secret key behind `key` and authenticates
/// `aad` (not stored: the opener supplies the same one). Returns the sealed box v1, 1139
/// bytes longer than the plaintext. A sealed box does not authenticate the sender and hides
/// the content but not its length.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = sealedSeal)]
pub fn sealed_seal(
    key: &XWingEncapsulationKey,
    plaintext: &Uint8Array,
    aad: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let plaintext = input(plaintext)?;
    let aad = input(aad)?;
    sealed::seal(&key.inner, plaintext.expose_secret(), aad.expose_secret())
        .map(|boxed| output(&boxed))
        .map_err(js_error)
}

/// Decrypts a sealed box with the secret key and the same `aad`. The plaintext is secret:
/// overwrite it (`fill(0)`) when done.
///
/// # Errors
///
/// `Rejected` (code 1) for another key, another `aad`, a modified or truncated box and
/// anything else that is not a sealed box; the error never says which.
#[wasm_bindgen(js_name = sealedOpen)]
pub fn sealed_open(
    key: &XWingDecapsulationKey,
    sealed_box: &Uint8Array,
    aad: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let sealed_box = input(sealed_box)?;
    let aad = input(aad)?;
    sealed::open(&key.inner, sealed_box.expose_secret(), aad.expose_secret())
        .map(|plaintext| output(plaintext.expose_secret()))
        .map_err(js_error)
}
