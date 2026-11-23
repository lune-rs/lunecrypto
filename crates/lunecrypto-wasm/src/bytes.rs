//! The two byte helpers every export goes through.

use js_sys::Uint8Array;
use lunecrypto::{Error, SecretVec};
use wasm_bindgen::{JsCast, JsValue};

use crate::error::js_error;

/// Copies a JS byte array into a zeroizing buffer: the one input helper. Every byte input of
/// the package is a `Uint8Array` copied here, so no unwiped copy stays in wasm memory.
///
/// wasm-bindgen does not check the type of a `&Uint8Array` argument, and reading a string or
/// an array as one would silently use garbage, so the check is here: anything that is not a
/// `Uint8Array` (a `Buffer` is one) is `InvalidParameter`.
pub(crate) fn input(bytes: &Uint8Array) -> Result<SecretVec, JsValue> {
    if !bytes.is_instance_of::<Uint8Array>() {
        return Err(js_error(Error::InvalidParameter));
    }
    let mut buffer = SecretVec::zeroed(bytes.length() as usize);
    bytes.copy_to(buffer.expose_secret_mut());
    Ok(buffer)
}

/// Copies bytes (taken from a zeroizing type or a public value) into a fresh `Uint8Array`:
/// the one output helper.
pub(crate) fn output(bytes: &[u8]) -> Uint8Array {
    Uint8Array::from(bytes)
}
