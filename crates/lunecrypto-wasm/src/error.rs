//! The error object, the `ErrorCode` enum and `errorMessage`.

use js_sys::{Error as JsError, Reflect};
use lunecrypto::Error;
use wasm_bindgen::prelude::*;

/// The numeric status codes of a `LunecryptoError`, equal to the C ABI's (`LC_ERROR_*`).
/// A failure caused by bytes from a peer is always `Rejected`, whatever the cause.
#[wasm_bindgen(js_name = ErrorCode)]
#[derive(Debug, Clone, Copy)]
pub enum ErrorCode {
    /// Input from outside was refused (a failed decrypt or verify, a malformed key or box).
    Rejected = 1,
    /// The randomness source failed.
    Rng = 2,
    /// A caller-chosen parameter is out of range.
    InvalidParameter = 3,
}

/// The message of an error `code`, or `undefined` if no error has that code (0 means
/// success and has none).
#[wasm_bindgen(js_name = errorMessage)]
#[must_use]
pub fn error_message(code: i32) -> Option<String> {
    Error::from_code(code).map(|error| error.to_string())
}

/// The JS error for a library error: `name` is `LunecryptoError`, `code` the numeric code.
pub(crate) fn js_error(error: Error) -> JsValue {
    let js = JsError::new(&error.to_string());
    js.set_name("LunecryptoError");
    // Setting a plain property on a fresh Error cannot fail; a failure would only drop `code`.
    let _ = Reflect::set(
        &js,
        &JsValue::from_str("code"),
        &JsValue::from_f64(f64::from(error.code())),
    );
    js.into()
}

/// A requested output length from JS: a non-negative whole number. Anything else (a
/// fraction, a negative number, NaN, infinity) is `InvalidParameter`; a number too large for
/// the platform saturates and is refused by the library the same way.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the value was just checked to be a non-negative whole number; a cast of a larger one saturates"
)]
pub(crate) fn length(value: f64) -> Result<usize, JsValue> {
    if !value.is_finite() || value < 0.0 || value.fract() != 0.0 {
        return Err(js_error(Error::InvalidParameter));
    }
    Ok(value as usize)
}
