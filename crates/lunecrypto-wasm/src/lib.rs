//! The WASM/JS binding of lunecrypto (M4, D62): wasm-bindgen glue over the `lunecrypto`
//! facade. Functions are camelCase of the Rust path (`aeadSeal`), key types are classes
//! named by the core type, and every failure is a JS `Error` named `LunecryptoError` with a
//! numeric `code`. Bytes in are copied into zeroizing buffers; secret bytes out are copied
//! into a fresh `Uint8Array`. This crate stays under `unsafe_code = "forbid"`.

// The wasm_bindgen expansion of the C-style `ErrorCode` enum compares an f64; the lint fires
// on that generated code (an item-level allow does not reach it) and this crate has no
// float comparison of its own.
#![allow(
    clippy::float_cmp,
    reason = "fires only inside the wasm_bindgen expansion of ErrorCode"
)]

use js_sys::{Error as JsError, Reflect, Uint8Array};
use lunecrypto::{Error, SecretVec, aead, sealed};
use wasm_bindgen::prelude::*;

/// The numeric status codes of a `LunecryptoError`, equal to the C ABI's (`LC_ERROR_*`).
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

/// The message of an error `code`, or `undefined` if no error has that code.
#[wasm_bindgen(js_name = errorMessage)]
#[must_use]
pub fn error_message(code: i32) -> Option<String> {
    Error::from_code(code).map(|error| error.to_string())
}

/// The JS error for a library error: `name` is `LunecryptoError`, `code` the numeric code.
fn js_error(error: Error) -> JsValue {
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

/// Copies a JS byte array into a zeroizing buffer.
fn copy_in(bytes: &Uint8Array) -> SecretVec {
    let mut buffer = SecretVec::zeroed(bytes.length() as usize);
    bytes.copy_to(buffer.expose_secret_mut());
    buffer
}

/// An XChaCha20-Poly1305 key (32 bytes), zeroized when freed.
#[wasm_bindgen(js_name = XChaCha20Poly1305Key)]
#[derive(Debug)]
pub struct XChaCha20Poly1305Key {
    inner: aead::Key,
}

#[wasm_bindgen(js_class = XChaCha20Poly1305Key)]
impl XChaCha20Poly1305Key {
    /// The key with these 32 bytes. Throws `LunecryptoError` (code 1) if the length is not 32.
    ///
    /// # Errors
    ///
    /// `Rejected` when the input is not 32 bytes.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &Uint8Array) -> Result<XChaCha20Poly1305Key, JsValue> {
        let bytes = copy_in(bytes);
        aead::Key::try_from_slice(bytes.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// A copy of the key bytes. The copy is not wiped by `free()`; overwrite it when done.
    #[wasm_bindgen(js_name = exposeSecret)]
    #[must_use]
    pub fn expose_secret(&self) -> Uint8Array {
        Uint8Array::from(self.inner.expose_secret().as_slice())
    }
}

/// An X-Wing decapsulation key (the secret key of a sealed box, 32 bytes), zeroized when
/// freed.
#[wasm_bindgen(js_name = XWingDecapsulationKey)]
#[derive(Debug)]
pub struct XWingDecapsulationKey {
    inner: sealed::SecretKey,
}

#[wasm_bindgen(js_class = XWingDecapsulationKey)]
impl XWingDecapsulationKey {
    /// The key with these 32 bytes. Throws `LunecryptoError` (code 1) if the length is not 32.
    ///
    /// # Errors
    ///
    /// `Rejected` when the input is not 32 bytes.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &Uint8Array) -> Result<XWingDecapsulationKey, JsValue> {
        let bytes = copy_in(bytes);
        sealed::SecretKey::try_from_slice(bytes.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// A copy of the key bytes. The copy is not wiped by `free()`; overwrite it when done.
    #[wasm_bindgen(js_name = exposeSecret)]
    #[must_use]
    pub fn expose_secret(&self) -> Uint8Array {
        Uint8Array::from(self.inner.expose_secret().as_slice())
    }
}

/// An X-Wing encapsulation key (the public key of a sealed box, 1216 bytes). Public data.
#[wasm_bindgen(js_name = XWingEncapsulationKey)]
#[derive(Debug)]
pub struct XWingEncapsulationKey {
    inner: sealed::PublicKey,
}

#[wasm_bindgen(js_class = XWingEncapsulationKey)]
impl XWingEncapsulationKey {
    /// The key with these 1216 bytes. Throws `LunecryptoError` (code 1) if the length is
    /// not 1216.
    ///
    /// # Errors
    ///
    /// `Rejected` when the input is not 1216 bytes.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &Uint8Array) -> Result<XWingEncapsulationKey, JsValue> {
        let bytes = copy_in(bytes);
        sealed::PublicKey::try_from_slice(bytes.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// A copy of the key bytes.
    #[wasm_bindgen(js_name = toBytes)]
    #[must_use]
    pub fn to_bytes(&self) -> Uint8Array {
        Uint8Array::from(self.inner.as_bytes().as_slice())
    }
}

/// Generates a fresh XChaCha20-Poly1305 key from the platform's randomness.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = aeadGenerateKey)]
pub fn aead_generate_key() -> Result<XChaCha20Poly1305Key, JsValue> {
    aead::generate_key()
        .map(|inner| XChaCha20Poly1305Key { inner })
        .map_err(js_error)
}

/// Encrypts `plaintext` under `key`, authenticating `aad`. Returns the sealed box.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = aeadSeal)]
pub fn aead_seal(
    key: &XChaCha20Poly1305Key,
    plaintext: &Uint8Array,
    aad: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let plaintext = copy_in(plaintext);
    let aad = copy_in(aad);
    aead::seal(&key.inner, plaintext.expose_secret(), aad.expose_secret())
        .map(|sealed| Uint8Array::from(sealed.as_slice()))
        .map_err(js_error)
}

/// Decrypts a sealed box. Every failure is `Rejected` (code 1), whatever the cause.
///
/// # Errors
///
/// `Rejected` if the box is malformed, `aad` differs or the tag does not verify.
#[wasm_bindgen(js_name = aeadOpen)]
pub fn aead_open(
    key: &XChaCha20Poly1305Key,
    sealed: &Uint8Array,
    aad: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let sealed = copy_in(sealed);
    let aad = copy_in(aad);
    aead::open(&key.inner, sealed.expose_secret(), aad.expose_secret())
        .map(|plaintext| Uint8Array::from(plaintext.expose_secret()))
        .map_err(js_error)
}

/// Generates a fresh X-Wing secret key for sealed boxes.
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

/// The public key matching a sealed-box secret key.
#[wasm_bindgen(js_name = sealedPublicKey)]
#[must_use]
pub fn sealed_public_key(key: &XWingDecapsulationKey) -> XWingEncapsulationKey {
    XWingEncapsulationKey {
        inner: sealed::public_key(&key.inner),
    }
}

/// Encrypts `plaintext` to the holder of `key`'s secret key, authenticating `aad`.
///
/// # Errors
///
/// `Rejected` (code 1) if `key` is not a valid public key; `Rng` (code 2) if the randomness
/// source failed.
#[wasm_bindgen(js_name = sealedSeal)]
pub fn sealed_seal(
    key: &XWingEncapsulationKey,
    plaintext: &Uint8Array,
    aad: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let plaintext = copy_in(plaintext);
    let aad = copy_in(aad);
    sealed::seal(&key.inner, plaintext.expose_secret(), aad.expose_secret())
        .map(|sealed| Uint8Array::from(sealed.as_slice()))
        .map_err(js_error)
}

/// Decrypts a sealed box with the secret key. Every failure is `Rejected` (code 1).
///
/// # Errors
///
/// `Rejected` if the box is malformed, `aad` differs or the tag does not verify.
#[wasm_bindgen(js_name = sealedOpen)]
pub fn sealed_open(
    key: &XWingDecapsulationKey,
    sealed: &Uint8Array,
    aad: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let sealed = copy_in(sealed);
    let aad = copy_in(aad);
    sealed::open(&key.inner, sealed.expose_secret(), aad.expose_secret())
        .map(|plaintext| Uint8Array::from(plaintext.expose_secret()))
        .map_err(js_error)
}
