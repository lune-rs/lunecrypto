//! Key derivation: `kdf::derive` and the steps of `kdf::hkdf_sha256`.

use js_sys::Uint8Array;
use lunecrypto::kdf::{self, hkdf_sha256};
use wasm_bindgen::prelude::*;

use crate::bytes::{input, output};
use crate::error::{js_error, length};

secret_key! {
    "An HKDF-SHA-256 pseudorandom key (32 bytes), the output of `kdfHkdfSha256Extract`. Zeroized in wasm memory when freed.",
    HkdfSha256Prk, hkdf_sha256::Prk
}

/// Derives `length` bytes from `ikm`, `salt` and `info` with HKDF-SHA256. Put the purpose of
/// the key in `info`. `length` is a whole number from 0 to 8160. The output is secret:
/// overwrite it (`fill(0)`) when done. For high-entropy input only, not for passwords.
///
/// # Errors
///
/// `InvalidParameter` (code 3) for a length above 8160 or one that is not a whole number
/// from 0 up.
#[wasm_bindgen(js_name = kdfDerive)]
pub fn kdf_derive(
    ikm: &Uint8Array,
    salt: &Uint8Array,
    info: &Uint8Array,
    length_bytes: f64,
) -> Result<Uint8Array, JsValue> {
    let len = length(length_bytes)?;
    let (ikm, salt, info) = (input(ikm)?, input(salt)?, input(info)?);
    kdf::derive(
        ikm.expose_secret(),
        salt.expose_secret(),
        info.expose_secret(),
        len,
    )
    .map(|okm| output(okm.expose_secret()))
    .map_err(js_error)
}

/// The same function as `kdfDerive`, named for protocols that name HKDF-SHA256.
///
/// # Errors
///
/// `InvalidParameter` (code 3) for a length above 8160 or one that is not a whole number
/// from 0 up.
#[wasm_bindgen(js_name = kdfHkdfSha256Derive)]
pub fn kdf_hkdf_sha256_derive(
    ikm: &Uint8Array,
    salt: &Uint8Array,
    info: &Uint8Array,
    length_bytes: f64,
) -> Result<Uint8Array, JsValue> {
    let len = length(length_bytes)?;
    let (ikm, salt, info) = (input(ikm)?, input(salt)?, input(info)?);
    hkdf_sha256::derive(
        ikm.expose_secret(),
        salt.expose_secret(),
        info.expose_secret(),
        len,
    )
    .map(|okm| output(okm.expose_secret()))
    .map_err(js_error)
}

/// HKDF-Extract: the pseudorandom key of `ikm` under `salt` (an empty salt is the
/// specification's default).
///
/// # Errors
///
/// `InvalidParameter` (code 3) if an argument is not a `Uint8Array`.
#[wasm_bindgen(js_name = kdfHkdfSha256Extract)]
pub fn kdf_hkdf_sha256_extract(
    ikm: &Uint8Array,
    salt: &Uint8Array,
) -> Result<HkdfSha256Prk, JsValue> {
    let (ikm, salt) = (input(ikm)?, input(salt)?);
    Ok(HkdfSha256Prk {
        inner: hkdf_sha256::extract(ikm.expose_secret(), salt.expose_secret()),
    })
}

/// HKDF-Expand: `length` bytes (0 to 8160) from `prk` and `info`. The output is secret:
/// overwrite it (`fill(0)`) when done.
///
/// # Errors
///
/// `InvalidParameter` (code 3) for a length above 8160 or one that is not a whole number
/// from 0 up.
#[wasm_bindgen(js_name = kdfHkdfSha256Expand)]
pub fn kdf_hkdf_sha256_expand(
    prk: &HkdfSha256Prk,
    info: &Uint8Array,
    length_bytes: f64,
) -> Result<Uint8Array, JsValue> {
    let len = length(length_bytes)?;
    let info = input(info)?;
    hkdf_sha256::expand(&prk.inner, info.expose_secret(), len)
        .map(|okm| output(okm.expose_secret()))
        .map_err(js_error)
}
