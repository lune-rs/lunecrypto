//! Message authentication: `mac` (HMAC-SHA-256, the default), `mac::hmac_sha256`,
//! `mac::hmac_sha512` and `mac::legacy_hmac_sha1` (one-time codes only).

use js_sys::Uint8Array;
use lunecrypto::mac::{self, hmac_sha256, hmac_sha512, legacy_hmac_sha1};
use wasm_bindgen::prelude::*;

use crate::bytes::{input, output};
use crate::error::js_error;

secret_key! {
    "An HMAC-SHA-256 key: a byte string of at least one byte (`generateKey` makes 32). Zeroized in wasm memory when freed. `fromBytes` of an empty array throws code 1.",
    HmacSha256Key, hmac_sha256::Key
}

macro_rules! mac_suite {
    ($module:ident,
     $generate_js:literal, $generate:ident, $compute_js:literal, $compute:ident,
     $verify_js:literal, $verify:ident) => {
        /// Generates a fresh random 32-byte key from the platform's randomness.
        ///
        /// # Errors
        ///
        /// `Rng` (code 2) if the randomness source failed.
        #[wasm_bindgen(js_name = $generate_js)]
        pub fn $generate() -> Result<HmacSha256Key, JsValue> {
            $module::generate_key()
                .map(|inner| HmacSha256Key { inner })
                .map_err(js_error)
        }

        /// The HMAC-SHA-256 tag (32 bytes) of `data` under `key`. To check a received tag
        /// use the verify function, never a byte comparison.
        ///
        /// # Errors
        ///
        /// `Rejected` (code 1) if the key is empty (not reachable through `fromBytes`).
        #[wasm_bindgen(js_name = $compute_js)]
        pub fn $compute(key: &HmacSha256Key, data: &Uint8Array) -> Result<Uint8Array, JsValue> {
            let data = input(data)?;
            $module::compute(&key.inner, data.expose_secret())
                .map(|tag| output(tag.as_bytes().as_slice()))
                .map_err(js_error)
        }

        /// Checks `tag` against the tag of `data` under `key`, in constant time. A tag of
        /// any length other than 32 bytes is refused. Returns nothing on success.
        ///
        /// # Errors
        ///
        /// `Rejected` (code 1) when the tag does not match, whatever the reason.
        #[wasm_bindgen(js_name = $verify_js)]
        pub fn $verify(
            key: &HmacSha256Key,
            data: &Uint8Array,
            tag: &Uint8Array,
        ) -> Result<(), JsValue> {
            let data = input(data)?;
            let tag = input(tag)?;
            $module::verify(&key.inner, data.expose_secret(), tag.expose_secret()).map_err(js_error)
        }
    };
}

mac_suite!(
    mac,
    "macGenerateKey",
    mac_generate_key,
    "macCompute",
    mac_compute,
    "macVerify",
    mac_verify
);
mac_suite!(
    hmac_sha256,
    "macHmacSha256GenerateKey",
    mac_hmac_sha256_generate_key,
    "macHmacSha256Compute",
    mac_hmac_sha256_compute,
    "macHmacSha256Verify",
    mac_hmac_sha256_verify
);

/// An HMAC-SHA-512 key: a byte string of at least one byte (`generateKey` makes 64). Zeroized in
/// wasm memory when freed. `fromBytes` of an empty array throws code 1.
#[wasm_bindgen]
#[derive(Debug)]
pub struct HmacSha512Key {
    inner: hmac_sha512::Key,
}

#[wasm_bindgen]
impl HmacSha512Key {
    /// The key with these bytes (copied; overwrite your copy when it is secret). Any length
    /// of at least one byte.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for an empty array.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &Uint8Array) -> Result<HmacSha512Key, JsValue> {
        let bytes = input(bytes)?;
        hmac_sha512::Key::try_from_slice(bytes.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
    /// memory but not this copy: overwrite it (`fill(0)`) when done, and never log
    /// it.
    #[wasm_bindgen(js_name = exposeSecret)]
    #[must_use]
    pub fn expose_secret(&self) -> Uint8Array {
        output(self.inner.expose_secret())
    }
}

/// Generates a fresh random 64-byte key from the platform's randomness.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = macHmacSha512GenerateKey)]
pub fn mac_hmac_sha512_generate_key() -> Result<HmacSha512Key, JsValue> {
    hmac_sha512::generate_key()
        .map(|inner| HmacSha512Key { inner })
        .map_err(js_error)
}

/// The HMAC-SHA-512 tag (64 bytes) of `data` under `key`. To check a received tag use
/// the verify function, never a byte comparison.
///
/// # Errors
///
/// `Rejected` (code 1) if the key is empty (not reachable through `fromBytes`).
#[wasm_bindgen(js_name = macHmacSha512Compute)]
pub fn mac_hmac_sha512_compute(
    key: &HmacSha512Key,
    data: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let data = input(data)?;
    hmac_sha512::compute(&key.inner, data.expose_secret())
        .map(|tag| output(tag.as_bytes().as_slice()))
        .map_err(js_error)
}

/// Checks `tag` against the tag of `data` under `key`, in constant time. A tag of any
/// length other than 64 bytes is refused. Returns nothing on success.
///
/// # Errors
///
/// `Rejected` (code 1) when the tag does not match, whatever the reason.
#[wasm_bindgen(js_name = macHmacSha512Verify)]
pub fn mac_hmac_sha512_verify(
    key: &HmacSha512Key,
    data: &Uint8Array,
    tag: &Uint8Array,
) -> Result<(), JsValue> {
    let data = input(data)?;
    let tag = input(tag)?;
    hmac_sha512::verify(&key.inner, data.expose_secret(), tag.expose_secret()).map_err(js_error)
}

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// An HMAC-SHA-1 key: a byte string of at least one byte (`generateKey` makes 20). Zeroized in
/// wasm memory when freed. `fromBytes` of an empty array throws code 1.
#[wasm_bindgen]
#[derive(Debug)]
pub struct LegacyHmacSha1Key {
    inner: legacy_hmac_sha1::Key,
}

#[wasm_bindgen]
impl LegacyHmacSha1Key {
    /// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
    ///
    /// The key with these bytes (copied; overwrite your copy when it is secret). Any length
    /// of at least one byte.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for an empty array.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &Uint8Array) -> Result<LegacyHmacSha1Key, JsValue> {
        let bytes = input(bytes)?;
        legacy_hmac_sha1::Key::try_from_slice(bytes.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
    ///
    /// A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
    /// memory but not this copy: overwrite it (`fill(0)`) when done, and never log
    /// it.
    #[wasm_bindgen(js_name = exposeSecret)]
    #[must_use]
    pub fn expose_secret(&self) -> Uint8Array {
        output(self.inner.expose_secret())
    }
}

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// Generates a fresh random 20-byte key from the platform's randomness.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = macLegacyHmacSha1GenerateKey)]
pub fn mac_legacy_hmac_sha1_generate_key() -> Result<LegacyHmacSha1Key, JsValue> {
    legacy_hmac_sha1::generate_key()
        .map(|inner| LegacyHmacSha1Key { inner })
        .map_err(js_error)
}

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// The HMAC-SHA-1 tag (20 bytes) of `data` under `key`. To check a received tag use
/// the verify function, never a byte comparison.
///
/// # Errors
///
/// `Rejected` (code 1) if the key is empty (not reachable through `fromBytes`).
#[wasm_bindgen(js_name = macLegacyHmacSha1Compute)]
pub fn mac_legacy_hmac_sha1_compute(
    key: &LegacyHmacSha1Key,
    data: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let data = input(data)?;
    legacy_hmac_sha1::compute(&key.inner, data.expose_secret())
        .map(|tag| output(tag.as_bytes().as_slice()))
        .map_err(js_error)
}

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// Checks `tag` against the tag of `data` under `key`, in constant time. A tag of any
/// length other than 20 bytes is refused. Returns nothing on success.
///
/// # Errors
///
/// `Rejected` (code 1) when the tag does not match, whatever the reason.
#[wasm_bindgen(js_name = macLegacyHmacSha1Verify)]
pub fn mac_legacy_hmac_sha1_verify(
    key: &LegacyHmacSha1Key,
    data: &Uint8Array,
    tag: &Uint8Array,
) -> Result<(), JsValue> {
    let data = input(data)?;
    let tag = input(tag)?;
    legacy_hmac_sha1::verify(&key.inner, data.expose_secret(), tag.expose_secret())
        .map_err(js_error)
}
