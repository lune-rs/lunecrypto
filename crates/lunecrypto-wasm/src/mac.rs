//! Message authentication: `mac` (HMAC-SHA-256, the default) and `mac::hmac_sha256`.

use js_sys::Uint8Array;
use lunecrypto::mac::{self, hmac_sha256};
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
