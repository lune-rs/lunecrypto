//! Authenticated encryption: `aead` (XChaCha20-Poly1305, the default), `aead::xchacha20poly1305`
//! and `aead::aes256gcm`.

use js_sys::Uint8Array;
use lunecrypto::aead::{self, aes256gcm, xchacha20poly1305};
use wasm_bindgen::prelude::*;

use crate::bytes::{input, output};
use crate::error::js_error;

secret_key! {
    "An XChaCha20-Poly1305 key (32 bytes), the key of the default AEAD (`aead::Key`). Zeroized in wasm memory when freed.",
    XChaCha20Poly1305Key, xchacha20poly1305::Key
}

secret_key! {
    "An AES-256-GCM key (32 bytes). Zeroized in wasm memory when freed.",
    Aes256GcmKey, aes256gcm::Key
}

macro_rules! aead_suite {
    ($key:ident, $module:ident,
     $generate_js:literal, $generate:ident, $seal_js:literal, $seal:ident, $open_js:literal, $open:ident) => {
        /// Generates a fresh key from the platform's randomness.
        ///
        /// # Errors
        ///
        /// `Rng` (code 2) if the randomness source failed.
        #[wasm_bindgen(js_name = $generate_js)]
        pub fn $generate() -> Result<$key, JsValue> {
            $module::generate_key()
                .map(|inner| $key { inner })
                .map_err(js_error)
        }

        /// Encrypts `plaintext` under `key` with a fresh random nonce and authenticates
        /// `aad` (not stored: the opener supplies the same one). Returns the AEAD box v1
        /// (the plaintext length plus the suite's overhead). The caller never chooses a
        /// nonce.
        ///
        /// # Errors
        ///
        /// `Rng` (code 2) if the randomness source failed.
        #[wasm_bindgen(js_name = $seal_js)]
        pub fn $seal(
            key: &$key,
            plaintext: &Uint8Array,
            aad: &Uint8Array,
        ) -> Result<Uint8Array, JsValue> {
            let plaintext = input(plaintext)?;
            let aad = input(aad)?;
            $module::seal(&key.inner, plaintext.expose_secret(), aad.expose_secret())
                .map(|sealed| output(&sealed))
                .map_err(js_error)
        }

        /// Decrypts and authenticates a box made by the matching seal function. The
        /// plaintext is secret: overwrite it (`fill(0)`) when done.
        ///
        /// # Errors
        ///
        /// `Rejected` (code 1) for a wrong key, a wrong `aad`, a modified or truncated box
        /// and anything else that is not a valid box; the error never says which.
        #[wasm_bindgen(js_name = $open_js)]
        pub fn $open(
            key: &$key,
            sealed: &Uint8Array,
            aad: &Uint8Array,
        ) -> Result<Uint8Array, JsValue> {
            let sealed = input(sealed)?;
            let aad = input(aad)?;
            $module::open(&key.inner, sealed.expose_secret(), aad.expose_secret())
                .map(|plaintext| output(plaintext.expose_secret()))
                .map_err(js_error)
        }
    };
}

aead_suite!(
    XChaCha20Poly1305Key,
    aead,
    "aeadGenerateKey",
    aead_generate_key,
    "aeadSeal",
    aead_seal,
    "aeadOpen",
    aead_open
);
aead_suite!(
    XChaCha20Poly1305Key,
    xchacha20poly1305,
    "aeadXchacha20poly1305GenerateKey",
    aead_xchacha20poly1305_generate_key,
    "aeadXchacha20poly1305Seal",
    aead_xchacha20poly1305_seal,
    "aeadXchacha20poly1305Open",
    aead_xchacha20poly1305_open
);
aead_suite!(
    Aes256GcmKey,
    aes256gcm,
    "aeadAes256gcmGenerateKey",
    aead_aes256gcm_generate_key,
    "aeadAes256gcmSeal",
    aead_aes256gcm_seal,
    "aeadAes256gcmOpen",
    aead_aes256gcm_open
);
