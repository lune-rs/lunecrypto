//! Password hashing: `password` (Argon2id, the default) and `password::argon2id`.

use js_sys::Uint8Array;
use lunecrypto::Error;
use lunecrypto::password::{self, argon2id};
use wasm_bindgen::prelude::*;

use crate::bytes::input;
use crate::error::js_error;

macro_rules! password_suite {
    ($module:ident, $hash_js:literal, $hash:ident, $verify_js:literal, $verify:ident) => {
        /// Hashes `password` with Argon2id (m = 19456 KiB, t = 2, p = 1, a fresh random
        /// 16-byte salt) and returns the standard PHC string to store as is. It is slow and
        /// memory-hungry on purpose.
        ///
        /// # Errors
        ///
        /// `Rng` (code 2) if the randomness source failed.
        #[wasm_bindgen(js_name = $hash_js)]
        pub fn $hash(password: &Uint8Array) -> Result<String, JsValue> {
            let password = input(password)?;
            $module::hash(password.expose_secret()).map_err(js_error)
        }

        /// Checks an attempt against a stored PHC string. Returns nothing on success.
        ///
        /// # Errors
        ///
        /// `Rejected` (code 1) for a wrong password and for a string that is not an Argon2id
        /// PHC string the library accepts, without saying which. `InvalidParameter`
        /// (code 3) if `phc` is not a string or `password` is not a `Uint8Array`.
        #[wasm_bindgen(js_name = $verify_js)]
        pub fn $verify(
            password: &Uint8Array,
            #[wasm_bindgen(unchecked_param_type = "string")] phc: &JsValue,
        ) -> Result<(), JsValue> {
            let password = input(password)?;
            let phc = phc
                .as_string()
                .ok_or_else(|| js_error(Error::InvalidParameter))?;
            $module::verify(password.expose_secret(), &phc).map_err(js_error)
        }
    };
}

password_suite!(
    password,
    "passwordHash",
    password_hash,
    "passwordVerify",
    password_verify
);
password_suite!(
    argon2id,
    "passwordArgon2idHash",
    password_argon2id_hash,
    "passwordArgon2idVerify",
    password_argon2id_verify
);
