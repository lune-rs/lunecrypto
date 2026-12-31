//! Signatures: `sign` (ML-DSA-65, the default), `sign::mldsa44`, `sign::mldsa65`, `sign::mldsa87`
//! and `sign::ed25519`.

use js_sys::Uint8Array;
use lunecrypto::sign::{self, ed25519, mldsa44, mldsa65, mldsa87};
use wasm_bindgen::prelude::*;

use crate::bytes::{input, output};
use crate::error::js_error;

secret_key! {
    "An ML-DSA-65 signing key (32 bytes, the seed): the key of the default signature scheme (`sign::SigningKey`). Zeroized in wasm memory when freed.",
    MlDsa65SigningKey, mldsa65::SigningKey
}
public_key! {
    "An ML-DSA-65 verifying key (1952 bytes). Public data.",
    MlDsa65VerifyingKey, mldsa65::VerifyingKey
}
secret_key! {
    "An ML-DSA-44 signing key (32 bytes, the seed). Zeroized in wasm memory when freed.",
    MlDsa44SigningKey, mldsa44::SigningKey
}
public_key! {
    "An ML-DSA-44 verifying key (1312 bytes). Public data.",
    MlDsa44VerifyingKey, mldsa44::VerifyingKey
}
secret_key! {
    "An ML-DSA-87 signing key (32 bytes, the seed). Zeroized in wasm memory when freed.",
    MlDsa87SigningKey, mldsa87::SigningKey
}
public_key! {
    "An ML-DSA-87 verifying key (2592 bytes). Public data.",
    MlDsa87VerifyingKey, mldsa87::VerifyingKey
}
secret_key! {
    "An Ed25519 signing key (32 bytes, the seed). Zeroized in wasm memory when freed.",
    Ed25519SigningKey, ed25519::SigningKey
}
public_key! {
    "An Ed25519 verifying key (32 bytes). Public data.",
    Ed25519VerifyingKey, ed25519::VerifyingKey
}

macro_rules! sign_suite {
    ($module:ident, $sk:ident, $vk:ident,
     $generate_js:literal, $generate:ident, $verifying_js:literal, $verifying:ident,
     $sign_js:literal, $sign:ident, $verify_js:literal, $verify:ident) => {
        /// Generates a fresh signing key from the platform's randomness.
        ///
        /// # Errors
        ///
        /// `Rng` (code 2) if the randomness source failed.
        #[wasm_bindgen(js_name = $generate_js)]
        pub fn $generate() -> Result<$sk, JsValue> {
            $module::generate_key()
                .map(|inner| $sk { inner })
                .map_err(js_error)
        }

        /// The verifying key that matches a signing key; it cannot fail.
        #[wasm_bindgen(js_name = $verifying_js)]
        #[must_use]
        pub fn $verifying(key: &$sk) -> $vk {
            $vk {
                inner: $module::verifying_key(&key.inner),
            }
        }

        /// Signs `msg` and returns the signature. The message may be empty.
        ///
        /// # Errors
        ///
        /// `Rng` (code 2) if the randomness source failed.
        #[wasm_bindgen(js_name = $sign_js)]
        pub fn $sign(key: &$sk, msg: &Uint8Array) -> Result<Uint8Array, JsValue> {
            let msg = input(msg)?;
            $module::sign(&key.inner, msg.expose_secret())
                .map(|signature| output(&signature))
                .map_err(js_error)
        }

        /// Checks `sig` as a signature of `msg` under `key`. Returns nothing on success.
        ///
        /// # Errors
        ///
        /// `Rejected` (code 1) for any signature that does not match (wrong key, wrong
        /// message, modified or truncated signature), without saying which.
        #[wasm_bindgen(js_name = $verify_js)]
        pub fn $verify(key: &$vk, msg: &Uint8Array, sig: &Uint8Array) -> Result<(), JsValue> {
            let msg = input(msg)?;
            let sig = input(sig)?;
            $module::verify(&key.inner, msg.expose_secret(), sig.expose_secret()).map_err(js_error)
        }
    };
}

sign_suite!(
    sign,
    MlDsa65SigningKey,
    MlDsa65VerifyingKey,
    "signGenerateKey",
    sign_generate_key,
    "signVerifyingKey",
    sign_verifying_key,
    "signSign",
    sign_sign,
    "signVerify",
    sign_verify
);
sign_suite!(
    mldsa65,
    MlDsa65SigningKey,
    MlDsa65VerifyingKey,
    "signMldsa65GenerateKey",
    sign_mldsa65_generate_key,
    "signMldsa65VerifyingKey",
    sign_mldsa65_verifying_key,
    "signMldsa65Sign",
    sign_mldsa65_sign,
    "signMldsa65Verify",
    sign_mldsa65_verify
);
sign_suite!(
    mldsa44,
    MlDsa44SigningKey,
    MlDsa44VerifyingKey,
    "signMldsa44GenerateKey",
    sign_mldsa44_generate_key,
    "signMldsa44VerifyingKey",
    sign_mldsa44_verifying_key,
    "signMldsa44Sign",
    sign_mldsa44_sign,
    "signMldsa44Verify",
    sign_mldsa44_verify
);
sign_suite!(
    mldsa87,
    MlDsa87SigningKey,
    MlDsa87VerifyingKey,
    "signMldsa87GenerateKey",
    sign_mldsa87_generate_key,
    "signMldsa87VerifyingKey",
    sign_mldsa87_verifying_key,
    "signMldsa87Sign",
    sign_mldsa87_sign,
    "signMldsa87Verify",
    sign_mldsa87_verify
);
sign_suite!(
    ed25519,
    Ed25519SigningKey,
    Ed25519VerifyingKey,
    "signEd25519GenerateKey",
    sign_ed25519_generate_key,
    "signEd25519VerifyingKey",
    sign_ed25519_verifying_key,
    "signEd25519Sign",
    sign_ed25519_sign,
    "signEd25519Verify",
    sign_ed25519_verify
);
