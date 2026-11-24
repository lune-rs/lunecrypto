//! Key encapsulation: `kem` (X-Wing, the default), `kem::xwing`, `kem::mlkem768` and
//! `kem::mlkem1024`. The X-Wing key classes are also the key types of `sealed` and `kex`,
//! as in the Rust API.

use js_sys::{Object, Reflect, Uint8Array};
use lunecrypto::kem::{self, mlkem768, mlkem1024, xwing};
use wasm_bindgen::prelude::*;

use crate::bytes::{input, output};
use crate::error::js_error;

secret_key! {
    "An X-Wing decapsulation key (32 bytes, the seed): the secret key of `kem`, `sealed` and `kex`. Zeroized in wasm memory when freed.",
    XWingDecapsulationKey, xwing::DecapsulationKey
}
public_key! {
    "An X-Wing encapsulation key (1216 bytes): the public key of `kem`, `sealed` and `kex`. Public data.",
    XWingEncapsulationKey, xwing::EncapsulationKey
}
secret_key! {
    "An ML-KEM-768 decapsulation key (64 bytes, the seed `d || z`). Zeroized in wasm memory when freed.",
    MlKem768DecapsulationKey, mlkem768::DecapsulationKey
}
public_key! {
    "An ML-KEM-768 encapsulation key (1184 bytes). Public data.",
    MlKem768EncapsulationKey, mlkem768::EncapsulationKey
}
secret_key! {
    "An ML-KEM-1024 decapsulation key (64 bytes, the seed `d || z`). Zeroized in wasm memory when freed.",
    MlKem1024DecapsulationKey, mlkem1024::DecapsulationKey
}
public_key! {
    "An ML-KEM-1024 encapsulation key (1568 bytes). Public data.",
    MlKem1024EncapsulationKey, mlkem1024::EncapsulationKey
}

#[wasm_bindgen(typescript_custom_section)]
const KEM_ENCAPSULATION: &str = r#"
/**
 * The result of a KEM `encapsulate`: the ciphertext to send to the holder of the
 * decapsulation key and the shared secret it carries. The shared secret is a copy in JS
 * memory: use it through an AEAD or a KDF, never directly, and overwrite it
 * (`fill(0)`) when done.
 */
export interface KemEncapsulation {
  /** The ciphertext (1120 bytes for X-Wing, 1088 for ML-KEM-768, 1568 for ML-KEM-1024). */
  ciphertext: Uint8Array;
  /** The 32-byte shared secret. */
  sharedSecret: Uint8Array;
}
"#;

/// Builds the `{ ciphertext, sharedSecret }` object of an encapsulation.
fn encapsulation(ciphertext: &[u8], secret: &[u8]) -> Result<JsValue, JsValue> {
    let object = Object::new();
    Reflect::set(&object, &"ciphertext".into(), &output(ciphertext))?;
    Reflect::set(&object, &"sharedSecret".into(), &output(secret))?;
    Ok(object.into())
}

macro_rules! kem_suite {
    ($module:ident, $dk:ident, $ek:ident,
     $generate_js:literal, $generate:ident, $ek_js:literal, $ek_fn:ident,
     $encapsulate_js:literal, $encapsulate:ident, $decapsulate_js:literal, $decapsulate:ident) => {
        /// Generates a fresh decapsulation key from the platform's randomness.
        ///
        /// # Errors
        ///
        /// `Rng` (code 2) if the randomness source failed.
        #[wasm_bindgen(js_name = $generate_js)]
        pub fn $generate() -> Result<$dk, JsValue> {
            $module::generate_key()
                .map(|inner| $dk { inner })
                .map_err(js_error)
        }

        /// The encapsulation key that matches a decapsulation key; it cannot fail.
        #[wasm_bindgen(js_name = $ek_js)]
        #[must_use]
        pub fn $ek_fn(key: &$dk) -> $ek {
            $ek {
                inner: $module::encapsulation_key(&key.inner),
            }
        }

        /// Encapsulates a fresh shared secret to `key`: returns the ciphertext to send and
        /// the 32-byte secret it carries.
        ///
        /// # Errors
        ///
        /// `Rng` (code 2) if the randomness source failed.
        #[wasm_bindgen(js_name = $encapsulate_js, unchecked_return_type = "KemEncapsulation")]
        pub fn $encapsulate(key: &$ek) -> Result<JsValue, JsValue> {
            let (ciphertext, secret) = $module::encapsulate(&key.inner).map_err(js_error)?;
            encapsulation(&ciphertext, secret.expose_secret().as_slice())
        }

        /// The shared secret a ciphertext carries, using the decapsulation key. A modified
        /// ciphertext of the right length gives a different secret, not an error (implicit
        /// rejection); use the secret through an AEAD or a KDF. The secret is a copy in JS
        /// memory: overwrite it (`fill(0)`) when done.
        ///
        /// # Errors
        ///
        /// `Rejected` (code 1) for a ciphertext of the wrong length.
        #[wasm_bindgen(js_name = $decapsulate_js)]
        pub fn $decapsulate(key: &$dk, ciphertext: &Uint8Array) -> Result<Uint8Array, JsValue> {
            let ciphertext = input(ciphertext)?;
            $module::decapsulate(&key.inner, ciphertext.expose_secret())
                .map(|secret| output(secret.expose_secret().as_slice()))
                .map_err(js_error)
        }
    };
}

kem_suite!(
    kem,
    XWingDecapsulationKey,
    XWingEncapsulationKey,
    "kemGenerateKey",
    kem_generate_key,
    "kemEncapsulationKey",
    kem_encapsulation_key,
    "kemEncapsulate",
    kem_encapsulate,
    "kemDecapsulate",
    kem_decapsulate
);
kem_suite!(
    xwing,
    XWingDecapsulationKey,
    XWingEncapsulationKey,
    "kemXwingGenerateKey",
    kem_xwing_generate_key,
    "kemXwingEncapsulationKey",
    kem_xwing_encapsulation_key,
    "kemXwingEncapsulate",
    kem_xwing_encapsulate,
    "kemXwingDecapsulate",
    kem_xwing_decapsulate
);
kem_suite!(
    mlkem768,
    MlKem768DecapsulationKey,
    MlKem768EncapsulationKey,
    "kemMlkem768GenerateKey",
    kem_mlkem768_generate_key,
    "kemMlkem768EncapsulationKey",
    kem_mlkem768_encapsulation_key,
    "kemMlkem768Encapsulate",
    kem_mlkem768_encapsulate,
    "kemMlkem768Decapsulate",
    kem_mlkem768_decapsulate
);
kem_suite!(
    mlkem1024,
    MlKem1024DecapsulationKey,
    MlKem1024EncapsulationKey,
    "kemMlkem1024GenerateKey",
    kem_mlkem1024_generate_key,
    "kemMlkem1024EncapsulationKey",
    kem_mlkem1024_encapsulation_key,
    "kemMlkem1024Encapsulate",
    kem_mlkem1024_encapsulate,
    "kemMlkem1024Decapsulate",
    kem_mlkem1024_decapsulate
);
