//! The two key-class macros: a secret key class (zeroized on `free()`, `exposeSecret()`) and
//! a public key class (`toBytes()`), both with `static fromBytes`.

macro_rules! secret_key {
    ($doc:literal, $name:ident, $inner:ty) => {
        #[doc = $doc]
        #[wasm_bindgen::prelude::wasm_bindgen]
        #[derive(Debug)]
        pub struct $name {
            pub(crate) inner: $inner,
        }

        #[wasm_bindgen::prelude::wasm_bindgen]
        impl $name {
            /// The key with these bytes (copied; overwrite your copy when it is secret).
            /// Throws `LunecryptoError` with code 1 when the length is not exactly the key's.
            ///
            /// # Errors
            ///
            /// `Rejected` (code 1) for a wrong length.
            #[wasm_bindgen(js_name = fromBytes)]
            pub fn from_bytes(bytes: &js_sys::Uint8Array) -> Result<$name, wasm_bindgen::JsValue> {
                let bytes = crate::bytes::input(bytes)?;
                <$inner>::try_from_slice(bytes.expose_secret())
                    .map(|inner| Self { inner })
                    .map_err(crate::error::js_error)
            }

            /// A copy of the key bytes in JS memory. `free()` wipes the key inside wasm
            /// memory but not this copy: overwrite it (`fill(0)`) when done, and never log
            /// it.
            #[wasm_bindgen(js_name = exposeSecret)]
            #[must_use]
            pub fn expose_secret(&self) -> js_sys::Uint8Array {
                crate::bytes::output(self.inner.expose_secret())
            }
        }
    };
}

macro_rules! public_key {
    ($doc:literal, $name:ident, $inner:ty) => {
        #[doc = $doc]
        #[wasm_bindgen::prelude::wasm_bindgen]
        #[derive(Debug)]
        pub struct $name {
            pub(crate) inner: $inner,
        }

        #[wasm_bindgen::prelude::wasm_bindgen]
        impl $name {
            /// The key with these bytes (copied). Throws `LunecryptoError` with code 1 when
            /// the length is not exactly the key's; a key of the right length that is not a
            /// valid key is refused by the operation that uses it.
            ///
            /// # Errors
            ///
            /// `Rejected` (code 1) for a wrong length.
            #[wasm_bindgen(js_name = fromBytes)]
            pub fn from_bytes(bytes: &js_sys::Uint8Array) -> Result<$name, wasm_bindgen::JsValue> {
                let bytes = crate::bytes::input(bytes)?;
                <$inner>::try_from_slice(bytes.expose_secret())
                    .map(|inner| Self { inner })
                    .map_err(crate::error::js_error)
            }

            /// A copy of the key bytes. Public data.
            #[wasm_bindgen(js_name = toBytes)]
            #[must_use]
            pub fn to_bytes(&self) -> js_sys::Uint8Array {
                crate::bytes::output(self.inner.as_bytes().as_slice())
            }
        }
    };
}
