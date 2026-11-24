//! Hashing: `hash` (SHA-256, the default), `hash::sha256`, `hash::sha512`, `hash::sha3_256`,
//! `hash::blake3`.

use js_sys::Uint8Array;
use lunecrypto::hash;
use wasm_bindgen::prelude::*;

use crate::bytes::{input, output};

macro_rules! digest {
    ($js:literal, $name:ident, $path:path) => {
        /// The digest of `data`; it cannot fail. A digest is a fingerprint, not a MAC (use
        /// the `mac` functions to authenticate with a key) and not a password hash.
        ///
        /// # Errors
        ///
        /// `InvalidParameter` (code 3) if `data` is not a `Uint8Array`.
        #[wasm_bindgen(js_name = $js)]
        pub fn $name(data: &Uint8Array) -> Result<Uint8Array, JsValue> {
            let data = input(data)?;
            Ok(output(&$path(data.expose_secret())))
        }
    };
}

digest!("hashDigest", hash_digest, hash::digest);
digest!("hashSha256Digest", hash_sha256_digest, hash::sha256::digest);
digest!("hashSha512Digest", hash_sha512_digest, hash::sha512::digest);
digest!(
    "hashSha3256Digest",
    hash_sha3_256_digest,
    hash::sha3_256::digest
);
digest!("hashBlake3Digest", hash_blake3_digest, hash::blake3::digest);
