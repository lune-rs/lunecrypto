//! Signatures: `sign` (ML-DSA-65, the default), `sign::mldsa44`, `sign::mldsa65`, `sign::mldsa87`,
//! `sign::ed25519`, and `sign::ecdsa_p256` (ES256), for compatibility only.

use js_sys::Uint8Array;
use lunecrypto::Error;
use lunecrypto::sign::{self, ecdsa_p256, ed25519, mldsa44, mldsa65, mldsa87};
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
    "An Ed25519 signing key (32 bytes, the seed). Zeroized in wasm memory when freed. NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement. Session and group identities are Ed25519 too and cannot use it yet (`docs/guide/security.md`, \"Moving sessions and groups off Ed25519\").",
    Ed25519SigningKey, ed25519::SigningKey
}
public_key! {
    "An Ed25519 verifying key (32 bytes). Public data. NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement.",
    Ed25519VerifyingKey, ed25519::VerifyingKey
}

// `note` is an extra paragraph for the documentation of every function of one suite.
macro_rules! sign_suite {
    ($([note: $note:literal])?
     $module:ident, $sk:ident, $vk:ident,
     $generate_js:literal, $generate:ident, $verifying_js:literal, $verifying:ident,
     $sign_js:literal, $sign:ident, $verify_js:literal, $verify:ident) => {
        /// Generates a fresh signing key from the platform's randomness.
        $(
            ///
            #[doc = $note]
        )?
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
        $(
            ///
            #[doc = $note]
        )?
        #[wasm_bindgen(js_name = $verifying_js)]
        #[must_use]
        pub fn $verifying(key: &$sk) -> $vk {
            $vk {
                inner: $module::verifying_key(&key.inner),
            }
        }

        /// Signs `msg` and returns the signature. The message may be empty.
        $(
            ///
            #[doc = $note]
        )?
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
        $(
            ///
            #[doc = $note]
        )?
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
    [note: "NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is the replacement."]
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

// ---- ES256, for compatibility only -----------------------------------------------------

// Written out, not through the key macros: an ES256 key is checked when it is built (not
// every byte string is one), and a public key has coordinates.

/// An ES256 (ECDSA over P-256 with SHA-256) signing key, the 32-byte big-endian scalar. NIST
/// deprecated P-256 on 2026-12-30 and disallows new signatures with it after 2027: use ES256
/// only for a protocol that requires it (such as a `WebAuthn` passkey, COSE algorithm -7), and
/// ML-DSA (`signSign`) for anything new. The library underneath has never been independently
/// audited. Zeroized in wasm memory when freed; copies the compiler or that library leave on
/// the stack are not.
#[wasm_bindgen]
#[derive(Debug)]
pub struct EcdsaP256SigningKey {
    inner: ecdsa_p256::SigningKey,
}

#[wasm_bindgen]
impl EcdsaP256SigningKey {
    /// The key with these bytes (copied; overwrite your copy, it is secret). The key is
    /// checked here: throws `LunecryptoError` with code 1 when it is not exactly 32 bytes,
    /// or is zero or not below the group order.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for bytes that are not a key.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &Uint8Array) -> Result<EcdsaP256SigningKey, JsValue> {
        let bytes = input(bytes)?;
        ecdsa_p256::SigningKey::try_from_slice(bytes.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// A copy of the key bytes in JS memory. `free()` wipes the key inside wasm memory but
    /// not this copy: overwrite it (`fill(0)`) when done, and never log it.
    #[wasm_bindgen(js_name = exposeSecret)]
    #[must_use]
    pub fn expose_secret(&self) -> Uint8Array {
        output(self.inner.expose_secret())
    }
}

/// An ES256 verifying key, the uncompressed point `04 || x || y` (65 bytes). NIST deprecated
/// P-256 on 2026-12-30: use ES256 only for a protocol that requires it, and ML-DSA for
/// anything new. Public data.
#[wasm_bindgen]
#[derive(Debug)]
pub struct EcdsaP256VerifyingKey {
    inner: ecdsa_p256::VerifyingKey,
}

#[wasm_bindgen]
impl EcdsaP256VerifyingKey {
    /// The key with these bytes (copied). The key is checked here: throws `LunecryptoError`
    /// with code 1 when it is not exactly 65 bytes starting with `0x04` (compressed and
    /// hybrid points are not accepted), or is not a point on the curve.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for bytes that are not a key.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &Uint8Array) -> Result<EcdsaP256VerifyingKey, JsValue> {
        let bytes = input(bytes)?;
        ecdsa_p256::VerifyingKey::try_from_slice(bytes.expose_secret())
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// The key with the coordinates `x` and `y`, each 32 bytes big-endian (the COSE labels -2
    /// and -3 of an EC2 key). Throws `LunecryptoError` with code 1 for another length or a
    /// point that is not on the curve.
    ///
    /// # Errors
    ///
    /// `Rejected` (code 1) for coordinates that are not a point.
    #[wasm_bindgen(js_name = fromCoordinates)]
    pub fn from_coordinates(
        x: &Uint8Array,
        y: &Uint8Array,
    ) -> Result<EcdsaP256VerifyingKey, JsValue> {
        let (x, y) = (input(x)?, input(y)?);
        let x = x
            .expose_secret()
            .try_into()
            .map_err(|_| js_error(Error::Rejected))?;
        let y = y
            .expose_secret()
            .try_into()
            .map_err(|_| js_error(Error::Rejected))?;
        ecdsa_p256::VerifyingKey::from_coordinates(x, y)
            .map(|inner| Self { inner })
            .map_err(js_error)
    }

    /// A copy of the key bytes, `04 || x || y`. Public data.
    #[wasm_bindgen(js_name = toBytes)]
    #[must_use]
    pub fn to_bytes(&self) -> Uint8Array {
        output(self.inner.as_bytes())
    }

    /// A copy of the x coordinate, 32 bytes big-endian. Public data.
    #[must_use]
    pub fn x(&self) -> Uint8Array {
        output(&self.inner.x())
    }

    /// A copy of the y coordinate, 32 bytes big-endian. Public data.
    #[must_use]
    pub fn y(&self) -> Uint8Array {
        output(&self.inner.y())
    }
}

/// Generates a fresh ES256 signing key from the platform's randomness. NIST deprecated P-256
/// on 2026-12-30 and disallows new signatures with it after 2027: use ES256 only for a
/// protocol that requires it, and ML-DSA (`signGenerateKey`) for anything new.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = signEcdsaP256GenerateKey)]
pub fn sign_ecdsa_p256_generate_key() -> Result<EcdsaP256SigningKey, JsValue> {
    ecdsa_p256::generate_key()
        .map(|inner| EcdsaP256SigningKey { inner })
        .map_err(js_error)
}

/// The verifying key that matches a signing key.
///
/// # Errors
///
/// `Rejected` (code 1) is declared but cannot happen: a signing key is checked when it is
/// built.
#[wasm_bindgen(js_name = signEcdsaP256VerifyingKey)]
pub fn sign_ecdsa_p256_verifying_key(
    key: &EcdsaP256SigningKey,
) -> Result<EcdsaP256VerifyingKey, JsValue> {
    ecdsa_p256::verifying_key(&key.inner)
        .map(|inner| EcdsaP256VerifyingKey { inner })
        .map_err(js_error)
}

/// Signs `msg` with ES256 and returns the signature: DER, at most 72 bytes, with a low `s`,
/// its length varying. The message may be empty. NIST disallows new P-256 signatures after
/// 2027.
///
/// # Errors
///
/// `Rng` (code 2) if the randomness source failed.
#[wasm_bindgen(js_name = signEcdsaP256Sign)]
pub fn sign_ecdsa_p256_sign(
    key: &EcdsaP256SigningKey,
    msg: &Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let msg = input(msg)?;
    ecdsa_p256::sign(&key.inner, msg.expose_secret())
        .map(|signature| output(&signature))
        .map_err(js_error)
}

/// Checks `sig` (strict DER, a high or a low `s`) as an ES256 signature of `msg` under `key`.
/// Returns nothing on success. A signature is not a unique identifier.
///
/// # Errors
///
/// `Rejected` (code 1) for any signature that does not match (wrong key, wrong message,
/// modified or truncated signature), without saying which.
#[wasm_bindgen(js_name = signEcdsaP256Verify)]
pub fn sign_ecdsa_p256_verify(
    key: &EcdsaP256VerifyingKey,
    msg: &Uint8Array,
    sig: &Uint8Array,
) -> Result<(), JsValue> {
    let msg = input(msg)?;
    let sig = input(sig)?;
    ecdsa_p256::verify(&key.inner, msg.expose_secret(), sig.expose_secret()).map_err(js_error)
}
