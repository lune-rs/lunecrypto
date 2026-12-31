//! The C types of the ABI (D60): one `#[repr(C)]` struct `{ uint8_t bytes[N]; }` per
//! fixed-size facade type (alignment 1, passed by pointer, read by copy), `typedef`s for
//! the facade's aliases, and the length constants.
//!
//! Secret structs zeroize themselves when a Rust copy drops, so every copy the ABI reads
//! with `read_struct` is wiped on every return path. C copies are the caller's to wipe
//! (`lc_wipe`).
// The C names are the ABI (D60): `lc_<rust path>_t`.
#![allow(non_camel_case_types)]

use core::fmt;

use zeroize::Zeroize;

/// Length in bytes of an XChaCha20-Poly1305 key.
pub const LC_AEAD_XCHACHA20POLY1305_KEY_LEN: usize = 32;
/// Length in bytes of an AES-256-GCM key.
pub const LC_AEAD_AES256GCM_KEY_LEN: usize = 32;
/// Bytes an XChaCha20-Poly1305 AEAD box v1 adds to the plaintext: a 3-byte header, a
/// 24-byte nonce and a 16-byte tag.
pub const LC_AEAD_XCHACHA20POLY1305_OVERHEAD: usize = 43;
/// Bytes an AES-256-GCM AEAD box v1 adds to the plaintext: a 3-byte header, a 12-byte
/// nonce and a 16-byte tag.
pub const LC_AEAD_AES256GCM_OVERHEAD: usize = 31;
/// Bytes the default AEAD (`lc_aead_seal`, XChaCha20-Poly1305) adds to the plaintext.
pub const LC_AEAD_OVERHEAD: usize = LC_AEAD_XCHACHA20POLY1305_OVERHEAD;

/// Length in bytes of an X-Wing decapsulation (secret) key.
pub const LC_KEM_XWING_DECAPSULATION_KEY_LEN: usize = 32;
/// Length in bytes of an X-Wing encapsulation (public) key.
pub const LC_KEM_XWING_ENCAPSULATION_KEY_LEN: usize = 1216;
/// Length in bytes of an X-Wing shared secret.
pub const LC_KEM_XWING_SHARED_SECRET_LEN: usize = 32;
/// Length in bytes of an X-Wing ciphertext.
pub const LC_KEM_XWING_CIPHERTEXT_LEN: usize = 1120;
/// Length in bytes of a ciphertext of the default KEM (`lc_kem_encapsulate`, X-Wing).
pub const LC_KEM_CIPHERTEXT_LEN: usize = LC_KEM_XWING_CIPHERTEXT_LEN;

/// Bytes a sealed box v1 adds to the plaintext: a 3-byte header, the 1120-byte X-Wing
/// ciphertext and a 16-byte tag.
pub const LC_SEALED_OVERHEAD: usize = 1139;

/// Length in bytes of the PHC string `lc_password_hash` writes for lunecrypto's fixed
/// Argon2id parameters: `$argon2id$v=19$m=19456,t=2,p=1$<22-char salt>$<43-char hash>`.
/// No NUL terminator.
pub const LC_PASSWORD_HASH_LEN: usize = 97;

/// Secret struct behaviour: zeroized on drop, `Debug` redacted, no `Clone`/`Copy`. The
/// struct itself is written out by hand (cbindgen does not expand macros).
macro_rules! secret_impls {
    ($name:ident) => {
        impl Drop for $name {
            fn drop(&mut self) {
                self.bytes.zeroize();
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    };
}

/// Public struct behaviour: `Debug` prints the type name only.
macro_rules! public_impls {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

/// An XChaCha20-Poly1305 key (32 bytes). Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_aead_xchacha20poly1305_key_t {
    /// The raw key bytes.
    pub bytes: [u8; LC_AEAD_XCHACHA20POLY1305_KEY_LEN],
}
secret_impls!(lc_aead_xchacha20poly1305_key_t);

/// An AES-256-GCM key (32 bytes). Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_aead_aes256gcm_key_t {
    /// The raw key bytes.
    pub bytes: [u8; LC_AEAD_AES256GCM_KEY_LEN],
}
secret_impls!(lc_aead_aes256gcm_key_t);

/// The default AEAD key, used by `lc_aead_*`: an XChaCha20-Poly1305 key.
pub type lc_aead_key_t = lc_aead_xchacha20poly1305_key_t; // gitleaks:allow (a type name, not a key)

/// An X-Wing decapsulation (secret) key, the 32-byte seed. Secret: wipe C copies with
/// `lc_wipe`.
#[repr(C)]
pub struct lc_kem_xwing_decapsulation_key_t {
    /// The raw key bytes.
    pub bytes: [u8; LC_KEM_XWING_DECAPSULATION_KEY_LEN],
}
secret_impls!(lc_kem_xwing_decapsulation_key_t);

/// An X-Wing encapsulation (public) key, 1216 bytes. Public; validated when used.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_kem_xwing_encapsulation_key_t {
    /// The raw key bytes.
    pub bytes: [u8; LC_KEM_XWING_ENCAPSULATION_KEY_LEN],
}
public_impls!(lc_kem_xwing_encapsulation_key_t);

/// An X-Wing shared secret (32 bytes). Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_kem_xwing_shared_secret_t {
    /// The raw secret bytes.
    pub bytes: [u8; LC_KEM_XWING_SHARED_SECRET_LEN],
}
secret_impls!(lc_kem_xwing_shared_secret_t);

/// The default KEM's decapsulation (secret) key, used by `lc_kem_*`: X-Wing.
pub type lc_kem_decapsulation_key_t = lc_kem_xwing_decapsulation_key_t;
/// The default KEM's encapsulation (public) key, used by `lc_kem_*`: X-Wing.
pub type lc_kem_encapsulation_key_t = lc_kem_xwing_encapsulation_key_t;
/// The default KEM's shared secret, written by `lc_kem_*`: X-Wing.
pub type lc_kem_shared_secret_t = lc_kem_xwing_shared_secret_t;

/// The secret key of a sealed box, used by `lc_sealed_*`: an X-Wing decapsulation key.
pub type lc_sealed_secret_key_t = lc_kem_xwing_decapsulation_key_t;
/// The public key of a sealed box, used by `lc_sealed_*`: an X-Wing encapsulation key.
pub type lc_sealed_public_key_t = lc_kem_xwing_encapsulation_key_t;

// ---- hash ----

/// Length in bytes of a SHA-256 digest.
pub const LC_HASH_SHA256_DIGEST_LEN: usize = 32;

/// Length in bytes of a SHA-512 digest.
pub const LC_HASH_SHA512_DIGEST_LEN: usize = 64;

/// Length in bytes of a SHA3-256 digest.
pub const LC_HASH_SHA3_256_DIGEST_LEN: usize = 32;

/// Length in bytes of a BLAKE3 digest (the default 32-byte output).
pub const LC_HASH_BLAKE3_DIGEST_LEN: usize = 32;

/// Length in bytes of the default hash's digest (SHA-256).
pub const LC_HASH_DIGEST_LEN: usize = LC_HASH_SHA256_DIGEST_LEN;

/// A SHA-256 digest (32 bytes). Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_hash_sha256_digest_t {
    /// The raw bytes.
    pub bytes: [u8; LC_HASH_SHA256_DIGEST_LEN],
}
public_impls!(lc_hash_sha256_digest_t);

/// A SHA-512 digest (64 bytes). Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_hash_sha512_digest_t {
    /// The raw bytes.
    pub bytes: [u8; LC_HASH_SHA512_DIGEST_LEN],
}
public_impls!(lc_hash_sha512_digest_t);

/// A SHA3-256 digest (32 bytes). Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_hash_sha3_256_digest_t {
    /// The raw bytes.
    pub bytes: [u8; LC_HASH_SHA3_256_DIGEST_LEN],
}
public_impls!(lc_hash_sha3_256_digest_t);

/// A BLAKE3 digest (32 bytes). Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_hash_blake3_digest_t {
    /// The raw bytes.
    pub bytes: [u8; LC_HASH_BLAKE3_DIGEST_LEN],
}
public_impls!(lc_hash_blake3_digest_t);

/// The default hash's digest, written by `lc_hash_digest`: SHA-256.
pub type lc_hash_digest_t = lc_hash_sha256_digest_t;

// ---- mac ----

/// Length in bytes of an HMAC-SHA-256 key made by `lc_mac_hmac_sha256_generate_key`.
/// Keys you bring may have any length of at least one byte.
pub const LC_MAC_HMAC_SHA256_GENERATED_KEY_LEN: usize = 32;

/// Length in bytes of a key made by `lc_mac_generate_key` (HMAC-SHA-256).
pub const LC_MAC_GENERATED_KEY_LEN: usize = LC_MAC_HMAC_SHA256_GENERATED_KEY_LEN;

/// Length in bytes of an HMAC-SHA-256 tag.
pub const LC_MAC_HMAC_SHA256_TAG_LEN: usize = 32;

/// Length in bytes of the default MAC's tag (HMAC-SHA-256).
pub const LC_MAC_TAG_LEN: usize = LC_MAC_HMAC_SHA256_TAG_LEN;

/// An HMAC-SHA-256 tag (32 bytes). Compare tags only with `lc_mac_verify`, never with
/// `memcmp`. Public.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct lc_mac_hmac_sha256_tag_t {
    /// The raw bytes.
    pub bytes: [u8; LC_MAC_HMAC_SHA256_TAG_LEN],
}
public_impls!(lc_mac_hmac_sha256_tag_t);

/// The default MAC's tag, written by `lc_mac_compute`: HMAC-SHA-256.
pub type lc_mac_tag_t = lc_mac_hmac_sha256_tag_t;

/// Length in bytes of an HMAC-SHA-512 key made by `lc_mac_hmac_sha512_generate_key`.
/// Keys you bring may have any length of at least one byte.
pub const LC_MAC_HMAC_SHA512_GENERATED_KEY_LEN: usize = 64;

/// Length in bytes of an HMAC-SHA-512 tag.
pub const LC_MAC_HMAC_SHA512_TAG_LEN: usize = 64;

/// An HMAC-SHA-512 tag (64 bytes). Compare tags only with `lc_mac_hmac_sha512_verify`,
/// never with `memcmp`. Public.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct lc_mac_hmac_sha512_tag_t {
    /// The raw bytes.
    pub bytes: [u8; LC_MAC_HMAC_SHA512_TAG_LEN],
}
public_impls!(lc_mac_hmac_sha512_tag_t);

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// Length in bytes of an HMAC-SHA-1 key made by `lc_mac_legacy_hmac_sha1_generate_key`.
/// Keys you bring may have any length of at least one byte.
pub const LC_MAC_LEGACY_HMAC_SHA1_GENERATED_KEY_LEN: usize = 20;

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// Length in bytes of an HMAC-SHA-1 tag.
pub const LC_MAC_LEGACY_HMAC_SHA1_TAG_LEN: usize = 20;

/// Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
///
/// An HMAC-SHA-1 tag (20 bytes). Compare tags only with `lc_mac_legacy_hmac_sha1_verify`,
/// never with `memcmp`. Public.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct lc_mac_legacy_hmac_sha1_tag_t {
    /// The raw bytes.
    pub bytes: [u8; LC_MAC_LEGACY_HMAC_SHA1_TAG_LEN],
}
public_impls!(lc_mac_legacy_hmac_sha1_tag_t);

// ---- kdf ----

/// Length in bytes of an HKDF-SHA-256 pseudorandom key.
pub const LC_KDF_HKDF_SHA256_PRK_LEN: usize = 32;

/// The most bytes one HKDF-SHA-256 call can derive (255 times the hash length): the
/// largest `len` of `lc_kdf_derive`, `lc_kdf_hkdf_sha256_derive` and
/// `lc_kdf_hkdf_sha256_expand`.
pub const LC_KDF_MAX_OUTPUT_LEN: usize = 8160;

/// An HKDF-SHA-256 pseudorandom key (32 bytes), made by `lc_kdf_hkdf_sha256_extract`.
/// Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_kdf_hkdf_sha256_prk_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KDF_HKDF_SHA256_PRK_LEN],
}
secret_impls!(lc_kdf_hkdf_sha256_prk_t);

// ---- sign ----

/// Length in bytes of an Ed25519 signing (secret) key, its 32-byte seed.
pub const LC_SIGN_ED25519_SIGNING_KEY_LEN: usize = 32;

/// Length in bytes of an Ed25519 verifying (public) key.
pub const LC_SIGN_ED25519_VERIFYING_KEY_LEN: usize = 32;

/// Length in bytes of an Ed25519 signature.
pub const LC_SIGN_ED25519_SIGNATURE_LEN: usize = 64;

/// Length in bytes of an ML-DSA-44 signing (secret) key, its 32-byte seed.
pub const LC_SIGN_MLDSA44_SIGNING_KEY_LEN: usize = 32;

/// Length in bytes of an ML-DSA-44 verifying (public) key.
pub const LC_SIGN_MLDSA44_VERIFYING_KEY_LEN: usize = 1312;

/// Length in bytes of an ML-DSA-44 signature.
pub const LC_SIGN_MLDSA44_SIGNATURE_LEN: usize = 2420;

/// Length in bytes of an ML-DSA-65 signing (secret) key, its 32-byte seed.
pub const LC_SIGN_MLDSA65_SIGNING_KEY_LEN: usize = 32;

/// Length in bytes of an ML-DSA-65 verifying (public) key.
pub const LC_SIGN_MLDSA65_VERIFYING_KEY_LEN: usize = 1952;

/// Length in bytes of an ML-DSA-65 signature.
pub const LC_SIGN_MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Length in bytes of an ML-DSA-87 signing (secret) key, its 32-byte seed.
pub const LC_SIGN_MLDSA87_SIGNING_KEY_LEN: usize = 32;

/// Length in bytes of an ML-DSA-87 verifying (public) key.
pub const LC_SIGN_MLDSA87_VERIFYING_KEY_LEN: usize = 2592;

/// Length in bytes of an ML-DSA-87 signature.
pub const LC_SIGN_MLDSA87_SIGNATURE_LEN: usize = 4627;

/// Length in bytes of a default (ML-DSA-65) signing key.
pub const LC_SIGN_SIGNING_KEY_LEN: usize = LC_SIGN_MLDSA65_SIGNING_KEY_LEN;

/// Length in bytes of a default (ML-DSA-65) verifying key.
pub const LC_SIGN_VERIFYING_KEY_LEN: usize = LC_SIGN_MLDSA65_VERIFYING_KEY_LEN;

/// Length in bytes of a default (ML-DSA-65) signature.
pub const LC_SIGN_SIGNATURE_LEN: usize = LC_SIGN_MLDSA65_SIGNATURE_LEN;

/// An Ed25519 signing key, the 32-byte seed. Secret: wipe C copies with `lc_wipe`. NIST
/// deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is
/// the replacement. Session and group identities are Ed25519 too and cannot use it yet
/// (`docs/guide/security.md`, "Moving sessions and groups off Ed25519").
#[repr(C)]
pub struct lc_sign_ed25519_signing_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SIGN_ED25519_SIGNING_KEY_LEN],
}
secret_impls!(lc_sign_ed25519_signing_key_t);

/// An Ed25519 verifying key. Public. NIST deprecated Ed25519 on 2026-12-30 and disallows new
/// signatures with it after 2027; ML-DSA is the replacement.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_sign_ed25519_verifying_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SIGN_ED25519_VERIFYING_KEY_LEN],
}
public_impls!(lc_sign_ed25519_verifying_key_t);

/// An ML-DSA-44 signing key, the 32-byte seed. Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_sign_mldsa44_signing_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SIGN_MLDSA44_SIGNING_KEY_LEN],
}
secret_impls!(lc_sign_mldsa44_signing_key_t);

/// An ML-DSA-44 verifying key. Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_sign_mldsa44_verifying_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SIGN_MLDSA44_VERIFYING_KEY_LEN],
}
public_impls!(lc_sign_mldsa44_verifying_key_t);

/// An ML-DSA-65 signing key, the 32-byte seed. Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_sign_mldsa65_signing_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SIGN_MLDSA65_SIGNING_KEY_LEN],
}
secret_impls!(lc_sign_mldsa65_signing_key_t);

/// An ML-DSA-65 verifying key. Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_sign_mldsa65_verifying_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SIGN_MLDSA65_VERIFYING_KEY_LEN],
}
public_impls!(lc_sign_mldsa65_verifying_key_t);

/// An ML-DSA-87 signing key, the 32-byte seed. Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_sign_mldsa87_signing_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SIGN_MLDSA87_SIGNING_KEY_LEN],
}
secret_impls!(lc_sign_mldsa87_signing_key_t);

/// An ML-DSA-87 verifying key. Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_sign_mldsa87_verifying_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SIGN_MLDSA87_VERIFYING_KEY_LEN],
}
public_impls!(lc_sign_mldsa87_verifying_key_t);

// ---- sign: ES256, for compatibility only ----

/// Length in bytes of an ES256 (ECDSA P-256) signing key, the big-endian scalar. ES256 is
/// deprecated by NIST: see `lc_sign_ecdsa_p256_signing_key_t`.
pub const LC_SIGN_ECDSA_P256_SIGNING_KEY_LEN: usize = 32;

/// Length in bytes of an ES256 verifying key, the uncompressed point `04 || x || y`.
pub const LC_SIGN_ECDSA_P256_VERIFYING_KEY_LEN: usize = 65;

/// Longest ES256 signature, a DER `Ecdsa-Sig-Value`, in bytes. A signature may be shorter.
pub const LC_SIGN_ECDSA_P256_MAX_SIGNATURE_LEN: usize = 72;

/// Offset of the 32-byte x coordinate in `lc_sign_ecdsa_p256_verifying_key_t.bytes`.
pub const LC_SIGN_ECDSA_P256_X_OFFSET: usize = 1;

/// Offset of the 32-byte y coordinate in `lc_sign_ecdsa_p256_verifying_key_t.bytes`.
pub const LC_SIGN_ECDSA_P256_Y_OFFSET: usize = 33;

/// An ES256 (ECDSA over P-256 with SHA-256) signing key, the 32-byte big-endian scalar.
/// NIST deprecated P-256 on 2026-12-30 and disallows new signatures with it after 2027:
/// use ES256 only for a protocol that requires it, and ML-DSA (`lc_sign_*`) for anything
/// new. Secret: wipe C copies with `lc_wipe`. Not every 32 bytes are a key (zero and values
/// at or above the group order are not): after filling one yourself, check it with
/// `lc_sign_ecdsa_p256_signing_key_check`.
#[repr(C)]
pub struct lc_sign_ecdsa_p256_signing_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SIGN_ECDSA_P256_SIGNING_KEY_LEN],
}
secret_impls!(lc_sign_ecdsa_p256_signing_key_t);

/// An ES256 verifying key, `04 || x || y`. NIST deprecated P-256 on 2026-12-30 and
/// disallows new signatures with it after 2027: use ES256 only for a protocol that requires
/// it, and ML-DSA (`lc_sign_*`) for anything new. Public. Only an uncompressed point on the
/// curve is a key: after filling one yourself, check it with
/// `lc_sign_ecdsa_p256_verifying_key_check`. To build one from x and y, write `0x04` to
/// `bytes[0]` and the coordinates at `LC_SIGN_ECDSA_P256_X_OFFSET` and `_Y_OFFSET`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_sign_ecdsa_p256_verifying_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SIGN_ECDSA_P256_VERIFYING_KEY_LEN],
}
public_impls!(lc_sign_ecdsa_p256_verifying_key_t);

/// The default signing key, used by `lc_sign_*`: an ML-DSA-65 key.
pub type lc_sign_signing_key_t = lc_sign_mldsa65_signing_key_t; // gitleaks:allow (a type name, not a key)

/// The default verifying key, used by `lc_sign_*`: an ML-DSA-65 key.
pub type lc_sign_verifying_key_t = lc_sign_mldsa65_verifying_key_t; // gitleaks:allow (a type name, not a key)

// ---- kem ----

/// Length in bytes of an ML-KEM-768 decapsulation (secret) key, its 64-byte seed.
pub const LC_KEM_MLKEM768_DECAPSULATION_KEY_LEN: usize = 64;

/// Length in bytes of an ML-KEM-768 encapsulation (public) key.
pub const LC_KEM_MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;

/// Length in bytes of an ML-KEM-768 shared secret.
pub const LC_KEM_MLKEM768_SHARED_SECRET_LEN: usize = 32;

/// Length in bytes of an ML-KEM-768 ciphertext.
pub const LC_KEM_MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// Length in bytes of an ML-KEM-1024 decapsulation (secret) key, its 64-byte seed.
pub const LC_KEM_MLKEM1024_DECAPSULATION_KEY_LEN: usize = 64;

/// Length in bytes of an ML-KEM-1024 encapsulation (public) key.
pub const LC_KEM_MLKEM1024_ENCAPSULATION_KEY_LEN: usize = 1568;

/// Length in bytes of an ML-KEM-1024 shared secret.
pub const LC_KEM_MLKEM1024_SHARED_SECRET_LEN: usize = 32;

/// Length in bytes of an ML-KEM-1024 ciphertext.
pub const LC_KEM_MLKEM1024_CIPHERTEXT_LEN: usize = 1568;

/// An ML-KEM-768 decapsulation (secret) key, the 64-byte seed. Secret: wipe C copies
/// with `lc_wipe`.
#[repr(C)]
pub struct lc_kem_mlkem768_decapsulation_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KEM_MLKEM768_DECAPSULATION_KEY_LEN],
}
secret_impls!(lc_kem_mlkem768_decapsulation_key_t);

/// An ML-KEM-768 encapsulation (public) key. Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_kem_mlkem768_encapsulation_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KEM_MLKEM768_ENCAPSULATION_KEY_LEN],
}
public_impls!(lc_kem_mlkem768_encapsulation_key_t);

/// An ML-KEM-768 shared secret (32 bytes). Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_kem_mlkem768_shared_secret_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KEM_MLKEM768_SHARED_SECRET_LEN],
}
secret_impls!(lc_kem_mlkem768_shared_secret_t);

/// An ML-KEM-1024 decapsulation (secret) key, the 64-byte seed. Secret: wipe C copies
/// with `lc_wipe`.
#[repr(C)]
pub struct lc_kem_mlkem1024_decapsulation_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KEM_MLKEM1024_DECAPSULATION_KEY_LEN],
}
secret_impls!(lc_kem_mlkem1024_decapsulation_key_t);

/// An ML-KEM-1024 encapsulation (public) key. Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_kem_mlkem1024_encapsulation_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KEM_MLKEM1024_ENCAPSULATION_KEY_LEN],
}
public_impls!(lc_kem_mlkem1024_encapsulation_key_t);

/// An ML-KEM-1024 shared secret (32 bytes). Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_kem_mlkem1024_shared_secret_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KEM_MLKEM1024_SHARED_SECRET_LEN],
}
secret_impls!(lc_kem_mlkem1024_shared_secret_t);

// ---- kex ----

/// Length in bytes of a key-exchange secret key (an X-Wing decapsulation key).
pub const LC_KEX_SECRET_KEY_LEN: usize = LC_KEM_XWING_DECAPSULATION_KEY_LEN;

/// Length in bytes of a key-exchange public key (an X-Wing encapsulation key).
pub const LC_KEX_PUBLIC_KEY_LEN: usize = LC_KEM_XWING_ENCAPSULATION_KEY_LEN;

/// Length in bytes of the key a key exchange derives.
pub const LC_KEX_SHARED_KEY_LEN: usize = 32;

/// Length in bytes of the message `lc_kex_initiate` writes (the bare X-Wing ciphertext).
pub const LC_KEX_MESSAGE_LEN: usize = 1120;

/// Length in bytes of an X25519 secret key.
pub const LC_KEX_X25519_SECRET_KEY_LEN: usize = 32;

/// Length in bytes of an X25519 public key.
pub const LC_KEX_X25519_PUBLIC_KEY_LEN: usize = 32;

/// Length in bytes of an X25519 shared secret.
pub const LC_KEX_X25519_SHARED_SECRET_LEN: usize = 32;

/// The key-exchange secret key, used by `lc_kex_*`: an X-Wing decapsulation key.
pub type lc_kex_secret_key_t = lc_kem_xwing_decapsulation_key_t; // gitleaks:allow (a type name, not a key)

/// The key-exchange public key, used by `lc_kex_*`: an X-Wing encapsulation key.
pub type lc_kex_public_key_t = lc_kem_xwing_encapsulation_key_t; // gitleaks:allow (a type name, not a key)

/// The key a key exchange derives (32 bytes). Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_kex_shared_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KEX_SHARED_KEY_LEN],
}
secret_impls!(lc_kex_shared_key_t);

/// An X25519 secret key (32 bytes). Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_kex_x25519_secret_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KEX_X25519_SECRET_KEY_LEN],
}
secret_impls!(lc_kex_x25519_secret_key_t);

/// An X25519 public key (32 bytes). Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_kex_x25519_public_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KEX_X25519_PUBLIC_KEY_LEN],
}
public_impls!(lc_kex_x25519_public_key_t);

/// An X25519 shared secret (32 bytes). Run it through a KDF before use as a key.
/// Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_kex_x25519_shared_secret_t {
    /// The raw bytes.
    pub bytes: [u8; LC_KEX_X25519_SHARED_SECRET_LEN],
}
secret_impls!(lc_kex_x25519_shared_secret_t);

// ---- session ----

/// Length in bytes of a session identity key: `0x03 || Ed25519 key (32) || X25519 key (32)`.
pub const LC_SESSION_IDENTITY_KEY_LEN: usize = 65;

/// Length in bytes of an identity fingerprint (`lc_session_identity_fingerprint`).
pub const LC_SESSION_FINGERPRINT_LEN: usize = 32;

/// Length in bytes of a session id (`lc_session_session_id`,
/// `lc_session_message_session_id`).
pub const LC_SESSION_ID_LEN: usize = 32;

/// Length in bytes of one one-time prekey bundle (`lc_session_account_bundles` writes `n`
/// of them back to back).
pub const LC_SESSION_BUNDLE_LEN: usize = 1909;

/// Length in bytes of the last-resort bundle (`lc_session_account_last_resort_bundle`).
pub const LC_SESSION_LAST_RESORT_BUNDLE_LEN: usize = 1872;

/// The most bundles one `lc_session_account_bundles` call makes.
pub const LC_SESSION_MAX_BUNDLES: usize = 100;

/// The most bytes a session message adds to its plaintext: the bound R of
/// `lc_session_initiate` and `lc_session_encrypt` is `plaintext_len +
/// LC_SESSION_MESSAGE_MAX_OVERHEAD` (D76 B3'). It is the initial-message prefix with a
/// one-time prekey id (1747), the initial box overhead (43) and the largest Olm v1 framing
/// (81: version, ratchet key, two 10-byte varints, 16 bytes of padding, the 8-byte MAC). A
/// normal message adds at most 85 bytes (its 4-byte header and the Olm framing); the call
/// reports the length it wrote.
pub const LC_SESSION_MESSAGE_MAX_OVERHEAD: usize = 1871;

/// A session identity key (65 bytes): an Ed25519 signing key and an X25519 key. Public. NIST
/// deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is
/// the replacement, which session identities do not offer (`docs/guide/security.md`, "Moving
/// sessions and groups off Ed25519").
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_session_identity_key_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SESSION_IDENTITY_KEY_LEN],
}
public_impls!(lc_session_identity_key_t);

/// An identity key the caller has verified out of band, passed to `lc_session_initiate`:
/// the same 65 bytes as `lc_session_identity_key_t`. The type says "verified by you";
/// build one only after comparing `lc_session_identity_fingerprint` with the peer over a
/// channel the server does not control.
pub type lc_session_trusted_identity_t = lc_session_identity_key_t;

/// An identity fingerprint (32 bytes). Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_session_fingerprint_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SESSION_FINGERPRINT_LEN],
}
public_impls!(lc_session_fingerprint_t);

/// A session id (32 bytes), equal on both sides of a session. Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_session_id_t {
    /// The raw bytes.
    pub bytes: [u8; LC_SESSION_ID_LEN],
}
public_impls!(lc_session_id_t);

/// An opaque account handle (D76): a party's identity, prekeys and replay sets. Made by
/// `lc_session_account_generate` or `lc_session_account_import`, freed by
/// `lc_session_account_free`. Holds private keys, zeroized when freed. Not for two threads
/// at once.
#[derive(Debug)]
pub struct lc_session_account_t {
    pub(crate) account: lunecrypto::session::Account,
}

/// An opaque session handle (D76): one Double Ratchet conversation. Made by
/// `lc_session_initiate`, `lc_session_account_accept` or `lc_session_import`, freed by
/// `lc_session_free`. Holds message keys, zeroized when freed. Not for two threads at once.
#[derive(Debug)]
pub struct lc_session_t {
    pub(crate) session: lunecrypto::session::Session,
}

// ---- mls ----

/// Length in bytes of an MLS member fingerprint (`lc_mls_member_fingerprint`): SHA-256 over
/// the member's identity and Ed25519 key.
pub const LC_MLS_FINGERPRINT_LEN: usize = 32;

/// Length in bytes of an MLS member's Ed25519 signature key.
pub const LC_MLS_SIGNATURE_KEY_LEN: usize = 32;

/// Suite `0x0001`, `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`: RFC 9420's mandatory
/// suite, only to join or create a group that others require in it.
pub const LC_MLS_SUITE_X25519_AES128GCM_SHA256_ED25519: lc_mls_suite_t = 0x0001;

/// Suite `0x0003`, `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`: the default.
pub const LC_MLS_SUITE_X25519_CHACHA20POLY1305_SHA256_ED25519: lc_mls_suite_t = 0x0003;

/// `lc_mls_group_process` decrypted an application message: the plaintext is output 0 and
/// `lc_mls_group_sender` names who sent it.
pub const LC_MLS_PROCESSED_APPLICATION: lc_mls_processed_t = 1;

/// `lc_mls_group_process` kept a proposal of another member: no output;
/// `lc_mls_group_sender` names who sent it.
pub const LC_MLS_PROCESSED_PROPOSAL: lc_mls_processed_t = 2;

/// `lc_mls_group_process` staged a commit: inspect it with the `lc_mls_group_staged_*`
/// getters, then `lc_mls_group_merge_staged` or `lc_mls_group_discard_staged`.
pub const LC_MLS_PROCESSED_COMMIT: lc_mls_processed_t = 3;

/// The staged commit's list of members it adds (`lc_mls_group_staged_count`).
pub const LC_MLS_STAGED_ADDED: u32 = 1;

/// The staged commit's list of members whose credential or signature key it changes (the
/// committer's own path update included).
pub const LC_MLS_STAGED_CHANGED: u32 = 2;

/// The staged commit's list of members it removes.
pub const LC_MLS_STAGED_REMOVED: u32 = 3;

/// An MLS cipher suite: its RFC 9420 code point (`LC_MLS_SUITE_*`).
pub type lc_mls_suite_t = u16;

/// What `lc_mls_group_process` found in a message (`LC_MLS_PROCESSED_*`).
pub type lc_mls_processed_t = u32;

/// A group member, or a would-be member, as a fixed struct (D92): its leaf index, its member
/// fingerprint and its Ed25519 signature key. The identity has a getter of its own (B3).
/// Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_mls_member_t {
    /// The member's leaf index in the group (what `lc_mls_group_remove` takes).
    pub leaf_index: u32,
    /// The member fingerprint: compare it with one learned out of band.
    pub fingerprint: [u8; LC_MLS_FINGERPRINT_LEN],
    /// The Ed25519 signature key.
    pub signature_key: [u8; LC_MLS_SIGNATURE_KEY_LEN],
}
public_impls!(lc_mls_member_t);

impl From<&lunecrypto::mls::Member> for lc_mls_member_t {
    fn from(member: &lunecrypto::mls::Member) -> Self {
        Self {
            leaf_index: member.leaf_index(),
            fingerprint: member.fingerprint(),
            signature_key: *member.signature_key(),
        }
    }
}

/// A parsed and validated key package (`lc_mls_parse_key_package`): who it claims to be and
/// in which suite. Not yet trusted: compare `fingerprint` with one learned out of band,
/// which `lc_mls_group_add` does with the fingerprint you pass. Public.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct lc_mls_key_package_info_t {
    /// The member fingerprint of the key package's identity and key.
    pub fingerprint: [u8; LC_MLS_FINGERPRINT_LEN],
    /// The Ed25519 signature key.
    pub signature_key: [u8; LC_MLS_SIGNATURE_KEY_LEN],
    /// The suite (`LC_MLS_SUITE_*`).
    pub suite: lc_mls_suite_t,
}
public_impls!(lc_mls_key_package_info_t);

/// The bytes a producing call left in a handle (D92): key packages, a commit and its
/// Welcome, an application message or a decrypted plaintext, plus the sender of a processed
/// message. Zeroizing; replaced as a whole by the next producing call that succeeds, kept
/// as it was by one that fails, and wiped when the handle is freed. Reading it
/// (`lc_mls_*_output`) never runs cryptography again.
#[derive(Default)]
pub(crate) struct Outbox {
    items: Vec<zeroize::Zeroizing<Vec<u8>>>,
    sender: Option<lunecrypto::mls::Member>,
}

impl Outbox {
    /// Replaces the whole outbox; the old items are zeroized as they drop.
    pub(crate) fn replace(
        &mut self,
        items: Vec<zeroize::Zeroizing<Vec<u8>>>,
        sender: Option<lunecrypto::mls::Member>,
    ) {
        *self = Self { items, sender };
    }

    /// The number of items.
    pub(crate) fn count(&self) -> usize {
        self.items.len()
    }

    /// Item `i`, if there is one.
    pub(crate) fn item(&self, i: usize) -> Option<&[u8]> {
        self.items.get(i).map(|item| item.as_slice())
    }

    /// The sender of the last processed message, if the last producing call was a process.
    pub(crate) const fn sender(&self) -> Option<&lunecrypto::mls::Member> {
        self.sender.as_ref()
    }
}

impl fmt::Debug for Outbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Outbox({} items, [redacted])", self.items.len())
    }
}

/// An opaque MLS client handle (D92, D76): one identity, its signing key and its unused key
/// packages, plus its outbox. Made by `lc_mls_client_generate` or `lc_mls_client_import`,
/// freed by `lc_mls_client_free`. Holds a private signing key, zeroized when freed. Not for
/// two threads at once.
#[derive(Debug)]
pub struct lc_mls_client_t {
    pub(crate) client: lunecrypto::mls::Client,
    pub(crate) outbox: Outbox,
}

/// An opaque MLS group handle (D92, D76): one member's state of one group, its outbox and,
/// while a commit is staged, that commit's view. Made by `lc_mls_group_create`,
/// `lc_mls_pending_join_accept` or `lc_mls_group_import`, freed by `lc_mls_group_free`.
/// Holds the group's secrets and a signing key, zeroized when freed. Not for two threads at
/// once.
#[derive(Debug)]
pub struct lc_mls_group_t {
    pub(crate) group: lunecrypto::mls::Group,
    pub(crate) outbox: Outbox,
    pub(crate) staged: Option<lunecrypto::mls::CommitView>,
    /// The current member list, computed on the first read after a change (the member getters
    /// of one roster read share it) and dropped by every call that can change the group.
    pub(crate) members: core::cell::RefCell<Option<Vec<lunecrypto::mls::Member>>>,
}

/// An opaque pending-join handle (D92, D76): a Welcome a client processed and has not
/// accepted. Made by `lc_mls_client_join`, freed by `lc_mls_pending_join_free`. Not for two
/// threads at once.
#[derive(Debug)]
pub struct lc_mls_pending_join_t {
    pub(crate) pending: lunecrypto::mls::PendingJoin,
}

// ---- pairing ----

/// Length in bytes of a pairing one-time secret.
pub const LC_PAIRING_ONE_TIME_SECRET_LEN: usize = 48;

/// Length in bytes of a pairing saved key, the pre-shared key of a reconnect.
pub const LC_PAIRING_SAVED_KEY_LEN: usize = 48;

/// Length in bytes of the input for the application's comparison code.
pub const LC_PAIRING_COMPARISON_SECRET_LEN: usize = 32;

/// Length in bytes of a pairing confirmation tag.
pub const LC_PAIRING_CONFIRMATION_TAG_LEN: usize = 32;

/// Length in bytes of a pairing public key (an ML-KEM-1024 encapsulation key).
pub const LC_PAIRING_PUBLIC_KEY_LEN: usize = LC_KEM_MLKEM1024_ENCAPSULATION_KEY_LEN;

/// Length in bytes of the message `lc_pairing_initiate` and `lc_pairing_initiate_reconnect`
/// write: a 4-byte header and the 1568-byte ML-KEM-1024 ciphertext.
pub const LC_PAIRING_MESSAGE_LEN: usize = 1572;

/// The secret of a first pairing: 48 random bytes both devices learn over a channel an
/// attacker cannot read, such as a QR code one shows and the other scans. Make it with
/// `lc_pairing_generate_one_time_secret` and use it for one pairing only. The responder
/// accepts one message per one-time secret, and does so before it reveals its nonce; the
/// library enforces one message per `lc_pairing_responder_t`, and not making a second one for
/// the same secret is the application's job. Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_pairing_one_time_secret_t {
    /// The raw secret bytes.
    pub bytes: [u8; LC_PAIRING_ONE_TIME_SECRET_LEN],
}
secret_impls!(lc_pairing_one_time_secret_t);

/// The 48-byte key both sides keep after a confirmed exchange, the pre-shared key of a later
/// reconnect. Store it somewhere protected. Secret: wipe C copies with `lc_wipe`.
///
/// It may be used for many reconnects: the application either keeps one and ignores the new
/// ones, or rotates to the new one after each reconnect. Both ways use fresh ML-KEM keys each
/// time (a new responder per reconnect), so a saved key stolen later does not open recorded
/// earlier connections. Keeping one is simple and the two sides cannot get out of step, but a
/// stolen key lets the thief pose as either device until the devices pair again. Rotating makes
/// an old copy useless once both sides have moved on, but if a connection drops at the end one
/// side may hold the new key and the other the old one, so the application must keep the old
/// key until a reconnect with the new one is confirmed. A one-time secret stays limited to one
/// pairing.
#[repr(C)]
pub struct lc_pairing_saved_key_t {
    /// The raw key bytes.
    pub bytes: [u8; LC_PAIRING_SAVED_KEY_LEN],
}
secret_impls!(lc_pairing_saved_key_t);

/// The input for the application's comparison code: both sides derive the same one. Show only
/// a code made from it; a short code can be ground by an attacker who knows the one-time
/// secret, so use a long code or a commitment to nonces. Secret: wipe C copies with `lc_wipe`.
#[repr(C)]
pub struct lc_pairing_comparison_secret_t {
    /// The raw secret bytes.
    pub bytes: [u8; LC_PAIRING_COMPARISON_SECRET_LEN],
}
secret_impls!(lc_pairing_comparison_secret_t);

/// A side's confirmation tag (32 bytes): send it to the peer, who passes it to
/// `lc_pairing_unconfirmed_confirm`. It is no key. Public.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct lc_pairing_confirmation_tag_t {
    /// The raw bytes.
    pub bytes: [u8; LC_PAIRING_CONFIRMATION_TAG_LEN],
}
public_impls!(lc_pairing_confirmation_tag_t);

/// The responder's public key: an ML-KEM-1024 encapsulation key. Public; validated when used.
pub type lc_pairing_public_key_t = lc_kem_mlkem1024_encapsulation_key_t; // gitleaks:allow (a type name, not a key)

/// An opaque responder handle (D76): an ML-KEM-1024 key pair that reads one message. Made by
/// `lc_pairing_responder_generate` or `lc_pairing_responder_from_key`, freed by
/// `lc_pairing_responder_free`. `lc_pairing_responder_respond` and
/// `lc_pairing_responder_respond_reconnect` empty it: a later use is
/// `LC_ERROR_INVALID_PARAMETER`, and it is still freed once. Holds a secret key, zeroized when
/// emptied or freed. Make a new one for every pairing and reconnect. Not for two threads at
/// once.
#[derive(Debug)]
pub struct lc_pairing_responder_t {
    pub(crate) responder: Option<lunecrypto::pairing::Responder>,
}

/// An opaque exchange handle (D76): one side after the message, with no keys. Made by
/// `lc_pairing_initiate`, `lc_pairing_initiate_reconnect` and the two `respond` calls, freed
/// by `lc_pairing_exchange_free`. `lc_pairing_exchange_bind_transcript` empties it: a later
/// use is `LC_ERROR_INVALID_PARAMETER`, and it is still freed once. Holds secrets, wiped when
/// emptied or freed as far as the HPKE crate does. Not for two threads at once.
#[derive(Debug)]
pub struct lc_pairing_exchange_t {
    pub(crate) exchange: Option<lunecrypto::pairing::Exchange>,
}

/// An opaque unconfirmed-exchange handle (D76): one side after the transcript step, with its
/// tag and no keys. Made by `lc_pairing_exchange_bind_transcript`, freed by
/// `lc_pairing_unconfirmed_free`. `lc_pairing_unconfirmed_confirm` empties it: a later use is
/// `LC_ERROR_INVALID_PARAMETER`, and it is still freed once. Holds secrets, zeroized when
/// the handle is freed or `confirm` refuses; a `confirm` that succeeds moves the keys to the
/// confirmed handle and zeroizes the rest. Not for two threads at once.
#[derive(Debug)]
pub struct lc_pairing_unconfirmed_t {
    pub(crate) unconfirmed: Option<lunecrypto::pairing::Unconfirmed>,
}

/// An opaque confirmed-exchange handle (D76): the keys of each direction, the comparison
/// secret and the saved key. Made by `lc_pairing_unconfirmed_confirm`, freed by
/// `lc_pairing_confirmed_free`; reading it does not empty it. Holds secrets, zeroized when
/// freed. Not for two threads at once.
///
/// No key before the code is accepted. In a first pairing, a responder that reaches this
/// state may be talking to someone who saw the QR code. Until the user accepts the comparison
/// code, the application uses only the comparison secret, and neither uses nor stores the send,
/// receive or saved key. The types cannot enforce this.
#[derive(Debug)]
pub struct lc_pairing_confirmed_t {
    pub(crate) confirmed: lunecrypto::pairing::Confirmed,
}
