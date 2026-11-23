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
