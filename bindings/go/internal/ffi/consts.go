// Hand-written wrappers over bindings/c/include/lunecrypto.h; the constants come from the header
// through cgo (C.LC_*), so they cannot drift from it.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

// Lengths from the C header, as untyped constants so packages can size their arrays.
const (
	AeadXChaCha20Poly1305KeyLen     = C.LC_AEAD_XCHACHA20POLY1305_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	AeadAES256GCMKeyLen             = C.LC_AEAD_AES256GCM_KEY_LEN         // gitleaks:allow (a type or constant name, not a key)
	HashSHA256DigestLen             = C.LC_HASH_SHA256_DIGEST_LEN
	HashSHA512DigestLen             = C.LC_HASH_SHA512_DIGEST_LEN
	HashSHA3_256DigestLen           = C.LC_HASH_SHA3_256_DIGEST_LEN
	HashBLAKE3DigestLen             = C.LC_HASH_BLAKE3_DIGEST_LEN
	MacKeyLen                       = C.LC_MAC_HMAC_SHA256_GENERATED_KEY_LEN
	MacTagLen                       = C.LC_MAC_HMAC_SHA256_TAG_LEN
	HmacSha512KeyLen                = C.LC_MAC_HMAC_SHA512_GENERATED_KEY_LEN
	HmacSha512TagLen                = C.LC_MAC_HMAC_SHA512_TAG_LEN
	LegacyHmacSha1KeyLen            = C.LC_MAC_LEGACY_HMAC_SHA1_GENERATED_KEY_LEN
	LegacyHmacSha1TagLen            = C.LC_MAC_LEGACY_HMAC_SHA1_TAG_LEN
	KdfPrkLen                       = C.LC_KDF_HKDF_SHA256_PRK_LEN
	KdfMaxOutputLen                 = C.LC_KDF_MAX_OUTPUT_LEN
	PasswordHashLen                 = C.LC_PASSWORD_HASH_LEN
	SealedOverhead                  = C.LC_SEALED_OVERHEAD
	SignMLDSA44SigningKeyLen        = C.LC_SIGN_MLDSA44_SIGNING_KEY_LEN   // gitleaks:allow (a type or constant name, not a key)
	SignMLDSA44VerifyingKeyLen      = C.LC_SIGN_MLDSA44_VERIFYING_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	SignMLDSA44SignatureLen         = C.LC_SIGN_MLDSA44_SIGNATURE_LEN
	SignMLDSA65SigningKeyLen        = C.LC_SIGN_MLDSA65_SIGNING_KEY_LEN   // gitleaks:allow (a type or constant name, not a key)
	SignMLDSA65VerifyingKeyLen      = C.LC_SIGN_MLDSA65_VERIFYING_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	SignMLDSA65SignatureLen         = C.LC_SIGN_MLDSA65_SIGNATURE_LEN
	SignMLDSA87SigningKeyLen        = C.LC_SIGN_MLDSA87_SIGNING_KEY_LEN   // gitleaks:allow (a type or constant name, not a key)
	SignMLDSA87VerifyingKeyLen      = C.LC_SIGN_MLDSA87_VERIFYING_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	SignMLDSA87SignatureLen         = C.LC_SIGN_MLDSA87_SIGNATURE_LEN
	SignEd25519SigningKeyLen        = C.LC_SIGN_ED25519_SIGNING_KEY_LEN   // gitleaks:allow (a type or constant name, not a key)
	SignEd25519VerifyingKeyLen      = C.LC_SIGN_ED25519_VERIFYING_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	SignEd25519SignatureLen         = C.LC_SIGN_ED25519_SIGNATURE_LEN
	SignECDSAP256SigningKeyLen      = C.LC_SIGN_ECDSA_P256_SIGNING_KEY_LEN   // gitleaks:allow (a type or constant name, not a key)
	SignECDSAP256VerifyingKeyLen    = C.LC_SIGN_ECDSA_P256_VERIFYING_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	SignECDSAP256MaxSignatureLen    = C.LC_SIGN_ECDSA_P256_MAX_SIGNATURE_LEN
	SignECDSAP256XOffset            = C.LC_SIGN_ECDSA_P256_X_OFFSET
	SignECDSAP256YOffset            = C.LC_SIGN_ECDSA_P256_Y_OFFSET
	KemXWingDecapsulationKeyLen     = C.LC_KEM_XWING_DECAPSULATION_KEY_LEN
	KemXWingEncapsulationKeyLen     = C.LC_KEM_XWING_ENCAPSULATION_KEY_LEN
	KemXWingSharedSecretLen         = C.LC_KEM_XWING_SHARED_SECRET_LEN
	KemXWingCiphertextLen           = C.LC_KEM_XWING_CIPHERTEXT_LEN
	KemMLKEM768DecapsulationKeyLen  = C.LC_KEM_MLKEM768_DECAPSULATION_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	KemMLKEM768EncapsulationKeyLen  = C.LC_KEM_MLKEM768_ENCAPSULATION_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	KemMLKEM768SharedSecretLen      = C.LC_KEM_MLKEM768_SHARED_SECRET_LEN
	KemMLKEM768CiphertextLen        = C.LC_KEM_MLKEM768_CIPHERTEXT_LEN
	KemMLKEM1024DecapsulationKeyLen = C.LC_KEM_MLKEM1024_DECAPSULATION_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	KemMLKEM1024EncapsulationKeyLen = C.LC_KEM_MLKEM1024_ENCAPSULATION_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	KemMLKEM1024SharedSecretLen     = C.LC_KEM_MLKEM1024_SHARED_SECRET_LEN
	KemMLKEM1024CiphertextLen       = C.LC_KEM_MLKEM1024_CIPHERTEXT_LEN
	KexSecretKeyLen                 = C.LC_KEX_SECRET_KEY_LEN
	KexPublicKeyLen                 = C.LC_KEX_PUBLIC_KEY_LEN
	KexSharedKeyLen                 = C.LC_KEX_SHARED_KEY_LEN
	KexMessageLen                   = C.LC_KEX_MESSAGE_LEN
	X25519SecretKeyLen              = C.LC_KEX_X25519_SECRET_KEY_LEN // gitleaks:allow (a type or constant name, not a key)
	X25519PublicKeyLen              = C.LC_KEX_X25519_PUBLIC_KEY_LEN
	X25519SharedSecretLen           = C.LC_KEX_X25519_SHARED_SECRET_LEN
)
