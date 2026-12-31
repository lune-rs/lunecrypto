// Hand-written wrappers over bindings/c/include/lunecrypto.h; the constants come from the header
// through cgo (C.LC_*), so they cannot drift from it.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

// SignAlg selects a signature scheme.
type SignAlg uint8

const (
	SignMLDSA65 SignAlg = iota
	SignMLDSA87
	SignEd25519
	SignMLDSA44
	// SignECDSAP256 (ES256) signs with SignECDSAP256Sign, not SignSign: its signatures vary
	// in length.
	SignECDSAP256
)

// SignGenerateKey writes a fresh signing key into key.
func SignGenerateKey(alg SignAlg, key []byte) int32 {
	switch alg {
	case SignMLDSA65:
		return int32(C.lc_sign_mldsa65_generate_key(st[C.lc_sign_mldsa65_signing_key_t](key)))
	case SignMLDSA87:
		return int32(C.lc_sign_mldsa87_generate_key(st[C.lc_sign_mldsa87_signing_key_t](key)))
	case SignEd25519:
		return int32(C.lc_sign_ed25519_generate_key(st[C.lc_sign_ed25519_signing_key_t](key)))
	case SignMLDSA44:
		return int32(C.lc_sign_mldsa44_generate_key(st[C.lc_sign_mldsa44_signing_key_t](key)))
	case SignECDSAP256:
		return int32(C.lc_sign_ecdsa_p256_generate_key(st[C.lc_sign_ecdsa_p256_signing_key_t](key)))
	}
	return ErrorInvalidParameter
}

// SignVerifyingKey writes the verifying key of a signing key into verifying.
func SignVerifyingKey(alg SignAlg, key, verifying []byte) int32 {
	switch alg {
	case SignMLDSA65:
		return int32(C.lc_sign_mldsa65_verifying_key(st[C.lc_sign_mldsa65_signing_key_t](key), st[C.lc_sign_mldsa65_verifying_key_t](verifying)))
	case SignMLDSA87:
		return int32(C.lc_sign_mldsa87_verifying_key(st[C.lc_sign_mldsa87_signing_key_t](key), st[C.lc_sign_mldsa87_verifying_key_t](verifying)))
	case SignEd25519:
		return int32(C.lc_sign_ed25519_verifying_key(st[C.lc_sign_ed25519_signing_key_t](key), st[C.lc_sign_ed25519_verifying_key_t](verifying)))
	case SignMLDSA44:
		return int32(C.lc_sign_mldsa44_verifying_key(st[C.lc_sign_mldsa44_signing_key_t](key), st[C.lc_sign_mldsa44_verifying_key_t](verifying)))
	case SignECDSAP256:
		return int32(C.lc_sign_ecdsa_p256_verifying_key(st[C.lc_sign_ecdsa_p256_signing_key_t](key), st[C.lc_sign_ecdsa_p256_verifying_key_t](verifying)))
	}
	return ErrorInvalidParameter
}

// SignSign signs msg and writes the signature into sig, which must have exactly the scheme's
// signature length.
func SignSign(alg SignAlg, key, msg, sig []byte) int32 {
	n := sz(sig)
	var code int32
	switch alg {
	case SignMLDSA65:
		code = int32(C.lc_sign_mldsa65_sign(st[C.lc_sign_mldsa65_signing_key_t](key), bp(msg), sz(msg), bp(sig), &n))
	case SignMLDSA87:
		code = int32(C.lc_sign_mldsa87_sign(st[C.lc_sign_mldsa87_signing_key_t](key), bp(msg), sz(msg), bp(sig), &n))
	case SignEd25519:
		code = int32(C.lc_sign_ed25519_sign(st[C.lc_sign_ed25519_signing_key_t](key), bp(msg), sz(msg), bp(sig), &n))
	case SignMLDSA44:
		code = int32(C.lc_sign_mldsa44_sign(st[C.lc_sign_mldsa44_signing_key_t](key), bp(msg), sz(msg), bp(sig), &n))
	default:
		return ErrorInvalidParameter
	}
	if code == 0 && int(n) != len(sig) {
		return ErrorInvalidParameter
	}
	return code
}

// SignVerify checks a signature.
func SignVerify(alg SignAlg, verifying, msg, sig []byte) int32 {
	switch alg {
	case SignMLDSA65:
		return int32(C.lc_sign_mldsa65_verify(st[C.lc_sign_mldsa65_verifying_key_t](verifying), bp(msg), sz(msg), bp(sig), sz(sig)))
	case SignMLDSA87:
		return int32(C.lc_sign_mldsa87_verify(st[C.lc_sign_mldsa87_verifying_key_t](verifying), bp(msg), sz(msg), bp(sig), sz(sig)))
	case SignEd25519:
		return int32(C.lc_sign_ed25519_verify(st[C.lc_sign_ed25519_verifying_key_t](verifying), bp(msg), sz(msg), bp(sig), sz(sig)))
	case SignMLDSA44:
		return int32(C.lc_sign_mldsa44_verify(st[C.lc_sign_mldsa44_verifying_key_t](verifying), bp(msg), sz(msg), bp(sig), sz(sig)))
	case SignECDSAP256:
		return int32(C.lc_sign_ecdsa_p256_verify(st[C.lc_sign_ecdsa_p256_verifying_key_t](verifying), bp(msg), sz(msg), bp(sig), sz(sig)))
	}
	return ErrorInvalidParameter
}

// SignECDSAP256Sign signs msg with ES256 into sig, which must have at least
// SignECDSAP256MaxSignatureLen bytes, and returns the length of the signature written. The
// length is 0 on any status but 0.
func SignECDSAP256Sign(key, msg, sig []byte) (int, int32) {
	n := sz(sig)
	code := int32(C.lc_sign_ecdsa_p256_sign(st[C.lc_sign_ecdsa_p256_signing_key_t](key), bp(msg), sz(msg), bp(sig), &n))
	if code != 0 {
		return 0, code
	}
	if uint64(n) > uint64(len(sig)) {
		return 0, ErrorInvalidParameter
	}
	return int(n), 0
}

// SignECDSAP256CheckSigningKey reports whether key is an ES256 signing key.
func SignECDSAP256CheckSigningKey(key []byte) int32 {
	return int32(C.lc_sign_ecdsa_p256_signing_key_check(st[C.lc_sign_ecdsa_p256_signing_key_t](key)))
}

// SignECDSAP256CheckVerifyingKey reports whether verifying is an ES256 verifying key.
func SignECDSAP256CheckVerifyingKey(verifying []byte) int32 {
	return int32(C.lc_sign_ecdsa_p256_verifying_key_check(st[C.lc_sign_ecdsa_p256_verifying_key_t](verifying)))
}
