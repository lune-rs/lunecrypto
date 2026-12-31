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
	}
	return ErrorInvalidParameter
}
