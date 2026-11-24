// Hand-written wrappers over bindings/c/include/lunecrypto.h; the constants come from the header
// through cgo (C.LC_*), so they cannot drift from it.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

// KemAlg selects a key encapsulation mechanism.
type KemAlg uint8

const (
	KemXWing KemAlg = iota
	KemMLKEM768
	KemMLKEM1024
)

// KemGenerateKey writes a fresh decapsulation key into key.
func KemGenerateKey(alg KemAlg, key []byte) int32 {
	switch alg {
	case KemXWing:
		return int32(C.lc_kem_xwing_generate_key(st[C.lc_kem_xwing_decapsulation_key_t](key)))
	case KemMLKEM768:
		return int32(C.lc_kem_mlkem768_generate_key(st[C.lc_kem_mlkem768_decapsulation_key_t](key)))
	case KemMLKEM1024:
		return int32(C.lc_kem_mlkem1024_generate_key(st[C.lc_kem_mlkem1024_decapsulation_key_t](key)))
	}
	return ErrorInvalidParameter
}

// KemEncapsulationKey writes the encapsulation key of a decapsulation key into ek.
func KemEncapsulationKey(alg KemAlg, key, ek []byte) int32 {
	switch alg {
	case KemXWing:
		return int32(C.lc_kem_xwing_encapsulation_key(st[C.lc_kem_xwing_decapsulation_key_t](key), st[C.lc_kem_xwing_encapsulation_key_t](ek)))
	case KemMLKEM768:
		return int32(C.lc_kem_mlkem768_encapsulation_key(st[C.lc_kem_mlkem768_decapsulation_key_t](key), st[C.lc_kem_mlkem768_encapsulation_key_t](ek)))
	case KemMLKEM1024:
		return int32(C.lc_kem_mlkem1024_encapsulation_key(st[C.lc_kem_mlkem1024_decapsulation_key_t](key), st[C.lc_kem_mlkem1024_encapsulation_key_t](ek)))
	}
	return ErrorInvalidParameter
}

// KemEncapsulate writes a fresh ciphertext into ct (exactly the ciphertext length) and the
// matching shared secret into ss.
func KemEncapsulate(alg KemAlg, ek, ct, ss []byte) int32 {
	n := sz(ct)
	var code int32
	switch alg {
	case KemXWing:
		code = int32(C.lc_kem_xwing_encapsulate(st[C.lc_kem_xwing_encapsulation_key_t](ek), bp(ct), &n, st[C.lc_kem_xwing_shared_secret_t](ss)))
	case KemMLKEM768:
		code = int32(C.lc_kem_mlkem768_encapsulate(st[C.lc_kem_mlkem768_encapsulation_key_t](ek), bp(ct), &n, st[C.lc_kem_mlkem768_shared_secret_t](ss)))
	case KemMLKEM1024:
		code = int32(C.lc_kem_mlkem1024_encapsulate(st[C.lc_kem_mlkem1024_encapsulation_key_t](ek), bp(ct), &n, st[C.lc_kem_mlkem1024_shared_secret_t](ss)))
	default:
		return ErrorInvalidParameter
	}
	if code == 0 && int(n) != len(ct) {
		return ErrorInvalidParameter
	}
	return code
}

// KemDecapsulate writes the shared secret of a ciphertext into ss.
func KemDecapsulate(alg KemAlg, key, ct, ss []byte) int32 {
	switch alg {
	case KemXWing:
		return int32(C.lc_kem_xwing_decapsulate(st[C.lc_kem_xwing_decapsulation_key_t](key), bp(ct), sz(ct), st[C.lc_kem_xwing_shared_secret_t](ss)))
	case KemMLKEM768:
		return int32(C.lc_kem_mlkem768_decapsulate(st[C.lc_kem_mlkem768_decapsulation_key_t](key), bp(ct), sz(ct), st[C.lc_kem_mlkem768_shared_secret_t](ss)))
	case KemMLKEM1024:
		return int32(C.lc_kem_mlkem1024_decapsulate(st[C.lc_kem_mlkem1024_decapsulation_key_t](key), bp(ct), sz(ct), st[C.lc_kem_mlkem1024_shared_secret_t](ss)))
	}
	return ErrorInvalidParameter
}
