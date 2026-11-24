// Hand-written wrappers over bindings/c/include/lunecrypto.h; the constants come from the header
// through cgo (C.LC_*), so they cannot drift from it.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

import (
	"math"
)

// AeadAlg selects an AEAD suite.
type AeadAlg uint8

const (
	AeadXChaCha20Poly1305 AeadAlg = iota
	AeadAES256GCM
)

// AeadGenerateKey writes a fresh key into key (exactly the key length).
func AeadGenerateKey(alg AeadAlg, key []byte) int32 {
	switch alg {
	case AeadXChaCha20Poly1305:
		return int32(C.lc_aead_xchacha20poly1305_generate_key(st[C.lc_aead_xchacha20poly1305_key_t](key)))
	case AeadAES256GCM:
		return int32(C.lc_aead_aes256gcm_generate_key(st[C.lc_aead_aes256gcm_key_t](key)))
	}
	return ErrorInvalidParameter
}

// AeadSeal encrypts plaintext under key and returns the box (len(plaintext) plus the suite's
// overhead bytes).
func AeadSeal(alg AeadAlg, key, plaintext, aad []byte) ([]byte, int32) {
	var overhead int
	switch alg {
	case AeadXChaCha20Poly1305:
		overhead = C.LC_AEAD_XCHACHA20POLY1305_OVERHEAD
	case AeadAES256GCM:
		overhead = C.LC_AEAD_AES256GCM_OVERHEAD
	default:
		return nil, ErrorInvalidParameter
	}
	if len(plaintext) > math.MaxInt-overhead {
		return nil, ErrorInvalidParameter
	}
	out := make([]byte, len(plaintext)+overhead)
	n := C.size_t(len(out))
	var code int32
	switch alg {
	case AeadXChaCha20Poly1305:
		code = int32(C.lc_aead_xchacha20poly1305_seal(st[C.lc_aead_xchacha20poly1305_key_t](key), bp(plaintext), sz(plaintext), bp(aad), sz(aad), bp(out), &n))
	case AeadAES256GCM:
		code = int32(C.lc_aead_aes256gcm_seal(st[C.lc_aead_aes256gcm_key_t](key), bp(plaintext), sz(plaintext), bp(aad), sz(aad), bp(out), &n))
	}
	return finish(out, n, code)
}

// AeadOpen decrypts a box and returns the plaintext.
func AeadOpen(alg AeadAlg, key, sealed, aad []byte) ([]byte, int32) {
	var overhead int
	switch alg {
	case AeadXChaCha20Poly1305:
		overhead = C.LC_AEAD_XCHACHA20POLY1305_OVERHEAD
	case AeadAES256GCM:
		overhead = C.LC_AEAD_AES256GCM_OVERHEAD
	default:
		return nil, ErrorInvalidParameter
	}
	// A box shorter than the overhead is refused by the library; ask for no output then.
	out := make([]byte, max(len(sealed)-overhead, 0))
	n := C.size_t(len(out))
	var code int32
	switch alg {
	case AeadXChaCha20Poly1305:
		code = int32(C.lc_aead_xchacha20poly1305_open(st[C.lc_aead_xchacha20poly1305_key_t](key), bp(sealed), sz(sealed), bp(aad), sz(aad), bp(out), &n))
	case AeadAES256GCM:
		code = int32(C.lc_aead_aes256gcm_open(st[C.lc_aead_aes256gcm_key_t](key), bp(sealed), sz(sealed), bp(aad), sz(aad), bp(out), &n))
	}
	return finish(out, n, code)
}
