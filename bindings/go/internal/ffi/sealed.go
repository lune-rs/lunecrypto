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

// SealedGenerateKey writes a fresh sealed-box secret key into key.
func SealedGenerateKey(key []byte) int32 {
	return int32(C.lc_sealed_generate_key(st[C.lc_sealed_secret_key_t](key)))
}

// SealedPublicKey writes the public key of secret into public.
func SealedPublicKey(secret, public []byte) int32 {
	return int32(C.lc_sealed_public_key(st[C.lc_sealed_secret_key_t](secret), st[C.lc_sealed_public_key_t](public)))
}

// SealedSeal encrypts plaintext to a public key and returns the sealed box.
func SealedSeal(public, plaintext, aad []byte) ([]byte, int32) {
	if len(plaintext) > math.MaxInt-C.LC_SEALED_OVERHEAD {
		return nil, ErrorInvalidParameter
	}
	out := make([]byte, len(plaintext)+C.LC_SEALED_OVERHEAD)
	n := C.size_t(len(out))
	code := int32(C.lc_sealed_seal(st[C.lc_sealed_public_key_t](public), bp(plaintext), sz(plaintext), bp(aad), sz(aad), bp(out), &n))
	return finish(out, n, code)
}

// SealedOpen decrypts a sealed box with a secret key and returns the plaintext.
func SealedOpen(secret, sealed, aad []byte) ([]byte, int32) {
	// A box shorter than the overhead is refused by the library; ask for no output then.
	out := make([]byte, max(len(sealed)-C.LC_SEALED_OVERHEAD, 0))
	n := C.size_t(len(out))
	code := int32(C.lc_sealed_open(st[C.lc_sealed_secret_key_t](secret), bp(sealed), sz(sealed), bp(aad), sz(aad), bp(out), &n))
	return finish(out, n, code)
}
