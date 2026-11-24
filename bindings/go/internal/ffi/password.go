// Hand-written wrappers over bindings/c/include/lunecrypto.h; the constants come from the header
// through cgo (C.LC_*), so they cannot drift from it.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

// PasswordHash returns the Argon2id PHC string (ASCII bytes) of password.
func PasswordHash(password []byte) ([]byte, int32) {
	out := make([]byte, C.LC_PASSWORD_HASH_LEN)
	n := C.size_t(len(out))
	code := int32(C.lc_password_argon2id_hash(bp(password), sz(password), bp(out), &n))
	return finish(out, n, code)
}

// PasswordVerify checks password against a PHC string (bytes, no terminator).
func PasswordVerify(password, phc []byte) int32 {
	return int32(C.lc_password_argon2id_verify(bp(password), sz(password), bp(phc), sz(phc)))
}
