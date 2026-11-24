// Hand-written wrappers over bindings/c/include/lunecrypto.h; the constants come from the header
// through cgo (C.LC_*), so they cannot drift from it.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

// KexGenerateKey writes a fresh key-exchange secret key into key.
func KexGenerateKey(key []byte) int32 {
	return int32(C.lc_kex_generate_key(st[C.lc_kex_secret_key_t](key)))
}

// KexPublicKey writes the public key of secret into public.
func KexPublicKey(secret, public []byte) int32 {
	return int32(C.lc_kex_public_key(st[C.lc_kex_secret_key_t](secret), st[C.lc_kex_public_key_t](public)))
}

// KexInitiate writes the message (exactly KexMessageLen bytes) and the shared key.
func KexInitiate(peer, context, message, shared []byte) int32 {
	n := sz(message)
	code := int32(C.lc_kex_initiate(st[C.lc_kex_public_key_t](peer), bp(context), sz(context), bp(message), &n, st[C.lc_kex_shared_key_t](shared)))
	if code == 0 && int(n) != len(message) {
		return ErrorInvalidParameter
	}
	return code
}

// KexRespond writes the shared key for a message and context into shared.
func KexRespond(secret, message, context, shared []byte) int32 {
	return int32(C.lc_kex_respond(st[C.lc_kex_secret_key_t](secret), bp(message), sz(message), bp(context), sz(context), st[C.lc_kex_shared_key_t](shared)))
}

// X25519GenerateKey writes a fresh X25519 secret key into key.
func X25519GenerateKey(key []byte) int32 {
	return int32(C.lc_kex_x25519_generate_key(st[C.lc_kex_x25519_secret_key_t](key)))
}

// X25519PublicKey writes the public key of secret into public.
func X25519PublicKey(secret, public []byte) int32 {
	return int32(C.lc_kex_x25519_public_key(st[C.lc_kex_x25519_secret_key_t](secret), st[C.lc_kex_x25519_public_key_t](public)))
}

// X25519DiffieHellman writes the shared secret of a secret key and a peer public key.
func X25519DiffieHellman(secret, peer, shared []byte) int32 {
	return int32(C.lc_kex_x25519_diffie_hellman(st[C.lc_kex_x25519_secret_key_t](secret), st[C.lc_kex_x25519_public_key_t](peer), st[C.lc_kex_x25519_shared_secret_t](shared)))
}
