// Hand-written wrappers over bindings/c/include/lunecrypto.h; the constants come from the header
// through cgo (C.LC_*), so they cannot drift from it.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

// MacGenerateKey writes a fresh HMAC-SHA-256 key into key, which must have MacKeyLen bytes.
func MacGenerateKey(key []byte) int32 {
	n := sz(key)
	code := int32(C.lc_mac_hmac_sha256_generate_key(bp(key), &n))
	if code == 0 && int(n) != len(key) {
		return ErrorInvalidParameter
	}
	return code
}

// MacCompute writes the HMAC-SHA-256 tag of data into tag (exactly MacTagLen bytes).
func MacCompute(key, data, tag []byte) int32 {
	return int32(C.lc_mac_hmac_sha256_compute(bp(key), sz(key), bp(data), sz(data), st[C.lc_mac_hmac_sha256_tag_t](tag)))
}

// MacVerify checks a tag in constant time; a tag of the wrong length is refused.
func MacVerify(key, data, tag []byte) int32 {
	return int32(C.lc_mac_hmac_sha256_verify(bp(key), sz(key), bp(data), sz(data), bp(tag), sz(tag)))
}
