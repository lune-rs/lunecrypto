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

// HmacSha512GenerateKey writes a fresh HMAC-SHA-512 key into key, which must have HmacSha512KeyLen
// bytes.
func HmacSha512GenerateKey(key []byte) int32 {
	n := sz(key)
	code := int32(C.lc_mac_hmac_sha512_generate_key(bp(key), &n))
	if code == 0 && int(n) != len(key) {
		return ErrorInvalidParameter
	}
	return code
}

// HmacSha512Compute writes the HMAC-SHA-512 tag of data into tag (exactly HmacSha512TagLen bytes).
func HmacSha512Compute(key, data, tag []byte) int32 {
	return int32(C.lc_mac_hmac_sha512_compute(bp(key), sz(key), bp(data), sz(data), st[C.lc_mac_hmac_sha512_tag_t](tag)))
}

// HmacSha512Verify checks a tag in constant time; a tag of the wrong length is refused.
func HmacSha512Verify(key, data, tag []byte) int32 {
	return int32(C.lc_mac_hmac_sha512_verify(bp(key), sz(key), bp(data), sz(data), bp(tag), sz(tag)))
}

// LegacyHmacSha1GenerateKey is only for one-time codes (RFC 4226, RFC 6238) and protocols that
// require it: it writes a fresh HMAC-SHA-1 key into key, which must have LegacyHmacSha1KeyLen bytes.
func LegacyHmacSha1GenerateKey(key []byte) int32 {
	n := sz(key)
	code := int32(C.lc_mac_legacy_hmac_sha1_generate_key(bp(key), &n))
	if code == 0 && int(n) != len(key) {
		return ErrorInvalidParameter
	}
	return code
}

// LegacyHmacSha1Compute writes the HMAC-SHA-1 tag of data into tag (exactly LegacyHmacSha1TagLen
// bytes).
func LegacyHmacSha1Compute(key, data, tag []byte) int32 {
	return int32(C.lc_mac_legacy_hmac_sha1_compute(bp(key), sz(key), bp(data), sz(data), st[C.lc_mac_legacy_hmac_sha1_tag_t](tag)))
}

// LegacyHmacSha1Verify checks a tag in constant time; a tag of the wrong length is refused.
func LegacyHmacSha1Verify(key, data, tag []byte) int32 {
	return int32(C.lc_mac_legacy_hmac_sha1_verify(bp(key), sz(key), bp(data), sz(data), bp(tag), sz(tag)))
}
