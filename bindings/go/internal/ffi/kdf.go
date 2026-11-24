// Hand-written wrappers over bindings/c/include/lunecrypto.h; the constants come from the header
// through cgo (C.LC_*), so they cannot drift from it.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

// KdfHKDFDerive derives length bytes with HKDF-SHA256 (extract and expand in one call).
func KdfHKDFDerive(ikm, salt, info []byte, length int) ([]byte, int32) {
	if length < 0 {
		return nil, ErrorInvalidParameter
	}
	var out []byte
	if length <= C.LC_KDF_MAX_OUTPUT_LEN {
		out = make([]byte, length)
	}
	// A length above the maximum reaches the library with no buffer, which refuses it.
	code := int32(C.lc_kdf_hkdf_sha256_derive(bp(ikm), sz(ikm), bp(salt), sz(salt), bp(info), sz(info), bp(out), C.size_t(length)))
	if code != 0 {
		return nil, code
	}
	return out, 0
}

// KdfHKDFExtract writes the pseudorandom key of HKDF-SHA256 extract into prk (exactly
// KdfPrkLen bytes).
func KdfHKDFExtract(ikm, salt, prk []byte) int32 {
	return int32(C.lc_kdf_hkdf_sha256_extract(bp(ikm), sz(ikm), bp(salt), sz(salt), st[C.lc_kdf_hkdf_sha256_prk_t](prk)))
}

// KdfHKDFExpand expands a pseudorandom key into length bytes.
func KdfHKDFExpand(prk, info []byte, length int) ([]byte, int32) {
	if length < 0 {
		return nil, ErrorInvalidParameter
	}
	var out []byte
	if length <= C.LC_KDF_MAX_OUTPUT_LEN {
		out = make([]byte, length)
	}
	code := int32(C.lc_kdf_hkdf_sha256_expand(st[C.lc_kdf_hkdf_sha256_prk_t](prk), bp(info), sz(info), bp(out), C.size_t(length)))
	if code != 0 {
		return nil, code
	}
	return out, 0
}
