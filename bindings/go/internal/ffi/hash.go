// Hand-written wrappers over bindings/c/include/lunecrypto.h; the constants come from the header
// through cgo (C.LC_*), so they cannot drift from it.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

// HashAlg selects a hash function.
type HashAlg uint8

const (
	HashSHA256 HashAlg = iota
	HashSHA512
	HashSHA3_256
	HashBLAKE3
)

// HashDigest writes the digest of data into out (exactly the digest length).
func HashDigest(alg HashAlg, data, out []byte) int32 {
	switch alg {
	case HashSHA256:
		return int32(C.lc_hash_sha256_digest(bp(data), sz(data), st[C.lc_hash_sha256_digest_t](out)))
	case HashSHA512:
		return int32(C.lc_hash_sha512_digest(bp(data), sz(data), st[C.lc_hash_sha512_digest_t](out)))
	case HashSHA3_256:
		return int32(C.lc_hash_sha3_256_digest(bp(data), sz(data), st[C.lc_hash_sha3_256_digest_t](out)))
	case HashBLAKE3:
		return int32(C.lc_hash_blake3_digest(bp(data), sz(data), st[C.lc_hash_blake3_digest_t](out)))
	}
	return ErrorInvalidParameter
}
