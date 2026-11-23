// Package blake3 is the BLAKE3 hash (32-byte output, unkeyed). Use it when a protocol or format names BLAKE3.
//
// A digest is a fixed-size fingerprint of data. It is not a MAC (use package mac to authenticate
// with a key), not a key derivation (package kdf) and not a password hash (package password).
package blake3

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Digest returns the BLAKE3 digest of data. It cannot fail.
func Digest(data []byte) [32]byte {
	var d [ffi.HashBLAKE3DigestLen]byte
	status.Must(ffi.HashDigest(ffi.HashBLAKE3, data, d[:]))
	return d
}
