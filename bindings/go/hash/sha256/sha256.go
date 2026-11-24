// Package sha256 is the SHA-256 hash (FIPS 180-4). It is the function behind hash.Digest.
//
// A digest is a fixed-size fingerprint of data. It is not a MAC (use package mac to authenticate
// with a key), not a key derivation (package kdf) and not a password hash (package password).
package sha256

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Digest returns the SHA-256 digest of data. It cannot fail.
func Digest(data []byte) [32]byte {
	var d [ffi.HashSHA256DigestLen]byte
	status.Must(ffi.HashDigest(ffi.HashSHA256, data, d[:]))
	return d
}
