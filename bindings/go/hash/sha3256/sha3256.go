// Package sha3256 is the SHA3-256 hash (FIPS 202). Use it when a protocol or format names SHA3-256.
//
// A digest is a fixed-size fingerprint of data. It is not a MAC (use package mac to authenticate
// with a key), not a key derivation (package kdf) and not a password hash (package password).
package sha3256

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Digest returns the SHA3-256 digest of data. It cannot fail.
func Digest(data []byte) [32]byte {
	var d [ffi.HashSHA3_256DigestLen]byte
	status.Must(ffi.HashDigest(ffi.HashSHA3_256, data, d[:]))
	return d
}
