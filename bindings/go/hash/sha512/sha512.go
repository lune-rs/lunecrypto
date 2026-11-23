// Package sha512 is the SHA-512 hash (FIPS 180-4). Use it when a protocol names SHA-512.
//
// A digest is a fixed-size fingerprint of data. It is not a MAC (use package mac to authenticate
// with a key), not a key derivation (package kdf) and not a password hash (package password).
package sha512

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Digest returns the SHA-512 digest of data. It cannot fail.
func Digest(data []byte) [64]byte {
	var d [ffi.HashSHA512DigestLen]byte
	status.Must(ffi.HashDigest(ffi.HashSHA512, data, d[:]))
	return d
}
