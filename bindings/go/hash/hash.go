// Package hash is hashing: a fixed-size fingerprint of data.
//
// Digest is SHA-256, the default. Use the packages hash/sha512, hash/sha3256 and hash/blake3 only when
// a protocol or format names them. Use it for integrity against a digest you got over a trusted
// channel and for content addressing. Do not use it to authenticate a message (package mac), to
// derive keys (package kdf) or to store a password (package password).
package hash

import (
	"lunecrypto/go/hash/sha256"
)

// Digest returns the SHA-256 digest of data. It cannot fail.
func Digest(data []byte) [32]byte { return sha256.Digest(data) }
