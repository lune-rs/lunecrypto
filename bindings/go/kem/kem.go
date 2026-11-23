// Package kem is key encapsulation: send a fresh 32-byte shared secret to the holder of a public
// key, resistant to a future quantum computer.
//
// The functions of this package use X-Wing, a hybrid of X25519 and ML-KEM-768 (the default; its
// specification is an individual Internet-Draft and the underlying crates are not independently
// audited, see docs/guide/security.md). Package kem/mlkem768 and kem/mlkem1024 are plain ML-KEM
// for protocols that name it.
//
// A modified ciphertext gives a different secret, not an error: use the secret through an AEAD or a
// KDF. To encrypt a message to a public key use package sealed; to agree a key between two parties
// with a context use package kex. Both run this KEM through HPKE and are what most callers need.
package kem

import (
	"lunecrypto/go/kem/xwing"
)

// DecapsulationKey is a decapsulation (secret) key of the default KEM, the same type as
// xwing.DecapsulationKey. Get its public half with the EncapsulationKey method.
type DecapsulationKey = xwing.DecapsulationKey

// EncapsulationKey is an encapsulation (public) key of the default KEM, the same type as
// xwing.EncapsulationKey.
type EncapsulationKey = xwing.EncapsulationKey

// SharedSecret is the 32-byte secret of the default KEM, the same type as xwing.SharedSecret.
type SharedSecret = xwing.SharedSecret

// DecapsulationKeyFromBytes returns the key with the given 32-byte encoding, or
// lunecrypto.ErrRejected for any other length.
func DecapsulationKeyFromBytes(b []byte) (*DecapsulationKey, error) {
	return xwing.DecapsulationKeyFromBytes(b)
}

// EncapsulationKeyFromBytes returns the key with the given 1216-byte encoding, or
// lunecrypto.ErrRejected for any other length.
func EncapsulationKeyFromBytes(b []byte) (*EncapsulationKey, error) {
	return xwing.EncapsulationKeyFromBytes(b)
}

// GenerateKey returns a fresh random decapsulation key.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*DecapsulationKey, error) { return xwing.GenerateKey() }

// Encapsulate returns a fresh ciphertext (1120 bytes) for key and the shared secret it carries.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func Encapsulate(key *EncapsulationKey) ([]byte, *SharedSecret, error) {
	return xwing.Encapsulate(key)
}

// Decapsulate returns the shared secret that ciphertext carries. A modified ciphertext of the
// right length gives a different secret, not an error.
//
// It returns lunecrypto.ErrRejected for a ciphertext of the wrong length.
func Decapsulate(key *DecapsulationKey, ciphertext []byte) (*SharedSecret, error) {
	return xwing.Decapsulate(key, ciphertext)
}
