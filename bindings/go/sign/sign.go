// Package sign is digital signatures: a party that shares no secret with you can check who made a
// message.
//
// The functions of this package use ML-DSA-65 (FIPS 204), signing hedged: the default, resistant to a
// quantum computer. Know the cost: its implementation (the ml-dsa crate) has never been independently
// audited (docs/guide/security.md); signatures are 3309 bytes and verifying keys 1952 bytes (Ed25519:
// 64 and 32). There is no hybrid signature in v1. Use package sign/ed25519 when size matters or a
// verifier accepts only Ed25519, sign/mldsa87 for security category 5 and sign/mldsa44 for a protocol
// that names ML-DSA-44. NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it
// after 2027; ML-DSA is the replacement. Package sign/ecdsap256 (ES256) is only for a protocol that
// requires it: NIST deprecated its curve, P-256, on 2026-12-30.
//
// Do not use a signature where both sides share a key (package mac) or where the data must be hidden
// (package aead).
package sign

import (
	"lunecrypto/go/sign/mldsa65"
)

// SigningKey is a signing key of the default scheme (ML-DSA-65), the same type as
// mldsa65.SigningKey.
type SigningKey = mldsa65.SigningKey // gitleaks:allow (a type or constant name, not a key)

// VerifyingKey is a verifying key of the default scheme, the same type as
// mldsa65.VerifyingKey.
type VerifyingKey = mldsa65.VerifyingKey // gitleaks:allow (a type or constant name, not a key)

// SigningKeyFromBytes returns the signing key with the given 32-byte encoding, or
// lunecrypto.ErrRejected for any other length.
func SigningKeyFromBytes(b []byte) (*SigningKey, error) { return mldsa65.SigningKeyFromBytes(b) }

// VerifyingKeyFromBytes returns the verifying key with the given 1952-byte encoding, or
// lunecrypto.ErrRejected for any other length.
func VerifyingKeyFromBytes(b []byte) (*VerifyingKey, error) { return mldsa65.VerifyingKeyFromBytes(b) }

// GenerateKey returns a fresh random signing key. Get its verifying key with the VerifyingKey
// method.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*SigningKey, error) { return mldsa65.GenerateKey() }

// Sign returns the ML-DSA-65 signature of msg (3309 bytes).
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func Sign(key *SigningKey, msg []byte) ([]byte, error) { return mldsa65.Sign(key, msg) }

// Verify checks sig as a signature of msg under key.
//
// It returns lunecrypto.ErrRejected for any failure, without saying which.
func Verify(key *VerifyingKey, msg, sig []byte) error { return mldsa65.Verify(key, msg, sig) }
