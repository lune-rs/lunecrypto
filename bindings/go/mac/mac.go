// Package mac is message authentication: prove that a message came from a holder of a shared key
// and was not changed.
//
// Compute and Verify use HMAC-SHA-256 (the default); package mac/hmacsha256 is the explicit form.
// Package mac/hmacsha512 is for protocols that name it; mac/legacyhmacsha1 is only for one-time
// codes (RFC 4226, RFC 6238) and protocols that require it, never new designs.
// Tags are compared in constant time, and Verify refuses a truncated tag.
//
// Use it to authenticate a message or a token between parties that share a key, when the data itself
// need not be secret. Do not use it to hide data (package aead authenticates too) or to derive keys
// (package kdf), and never compare tags with bytes.Equal or ==: use Verify.
package mac

import (
	"lunecrypto/go/mac/hmacsha256"
)

// Key is an HMAC-SHA-256 key, the same type as hmacsha256.Key.
type Key = hmacsha256.Key

// Tag is an HMAC-SHA-256 tag, the same type as hmacsha256.Tag.
type Tag = hmacsha256.Tag

// KeyFromBytes returns the key with the given bytes (at least one), or lunecrypto.ErrRejected.
func KeyFromBytes(b []byte) (*Key, error) { return hmacsha256.KeyFromBytes(b) }

// GenerateKey returns a fresh random 32-byte key.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*Key, error) { return hmacsha256.GenerateKey() }

// Compute returns the HMAC-SHA-256 tag of data under key.
//
// It returns lunecrypto.ErrRejected for an empty key.
func Compute(key *Key, data []byte) (*Tag, error) { return hmacsha256.Compute(key, data) }

// Verify checks tag against the tag of data under key, in constant time.
//
// It returns lunecrypto.ErrRejected when the tag does not match, whatever the reason.
func Verify(key *Key, data, tag []byte) error { return hmacsha256.Verify(key, data, tag) }
