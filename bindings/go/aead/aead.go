// Package aead is authenticated encryption: encrypt data so that nobody without the key can read
// or change it.
//
// The functions of this package use XChaCha20-Poly1305 (the default, suite 0x0001). Use package
// aead/aes256gcm only when a protocol names AES-256-GCM. Both write the AEAD box v1 format
// (docs/guide/formats.md): a self-describing header, a random nonce and the ciphertext with its tag.
// The caller never chooses a nonce.
//
// Use it to protect data at rest or in transit with a key both sides share: files, database
// fields, tokens, messages. Do not use it for passwords (package password), and note that the box is
// not key-committing.
package aead

import (
	"lunecrypto/go/aead/xchacha20poly1305"
)

// Key is an AEAD key of the default suite (XChaCha20-Poly1305), the same type as
// xchacha20poly1305.Key.
type Key = xchacha20poly1305.Key // gitleaks:allow (a type or constant name, not a key)

// KeyFromBytes returns the key with the given 32-byte encoding, or lunecrypto.ErrRejected when
// b is not exactly 32 bytes.
func KeyFromBytes(b []byte) (*Key, error) { return xchacha20poly1305.KeyFromBytes(b) }

// GenerateKey returns a fresh random key.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*Key, error) { return xchacha20poly1305.GenerateKey() }

// Seal encrypts plaintext under key with a fresh random nonce and returns the box (43 bytes
// longer than the plaintext). aad is authenticated but not stored; give the same aad to Open.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func Seal(key *Key, plaintext, aad []byte) ([]byte, error) {
	return xchacha20poly1305.Seal(key, plaintext, aad)
}

// Open decrypts and authenticates a box made by Seal with the same key and aad and returns the
// plaintext (secret: wipe it with lunecrypto.Wipe when done).
//
// It returns lunecrypto.ErrRejected for any failure, without saying which check failed.
func Open(key *Key, sealed, aad []byte) ([]byte, error) {
	return xchacha20poly1305.Open(key, sealed, aad)
}
