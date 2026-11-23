// Package xchacha20poly1305 is authenticated encryption with XChaCha20-Poly1305: encrypt data so
// that nobody without the key can read or change it. This is the suite behind package aead (the
// default, suite 0x0001); import this package when you want the choice to be explicit.
//
// Seal writes the AEAD box v1 format (docs/guide/formats.md): a self-describing header, a random
// 24-byte nonce and the ciphertext with its tag, 43 bytes longer than the plaintext. The caller
// never chooses a nonce.
//
// Use it to protect data at rest or in transit with a key both sides share. Do not use it for
// passwords (package password), and note that the box is not key-committing.
package xchacha20poly1305

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Key is an XChaCha20-Poly1305 key (32 bytes).
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type Key struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.AeadXChaCha20Poly1305KeyLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (Key) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (Key) GoString() string { return "[redacted]" }

// KeyFromBytes returns the Key with the given encoding. It returns lunecrypto.ErrRejected
// when b does not have exactly the encoding's length. b is copied; the caller still owns b and
// should wipe it (lunecrypto.Wipe) when it is secret.
func KeyFromBytes(b []byte) (*Key, error) {
	k := new(Key)
	if len(b) != len(k.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	return k, nil
}

// Bytes returns a copy of the encoding. The copy is secret too: wipe it with
// lunecrypto.Wipe when it is no longer needed.
func (k *Key) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// Wipe overwrites the value with zeros (lc_wipe). It is a no-op on a nil pointer. See the
// type's note on what it cannot reach.
func (k *Key) Wipe() {
	if k != nil {
		ffi.Wipe(k.b[:])
	}
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *Key) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// GenerateKey returns a fresh random key from the operating system's generator.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*Key, error) {
	k := new(Key)
	if code := ffi.AeadGenerateKey(ffi.AeadXChaCha20Poly1305, k.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// Seal encrypts plaintext under key with a fresh random nonce and returns the box. aad is
// authenticated but not encrypted or stored; give the same aad to Open. plaintext and aad may be
// empty.
//
// It returns lunecrypto.ErrRng if the randomness source fails and lunecrypto.ErrInvalidParameter for a
// nil key.
func Seal(key *Key, plaintext, aad []byte) ([]byte, error) {
	out, code := ffi.AeadSeal(ffi.AeadXChaCha20Poly1305, key.raw(), plaintext, aad)
	return out, status.Err(code)
}

// Open decrypts and authenticates a box made by Seal with the same key and aad, and returns
// the plaintext. The plaintext is secret: wipe it with lunecrypto.Wipe when done.
//
// It returns lunecrypto.ErrRejected for a wrong key, a wrong aad, a modified or truncated box and any
// other input that is not a valid box; the error never says which. It returns
// lunecrypto.ErrInvalidParameter for a nil key.
func Open(key *Key, sealed, aad []byte) ([]byte, error) {
	out, code := ffi.AeadOpen(ffi.AeadXChaCha20Poly1305, key.raw(), sealed, aad)
	return out, status.Err(code)
}
