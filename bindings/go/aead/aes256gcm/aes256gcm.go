// Package aes256gcm is authenticated encryption with AES-256-GCM (AEAD box v1, suite 0x0002). Use
// it only when a protocol, standard or compliance rule names AES-256-GCM; otherwise use package aead.
//
// Seal writes the AEAD box v1 format (docs/guide/formats.md) with a random 96-bit nonce, 31 bytes
// longer than the plaintext. Random 96-bit nonces limit one key to about 2^32 messages; rotate the
// key before that. The caller never chooses a nonce.
package aes256gcm

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Key is an AES-256-GCM key (32 bytes).
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type Key struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.AeadAES256GCMKeyLen]byte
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
	if code := ffi.AeadGenerateKey(ffi.AeadAES256GCM, k.raw()); code != ffi.OK {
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
	out, code := ffi.AeadSeal(ffi.AeadAES256GCM, key.raw(), plaintext, aad)
	return out, status.Err(code)
}

// Open decrypts and authenticates a box made by Seal with the same key and aad, and returns
// the plaintext. The plaintext is secret: wipe it with lunecrypto.Wipe when done.
//
// It returns lunecrypto.ErrRejected for a wrong key, a wrong aad, a modified or truncated box and any
// other input that is not a valid box; the error never says which. It returns
// lunecrypto.ErrInvalidParameter for a nil key.
func Open(key *Key, sealed, aad []byte) ([]byte, error) {
	out, code := ffi.AeadOpen(ffi.AeadAES256GCM, key.raw(), sealed, aad)
	return out, status.Err(code)
}
