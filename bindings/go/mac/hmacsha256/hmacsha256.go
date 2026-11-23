// Package hmacsha256 is message authentication with HMAC-SHA-256: prove that a message came from a
// holder of a shared key and was not changed. Tags are compared in constant time, and Verify refuses
// a truncated tag instead of comparing a prefix. Package mac is the default and forwards here.
//
// Use it to authenticate a message or a token between parties that share a key, when the data itself
// need not be secret. Do not use it to hide data (package aead authenticates too) or to derive keys
// (package kdf), and never compare tags with bytes.Equal or ==: use Verify.
package hmacsha256

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Key is an HMAC-SHA-256 key: a byte string of at least one byte (GenerateKey makes 32).
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type Key struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b []byte
}

// String returns "[redacted]": a secret is never printed.
func (Key) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (Key) GoString() string { return "[redacted]" }

// KeyFromBytes returns the key with the given bytes, copied. It returns lunecrypto.ErrRejected
// when b is empty. b is still owned by the caller, who should wipe it when it is secret.
func KeyFromBytes(b []byte) (*Key, error) {
	if len(b) == 0 {
		return nil, status.Err(ffi.ErrorRejected)
	}
	k := &Key{b: make([]byte, len(b))}
	copy(k.b, b)
	return k, nil
}

// Bytes returns a copy of the key. The copy is secret too: wipe it with lunecrypto.Wipe.
func (k *Key) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b)
	return out
}

// Wipe overwrites the key with zeros (lc_wipe). It is a no-op on a nil pointer.
func (k *Key) Wipe() {
	if k != nil {
		ffi.Wipe(k.b)
	}
}

// Tag is an HMAC-SHA-256 tag (32 bytes). Check a tag with Verify, not with ==.
type Tag struct {
	_ [0]func() // not comparable: use Verify
	b [ffi.MacTagLen]byte
}

// TagFromBytes returns the tag with the given 32 bytes, or lunecrypto.ErrRejected when b has any
// other length.
func TagFromBytes(b []byte) (*Tag, error) {
	t := new(Tag)
	if len(b) != len(t.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(t.b[:], b)
	return t, nil
}

// Bytes returns a copy of the tag.
func (t *Tag) Bytes() []byte {
	out := make([]byte, len(t.b))
	copy(out, t.b[:])
	return out
}

// GenerateKey returns a fresh random 32-byte key from the operating system's generator.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*Key, error) {
	k := &Key{b: make([]byte, ffi.MacKeyLen)}
	if code := ffi.MacGenerateKey(k.b); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// Compute returns the HMAC-SHA-256 tag of data under key.
//
// It returns lunecrypto.ErrRejected for an empty key and lunecrypto.ErrInvalidParameter for a nil key.
func Compute(key *Key, data []byte) (*Tag, error) {
	if key == nil {
		return nil, status.Err(ffi.ErrorInvalidParameter)
	}
	t := new(Tag)
	if code := ffi.MacCompute(key.b, data, t.b[:]); code != ffi.OK {
		return nil, status.Err(code)
	}
	return t, nil
}

// Verify checks tag against the tag of data under key, in constant time. A tag of any length
// other than 32 bytes is refused.
//
// It returns lunecrypto.ErrRejected when the tag does not match, whatever the reason, and
// lunecrypto.ErrInvalidParameter for a nil key.
func Verify(key *Key, data, tag []byte) error {
	if key == nil {
		return status.Err(ffi.ErrorInvalidParameter)
	}
	return status.Err(ffi.MacVerify(key.b, data, tag))
}
