// Package x25519 is the raw X25519 function (RFC 7748), for protocols that name it: each side holds a
// secret key and the other's public key and both compute the same 32-byte secret. For a general key
// exchange with a context use package kex, which is post-quantum.
//
// X25519 authenticates nobody and its output must not be used directly as a key: derive keys from it
// with kdf.Derive. A low-order peer public key is refused.
package x25519

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// SecretKey is an X25519 secret key (32 bytes).
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type SecretKey struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.X25519SecretKeyLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (SecretKey) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (SecretKey) GoString() string { return "[redacted]" }

// SecretKeyFromBytes returns the SecretKey with the given encoding. It returns lunecrypto.ErrRejected
// when b does not have exactly the encoding's length. b is copied; the caller still owns b and
// should wipe it (lunecrypto.Wipe) when it is secret.
func SecretKeyFromBytes(b []byte) (*SecretKey, error) {
	k := new(SecretKey)
	if len(b) != len(k.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	return k, nil
}

// Bytes returns a copy of the encoding. The copy is secret too: wipe it with
// lunecrypto.Wipe when it is no longer needed.
func (k *SecretKey) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// Wipe overwrites the value with zeros (lc_wipe). It is a no-op on a nil pointer. See the
// type's note on what it cannot reach.
func (k *SecretKey) Wipe() {
	if k != nil {
		ffi.Wipe(k.b[:])
	}
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *SecretKey) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// PublicKey is an X25519 public key (32 bytes).
type PublicKey struct {
	b [ffi.X25519PublicKeyLen]byte
}

// PublicKeyFromBytes returns the PublicKey with the given encoding. It returns lunecrypto.ErrRejected
// when b does not have exactly the encoding's length (a key of the right length that is not a
// valid key is refused by the operation that uses it). b is copied.
func PublicKeyFromBytes(b []byte) (*PublicKey, error) {
	k := new(PublicKey)
	if len(b) != len(k.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	return k, nil
}

// Bytes returns a copy of the encoding. It is public data.
func (k *PublicKey) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *PublicKey) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// SharedSecret is the 32-byte output of DiffieHellman. Derive keys from it with kdf.Derive.
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type SharedSecret struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.X25519SharedSecretLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (SharedSecret) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (SharedSecret) GoString() string { return "[redacted]" }

// Bytes returns a copy of the encoding. The copy is secret too: wipe it with
// lunecrypto.Wipe when it is no longer needed.
func (k *SharedSecret) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// Wipe overwrites the value with zeros (lc_wipe). It is a no-op on a nil pointer. See the
// type's note on what it cannot reach.
func (k *SharedSecret) Wipe() {
	if k != nil {
		ffi.Wipe(k.b[:])
	}
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *SharedSecret) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// PublicKey returns the public key that matches k. It cannot fail.
func (k *SecretKey) PublicKey() *PublicKey {
	p := new(PublicKey)
	status.Must(ffi.X25519PublicKey(k.raw(), p.raw()))
	return p
}

// GenerateKey returns a fresh random secret key from the operating system's generator.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*SecretKey, error) {
	k := new(SecretKey)
	if code := ffi.X25519GenerateKey(k.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// DiffieHellman returns the shared secret of key and the peer's public key.
//
// It returns lunecrypto.ErrRejected for a low-order peer key (the result would not depend on the
// secret key).
func DiffieHellman(key *SecretKey, peer *PublicKey) (*SharedSecret, error) {
	shared := new(SharedSecret)
	if code := ffi.X25519DiffieHellman(key.raw(), peer.raw(), shared.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return shared, nil
}
