// Package xwing is key encapsulation with X-Wing, a hybrid of X25519 and ML-KEM-768 (an individual
// Internet-Draft), the default behind package kem. Encapsulation keys are 1216 bytes and ciphertexts
// 1120 bytes. The underlying crates have not been independently audited (docs/guide/security.md).
//
// A holder of an encapsulation key calls Encapsulate and gets a ciphertext and a fresh 32-byte shared
// secret; only the holder of the matching decapsulation key recovers the secret with Decapsulate.
// A modified ciphertext of the right length gives a different secret, not an error (implicit
// rejection); a ciphertext of the wrong length is lunecrypto.ErrRejected. Use the secret through an
// AEAD or a KDF, never directly, and use a separate key for raw KEM use if the same key also serves
// packages sealed or kex.
package xwing

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// DecapsulationKey is an X-Wing decapsulation (secret) key, 32 bytes.
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type DecapsulationKey struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.KemXWingDecapsulationKeyLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (DecapsulationKey) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (DecapsulationKey) GoString() string { return "[redacted]" }

// DecapsulationKeyFromBytes returns the DecapsulationKey with the given encoding. It returns lunecrypto.ErrRejected
// when b does not have exactly the encoding's length. b is copied; the caller still owns b and
// should wipe it (lunecrypto.Wipe) when it is secret.
func DecapsulationKeyFromBytes(b []byte) (*DecapsulationKey, error) {
	k := new(DecapsulationKey)
	if len(b) != len(k.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	return k, nil
}

// Bytes returns a copy of the encoding. The copy is secret too: wipe it with
// lunecrypto.Wipe when it is no longer needed.
func (k *DecapsulationKey) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// Wipe overwrites the value with zeros (lc_wipe). It is a no-op on a nil pointer. See the
// type's note on what it cannot reach.
func (k *DecapsulationKey) Wipe() {
	if k != nil {
		ffi.Wipe(k.b[:])
	}
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *DecapsulationKey) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// EncapsulationKey is an X-Wing encapsulation (public) key, 1216 bytes.
type EncapsulationKey struct {
	b [ffi.KemXWingEncapsulationKeyLen]byte
}

// EncapsulationKeyFromBytes returns the EncapsulationKey with the given encoding. It returns lunecrypto.ErrRejected
// when b does not have exactly the encoding's length (a key of the right length that is not a
// valid key is refused by the operation that uses it). b is copied.
func EncapsulationKeyFromBytes(b []byte) (*EncapsulationKey, error) {
	k := new(EncapsulationKey)
	if len(b) != len(k.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	return k, nil
}

// Bytes returns a copy of the encoding. It is public data.
func (k *EncapsulationKey) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *EncapsulationKey) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// SharedSecret is the 32-byte secret that Encapsulate and Decapsulate agree on. Use it through an
// AEAD or a KDF, never directly.
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type SharedSecret struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.KemXWingSharedSecretLen]byte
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

// EncapsulationKey returns the encapsulation key that matches k. It cannot fail.
func (k *DecapsulationKey) EncapsulationKey() *EncapsulationKey {
	e := new(EncapsulationKey)
	status.Must(ffi.KemEncapsulationKey(ffi.KemXWing, k.raw(), e.raw()))
	return e
}

// GenerateKey returns a fresh random decapsulation key from the operating system's
// generator.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*DecapsulationKey, error) {
	k := new(DecapsulationKey)
	if code := ffi.KemGenerateKey(ffi.KemXWing, k.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// Encapsulate returns a fresh ciphertext (1120 bytes) for key and the shared secret it carries.
// Send the ciphertext to the holder of the decapsulation key and keep the secret.
//
// It returns lunecrypto.ErrRng if the randomness source fails and lunecrypto.ErrInvalidParameter for a
// nil key.
func Encapsulate(key *EncapsulationKey) ([]byte, *SharedSecret, error) {
	ct := make([]byte, ffi.KemXWingCiphertextLen)
	ss := new(SharedSecret)
	if code := ffi.KemEncapsulate(ffi.KemXWing, key.raw(), ct, ss.raw()); code != ffi.OK {
		return nil, nil, status.Err(code)
	}
	return ct, ss, nil
}

// Decapsulate returns the shared secret that ciphertext carries, using key. A ciphertext of the
// right length that was modified gives a different secret, not an error (implicit rejection); a
// wrong key does too.
//
// It returns lunecrypto.ErrRejected for a ciphertext of the wrong length.
func Decapsulate(key *DecapsulationKey, ciphertext []byte) (*SharedSecret, error) {
	ss := new(SharedSecret)
	if code := ffi.KemDecapsulate(ffi.KemXWing, key.raw(), ciphertext, ss.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return ss, nil
}
