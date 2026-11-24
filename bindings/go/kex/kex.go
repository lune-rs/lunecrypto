// Package kex is key exchange: two parties agree on a 32-byte key, with one message from the
// initiator to the responder.
//
// The responder generates a key pair (GenerateKey, SecretKey.PublicKey) and publishes the PublicKey.
// The initiator calls Initiate with that key and a context, sends the returned message (1120 bytes)
// and keeps the SharedKey. The responder calls Respond with the message and the same context and gets
// the same key. This is HPKE (RFC 9180) base mode with X-Wing (a hybrid of X25519 and ML-KEM-768,
// post-quantum), HKDF-SHA256 and its secret export.
//
// What it does not give you: it authenticates neither side, and it gives no key confirmation. A wrong
// or modified message, a different context or the wrong secret key gives the responder a different
// key, not an error (implicit rejection); the mismatch shows up when the key is first used, for
// example as aead.Open returning lunecrypto.ErrRejected. Put the protocol name, its version and both
// parties' identities in the context: it is bound into the key. The hpke crate this runs on has not
// been independently audited (docs/guide/security.md).
//
// The raw Diffie-Hellman function stays available as package kex/x25519, for protocols that name
// X25519. Do not use this package to send a message (package sealed) or as a complete protocol.
package kex

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// SecretKey is the responder's key-exchange secret key (32 bytes).
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type SecretKey struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.KexSecretKeyLen]byte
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

// PublicKey is the responder's key-exchange public key (1216 bytes). Publish it.
type PublicKey struct {
	b [ffi.KexPublicKeyLen]byte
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

// SharedKey is the 32-byte key the two parties agree on. Derive more keys from it with kdf.Derive.
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type SharedKey struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.KexSharedKeyLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (SharedKey) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (SharedKey) GoString() string { return "[redacted]" }

// Bytes returns a copy of the encoding. The copy is secret too: wipe it with
// lunecrypto.Wipe when it is no longer needed.
func (k *SharedKey) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// Wipe overwrites the value with zeros (lc_wipe). It is a no-op on a nil pointer. See the
// type's note on what it cannot reach.
func (k *SharedKey) Wipe() {
	if k != nil {
		ffi.Wipe(k.b[:])
	}
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *SharedKey) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// PublicKey returns the public key that matches k. It cannot fail.
func (k *SecretKey) PublicKey() *PublicKey {
	p := new(PublicKey)
	status.Must(ffi.KexPublicKey(k.raw(), p.raw()))
	return p
}

// GenerateKey returns a fresh random secret key from the operating system's generator.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*SecretKey, error) {
	k := new(SecretKey)
	if code := ffi.KexGenerateKey(k.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// Initiate returns the message to send to the responder (1120 bytes) and the shared key, for
// the responder's public key and a context. context may be empty, but should name the protocol, its
// version and both identities.
//
// It returns lunecrypto.ErrRng if the randomness source fails and lunecrypto.ErrInvalidParameter for a
// nil peer.
func Initiate(peer *PublicKey, context []byte) ([]byte, *SharedKey, error) {
	message := make([]byte, ffi.KexMessageLen)
	key := new(SharedKey)
	if code := ffi.KexInitiate(peer.raw(), context, message, key.raw()); code != ffi.OK {
		return nil, nil, status.Err(code)
	}
	return message, key, nil
}

// Respond returns the shared key for a message from Initiate and the same context. A modified
// message of the right length, another context or another key gives a different key, not an error.
//
// It returns lunecrypto.ErrRejected for a message of the wrong length.
func Respond(key *SecretKey, message, context []byte) (*SharedKey, error) {
	shared := new(SharedKey)
	if code := ffi.KexRespond(key.raw(), message, context, shared.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return shared, nil
}
