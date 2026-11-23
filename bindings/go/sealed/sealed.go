// Package sealed is sealed boxes: encrypt a message to someone's public key, so that only the holder
// of the matching secret key can read it.
//
// The recipient generates a key pair (GenerateKey, SecretKey.PublicKey) and publishes the PublicKey.
// A sender calls Seal with that key and sends the returned box; the recipient calls Open with the
// SecretKey. The recipient does not have to be online and nothing has to be agreed beforehand.
//
// This is HPKE (RFC 9180) in base mode with X-Wing (a hybrid of X25519 and ML-KEM-768, post-quantum),
// HKDF-SHA256 and ChaCha20-Poly1305, wrapped in the sealed box v1 format (docs/guide/formats.md, suite
// 0x0003): 1139 bytes longer than the plaintext. There is no algorithm menu.
//
// What a sealed box does not give you: it does not authenticate the sender (anyone with the public
// key can seal a message to it), it is not a signature (use package sign), it hides the content but
// not its length, and the aad is authenticated but not stored. The hpke crate this runs on has not
// been independently audited, and X-Wing's specification is an individual Internet-Draft
// (docs/guide/security.md).
//
// Do not use it when both sides already share a key (package aead), when two online parties need a
// shared key (package kex), or where a conversation needs forward secrecy.
package sealed

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// SecretKey is a sealed-box secret key (32 bytes). Keep it with the recipient only.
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

// PublicKey is a sealed-box public key (1216 bytes). Publish it so that others can seal to you.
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

// PublicKey returns the public key that matches k. It cannot fail.
func (k *SecretKey) PublicKey() *PublicKey {
	p := new(PublicKey)
	status.Must(ffi.SealedPublicKey(k.raw(), p.raw()))
	return p
}

// GenerateKey returns a fresh random secret key from the operating system's generator.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*SecretKey, error) {
	k := new(SecretKey)
	if code := ffi.SealedGenerateKey(k.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// Seal encrypts plaintext to key and returns the sealed box, 1139 bytes longer than the
// plaintext. aad is authenticated but not stored; the opener must supply the same one.
//
// It returns lunecrypto.ErrRng if the randomness source fails and lunecrypto.ErrInvalidParameter for a
// nil key.
func Seal(key *PublicKey, plaintext, aad []byte) ([]byte, error) {
	out, code := ffi.SealedSeal(key.raw(), plaintext, aad)
	return out, status.Err(code)
}

// Open decrypts a sealed box with key and the same aad and returns the plaintext (secret: wipe
// it with lunecrypto.Wipe when done).
//
// It returns lunecrypto.ErrRejected for another key, another aad, a modified or truncated box and any
// other input that is not a sealed box; the error never says which.
func Open(key *SecretKey, sealed, aad []byte) ([]byte, error) {
	out, code := ffi.SealedOpen(key.raw(), sealed, aad)
	return out, status.Err(code)
}
