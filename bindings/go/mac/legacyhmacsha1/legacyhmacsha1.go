// Package legacyhmacsha1 is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// It is legacy HMAC-SHA-1 (RFC 2104, RFC 2202). There is no SHA-1 hash in lunecrypto. It computes the
// HMAC and nothing more: it does not truncate the tag to a code (RFC 4226 dynamic truncation) and
// keeps no state. The application owns the truncation, the constant-time comparison of codes, the
// limit on attempts and the refusal of a code that was already used. Verify checks only a full
// 20-byte tag, never a code.
//
// Use it for one-time codes, and for an existing protocol that requires HMAC-SHA-1. Never use it for
// a new design: use package mac (HMAC-SHA-256).
package legacyhmacsha1

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Key is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// Key is an HMAC-SHA-1 key: a byte string of at least one byte (GenerateKey makes 20).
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

// String is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// String returns "[redacted]": a secret is never printed.
func (Key) String() string { return "[redacted]" }

// GoString is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// GoString returns "[redacted]".
func (Key) GoString() string { return "[redacted]" }

// KeyFromBytes is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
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

// Bytes is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// Bytes returns a copy of the key. The copy is secret too: wipe it with lunecrypto.Wipe.
func (k *Key) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b)
	return out
}

// Wipe is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// Wipe overwrites the key with zeros (lc_wipe). It is a no-op on a nil pointer.
func (k *Key) Wipe() {
	if k != nil {
		ffi.Wipe(k.b)
	}
}

// Tag is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// Tag is an HMAC-SHA-1 tag (20 bytes). Check a tag with Verify, not with ==.
type Tag struct {
	_ [0]func() // not comparable: use Verify
	b [ffi.LegacyHmacSha1TagLen]byte
}

// TagFromBytes is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// TagFromBytes returns the tag with the given 20 bytes, or lunecrypto.ErrRejected when b has any
// other length.
func TagFromBytes(b []byte) (*Tag, error) {
	t := new(Tag)
	if len(b) != len(t.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(t.b[:], b)
	return t, nil
}

// Bytes is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// Bytes returns a copy of the tag.
func (t *Tag) Bytes() []byte {
	out := make([]byte, len(t.b))
	copy(out, t.b[:])
	return out
}

// GenerateKey is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// GenerateKey returns a fresh random 20-byte key from the operating system's generator.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*Key, error) {
	k := &Key{b: make([]byte, ffi.LegacyHmacSha1KeyLen)}
	if code := ffi.LegacyHmacSha1GenerateKey(k.b); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// Compute is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// Compute returns the HMAC-SHA-1 tag of data under key.
//
// It returns lunecrypto.ErrRejected for an empty key and lunecrypto.ErrInvalidParameter for a nil key.
func Compute(key *Key, data []byte) (*Tag, error) {
	if key == nil {
		return nil, status.Err(ffi.ErrorInvalidParameter)
	}
	t := new(Tag)
	if code := ffi.LegacyHmacSha1Compute(key.b, data, t.b[:]); code != ffi.OK {
		return nil, status.Err(code)
	}
	return t, nil
}

// Verify is only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
//
// Verify checks tag against the tag of data under key, in constant time. A tag of any length
// other than 20 bytes is refused.
//
// It returns lunecrypto.ErrRejected when the tag does not match, whatever the reason, and
// lunecrypto.ErrInvalidParameter for a nil key.
func Verify(key *Key, data, tag []byte) error {
	if key == nil {
		return status.Err(ffi.ErrorInvalidParameter)
	}
	return status.Err(ffi.LegacyHmacSha1Verify(key.b, data, tag))
}
