// Package ed25519 is digital signatures with Ed25519 (RFC 8032): small keys and signatures (32 and 64
// bytes). Verification is strict. The ed25519-dalek crate underneath is not shown to be audited at the
// version in use (docs/guide/security.md). Ed25519 is not post-quantum: when the signature must resist
// a quantum computer use package sign. NIST deprecated Ed25519 on 2026-12-30 and disallows new
// signatures with it after 2027: use package sign (ML-DSA) for anything new. Session and group
// identities are Ed25519 too and cannot use it yet (docs/guide/security.md, "Moving sessions and
// groups off Ed25519").
package ed25519

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// SigningKey is an Ed25519 signing key (32 bytes, the seed).
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type SigningKey struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.SignEd25519SigningKeyLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (SigningKey) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (SigningKey) GoString() string { return "[redacted]" }

// SigningKeyFromBytes returns the SigningKey with the given encoding. It returns lunecrypto.ErrRejected
// when b does not have exactly the encoding's length. b is copied; the caller still owns b and
// should wipe it (lunecrypto.Wipe) when it is secret.
func SigningKeyFromBytes(b []byte) (*SigningKey, error) {
	k := new(SigningKey)
	if len(b) != len(k.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	return k, nil
}

// Bytes returns a copy of the encoding. The copy is secret too: wipe it with
// lunecrypto.Wipe when it is no longer needed.
func (k *SigningKey) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// Wipe overwrites the value with zeros (lc_wipe). It is a no-op on a nil pointer. See the
// type's note on what it cannot reach.
func (k *SigningKey) Wipe() {
	if k != nil {
		ffi.Wipe(k.b[:])
	}
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *SigningKey) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// VerifyingKey is an Ed25519 verifying key (32 bytes).
type VerifyingKey struct {
	b [ffi.SignEd25519VerifyingKeyLen]byte
}

// VerifyingKeyFromBytes returns the VerifyingKey with the given encoding. It returns lunecrypto.ErrRejected
// when b does not have exactly the encoding's length (a key of the right length that is not a
// valid key is refused by the operation that uses it). b is copied.
func VerifyingKeyFromBytes(b []byte) (*VerifyingKey, error) {
	k := new(VerifyingKey)
	if len(b) != len(k.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	return k, nil
}

// Bytes returns a copy of the encoding. It is public data.
func (k *VerifyingKey) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *VerifyingKey) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// VerifyingKey returns the verifying key that matches k. It cannot fail.
func (k *SigningKey) VerifyingKey() *VerifyingKey {
	v := new(VerifyingKey)
	status.Must(ffi.SignVerifyingKey(ffi.SignEd25519, k.raw(), v.raw()))
	return v
}

// GenerateKey returns a fresh random signing key from the operating system's generator.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*SigningKey, error) {
	k := new(SigningKey)
	if code := ffi.SignGenerateKey(ffi.SignEd25519, k.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// Sign returns the Ed25519 signature of msg (64 bytes). The message may be empty.
//
// It returns lunecrypto.ErrRng if the randomness source fails and lunecrypto.ErrInvalidParameter for a
// nil key.
func Sign(key *SigningKey, msg []byte) ([]byte, error) {
	sig := make([]byte, ffi.SignEd25519SignatureLen)
	if code := ffi.SignSign(ffi.SignEd25519, key.raw(), msg, sig); code != ffi.OK {
		return nil, status.Err(code)
	}
	return sig, nil
}

// Verify checks sig as a signature of msg under key.
//
// It returns lunecrypto.ErrRejected for a signature that does not match, whatever the reason (wrong
// key, wrong message, modified or truncated signature), without saying which.
func Verify(key *VerifyingKey, msg, sig []byte) error {
	return status.Err(ffi.SignVerify(ffi.SignEd25519, key.raw(), msg, sig))
}
