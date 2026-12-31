// Package mldsa44 is digital signatures with ML-DSA-44 (FIPS 204, security category 2), the smallest
// and weakest of the three ML-DSA parameter sets. Use it only when a protocol names ML-DSA-44, such as a
// passkey with COSE algorithm -48; otherwise package sign is stronger. Verifying keys are 1312 bytes and
// signatures 2420 bytes. The ml-dsa implementation has not been independently audited
// (docs/guide/security.md).
package mldsa44

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// SigningKey is an ML-DSA-44 signing key (32 bytes, the seed).
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type SigningKey struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.SignMLDSA44SigningKeyLen]byte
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

// VerifyingKey is an ML-DSA-44 verifying key (1312 bytes).
type VerifyingKey struct {
	b [ffi.SignMLDSA44VerifyingKeyLen]byte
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
	status.Must(ffi.SignVerifyingKey(ffi.SignMLDSA44, k.raw(), v.raw()))
	return v
}

// GenerateKey returns a fresh random signing key from the operating system's generator.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*SigningKey, error) {
	k := new(SigningKey)
	if code := ffi.SignGenerateKey(ffi.SignMLDSA44, k.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// Sign returns the ML-DSA-44 signature of msg (2420 bytes). The message may be empty.
//
// It returns lunecrypto.ErrRng if the randomness source fails and lunecrypto.ErrInvalidParameter for a
// nil key.
func Sign(key *SigningKey, msg []byte) ([]byte, error) {
	sig := make([]byte, ffi.SignMLDSA44SignatureLen)
	if code := ffi.SignSign(ffi.SignMLDSA44, key.raw(), msg, sig); code != ffi.OK {
		return nil, status.Err(code)
	}
	return sig, nil
}

// Verify checks sig as a signature of msg under key.
//
// It returns lunecrypto.ErrRejected for a signature that does not match, whatever the reason (wrong
// key, wrong message, modified or truncated signature), without saying which.
func Verify(key *VerifyingKey, msg, sig []byte) error {
	return status.Err(ffi.SignVerify(ffi.SignMLDSA44, key.raw(), msg, sig))
}
