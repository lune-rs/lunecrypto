// Package ecdsap256 is ES256 (ECDSA over P-256 with SHA-256, COSE algorithm -7), for
// compatibility only. NIST deprecated P-256 on 2026-12-30 and disallows new signatures with it
// after 2027: use ES256 only for a protocol that requires it, such as a WebAuthn passkey, and
// ML-DSA (package sign) for anything new.
//
// The p256 and ecdsa crates underneath have never been independently audited
// (docs/guide/security.md), ES256 is not post-quantum, constant time is a goal of the vendor and
// not proven, and the vendor leaves nonce material in memory after signing. A signature is not a
// unique identifier: the same message has many valid signatures, and both halves of s are
// accepted.
//
// Keys are checked when they are built: a SigningKey or VerifyingKey from bytes that are not a key
// is refused then, not at first use. A signing key is the 32-byte scalar, big-endian; a verifying
// key is the 65-byte point 04 || x || y; a signature is a DER Ecdsa-Sig-Value of at most
// MaxSignatureLen bytes. The application owns everything around the signature: which algorithm
// identifier goes with which key, and the protocol's own checks (for passkeys: origin, challenge,
// user presence and the signature counter).
package ecdsap256

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// MaxSignatureLen is the longest signature, in bytes. A signature of Sign may be shorter.
const MaxSignatureLen = ffi.SignECDSAP256MaxSignatureLen

// SigningKey is an ES256 signing key (32 bytes, the scalar, big-endian). NIST deprecated P-256
// on 2026-12-30: use ES256 only for a protocol that requires it, and package sign for anything
// new.
//
// Make one with GenerateKey or SigningKeyFromBytes. The zero value and a wiped key are not keys:
// VerifyingKey and Sign refuse them.
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type SigningKey struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.SignECDSAP256SigningKeyLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (SigningKey) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (SigningKey) GoString() string { return "[redacted]" }

// SigningKeyFromBytes returns the SigningKey with the given encoding. It returns
// lunecrypto.ErrRejected when b is not exactly 32 bytes, or is zero or not below the group order.
// b is copied; the caller still owns b and should wipe it (lunecrypto.Wipe).
func SigningKeyFromBytes(b []byte) (*SigningKey, error) {
	k := new(SigningKey)
	if len(b) != len(k.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	if code := ffi.SignECDSAP256CheckSigningKey(k.b[:]); code != ffi.OK {
		k.Wipe()
		return nil, status.Err(code)
	}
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

// VerifyingKey is an ES256 verifying key: the uncompressed point 04 || x || y (65 bytes). NIST
// deprecated P-256 on 2026-12-30: use ES256 only for a protocol that requires it, and package
// sign for anything new.
//
// Make one with VerifyingKeyFromBytes, VerifyingKeyFromCoordinates or SigningKey.VerifyingKey.
// The zero value is not a key: Verify refuses it.
type VerifyingKey struct {
	b [ffi.SignECDSAP256VerifyingKeyLen]byte
}

// VerifyingKeyFromBytes returns the VerifyingKey with the given encoding. It returns
// lunecrypto.ErrRejected when b is not exactly 65 bytes, does not start with 0x04 (compressed
// and hybrid points are not accepted) or is not a point on the curve. b is copied.
func VerifyingKeyFromBytes(b []byte) (*VerifyingKey, error) {
	k := new(VerifyingKey)
	if len(b) != len(k.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	if code := ffi.SignECDSAP256CheckVerifyingKey(k.b[:]); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// VerifyingKeyFromCoordinates returns the VerifyingKey with the coordinates x and y, each 32
// bytes big-endian (the COSE labels -2 and -3 of an EC2 key). It returns lunecrypto.ErrRejected
// for another length or a point that is not on the curve.
func VerifyingKeyFromCoordinates(x, y []byte) (*VerifyingKey, error) {
	const n = ffi.SignECDSAP256YOffset - ffi.SignECDSAP256XOffset
	if len(x) != n || len(y) != n {
		return nil, status.Err(ffi.ErrorRejected)
	}
	b := make([]byte, ffi.SignECDSAP256VerifyingKeyLen)
	b[0] = 0x04
	copy(b[ffi.SignECDSAP256XOffset:], x)
	copy(b[ffi.SignECDSAP256YOffset:], y)
	return VerifyingKeyFromBytes(b)
}

// Bytes returns a copy of the encoding. It is public data.
func (k *VerifyingKey) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// X returns a copy of the x coordinate, 32 bytes big-endian.
func (k *VerifyingKey) X() []byte {
	return k.Bytes()[ffi.SignECDSAP256XOffset:ffi.SignECDSAP256YOffset]
}

// Y returns a copy of the y coordinate, 32 bytes big-endian.
func (k *VerifyingKey) Y() []byte {
	return k.Bytes()[ffi.SignECDSAP256YOffset:]
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *VerifyingKey) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// VerifyingKey returns the verifying key that matches k.
//
// It returns lunecrypto.ErrRejected for the zero value or a wiped key and
// lunecrypto.ErrInvalidParameter for a nil key.
func (k *SigningKey) VerifyingKey() (*VerifyingKey, error) {
	v := new(VerifyingKey)
	if code := ffi.SignVerifyingKey(ffi.SignECDSAP256, k.raw(), v.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return v, nil
}

// GenerateKey returns a fresh random signing key from the operating system's generator. NIST
// deprecated P-256 on 2026-12-30: use ES256 only for a protocol that requires it.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateKey() (*SigningKey, error) {
	k := new(SigningKey)
	if code := ffi.SignGenerateKey(ffi.SignECDSAP256, k.raw()); code != ffi.OK {
		return nil, status.Err(code)
	}
	return k, nil
}

// Sign returns the ES256 signature of msg: DER, at most MaxSignatureLen bytes, with a low s, its
// length varying. The message may be empty. NIST disallows new P-256 signatures after 2027.
//
// It returns lunecrypto.ErrRejected for a zero-value or wiped key, lunecrypto.ErrRng if the
// randomness source fails and lunecrypto.ErrInvalidParameter for a nil key.
func Sign(key *SigningKey, msg []byte) ([]byte, error) {
	sig := make([]byte, MaxSignatureLen)
	n, code := ffi.SignECDSAP256Sign(key.raw(), msg, sig)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return sig[:n], nil
}

// Verify checks sig as a signature of msg under key. sig is strict DER; a high and a low s are
// both accepted.
//
// It returns lunecrypto.ErrRejected for a signature that does not match, whatever the reason (wrong
// key, wrong message, modified or truncated signature), without saying which, and
// lunecrypto.ErrInvalidParameter for a nil key.
func Verify(key *VerifyingKey, msg, sig []byte) error {
	return status.Err(ffi.SignVerify(ffi.SignECDSAP256, key.raw(), msg, sig))
}
