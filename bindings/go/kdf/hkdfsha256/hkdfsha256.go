// Package hkdfsha256 is HKDF-SHA256 (RFC 5869) in its two steps: Extract turns input keying
// material into a pseudorandom key (Prk) and Expand turns a Prk into output keys, one per purpose.
// Derive does both in one call and is the same function as kdf.Derive. Use the steps when a protocol
// names them separately.
//
// HKDF is for high-entropy input (a key, a shared secret from a key exchange). It is not a password
// hash: use package password for passwords.
package hkdfsha256

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Prk is a pseudorandom key: the output of Extract and the input of Expand (32 bytes).
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type Prk struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.KdfPrkLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (Prk) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (Prk) GoString() string { return "[redacted]" }

// PrkFromBytes returns the Prk with the given encoding. It returns lunecrypto.ErrRejected
// when b does not have exactly the encoding's length. b is copied; the caller still owns b and
// should wipe it (lunecrypto.Wipe) when it is secret.
func PrkFromBytes(b []byte) (*Prk, error) {
	k := new(Prk)
	if len(b) != len(k.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	return k, nil
}

// Bytes returns a copy of the encoding. The copy is secret too: wipe it with
// lunecrypto.Wipe when it is no longer needed.
func (k *Prk) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// Wipe overwrites the value with zeros (lc_wipe). It is a no-op on a nil pointer. See the
// type's note on what it cannot reach.
func (k *Prk) Wipe() {
	if k != nil {
		ffi.Wipe(k.b[:])
	}
}

// raw returns the bytes for the C ABI; a nil value gives nil, which the library refuses.
func (k *Prk) raw() []byte {
	if k == nil {
		return nil
	}
	return k.b[:]
}

// Extract returns the pseudorandom key of ikm under salt (HKDF-Extract). An empty salt is the
// specification's default of 32 zero bytes. It cannot fail.
func Extract(ikm, salt []byte) *Prk {
	p := new(Prk)
	status.Must(ffi.KdfHKDFExtract(ikm, salt, p.raw()))
	return p
}

// Expand returns length bytes of output keying material from prk and info (HKDF-Expand).
// The output is secret: wipe it with lunecrypto.Wipe when done. length may be 0 to 8160.
//
// It returns lunecrypto.ErrInvalidParameter for a length above 8160 or below 0 and for a nil prk.
func Expand(prk *Prk, info []byte, length int) ([]byte, error) {
	out, code := ffi.KdfHKDFExpand(prk.raw(), info, length)
	return out, status.Err(code)
}

// Derive returns length bytes of output keying material from ikm, salt and info: Extract then
// Expand. Put the purpose of the key in info. The output is secret: wipe it with lunecrypto.Wipe
// when done.
//
// It returns lunecrypto.ErrInvalidParameter for a length above 8160 or below 0.
func Derive(ikm, salt, info []byte, length int) ([]byte, error) {
	out, code := ffi.KdfHKDFDerive(ikm, salt, info, length)
	return out, status.Err(code)
}
