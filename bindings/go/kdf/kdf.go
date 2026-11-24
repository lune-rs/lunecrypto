// Package kdf is key derivation: turn one high-entropy secret into one or several keys of a given
// length, one per purpose.
//
// Derive uses HKDF-SHA256 (RFC 5869); package kdf/hkdfsha256 exposes its extract and expand steps for
// protocols that name them. Use it when you hold a key or a shared secret from a key exchange. Do not
// use it for a low-entropy password (package password) or to authenticate data (package mac).
package kdf

import (
	"lunecrypto/go/kdf/hkdfsha256"
)

// Derive returns length bytes derived from ikm, salt and info with HKDF-SHA256. Put the purpose
// of the key in info, so that two purposes never get the same key. The output is secret: wipe it
// with lunecrypto.Wipe when done. length may be 0 to 8160.
//
// It returns lunecrypto.ErrInvalidParameter for a length above 8160 or below 0.
func Derive(ikm, salt, info []byte, length int) ([]byte, error) {
	return hkdfsha256.Derive(ikm, salt, info, length)
}
