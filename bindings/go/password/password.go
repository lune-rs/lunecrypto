// Package password is password hashing: store a password so that it can be checked later, but not
// read back.
//
// The functions of this package use Argon2id (RFC 9106) with m = 19456 KiB, t = 2, p = 1 and a fresh
// 16-byte random salt, and write a standard PHC string that other Argon2id implementations read;
// package password/argon2id is the explicit form.
//
// Use it to store user passwords, PINs or passphrases and check a login attempt. Do not use it to
// derive an encryption key from a password (it returns a string to store, not a key), or for
// high-entropy secrets such as API keys (a hash or a MAC is enough).
package password

import (
	"lunecrypto/go/password/argon2id"
)

// Hash returns the Argon2id PHC string of password, to store as is.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func Hash(password []byte) (string, error) { return argon2id.Hash(password) }

// Verify checks an attempt against a stored PHC string.
//
// It returns lunecrypto.ErrRejected for a wrong password and for a string it does not accept,
// without saying which.
func Verify(password []byte, phc string) error { return argon2id.Verify(password, phc) }
