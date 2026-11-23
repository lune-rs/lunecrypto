// Package argon2id is password hashing with Argon2id (RFC 9106), the explicit form of package
// password. Hash uses m = 19456 KiB, t = 2, p = 1 (OWASP's first recommendation) and a fresh 16-byte
// random salt, and returns a standard PHC string that other Argon2id implementations read. Verify
// accepts strings from other Argon2id producers when they fit the bounds: m at most 256 MiB, t and
// p at most 16, no keyid or data. bcrypt, scrypt, PBKDF2, argon2i and argon2d strings are refused.
//
// Hash is slow and memory-hungry on purpose (about 19 MiB per call): do not call it on an
// unauthenticated path without a rate limit.
package argon2id

import (
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Hash returns the Argon2id PHC string of password, to store as is. The password may be empty.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func Hash(password []byte) (string, error) {
	phc, code := ffi.PasswordHash(password)
	if code != ffi.OK {
		return "", status.Err(code)
	}
	return string(phc), nil
}

// Verify checks an attempt against a stored PHC string.
//
// It returns lunecrypto.ErrRejected for a wrong password and for a string that is not a PHC string
// it accepts (another algorithm, parameters out of bounds, malformed, not UTF-8), without saying
// which.
func Verify(password []byte, phc string) error {
	return status.Err(ffi.PasswordVerify(password, []byte(phc)))
}
