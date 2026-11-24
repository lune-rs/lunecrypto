// Package status turns the status codes of the C ABI into the errors of the Go packages.
// It is internal: the public surface is lunecrypto.Error.
package status

import (
	"fmt"

	lunecrypto "lunecrypto/go"
)

// Err returns nil for the success status 0 and a *lunecrypto.Error carrying the code for
// anything else (an unknown code still gives an *Error).
func Err(code int32) error {
	if code == 0 {
		return nil
	}
	return &lunecrypto.Error{Code: code}
}

// Must panics when code is not 0. It is used only where the facade's function cannot fail
// (a digest, a public key derived from a secret key): a non-zero status there means a nil key
// receiver (a caller mistake: the C library answers 3, invalid parameter) or the C library
// breaking its own contract. Neither can be handled by a caller.
func Must(code int32) {
	if code != 0 {
		panic(fmt.Sprintf("lunecrypto: status %d where none is possible (a nil key, or a library contract break)", code))
	}
}
