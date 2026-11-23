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
// (a digest, a public key derived from a secret key): a non-zero status there means the C
// library broke its own contract, which no caller can handle.
func Must(code int32) {
	if code != 0 {
		panic(fmt.Sprintf("lunecrypto: the C library failed where it cannot (status %d)", code))
	}
}
