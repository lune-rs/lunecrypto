// Package lunecrypto is the root of the Go binding of lunecrypto: the error type shared
// by every package of the module (D61). The cryptographic packages live below it.
package lunecrypto

import "lunecrypto/go/internal/ffi"

// Error is a failure reported by the library: Code is the library's numeric status
// (1 rejected, 2 randomness source failed, 3 invalid parameter).
type Error struct {
	Code int32
}

// Sentinels for errors.Is, one per library error code.
var (
	ErrRejected         = &Error{Code: 1}
	ErrRng              = &Error{Code: 2}
	ErrInvalidParameter = &Error{Code: 3}
)

// Error returns the library's message for the code.
func (e *Error) Error() string {
	if msg, ok := ffi.ErrorMessage(e.Code); ok {
		return msg
	}
	return "unknown error"
}

// Is reports whether target is an *Error with the same code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}
