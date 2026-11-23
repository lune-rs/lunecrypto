package lunecrypto

import "lunecrypto/go/internal/ffi"

// Error is a failure reported by the library. Code is the library's numeric status:
// 1 rejected, 2 randomness source failed, 3 invalid parameter. Every error the packages of
// this module return is an *Error; match one with errors.Is against ErrRejected, ErrRng or
// ErrInvalidParameter.
//
// Rejected is deliberate about saying nothing about why: a failed decrypt, a failed verify
// and any malformed input from a peer all give ErrRejected, so the error never tells an
// attacker which check failed. Do not try to tell the causes apart.
type Error struct {
	Code int32
}

// Sentinels for errors.Is, one per library error code.
var (
	// ErrRejected: input from outside was refused (a failed decrypt or verify, a malformed
	// box, key or signature). It carries no cause.
	ErrRejected = &Error{Code: 1}
	// ErrRng: the randomness source failed; no output was produced.
	ErrRng = &Error{Code: 2}
	// ErrInvalidParameter: a caller-chosen parameter is out of range (for example a key
	// derivation length above 8160) or a nil key was passed. Never returned for bytes
	// received from a peer.
	ErrInvalidParameter = &Error{Code: 3}
)

// Error returns the library's message for the code, or "unknown error" for a code the
// library does not define.
func (e *Error) Error() string {
	if msg, ok := ffi.ErrorMessage(e.Code); ok {
		return msg
	}
	return "unknown error"
}

// Is reports whether target is an *Error with the same code, so that errors.Is(err,
// ErrRejected) matches any rejected error.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}
