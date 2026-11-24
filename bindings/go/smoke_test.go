package lunecrypto

import (
	"errors"
	"testing"

	"lunecrypto/go/internal/ffi"
)

// The static library links through cgo and an lc_* function answers (step 0 hard stop).
func TestErrorMessageLinks(t *testing.T) {
	if msg, ok := ffi.ErrorMessage(1); !ok || msg != "rejected" {
		t.Fatalf("lc_error_message(1) = %q, %v; want \"rejected\", true", msg, ok)
	}
	for _, code := range []int32{0, 4} {
		if msg, ok := ffi.ErrorMessage(code); ok {
			t.Fatalf("lc_error_message(%d) = %q; want NULL", code, msg)
		}
	}
}

func TestErrorSentinels(t *testing.T) {
	err := error(&Error{Code: 1})
	if !errors.Is(err, ErrRejected) || errors.Is(err, ErrRng) {
		t.Fatalf("errors.Is mismatch for %v", err)
	}
	if err.Error() != "rejected" {
		t.Fatalf("message = %q", err.Error())
	}
}
