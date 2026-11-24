// Package ffi is the only package that uses cgo and unsafe. It links the lunecrypto static
// library and wraps its C ABI (D60, D61); every other package of the module is plain Go
// over it.
//
// Every wrapper follows the same rules:
//
//   - Byte inputs go to C as (pointer, length); an empty slice is passed as NULL with
//     length 0 (buffer rule B1).
//   - A typed key struct of the C ABI is a byte array of an exact size. A wrapper takes it
//     as a []byte and refuses any other length by passing NULL, which the library answers
//     with the invalid-parameter status (B2); C never reads or writes past a Go slice.
//   - A library-sized output is allocated here from the constants of the header, handed to
//     C with its capacity, and accepted only when the library reports exactly that many
//     bytes written (B3). The library's status is returned as is.
//   - No Go pointer is stored by C, and every Go pointer passed points to memory that holds
//     no Go pointers (the cgo pointer rules; the default cgocheck stays on).
package ffi

/*
#cgo CFLAGS: -I${SRCDIR}/../../../c/include
#cgo darwin LDFLAGS: ${SRCDIR}/../../../../target/release/liblunecrypto_ffi.a -lm -liconv
#cgo linux LDFLAGS: ${SRCDIR}/../../../../target/release/liblunecrypto_ffi.a -lm -lrt -lpthread -lgcc_s -lutil -ldl

#include "lunecrypto.h"
*/
import "C"

import "unsafe"

// Status codes of the library (D60): 0 on success, otherwise the library's error code.
const (
	OK                    = C.LC_OK
	ErrorRejected         = C.LC_ERROR_REJECTED
	ErrorRng              = C.LC_ERROR_RNG
	ErrorInvalidParameter = C.LC_ERROR_INVALID_PARAMETER
)

// bp returns a C pointer to the first byte of b, or NULL for an empty slice.
func bp(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// sz returns the length of b as a C size.
func sz(b []byte) C.size_t {
	return C.size_t(len(b))
}

// st returns a C pointer to the typed key struct T held in b, or NULL when b does not have
// exactly the size of T. The structs of the ABI are byte arrays of alignment 1, so any
// byte slice of the right length is a valid T.
func st[T any](b []byte) *T {
	var zero T
	if len(b) == 0 || uintptr(len(b)) != unsafe.Sizeof(zero) {
		return nil
	}
	return (*T)(unsafe.Pointer(&b[0]))
}

// finish returns the output of a library-sized call: the buffer when the library reported
// success and exactly len(out) bytes written, otherwise nil and the status. A success that
// writes any other length breaks the contract of the ABI and is reported as an invalid
// parameter, with the buffer wiped.
func finish(out []byte, n C.size_t, code int32) ([]byte, int32) {
	if code != 0 {
		return nil, code
	}
	if uint64(n) != uint64(len(out)) {
		Wipe(out)
		return nil, ErrorInvalidParameter
	}
	return out, 0
}

// ErrorMessage returns the library's message for a status code, and false when the code
// is 0 or unknown (the C function returns NULL).
func ErrorMessage(code int32) (string, bool) {
	p := C.lc_error_message(C.int32_t(code))
	if p == nil {
		return "", false
	}
	return C.GoString(p), true
}

// Wipe overwrites b with zeros in a way the compiler does not remove (lc_wipe).
func Wipe(b []byte) {
	if len(b) == 0 {
		return
	}
	C.lc_wipe(unsafe.Pointer(&b[0]), C.size_t(len(b)))
}
