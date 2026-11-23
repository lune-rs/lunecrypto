// Package ffi is the only package that uses cgo. It links the lunecrypto static library
// and wraps its C ABI (D61); every other package of the module is plain Go over it.
package ffi

/*
#cgo darwin LDFLAGS: ${SRCDIR}/../../../../target/release/liblunecrypto_ffi.a -lm -liconv
#cgo linux LDFLAGS: ${SRCDIR}/../../../../target/release/liblunecrypto_ffi.a -lm -ldl -lpthread

#include <stdint.h>

const char *lc_error_message(int32_t code);
*/
import "C"

// ErrorMessage returns the library's message for a status code, and false when the code
// is 0 or unknown (the C function returns NULL).
func ErrorMessage(code int32) (string, bool) {
	p := C.lc_error_message(C.int32_t(code))
	if p == nil {
		return "", false
	}
	return C.GoString(p), true
}
