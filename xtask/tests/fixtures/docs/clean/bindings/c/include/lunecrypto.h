/* Fixture header. */

#ifndef LUNECRYPTO_H
#define LUNECRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define LC_HELLO_LEN 4

typedef struct {
  uint8_t bytes[LC_HELLO_LEN];
} lc_hello_t;

// Says hello.
//
// # Safety
//
// `out` must be valid for writes.
//
// # Errors
//
// Never fails.
int32_t lc_hello(lc_hello_t *out);

// Says bye.
//
// # Safety
//
// `p` must be valid.
//
// # Errors
//
// Never fails.
void lc_bye(void *p);

#endif /* LUNECRYPTO_H */
