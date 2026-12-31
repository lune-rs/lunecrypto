/* Task `authenticate-hmac-sha512`: authenticate a message with HMAC-SHA-512 (C).
 *
 * The same scenario as examples/authenticate-hmac-sha512/rust/main.rs. A MAC key is a byte buffer
 * with a length (keys you bring may have any length of at least one byte).
 *
 * Secrets: the key is wiped with `lc_wipe` before exit and nothing secret is printed. A tag is
 * never compared with `memcmp` (not constant time): a received tag is checked with
 * `lc_mac_hmac_sha512_verify`, which is.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "authenticate-hmac-sha512"

/* Prints the failing call, its status and the library's message; returns 1 (for `main`). */
static int fail(const char *call, int32_t status) {
    const char *message = lc_error_message(status);
    fprintf(stderr, TASK ": %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
    return 1;
}

/* Prints a call that returned another status than the one the example expects; returns 1. */
static int unexpected(const char *call, int32_t status, int32_t expected) {
    fprintf(stderr, TASK ": %s gave code %d, expected %d\n", call, (int)status, (int)expected);
    return 1;
}

/* Runs a call that must succeed; on failure reports it and leaves through `cleanup`. */
#define TRY(call)                          \
    do {                                   \
        status = (call);                   \
        if (status != LC_OK) {             \
            result = fail(#call, status);  \
            goto cleanup;                  \
        }                                  \
    } while (0)

/* Runs a call that must give exactly `expected` (a refusal is `LC_ERROR_REJECTED`). */
#define EXPECT(call, expected)                              \
    do {                                                    \
        status = (call);                                    \
        if (status != (expected)) {                         \
            result = unexpected(#call, status, (expected)); \
            goto cleanup;                                   \
        }                                                   \
    } while (0)

/* A string literal as the (pointer, length) pair of a byte input. */
#define BYTES(literal) (const uint8_t *)(literal), sizeof(literal) - 1

int main(void) {
    uint8_t key[LC_MAC_HMAC_SHA512_GENERATED_KEY_LEN];
    size_t key_len = sizeof key; /* in: capacity; out: bytes written */
    lc_mac_hmac_sha512_tag_t tag;
    int32_t status;
    int result = 0;

    memset(key, 0, sizeof key);
    memset(&tag, 0, sizeof tag);

    TRY(lc_mac_hmac_sha512_generate_key(key, &key_len));
    TRY(lc_mac_hmac_sha512_compute(key, key_len, BYTES("message"), &tag));

    /* Check a received tag with `lc_mac_hmac_sha512_verify`: constant time, and a truncated tag is refused. */
    TRY(lc_mac_hmac_sha512_verify(key, key_len, BYTES("message"), tag.bytes, sizeof tag.bytes));
    EXPECT(lc_mac_hmac_sha512_verify(key, key_len, BYTES("other"), tag.bytes, sizeof tag.bytes),
           LC_ERROR_REJECTED);
    EXPECT(lc_mac_hmac_sha512_verify(key, key_len, BYTES("message"), tag.bytes, 16), LC_ERROR_REJECTED);
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(key, sizeof key);
    lc_wipe(&tag, sizeof tag);
    return result;
}
