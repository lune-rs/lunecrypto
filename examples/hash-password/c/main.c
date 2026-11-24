/* Task `hash-password`: store a password, then check login attempts against it (C).
 *
 * The same scenario as examples/hash-password/rust/main.rs. The PHC string is bytes with a
 * length and no NUL terminator, always LC_PASSWORD_HASH_LEN bytes for lunecrypto's parameters.
 *
 * Secrets: the passwords are in local buffers wiped with `lc_wipe` before exit; nothing secret is
 * printed. The stored string is not secret (it holds a salt and a hash), so checking its prefix
 * with `memcmp` is fine; a password is never compared, only passed to `lc_password_verify`.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "hash-password"
#define PREFIX "$argon2id$v=19$m=19456,t=2,p=1$"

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
    uint8_t password[] = "correct horse battery staple"; /* from a form field, in real code */
    uint8_t wrong[] = "Correct horse battery staple";
    uint8_t stored[LC_PASSWORD_HASH_LEN];
    size_t stored_len = sizeof stored; /* in: capacity; out: bytes written */
    uint8_t argon2i[LC_PASSWORD_HASH_LEN];
    int32_t status;
    int result = 0;

    /* At sign-up: hash, and store the returned string (ASCII) with the user record. */
    TRY(lc_password_hash(password, sizeof password - 1, stored, &stored_len));
    if (stored_len != LC_PASSWORD_HASH_LEN || memcmp(stored, PREFIX, sizeof PREFIX - 1) != 0) {
        fprintf(stderr, TASK ": unexpected PHC string (%zu bytes)\n", stored_len);
        result = 1;
        goto cleanup;
    }

    /* At login: verify the attempt against the stored string. */
    TRY(lc_password_verify(password, sizeof password - 1, stored, stored_len));
    EXPECT(lc_password_verify(wrong, sizeof wrong - 1, stored, stored_len), LC_ERROR_REJECTED);

    /* A stored string that is malformed, another algorithm or too costly is refused the same
     * way, before any hashing: here "$argon2id$" becomes "$argon2i$". */
    memcpy(argon2i, "$argon2i$", 9);
    memcpy(argon2i + 9, stored + 10, stored_len - 10);
    EXPECT(lc_password_verify(password, sizeof password - 1, argon2i, stored_len - 1),
           LC_ERROR_REJECTED);
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(password, sizeof password);
    lc_wipe(wrong, sizeof wrong);
    return result;
}
