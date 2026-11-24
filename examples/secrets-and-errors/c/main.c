/* Task `secrets-and-errors`: handle secrets and the error type (C).
 *
 * The same scenario as examples/secrets-and-errors/rust/main.rs. Every function returns an
 * `int32_t` status: exactly `LC_OK` (0) or an error code, never anything else. The code maps to
 * a fixed message with `lc_error_message` (static text, never freed). Do not branch on causes:
 * a wrong key, a wrong `aad` and a damaged box all give the same `LC_ERROR_REJECTED`, and there
 * is no other signal to look for.
 *
 * Secrets: a key is a plain struct of bytes, so C cannot stop you printing it: never pass one to
 * `printf`, a log or a debugger helper. This example wipes the key and the plaintext with
 * `lc_wipe` (a write the compiler may not remove) and prints only the error code and message.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "secrets-and-errors"
#define GREETING "hello"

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
    lc_aead_key_t key;
    uint8_t sealed[sizeof GREETING - 1 + LC_AEAD_OVERHEAD];
    size_t sealed_len = sizeof sealed; /* in: capacity of `sealed`; out: bytes written */
    uint8_t plaintext[sizeof GREETING - 1];
    size_t plaintext_len = sizeof plaintext;
    const char *message;
    int32_t status;
    int result = 0;

    memset(&key, 0, sizeof key);
    memset(plaintext, 0, sizeof plaintext);

    TRY(lc_aead_generate_key(&key));
    TRY(lc_aead_seal(&key, BYTES(GREETING), NULL, 0, sealed, &sealed_len));

    /* The plaintext is a caller buffer: wipe it when done (below). */
    TRY(lc_aead_open(&key, sealed, sealed_len, NULL, 0, plaintext, &plaintext_len));

    /* Errors have fixed numeric codes and messages. Open with the wrong aad is
     * `LC_ERROR_REJECTED` (1): a wrong key, a wrong aad and a damaged box all give this one
     * code, so do not try to tell the causes apart, and do not retry with other inputs to find
     * out. */
    plaintext_len = sizeof plaintext;
    status = lc_aead_open(&key, sealed, sealed_len, BYTES("other aad"), plaintext, &plaintext_len);
    if (status != LC_ERROR_REJECTED) {
        result = unexpected("lc_aead_open (wrong aad)", status, LC_ERROR_REJECTED);
        goto cleanup;
    }
    message = lc_error_message(status);
    if (status != 1 || message == NULL || strcmp(message, "rejected") != 0) {
        fprintf(stderr, TASK ": code %d, message \"%s\"; expected 1 and \"rejected\"\n",
                (int)status, message != NULL ? message : "(null)");
        result = 1;
        goto cleanup;
    }

    /* The codes and messages are fixed: `lc_error_message` answers NULL for a code the library
     * does not define (0 is success). */
    message = lc_error_message(LC_ERROR_RNG);
    if (message == NULL || strcmp(message, "randomness source failed") != 0) {
        fprintf(stderr, TASK ": unexpected message for code %d\n", LC_ERROR_RNG);
        result = 1;
        goto cleanup;
    }
    if (lc_error_message(LC_OK) != NULL) {
        fprintf(stderr, TASK ": code 0 must have no message\n");
        result = 1;
        goto cleanup;
    }
    printf(TASK ": ok (code %d: %s)\n", (int)LC_ERROR_REJECTED,
           lc_error_message(LC_ERROR_REJECTED));

cleanup:
    lc_wipe(&key, sizeof key);
    lc_wipe(plaintext, sizeof plaintext);
    return result;
}
