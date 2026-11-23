/* Task `encrypt-aes-gcm`: AES-256-GCM, for protocols that name it (C).
 *
 * The same scenario as examples/encrypt-aes-gcm/rust/main.rs. One key must seal at most 2^32
 * messages (random 96-bit nonces): retire it before then.
 *
 * Every call returns a status (0 or an error code); this example checks every one and exits
 * non-zero on the first failure. Secrets: the keys and the opened plaintext are wiped with
 * `lc_wipe` before exit and nothing secret is printed. The plaintext is not compared with
 * `memcmp`: a successful `lc_aead_aes256gcm_open` already proves the box is authentic, so only
 * the (public) length is checked.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "encrypt-aes-gcm"
#define MESSAGE "attack at dawn"
#define AAD "example record 1"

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
    uint8_t sealed[sizeof MESSAGE - 1 + LC_AEAD_AES256GCM_OVERHEAD];
    size_t sealed_len = sizeof sealed; /* in: capacity of `sealed`; out: bytes written */
    uint8_t opened[sizeof MESSAGE - 1];
    size_t opened_len = sizeof opened;
    uint8_t other_box[sizeof MESSAGE - 1 + LC_AEAD_OVERHEAD];
    size_t other_box_len = sizeof other_box;
    uint8_t scratch[sizeof other_box]; /* room for what a box of the other suite would hold */
    size_t scratch_len = sizeof scratch;
    lc_aead_aes256gcm_key_t key;
    lc_aead_key_t default_key;
    int32_t status;
    int result = 0;

    memset(&key, 0, sizeof key);
    memset(&default_key, 0, sizeof default_key);
    memset(opened, 0, sizeof opened);
    memset(scratch, 0, sizeof scratch);

    TRY(lc_aead_aes256gcm_generate_key(&key));
    TRY(lc_aead_aes256gcm_seal(&key, BYTES(MESSAGE), BYTES(AAD), sealed, &sealed_len));
    TRY(lc_aead_aes256gcm_open(&key, sealed, sealed_len, BYTES(AAD), opened, &opened_len));
    if (opened_len != sizeof MESSAGE - 1) {
        fprintf(stderr, TASK ": opened %zu bytes, expected %zu\n", opened_len,
                sizeof MESSAGE - 1);
        result = 1;
        goto cleanup;
    }

    /* A box sealed with the default suite is refused: the suite id is in the header. */
    TRY(lc_aead_generate_key(&default_key));
    TRY(lc_aead_seal(&default_key, BYTES(MESSAGE), BYTES(AAD), other_box, &other_box_len));
    EXPECT(lc_aead_aes256gcm_open(&key, other_box, other_box_len, BYTES(AAD), scratch,
                                  &scratch_len),
           LC_ERROR_REJECTED);
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(&key, sizeof key);
    lc_wipe(&default_key, sizeof default_key);
    lc_wipe(opened, sizeof opened);
    lc_wipe(scratch, sizeof scratch);
    return result;
}
