/* Task `seal-to-public-key`: encrypt one message to someone's public key (HPKE, X-Wing) (C).
 *
 * The same scenario as examples/seal-to-public-key/rust/main.rs. The recipient publishes the
 * public key (1216 bytes); anyone can seal to it; only the holder of the secret key opens.
 *
 * Secrets: both secret keys and every opened plaintext are wiped with `lc_wipe` before exit and
 * nothing secret is printed. Plaintexts are never compared with `memcmp`: a successful
 * `lc_sealed_open` already proves the box is authentic, so only the (public) length is checked.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "seal-to-public-key"
#define MESSAGE "attack at dawn"
#define AAD "report v1"
#define BOX_LEN (sizeof MESSAGE - 1 + LC_SEALED_OVERHEAD)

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

/* Opens `box` with `secret` and `aad`; the plaintext is wiped before returning. */
static int32_t open_status(const lc_sealed_secret_key_t *secret, const uint8_t *box,
                           size_t box_len, const uint8_t *aad, size_t aad_len) {
    uint8_t plaintext[sizeof MESSAGE - 1];
    size_t plaintext_len = sizeof plaintext;
    int32_t status = lc_sealed_open(secret, box, box_len, aad, aad_len, plaintext, &plaintext_len);
    lc_wipe(plaintext, sizeof plaintext);
    return status;
}

int main(void) {
    lc_sealed_secret_key_t secret;
    lc_sealed_secret_key_t other;
    lc_sealed_public_key_t public_key;
    lc_sealed_public_key_t received;
    uint8_t boxed[BOX_LEN];
    size_t boxed_len = sizeof boxed; /* in: capacity; out: bytes written */
    uint8_t opened[sizeof MESSAGE - 1];
    size_t opened_len = sizeof opened;
    int32_t status;
    int result = 0;

    memset(&secret, 0, sizeof secret);
    memset(&other, 0, sizeof other);
    memset(opened, 0, sizeof opened);

    /* The recipient generates a key pair and publishes the public key (1216 bytes). */
    TRY(lc_sealed_generate_key(&secret));
    TRY(lc_sealed_public_key(&secret, &public_key));
    if (sizeof public_key.bytes != 1216) {
        fprintf(stderr, TASK ": unexpected public key size\n");
        result = 1;
        goto cleanup;
    }

    /* The sender gets the public key as bytes and seals a message to it. `aad` is bound to the
     * box but not stored: the recipient must supply the same one. */
    memcpy(received.bytes, public_key.bytes, sizeof received.bytes);
    TRY(lc_sealed_seal(&received, BYTES(MESSAGE), BYTES(AAD), boxed, &boxed_len));
    /* The box is LC_SEALED_OVERHEAD (1139) bytes longer than the plaintext: the plaintext length
     * is not hidden. */
    if (boxed_len != BOX_LEN) {
        fprintf(stderr, TASK ": the box is %zu bytes, expected %zu\n", boxed_len, BOX_LEN);
        result = 1;
        goto cleanup;
    }

    /* The recipient opens it, offline, whenever it likes. */
    TRY(lc_sealed_open(&secret, boxed, boxed_len, BYTES(AAD), opened, &opened_len));
    if (opened_len != sizeof MESSAGE - 1) {
        fprintf(stderr, TASK ": opened %zu bytes, expected %zu\n", opened_len,
                sizeof MESSAGE - 1);
        result = 1;
        goto cleanup;
    }

    /* Anyone with the public key can seal, so a box does not say who made it. A wrong key, a
     * wrong `aad` or any modified byte gives `LC_ERROR_REJECTED` and nothing more. */
    TRY(lc_sealed_generate_key(&other));
    EXPECT(open_status(&other, boxed, boxed_len, BYTES(AAD)), LC_ERROR_REJECTED);
    EXPECT(open_status(&secret, boxed, boxed_len, BYTES("report v2")), LC_ERROR_REJECTED);
    boxed[boxed_len - 1] ^= 1;
    EXPECT(open_status(&secret, boxed, boxed_len, BYTES(AAD)), LC_ERROR_REJECTED);
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(&secret, sizeof secret);
    lc_wipe(&other, sizeof other);
    lc_wipe(opened, sizeof opened);
    return result;
}
