/* Task `sign-ecdsa-p256`: sign with ES256 (ECDSA over P-256 with SHA-256), only for a protocol that
 * requires it, such as a passkey (COSE algorithm -7) (C). NIST deprecated P-256 on 2026-12-30 and
 * disallows new signatures with it after 2027: for anything new use ML-DSA (task `sign`).
 *
 * The same scenario as examples/sign-ecdsa-p256/rust/main.rs.
 *
 * Secrets: the signing key is wiped with `lc_wipe` before exit and nothing secret is printed.
 * Signatures and verifying keys are public; the `memcmp`s below compare only public values.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "sign-ecdsa-p256"
#define MESSAGE "authenticator data and client data hash"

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
    lc_sign_ecdsa_p256_signing_key_t key;
    lc_sign_ecdsa_p256_verifying_key_t verifying_key;
    lc_sign_ecdsa_p256_verifying_key_t rebuilt;
    /* The capacity is always the maximum, 72; a signature may be shorter. */
    uint8_t signature[LC_SIGN_ECDSA_P256_MAX_SIGNATURE_LEN];
    size_t signature_len = sizeof signature; /* in: capacity; out: bytes written */
    uint8_t second[LC_SIGN_ECDSA_P256_MAX_SIGNATURE_LEN];
    size_t second_len = sizeof second;
    int32_t status;
    int result = 0;

    memset(&key, 0, sizeof key);

    TRY(lc_sign_ecdsa_p256_generate_key(&key));
    TRY(lc_sign_ecdsa_p256_verifying_key(&key, &verifying_key));

    TRY(lc_sign_ecdsa_p256_sign(&key, BYTES(MESSAGE), signature, &signature_len));
    TRY(lc_sign_ecdsa_p256_verify(&verifying_key, BYTES(MESSAGE), signature, signature_len));

    /* A COSE EC2 key holds x and y; build the public key back from them and check it. */
    rebuilt.bytes[0] = 0x04;
    memcpy(rebuilt.bytes + LC_SIGN_ECDSA_P256_X_OFFSET,
           verifying_key.bytes + LC_SIGN_ECDSA_P256_X_OFFSET, 32);
    memcpy(rebuilt.bytes + LC_SIGN_ECDSA_P256_Y_OFFSET,
           verifying_key.bytes + LC_SIGN_ECDSA_P256_Y_OFFSET, 32);
    TRY(lc_sign_ecdsa_p256_verifying_key_check(&rebuilt));
    if (memcmp(rebuilt.bytes, verifying_key.bytes, sizeof rebuilt.bytes) != 0) {
        fprintf(stderr, TASK ": the key rebuilt from x and y differs\n");
        result = 1;
        goto cleanup;
    }

    /* Signing is hedged: a second signature differs, and verifies too. */
    TRY(lc_sign_ecdsa_p256_sign(&key, BYTES(MESSAGE), second, &second_len));
    if (second_len == signature_len && memcmp(signature, second, signature_len) == 0) {
        fprintf(stderr, TASK ": two signatures of one message are equal\n");
        result = 1;
        goto cleanup;
    }
    TRY(lc_sign_ecdsa_p256_verify(&verifying_key, BYTES(MESSAGE), second, second_len));

    /* A changed message is refused, with no detail. */
    EXPECT(lc_sign_ecdsa_p256_verify(&verifying_key, BYTES("another message"), signature,
                                     signature_len),
           LC_ERROR_REJECTED);
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(&key, sizeof key);
    return result;
}
