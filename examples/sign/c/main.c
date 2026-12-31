/* Task `sign`: sign a message with the default post-quantum signature (ML-DSA-65) (C).
 *
 * The same scenario as examples/sign/rust/main.rs. The signer keeps the signing key; the
 * verifier needs only the verifying key. A signature is `uint8_t` bytes with a length; the
 * verifying key is a typed struct.
 *
 * Secrets: the signing keys are wiped with `lc_wipe` before exit and nothing secret is printed.
 * Signatures and verifying keys are public; the one `memcmp` below compares two public
 * signatures to show that signing is hedged.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "sign"
#define MESSAGE "release v1.2.3"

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
    lc_sign_signing_key_t key;
    lc_sign_signing_key_t other_key;
    lc_sign_verifying_key_t verifying_key;
    lc_sign_verifying_key_t other;
    lc_sign_verifying_key_t received;
    uint8_t signature[LC_SIGN_SIGNATURE_LEN];
    size_t signature_len = sizeof signature; /* in: capacity; out: bytes written */
    uint8_t second[LC_SIGN_SIGNATURE_LEN];
    size_t second_len = sizeof second;
    int32_t status;
    int result = 0;

    memset(&key, 0, sizeof key);
    memset(&other_key, 0, sizeof other_key);

    /* The signer keeps the signing key; the verifier needs only the verifying key. */
    TRY(lc_sign_generate_key(&key));
    TRY(lc_sign_verifying_key(&key, &verifying_key));

    TRY(lc_sign_sign(&key, BYTES(MESSAGE), signature, &signature_len));
    /* An ML-DSA-65 signature is 3309 bytes and a verifying key 1952, against 64 and 32 for
     * Ed25519 (task sign-ed25519). NIST deprecated Ed25519 on 2026-12-30 and disallows new
     * signatures with it after 2027; ML-DSA is the replacement. */
    if (signature_len != 3309 || sizeof verifying_key.bytes != 1952) {
        fprintf(stderr, TASK ": unexpected sizes (%zu-byte signature)\n", signature_len);
        result = 1;
        goto cleanup;
    }
    TRY(lc_sign_verify(&verifying_key, BYTES(MESSAGE), signature, signature_len));

    /* Signing is hedged: a second signature of the same message differs, and verifies too. */
    TRY(lc_sign_sign(&key, BYTES(MESSAGE), second, &second_len));
    if (second_len == signature_len && memcmp(signature, second, signature_len) == 0) {
        fprintf(stderr, TASK ": two signatures of one message are equal\n");
        result = 1;
        goto cleanup;
    }
    TRY(lc_sign_verify(&verifying_key, BYTES(MESSAGE), second, second_len));

    /* A changed message, a changed signature or another key is refused, with no detail. */
    EXPECT(lc_sign_verify(&verifying_key, BYTES("release v1.2.4"), signature, signature_len),
           LC_ERROR_REJECTED);
    TRY(lc_sign_generate_key(&other_key));
    TRY(lc_sign_verifying_key(&other_key, &other));
    EXPECT(lc_sign_verify(&other, BYTES(MESSAGE), signature, signature_len), LC_ERROR_REJECTED);

    /* The default is exactly `lc_sign_mldsa65_*`: the two interoperate. */
    TRY(lc_sign_mldsa65_verify(&verifying_key, BYTES(MESSAGE), signature, signature_len));

    /* Keys travel as bytes: rebuild the verifying key on the other side. */
    memcpy(received.bytes, verifying_key.bytes, sizeof received.bytes);
    TRY(lc_sign_verify(&received, BYTES(MESSAGE), signature, signature_len));
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(&key, sizeof key);
    lc_wipe(&other_key, sizeof other_key);
    return result;
}
