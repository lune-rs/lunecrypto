/* Task `encapsulate`: send a fresh shared secret to the holder of a public key (X-Wing) (C).
 *
 * The same scenario as examples/encapsulate/rust/main.rs. `lc_kem_encapsulate` has two outputs
 * (the ciphertext and the shared secret): both are written only on success.
 *
 * Secrets: both shared secrets, the decapsulation key and the derived AEAD keys are wiped with
 * `lc_wipe` before exit and nothing secret is printed. Shared secrets are never compared with
 * `memcmp` (not constant time): agreement is shown by using them (a box sealed under a key
 * derived from one opens under a key derived from the other).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "encapsulate"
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

/* The secret is not a key for one use: derive one with a KDF, then protect data with it. */
static int32_t derive_aead_key(lc_aead_key_t *key, const lc_kem_shared_secret_t *secret) {
    return lc_kdf_derive(secret->bytes, sizeof secret->bytes, BYTES("salt"),
                         BYTES("example v1 aead"), key->bytes, sizeof key->bytes);
}

/* Opens `box` under the key derived from `secret`; returns the status of `lc_aead_open`. */
static int32_t open_with(const lc_kem_shared_secret_t *secret, const uint8_t *box,
                         size_t box_len) {
    lc_aead_key_t key;
    uint8_t plaintext[sizeof GREETING - 1];
    size_t plaintext_len = sizeof plaintext;
    int32_t status;
    memset(&key, 0, sizeof key);
    status = derive_aead_key(&key, secret);
    if (status == LC_OK) {
        status = lc_aead_open(&key, box, box_len, NULL, 0, plaintext, &plaintext_len);
    }
    lc_wipe(&key, sizeof key);
    lc_wipe(plaintext, sizeof plaintext);
    return status;
}

int main(void) {
    lc_kem_decapsulation_key_t key;
    lc_kem_encapsulation_key_t public_key;
    lc_kem_encapsulation_key_t received;
    uint8_t ciphertext[LC_KEM_CIPHERTEXT_LEN];
    size_t ciphertext_len = sizeof ciphertext; /* in: capacity; out: bytes written */
    lc_kem_shared_secret_t sender_secret;
    lc_kem_shared_secret_t receiver_secret;
    lc_kem_shared_secret_t other;
    lc_aead_key_t aead_key;
    uint8_t box[sizeof GREETING - 1 + LC_AEAD_OVERHEAD];
    size_t box_len = sizeof box;
    int32_t status;
    int result = 0;

    memset(&key, 0, sizeof key);
    memset(&sender_secret, 0, sizeof sender_secret);
    memset(&receiver_secret, 0, sizeof receiver_secret);
    memset(&other, 0, sizeof other);
    memset(&aead_key, 0, sizeof aead_key);

    /* The receiver generates a key pair and publishes the encapsulation key (1216 bytes). */
    TRY(lc_kem_generate_key(&key));
    TRY(lc_kem_encapsulation_key(&key, &public_key));
    if (sizeof public_key.bytes != 1216) {
        fprintf(stderr, TASK ": unexpected public key size\n");
        result = 1;
        goto cleanup;
    }

    /* The sender gets the public key as bytes, creates a secret and a ciphertext (1120 bytes)
     * for it, and sends the ciphertext. */
    memcpy(received.bytes, public_key.bytes, sizeof received.bytes);
    TRY(lc_kem_encapsulate(&received, ciphertext, &ciphertext_len, &sender_secret));
    if (ciphertext_len != 1120) {
        fprintf(stderr, TASK ": the ciphertext is %zu bytes, expected 1120\n", ciphertext_len);
        result = 1;
        goto cleanup;
    }

    /* The receiver recovers the same secret. */
    TRY(lc_kem_decapsulate(&key, ciphertext, ciphertext_len, &receiver_secret));

    /* The sender protects data with a key derived from its secret; the receiver opens it with a
     * key derived from the secret it recovered. */
    TRY(derive_aead_key(&aead_key, &sender_secret));
    TRY(lc_aead_seal(&aead_key, BYTES(GREETING), NULL, 0, box, &box_len));
    TRY(open_with(&receiver_secret, box, box_len));

    /* A modified ciphertext is not an error here: it gives a different secret, and the mismatch
     * shows up where the secret is used (`lc_aead_open` is rejected). */
    ciphertext[0] ^= 1;
    TRY(lc_kem_decapsulate(&key, ciphertext, ciphertext_len, &other));
    EXPECT(open_with(&other, box, box_len), LC_ERROR_REJECTED);

    /* A ciphertext of the wrong length is refused. */
    EXPECT(lc_kem_decapsulate(&key, ciphertext, 5, &other), LC_ERROR_REJECTED);
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(&key, sizeof key);
    lc_wipe(&sender_secret, sizeof sender_secret);
    lc_wipe(&receiver_secret, sizeof receiver_secret);
    lc_wipe(&other, sizeof other);
    lc_wipe(&aead_key, sizeof aead_key);
    return result;
}
