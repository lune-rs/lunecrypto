/* Task `encapsulate-mlkem`: key encapsulation with plain ML-KEM, for a protocol that names it (C).
 *
 * The same scenario as examples/encapsulate-mlkem/rust/main.rs, with ML-KEM-768 and ML-KEM-1024.
 *
 * Secrets: every secret and decapsulation key is wiped with `lc_wipe` before exit and nothing
 * secret is printed. Shared secrets are never compared with `memcmp` (not constant time):
 * agreement is shown by using them (`agree` seals under a key derived from one and opens under a
 * key derived from the other).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "encapsulate-mlkem"
#define SECRET_LEN 32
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

/* Seals under a key derived from `sender` and opens under a key derived from `receiver`;
 * returns the status of the open (`LC_OK` when the two secrets are equal). */
static int32_t agree(const uint8_t sender[SECRET_LEN], const uint8_t receiver[SECRET_LEN]) {
    lc_aead_key_t key;
    uint8_t box[sizeof GREETING - 1 + LC_AEAD_OVERHEAD];
    size_t box_len = sizeof box;
    uint8_t plaintext[sizeof GREETING - 1];
    size_t plaintext_len = sizeof plaintext;
    int32_t status;
    memset(&key, 0, sizeof key);
    status = lc_kdf_derive(sender, SECRET_LEN, BYTES("salt"), BYTES("example v1 aead"),
                           key.bytes, sizeof key.bytes);
    if (status == LC_OK) {
        status = lc_aead_seal(&key, BYTES(GREETING), NULL, 0, box, &box_len);
    }
    if (status == LC_OK) {
        status = lc_kdf_derive(receiver, SECRET_LEN, BYTES("salt"), BYTES("example v1 aead"),
                               key.bytes, sizeof key.bytes);
    }
    if (status == LC_OK) {
        status = lc_aead_open(&key, box, box_len, NULL, 0, plaintext, &plaintext_len);
    }
    lc_wipe(&key, sizeof key);
    lc_wipe(plaintext, sizeof plaintext);
    return status;
}

int main(void) {
    lc_kem_mlkem768_decapsulation_key_t key768;
    lc_kem_mlkem768_encapsulation_key_t public768;
    uint8_t ciphertext768[LC_KEM_MLKEM768_CIPHERTEXT_LEN];
    size_t ciphertext768_len = sizeof ciphertext768;
    lc_kem_mlkem768_shared_secret_t sender768;
    lc_kem_mlkem768_shared_secret_t receiver768;
    lc_kem_mlkem1024_decapsulation_key_t key1024;
    lc_kem_mlkem1024_encapsulation_key_t public1024;
    lc_kem_mlkem1024_encapsulation_key_t bad;
    uint8_t ciphertext1024[LC_KEM_MLKEM1024_CIPHERTEXT_LEN];
    size_t ciphertext1024_len = sizeof ciphertext1024;
    lc_kem_mlkem1024_shared_secret_t sender1024;
    lc_kem_mlkem1024_shared_secret_t receiver1024;
    lc_kem_mlkem1024_shared_secret_t other;
    int32_t status;
    int result = 0;

    memset(&key768, 0, sizeof key768);
    memset(&sender768, 0, sizeof sender768);
    memset(&receiver768, 0, sizeof receiver768);
    memset(&key1024, 0, sizeof key1024);
    memset(&sender1024, 0, sizeof sender1024);
    memset(&receiver1024, 0, sizeof receiver1024);
    memset(&other, 0, sizeof other);

    /* ML-KEM-768: 1184-byte encapsulation key, 1088-byte ciphertext. */
    TRY(lc_kem_mlkem768_generate_key(&key768));
    TRY(lc_kem_mlkem768_encapsulation_key(&key768, &public768));
    TRY(lc_kem_mlkem768_encapsulate(&public768, ciphertext768, &ciphertext768_len, &sender768));
    TRY(lc_kem_mlkem768_decapsulate(&key768, ciphertext768, ciphertext768_len, &receiver768));
    if (sizeof public768.bytes != 1184 || ciphertext768_len != 1088) {
        fprintf(stderr, TASK ": unexpected ML-KEM-768 sizes\n");
        result = 1;
        goto cleanup;
    }
    TRY(agree(sender768.bytes, receiver768.bytes));

    /* ML-KEM-1024: 1568-byte encapsulation key, 1568-byte ciphertext. */
    TRY(lc_kem_mlkem1024_generate_key(&key1024));
    TRY(lc_kem_mlkem1024_encapsulation_key(&key1024, &public1024));
    TRY(lc_kem_mlkem1024_encapsulate(&public1024, ciphertext1024, &ciphertext1024_len,
                                     &sender1024));
    TRY(lc_kem_mlkem1024_decapsulate(&key1024, ciphertext1024, ciphertext1024_len,
                                     &receiver1024));
    if (sizeof public1024.bytes != 1568 || ciphertext1024_len != 1568) {
        fprintf(stderr, TASK ": unexpected ML-KEM-1024 sizes\n");
        result = 1;
        goto cleanup;
    }
    TRY(agree(sender1024.bytes, receiver1024.bytes));

    /* A key that is not valid is refused before anything is drawn. */
    memset(bad.bytes, 0xff, sizeof bad.bytes);
    EXPECT(lc_kem_mlkem1024_encapsulate(&bad, ciphertext1024, &ciphertext1024_len, &other),
           LC_ERROR_REJECTED);

    /* A modified ciphertext gives a different secret, not an error (implicit rejection). */
    ciphertext1024[0] ^= 1;
    TRY(lc_kem_mlkem1024_decapsulate(&key1024, ciphertext1024, sizeof ciphertext1024, &other));
    EXPECT(agree(sender1024.bytes, other.bytes), LC_ERROR_REJECTED);
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(&key768, sizeof key768);
    lc_wipe(&sender768, sizeof sender768);
    lc_wipe(&receiver768, sizeof receiver768);
    lc_wipe(&key1024, sizeof key1024);
    lc_wipe(&sender1024, sizeof sender1024);
    lc_wipe(&receiver1024, sizeof receiver1024);
    lc_wipe(&other, sizeof other);
    return result;
}
