/* Task `derive-keys`: turn one secret into several independent keys (C).
 *
 * The same scenario as examples/derive-keys/rust/main.rs. Derived keys are never compared with
 * `memcmp` (not constant time). Whether two derivations gave the same key, or different ones, is
 * shown by using them: a box sealed under one key opens under an equal key and is refused under
 * another.
 *
 * Secrets: the input secret, every derived key and the pseudorandom key are wiped with `lc_wipe`
 * before exit, and nothing secret is printed.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "derive-keys"
#define KEY_LEN 32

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

/* Opens `box` with `key_bytes` taken as an AEAD key; returns the status of `lc_aead_open`. */
static int32_t open_with(const uint8_t key_bytes[KEY_LEN], const uint8_t *box, size_t box_len) {
    lc_aead_key_t key;
    uint8_t plaintext[5];
    size_t plaintext_len = sizeof plaintext;
    int32_t status;
    memcpy(key.bytes, key_bytes, sizeof key.bytes); /* a copy of a secret: wiped below */
    status = lc_aead_open(&key, box, box_len, NULL, 0, plaintext, &plaintext_len);
    lc_wipe(&key, sizeof key);
    lc_wipe(plaintext, sizeof plaintext);
    return status;
}

int main(void) {
    uint8_t secret[] = "a high-entropy input secret";
    uint8_t encryption_key[KEY_LEN];
    uint8_t mac_key[KEY_LEN];
    uint8_t first[KEY_LEN];
    uint8_t too_long[LC_KDF_MAX_OUTPUT_LEN + 1];
    lc_kdf_hkdf_sha256_prk_t prk;
    lc_aead_key_t aead_key;
    uint8_t box[5 + LC_AEAD_OVERHEAD];
    size_t box_len = sizeof box;
    int32_t status;
    int result = 0;

    memset(encryption_key, 0, sizeof encryption_key);
    memset(mac_key, 0, sizeof mac_key);
    memset(first, 0, sizeof first);
    memset(&prk, 0, sizeof prk);
    memset(&aead_key, 0, sizeof aead_key);

    /* One `info` string per purpose: equal `info` would give equal keys. */
    TRY(lc_kdf_derive(secret, sizeof secret - 1, BYTES("salt"), BYTES("example v1 encryption"),
                      encryption_key, KEY_LEN));
    TRY(lc_kdf_derive(secret, sizeof secret - 1, BYTES("salt"), BYTES("example v1 mac"), mac_key,
                      KEY_LEN));

    /* Two steps, when one secret yields many outputs. */
    TRY(lc_kdf_hkdf_sha256_extract(secret, sizeof secret - 1, BYTES("salt"), &prk));
    TRY(lc_kdf_hkdf_sha256_expand(&prk, BYTES("example v1 encryption"), first, KEY_LEN));

    /* Show the three keys by using them: seal under the encryption key; the two-step key opens
     * the box (it is the same key), the mac key does not (it is a different one). */
    memcpy(aead_key.bytes, encryption_key, sizeof aead_key.bytes);
    TRY(lc_aead_seal(&aead_key, BYTES("hello"), NULL, 0, box, &box_len));
    TRY(open_with(first, box, box_len));
    EXPECT(open_with(mac_key, box, box_len), LC_ERROR_REJECTED);

    /* The output is at most LC_KDF_MAX_OUTPUT_LEN (8160) bytes. */
    EXPECT(lc_kdf_derive(secret, sizeof secret - 1, BYTES("salt"), BYTES("info"), too_long,
                         sizeof too_long),
           LC_ERROR_INVALID_PARAMETER);
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(secret, sizeof secret);
    lc_wipe(encryption_key, sizeof encryption_key);
    lc_wipe(mac_key, sizeof mac_key);
    lc_wipe(first, sizeof first);
    lc_wipe(&prk, sizeof prk);
    lc_wipe(&aead_key, sizeof aead_key);
    return result;
}
