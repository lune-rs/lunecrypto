/* Task `encrypt`: encrypt and authenticate data with the default suite (C).
 *
 * The same scenario as examples/encrypt/rust/main.rs: generate a key, seal, open, and see that a
 * changed `aad` is refused. Every call returns a status (0 or an error code); this example
 * checks every one and exits non-zero on the first failure.
 *
 * Secrets: the key and the opened plaintext are wiped with `lc_wipe` before exit, and nothing
 * secret is printed. The plaintext is not compared with `memcmp`: a successful `lc_aead_open`
 * already proves the box is authentic, so only the (public) length is checked.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define MESSAGE "attack at dawn"
#define AAD1 "example record 1"
#define AAD2 "example record 2"

/* Prints the failing call, its code and the library's message, and returns 1 (for `main`). */
static int fail(const char *call, int32_t status) {
    const char *message = lc_error_message(status);
    fprintf(stderr, "encrypt: %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
    return 1;
}

int main(void) {
    /* The box is the message plus a fixed overhead (version, suite, nonce, tag). */
    uint8_t sealed[sizeof MESSAGE - 1 + LC_AEAD_OVERHEAD];
    size_t sealed_len = sizeof sealed; /* in: capacity of `sealed`; out: bytes written */
    uint8_t opened[sizeof MESSAGE - 1];
    size_t opened_len = sizeof opened;
    uint8_t other[sizeof MESSAGE - 1];
    size_t other_len = sizeof other;
    lc_aead_key_t key;
    int32_t status;
    int result = 0;

    /* A fresh random key. Keep it somewhere protected; never log it. */
    status = lc_aead_generate_key(&key);
    if (status != LC_OK) {
        return fail("lc_aead_generate_key", status);
    }

    /* The aad is authenticated but not stored: `lc_aead_open` needs the same value. */
    status = lc_aead_seal(&key, (const uint8_t *)MESSAGE, sizeof MESSAGE - 1,
                          (const uint8_t *)AAD1, sizeof AAD1 - 1, sealed, &sealed_len);
    if (status != LC_OK) {
        result = fail("lc_aead_seal", status);
        goto cleanup;
    }

    /* `lc_aead_open` writes the plaintext into the caller's buffer: wipe it when done. */
    status = lc_aead_open(&key, sealed, sealed_len, (const uint8_t *)AAD1, sizeof AAD1 - 1,
                          opened, &opened_len);
    if (status != LC_OK) {
        result = fail("lc_aead_open", status);
        goto cleanup;
    }
    if (opened_len != sizeof MESSAGE - 1) {
        fprintf(stderr, "encrypt: opened %zu bytes, expected %zu\n", opened_len,
                sizeof MESSAGE - 1);
        result = 1;
        goto cleanup;
    }

    /* Any change (wrong key, wrong aad, damaged box) is `LC_ERROR_REJECTED` and nothing more. */
    status = lc_aead_open(&key, sealed, sealed_len, (const uint8_t *)AAD2, sizeof AAD2 - 1,
                          other, &other_len);
    if (status != LC_ERROR_REJECTED) {
        fprintf(stderr, "encrypt: a wrong aad gave code %d, expected %d\n", (int)status,
                LC_ERROR_REJECTED);
        result = 1;
        goto cleanup;
    }

    printf("encrypt: ok (%zu byte box)\n", sealed_len);

cleanup:
    lc_wipe(&key, sizeof key);
    lc_wipe(opened, sizeof opened);
    lc_wipe(other, sizeof other);
    return result;
}
