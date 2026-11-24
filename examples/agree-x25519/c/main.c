/* Task `agree-x25519`: two parties compute the same X25519 shared secret (C).
 *
 * The same scenario as examples/agree-x25519/rust/main.rs. X25519 authenticates nobody: use it
 * only with public keys you have authenticated, and run the secret through a KDF before use.
 *
 * Secrets: the secret keys, the raw shared secrets and the session keys are wiped with `lc_wipe`
 * before exit and nothing secret is printed. Shared secrets and session keys are never compared
 * with `memcmp` (not constant time): agreement is shown by using the keys (a box sealed under
 * Alice's session key opens under Bob's).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "agree-x25519"
#define INFO_PREFIX "example v1 session "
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

/* The raw secret is not a key: derive one, binding both public keys. */
static int32_t session_key(lc_aead_key_t *key, const lc_kex_x25519_shared_secret_t *shared,
                           const lc_kex_x25519_public_key_t *alice_public,
                           const lc_kex_x25519_public_key_t *bob_public) {
    uint8_t info[sizeof INFO_PREFIX - 1 + 2 * LC_KEX_X25519_PUBLIC_KEY_LEN];
    memcpy(info, INFO_PREFIX, sizeof INFO_PREFIX - 1);
    memcpy(info + sizeof INFO_PREFIX - 1, alice_public->bytes, sizeof alice_public->bytes);
    memcpy(info + sizeof INFO_PREFIX - 1 + sizeof alice_public->bytes, bob_public->bytes,
           sizeof bob_public->bytes);
    return lc_kdf_derive(shared->bytes, sizeof shared->bytes, BYTES("salt"), info, sizeof info,
                         key->bytes, sizeof key->bytes);
}

int main(void) {
    lc_kex_x25519_secret_key_t alice;
    lc_kex_x25519_secret_key_t bob;
    lc_kex_x25519_public_key_t alice_public;
    lc_kex_x25519_public_key_t bob_public;
    lc_kex_x25519_public_key_t weak;
    lc_kex_x25519_shared_secret_t alice_shared;
    lc_kex_x25519_shared_secret_t bob_shared;
    lc_aead_key_t alice_key;
    lc_aead_key_t bob_key;
    uint8_t box[sizeof GREETING - 1 + LC_AEAD_OVERHEAD];
    size_t box_len = sizeof box;
    uint8_t plaintext[sizeof GREETING - 1];
    size_t plaintext_len = sizeof plaintext;
    int32_t status;
    int result = 0;

    memset(&alice, 0, sizeof alice);
    memset(&bob, 0, sizeof bob);
    memset(&alice_shared, 0, sizeof alice_shared);
    memset(&bob_shared, 0, sizeof bob_shared);
    memset(&alice_key, 0, sizeof alice_key);
    memset(&bob_key, 0, sizeof bob_key);
    memset(plaintext, 0, sizeof plaintext);

    /* Each side keeps its secret key and sends its public key to the other. */
    TRY(lc_kex_x25519_generate_key(&alice));
    TRY(lc_kex_x25519_generate_key(&bob));
    TRY(lc_kex_x25519_public_key(&alice, &alice_public));
    TRY(lc_kex_x25519_public_key(&bob, &bob_public));

    TRY(lc_kex_x25519_diffie_hellman(&alice, &bob_public, &alice_shared));
    TRY(lc_kex_x25519_diffie_hellman(&bob, &alice_public, &bob_shared));

    /* Both sides derive the session key the same way; a box sealed by Alice opens for Bob only
     * when the two shared secrets are equal. */
    TRY(session_key(&alice_key, &alice_shared, &alice_public, &bob_public));
    TRY(session_key(&bob_key, &bob_shared, &alice_public, &bob_public));
    TRY(lc_aead_seal(&alice_key, BYTES(GREETING), NULL, 0, box, &box_len));
    TRY(lc_aead_open(&bob_key, box, box_len, NULL, 0, plaintext, &plaintext_len));

    /* A public key of small order is refused, with no detail. */
    memset(weak.bytes, 0, sizeof weak.bytes);
    EXPECT(lc_kex_x25519_diffie_hellman(&alice, &weak, &bob_shared), LC_ERROR_REJECTED);
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(&alice, sizeof alice);
    lc_wipe(&bob, sizeof bob);
    lc_wipe(&alice_shared, sizeof alice_shared);
    lc_wipe(&bob_shared, sizeof bob_shared);
    lc_wipe(&alice_key, sizeof alice_key);
    lc_wipe(&bob_key, sizeof bob_key);
    lc_wipe(plaintext, sizeof plaintext);
    return result;
}
