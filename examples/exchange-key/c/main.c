/* Task `exchange-key`: two parties agree on a 32-byte key with one message (HPKE, X-Wing) (C).
 *
 * The same scenario as examples/exchange-key/rust/main.rs. Both roles run in one process here;
 * in a real protocol the responder holds `secret` and only `message` and the public key travel.
 *
 * Secrets: every key struct is wiped with `lc_wipe` before exit and nothing secret is printed.
 * Keys are never compared with `memcmp`: agreement is shown the way a protocol would see it,
 * by using the key (an AEAD box sealed by one side opens on the other).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

/* The context names the protocol, its version and both parties; it is bound into the key. */
#define CONTEXT "example protocol v1 | alice -> bob"
#define OTHER_CONTEXT "example protocol v2"
#define GREETING "hello"

static int fail(const char *call, int32_t status) {
    const char *message = lc_error_message(status);
    fprintf(stderr, "exchange-key: %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
    return 1;
}

/* A key exchange gives 32 bytes; an AEAD key is 32 bytes. The copy is a secret too. */
static void aead_key_from(lc_aead_key_t *out, const lc_kex_shared_key_t *shared) {
    memcpy(out->bytes, shared->bytes, sizeof out->bytes);
}

/* Opens `box` under the key agreed from `shared`; returns the status of `lc_aead_open`. */
static int32_t open_with(const lc_kex_shared_key_t *shared, const uint8_t *box, size_t box_len) {
    lc_aead_key_t key;
    uint8_t plaintext[sizeof GREETING - 1];
    size_t plaintext_len = sizeof plaintext;
    int32_t status;
    aead_key_from(&key, shared);
    status = lc_aead_open(&key, box, box_len, NULL, 0, plaintext, &plaintext_len);
    lc_wipe(&key, sizeof key);
    lc_wipe(plaintext, sizeof plaintext);
    return status;
}

int main(void) {
    lc_kex_secret_key_t secret;
    lc_kex_public_key_t public_key;
    lc_kex_shared_key_t initiator_key;
    lc_kex_shared_key_t responder_key;
    lc_kex_shared_key_t other_key;
    lc_aead_key_t aead_key;
    uint8_t message[LC_KEX_MESSAGE_LEN];
    size_t message_len = sizeof message; /* in: capacity; out: bytes written */
    uint8_t box[sizeof GREETING - 1 + LC_AEAD_OVERHEAD];
    size_t box_len = sizeof box;
    int32_t status;
    int result = 0;

    memset(&secret, 0, sizeof secret);
    memset(&initiator_key, 0, sizeof initiator_key);
    memset(&responder_key, 0, sizeof responder_key);
    memset(&other_key, 0, sizeof other_key);
    memset(&aead_key, 0, sizeof aead_key);

    /* The responder generates a key pair and publishes the public key. */
    status = lc_kex_generate_key(&secret);
    if (status != LC_OK) {
        return fail("lc_kex_generate_key", status);
    }
    status = lc_kex_public_key(&secret, &public_key);
    if (status != LC_OK) {
        result = fail("lc_kex_public_key", status);
        goto cleanup;
    }

    /* The initiator derives a key and a message (1120 bytes) and sends the message: two outputs
     * in one call, both written only on success. */
    status = lc_kex_initiate(&public_key, (const uint8_t *)CONTEXT, sizeof CONTEXT - 1, message,
                             &message_len, &initiator_key);
    if (status != LC_OK) {
        result = fail("lc_kex_initiate", status);
        goto cleanup;
    }
    if (message_len != LC_KEX_MESSAGE_LEN) {
        fprintf(stderr, "exchange-key: message is %zu bytes, expected %d\n", message_len,
                LC_KEX_MESSAGE_LEN);
        result = 1;
        goto cleanup;
    }

    /* The responder derives the same key from the message and the same context. */
    status = lc_kex_respond(&secret, message, message_len, (const uint8_t *)CONTEXT,
                            sizeof CONTEXT - 1, &responder_key);
    if (status != LC_OK) {
        result = fail("lc_kex_respond", status);
        goto cleanup;
    }

    /* The key is for one use: protect data with it. Neither side is authenticated and nothing
     * confirms the key, so the first use is what proves both sides agree: what the initiator
     * seals, the responder opens. */
    aead_key_from(&aead_key, &initiator_key);
    status = lc_aead_seal(&aead_key, (const uint8_t *)GREETING, sizeof GREETING - 1, NULL, 0,
                          box, &box_len);
    if (status != LC_OK) {
        result = fail("lc_aead_seal", status);
        goto cleanup;
    }
    status = open_with(&responder_key, box, box_len);
    if (status != LC_OK) {
        result = fail("lc_aead_open (responder key)", status);
        goto cleanup;
    }

    /* A different context, or a modified message, is not an error here: it gives a different
     * key, and the mismatch shows up where the key is used (`lc_aead_open` is rejected). */
    status = lc_kex_respond(&secret, message, message_len, (const uint8_t *)OTHER_CONTEXT,
                            sizeof OTHER_CONTEXT - 1, &other_key);
    if (status != LC_OK) {
        result = fail("lc_kex_respond (other context)", status);
        goto cleanup;
    }
    status = open_with(&other_key, box, box_len);
    if (status != LC_ERROR_REJECTED) {
        fprintf(stderr, "exchange-key: a different context gave code %d, expected %d\n",
                (int)status, LC_ERROR_REJECTED);
        result = 1;
        goto cleanup;
    }

    /* A message of the wrong length is refused. */
    status = lc_kex_respond(&secret, message, message_len - 1, (const uint8_t *)CONTEXT,
                            sizeof CONTEXT - 1, &other_key);
    if (status != LC_ERROR_REJECTED) {
        fprintf(stderr, "exchange-key: a short message gave code %d, expected %d\n", (int)status,
                LC_ERROR_REJECTED);
        result = 1;
        goto cleanup;
    }
    printf("exchange-key: ok\n");

cleanup:
    lc_wipe(&secret, sizeof secret);
    lc_wipe(&initiator_key, sizeof initiator_key);
    lc_wipe(&responder_key, sizeof responder_key);
    lc_wipe(&other_key, sizeof other_key);
    lc_wipe(&aead_key, sizeof aead_key);
    return result;
}
