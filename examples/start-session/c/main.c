/* Task `start-session`: PQXDH from a prekey bundle, then a Double Ratchet conversation (C).
 *
 * The same scenario as examples/start-session/rust/main.rs. Accounts and sessions are opaque
 * handles: each constructor writes its handle only on success, each `_free` releases one (NULL
 * is a no-op), and one handle is never used by two threads at once.
 *
 * Message and plaintext buffers follow the bounded rule: a message is at most
 * `plaintext_len + LC_SESSION_MESSAGE_MAX_OVERHEAD` bytes, a plaintext is shorter than the
 * message that carried it. Plaintexts are wiped after use; nothing secret is printed.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

/* Big enough for every message of this example (the longest text is 14 bytes). */
#define BUF 2048
/* Runs a call that must succeed; on failure reports it and leaves through `cleanup`. */
#define TRY(call)                          \
    do {                                   \
        status = (call);                   \
        if (status != LC_OK) {             \
            result = fail(#call, status);  \
            goto cleanup;                  \
        }                                  \
    } while (0)

static int fail(const char *call, int32_t status) {
    const char *message = lc_error_message(status);
    fprintf(stderr, "start-session: %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
    return 1;
}

static int mismatch(const char *what) {
    fprintf(stderr, "start-session: %s\n", what);
    return 1;
}

/* Encrypts `text` (a C string) into `out` and sets `*out_len`. */
static int32_t send_text(lc_session_t *session, const char *text, uint8_t *out, size_t *out_len) {
    *out_len = BUF;
    return lc_session_encrypt(session, (const uint8_t *)text, strlen(text), out, out_len);
}

/* Decrypts `message`; returns the status, and 1000 when the plaintext is not `expect`. */
static int32_t receive_text(lc_session_t *session, const uint8_t *message, size_t message_len,
                            const char *expect) {
    uint8_t plaintext[BUF];
    size_t plaintext_len = sizeof plaintext;
    int32_t status = lc_session_decrypt(session, message, message_len, plaintext, &plaintext_len);
    if (status == LC_OK &&
        (plaintext_len != strlen(expect) || memcmp(plaintext, expect, plaintext_len) != 0)) {
        status = 1000;
    }
    lc_wipe(plaintext, sizeof plaintext);
    return status;
}

int main(void) {
    lc_session_account_t *alice = NULL;
    lc_session_account_t *bob = NULL;
    lc_session_t *alice_session = NULL;
    lc_session_t *bob_session = NULL;
    lc_session_identity_key_t alice_key, bob_key, bundle_key, peer;
    lc_session_fingerprint_t expected, seen;
    lc_session_trusted_identity_t trusted;
    lc_session_id_t message_id, session_id;
    uint8_t bundles[3 * LC_SESSION_BUNDLE_LEN];
    size_t bundles_len = sizeof bundles;
    uint8_t first[BUF], second[BUF], reply[BUF], next[BUF];
    size_t first_len = sizeof first, second_len, reply_len, next_len;
    uint8_t plaintext[BUF];
    size_t plaintext_len = sizeof plaintext;
    const char *hello = "hello bob";
    int32_t status;
    int result = 0;

    TRY(lc_session_account_generate(&alice));
    TRY(lc_session_account_generate(&bob));
    TRY(lc_session_account_bundles(bob, 3, bundles, &bundles_len));
    TRY(lc_session_account_identity_key(alice, &alice_key));
    TRY(lc_session_account_identity_key(bob, &bob_key));

    /* Bob's fingerprint reached Alice out of band (see task `publish-prekeys`). */
    TRY(lc_session_identity_fingerprint(&bob_key, &expected));

    /* Alice reads a bundle and compares its fingerprint with that one before trusting it. */
    TRY(lc_session_bundle_identity_key(bundles, LC_SESSION_BUNDLE_LEN, &bundle_key));
    TRY(lc_session_identity_fingerprint(&bundle_key, &seen));
    if (memcmp(seen.bytes, expected.bytes, LC_SESSION_FINGERPRINT_LEN) != 0) {
        result = mismatch("the bundle's fingerprint is not the one expected");
        goto cleanup;
    }
    trusted = bundle_key; /* verified by us: the type says so */

    /* The first message carries "hello bob" and opens the session. */
    TRY(lc_session_initiate(alice, bundles, LC_SESSION_BUNDLE_LEN, &trusted,
                            (const uint8_t *)hello, strlen(hello), &alice_session, first,
                            &first_len));

    /* Until Alice has heard back, each message she sends is an initial message: it carries the
     * key-agreement header, so any of them can start the session at Bob's end, in any order. */
    TRY(send_text(alice_session, "are you there?", second, &second_len));
    TRY(lc_session_message_session_id(first, first_len, &message_id));
    TRY(lc_session_session_id(alice_session, &session_id));
    if (memcmp(message_id.bytes, session_id.bytes, LC_SESSION_ID_LEN) != 0) {
        result = mismatch("the message's session id differs from the session's");
        goto cleanup;
    }

    /* Bob accepts the second message first. Accepting spends the one-time keys. */
    TRY(lc_session_account_accept(bob, second, second_len, &bob_session, &peer, plaintext,
                                  &plaintext_len));
    if (plaintext_len != strlen("are you there?") ||
        memcmp(plaintext, "are you there?", plaintext_len) != 0) {
        result = mismatch("accept gave the wrong plaintext");
        goto cleanup;
    }
    /* He checks who wrote it before acting on it. */
    if (memcmp(peer.bytes, alice_key.bytes, LC_SESSION_IDENTITY_KEY_LEN) != 0) {
        result = mismatch("the first message is not from Alice");
        goto cleanup;
    }
    /* The late first message still decrypts, on the session he just got. */
    status = receive_text(bob_session, first, first_len, hello);
    if (status != LC_OK) {
        result = fail("decrypt of the first message", status);
        goto cleanup;
    }

    /* Bob replies; from Alice's first decrypt on, both sides send normal messages. */
    TRY(send_text(bob_session, "yes", reply, &reply_len));
    status = receive_text(alice_session, reply, reply_len, "yes");
    if (status != LC_OK) {
        result = fail("decrypt of the reply", status);
        goto cleanup;
    }
    TRY(send_text(alice_session, "great", next, &next_len));
    status = receive_text(bob_session, next, next_len, "great");
    if (status != LC_OK) {
        result = fail("decrypt of the next message", status);
        goto cleanup;
    }

    /* A modified message, or a replay of one, gives `LC_ERROR_REJECTED` and nothing more. */
    status = receive_text(bob_session, next, next_len, "great");
    if (status != LC_ERROR_REJECTED) {
        fprintf(stderr, "start-session: a replay gave code %d, expected %d\n", (int)status,
                LC_ERROR_REJECTED);
        result = 1;
        goto cleanup;
    }
    printf("start-session: ok\n");

cleanup:
    lc_wipe(plaintext, sizeof plaintext);
    lc_session_free(alice_session);
    lc_session_free(bob_session);
    lc_session_account_free(alice);
    lc_session_account_free(bob);
    return result;
}
