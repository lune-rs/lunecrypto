/* Task `store-sessions`: persist an account and a session as encrypted envelopes (C).
 *
 * The same scenario as examples/store-sessions/rust/main.rs. An envelope's length depends on
 * what the object holds, so an export is called twice: with no buffer it answers
 * `LC_ERROR_INVALID_PARAMETER` and sets `*out_len` to the length R it needs; then a buffer of R
 * bytes gets the envelope. The storage key is the application's: keep it apart from the
 * envelopes. Keys and plaintexts are wiped after use; nothing secret is printed.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lunecrypto.h"

#define BUF 2048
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
    fprintf(stderr, "store-sessions: %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
    return 1;
}

static int mismatch(const char *what) {
    fprintf(stderr, "store-sessions: %s\n", what);
    return 1;
}

/* The envelope of an account: `*out` is allocated here (free it) and `*out_len` is its length. */
static int32_t export_account(const lc_session_account_t *account, const lc_aead_key_t *key,
                              uint8_t **out, size_t *out_len) {
    size_t needed = 0;
    int32_t status = lc_session_account_export(account, key, NULL, &needed);
    if (status != LC_ERROR_INVALID_PARAMETER || needed == 0) {
        return status == LC_OK ? LC_ERROR_INVALID_PARAMETER : status;
    }
    *out = malloc(needed);
    if (*out == NULL) {
        return LC_ERROR_INVALID_PARAMETER;
    }
    *out_len = needed;
    status = lc_session_account_export(account, key, *out, out_len);
    if (status != LC_OK) {
        free(*out);
        *out = NULL;
    }
    return status;
}

/* The same for a session. */
static int32_t export_session(const lc_session_t *session, const lc_aead_key_t *key, uint8_t **out,
                              size_t *out_len) {
    size_t needed = 0;
    int32_t status = lc_session_export(session, key, NULL, &needed);
    if (status != LC_ERROR_INVALID_PARAMETER || needed == 0) {
        return status == LC_OK ? LC_ERROR_INVALID_PARAMETER : status;
    }
    *out = malloc(needed);
    if (*out == NULL) {
        return LC_ERROR_INVALID_PARAMETER;
    }
    *out_len = needed;
    status = lc_session_export(session, key, *out, out_len);
    if (status != LC_OK) {
        free(*out);
        *out = NULL;
    }
    return status;
}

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
    lc_aead_key_t storage_key, other_key;
    lc_session_account_t *alice = NULL, *bob = NULL, *restored_bob = NULL, *unused_account = NULL;
    lc_session_t *alice_session = NULL, *bob_session = NULL, *restored_alice = NULL;
    lc_session_t *restored_bob_session = NULL, *unused_session = NULL;
    lc_session_identity_key_t bob_key, bundle_key, peer, restored_key;
    lc_session_fingerprint_t expected, seen;
    lc_session_trusted_identity_t trusted;
    uint8_t bundle[LC_SESSION_BUNDLE_LEN];
    size_t bundle_len = sizeof bundle;
    uint8_t first[BUF], reply[BUF], next[BUF];
    size_t first_len = sizeof first, reply_len, next_len;
    uint8_t plaintext[BUF];
    size_t plaintext_len = sizeof plaintext;
    uint8_t *account_envelope = NULL, *bob_envelope = NULL, *alice_envelope = NULL;
    size_t account_envelope_len = 0, bob_envelope_len = 0, alice_envelope_len = 0;
    const char *hello = "hello";
    int32_t status;
    int result = 0;

    memset(&storage_key, 0, sizeof storage_key);
    memset(&other_key, 0, sizeof other_key);

    /* The storage key is the application's. Keep it apart from the envelopes. */
    TRY(lc_aead_generate_key(&storage_key));
    TRY(lc_aead_generate_key(&other_key));

    TRY(lc_session_account_generate(&alice));
    TRY(lc_session_account_generate(&bob));
    TRY(lc_session_account_bundles(bob, 1, bundle, &bundle_len));

    /* Alice compares the bundle's fingerprint with Bob's, which she got out of band, before
     * trusting it (see task `publish-prekeys`). */
    TRY(lc_session_account_identity_key(bob, &bob_key));
    TRY(lc_session_identity_fingerprint(&bob_key, &expected));
    TRY(lc_session_bundle_identity_key(bundle, bundle_len, &bundle_key));
    TRY(lc_session_identity_fingerprint(&bundle_key, &seen));
    if (memcmp(seen.bytes, expected.bytes, LC_SESSION_FINGERPRINT_LEN) != 0) {
        result = mismatch("the bundle's fingerprint is not the one expected");
        goto cleanup;
    }
    trusted = bundle_key;
    TRY(lc_session_initiate(alice, bundle, bundle_len, &trusted, (const uint8_t *)hello,
                            strlen(hello), &alice_session, first, &first_len));

    /* Bob's accept spends one-time keys in his account. Store the account (replacing the old
     * copy atomically) before acting on the plaintext: a crash in between would let the same
     * message be accepted again. */
    TRY(lc_session_account_accept(bob, first, first_len, &bob_session, &peer, plaintext,
                                  &plaintext_len));
    TRY(export_account(bob, &storage_key, &account_envelope, &account_envelope_len));
    /* A session is stored after every encrypt and decrypt, so a restored copy never repeats
     * message keys. */
    TRY(send_text(bob_session, "hi", reply, &reply_len));
    TRY(export_session(bob_session, &storage_key, &bob_envelope, &bob_envelope_len));
    TRY(export_session(alice_session, &storage_key, &alice_envelope, &alice_envelope_len));

    /* After a restart both come back from their envelopes and the conversation goes on. */
    TRY(lc_session_account_import(&storage_key, account_envelope, account_envelope_len,
                                  &restored_bob));
    TRY(lc_session_account_identity_key(restored_bob, &restored_key));
    if (memcmp(restored_key.bytes, bob_key.bytes, LC_SESSION_IDENTITY_KEY_LEN) != 0) {
        result = mismatch("the restored account has another identity");
        goto cleanup;
    }
    TRY(lc_session_import(&storage_key, alice_envelope, alice_envelope_len, &restored_alice));
    status = receive_text(restored_alice, reply, reply_len, "hi");
    if (status != LC_OK) {
        result = fail("decrypt of the reply by the restored session", status);
        goto cleanup;
    }
    TRY(lc_session_import(&storage_key, bob_envelope, bob_envelope_len, &restored_bob_session));
    TRY(send_text(restored_alice, "welcome back", next, &next_len));
    status = receive_text(restored_bob_session, next, next_len, "welcome back");
    if (status != LC_OK) {
        result = fail("decrypt by the restored responder session", status);
        goto cleanup;
    }

    /* A wrong key, a modified envelope, or an account envelope given to `lc_session_import`
     * (and the reverse) gives `LC_ERROR_REJECTED` and nothing more; the out pointer is left
     * as it was. */
    status = lc_session_account_import(&other_key, account_envelope, account_envelope_len,
                                       &unused_account);
    if (status != LC_ERROR_REJECTED || unused_account != NULL) {
        result = mismatch("an account envelope under another key was not rejected");
        goto cleanup;
    }
    status = lc_session_import(&storage_key, account_envelope, account_envelope_len,
                               &unused_session);
    if (status != LC_ERROR_REJECTED || unused_session != NULL) {
        result = mismatch("an account envelope given to lc_session_import was not rejected");
        goto cleanup;
    }
    printf("store-sessions: ok\n");

cleanup:
    free(account_envelope);
    free(bob_envelope);
    free(alice_envelope);
    lc_wipe(plaintext, sizeof plaintext);
    lc_wipe(&storage_key, sizeof storage_key);
    lc_wipe(&other_key, sizeof other_key);
    lc_session_free(alice_session);
    lc_session_free(bob_session);
    lc_session_free(restored_alice);
    lc_session_free(restored_bob_session);
    lc_session_free(unused_session);
    lc_session_account_free(alice);
    lc_session_account_free(bob);
    lc_session_account_free(restored_bob);
    lc_session_account_free(unused_account);
    return result;
}
