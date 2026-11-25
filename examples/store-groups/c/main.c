/* Task `store-groups`: persist a client and a group as encrypted envelopes, and recover from a
 * crash that left a commit unresolved (C).
 *
 * The same scenario as examples/store-groups/rust/main.rs. Every export is an envelope encrypted
 * under the application's own 32-byte key (`lc_aead_key_t`); keep that key apart from the
 * envelopes. Replace the stored copy atomically after every call that changes the object, before
 * acting on its output. Plaintexts are wiped after use; nothing secret is printed.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define BUF 65536
#define FP LC_MLS_FINGERPRINT_LEN
#define TRY(call)                         \
    do {                                  \
        status = (call);                  \
        if (status != LC_OK) {            \
            result = fail(#call, status); \
            goto cleanup;                 \
        }                                 \
    } while (0)
#define CHECK(condition, what)       \
    do {                             \
        if (!(condition)) {          \
            result = mismatch(what); \
            goto cleanup;            \
        }                            \
    } while (0)

static int fail(const char *call, int32_t status) {
    const char *message = lc_error_message(status);
    fprintf(stderr, "store-groups: %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
    return 1;
}

static int mismatch(const char *what) {
    fprintf(stderr, "store-groups: %s\n", what);
    return 1;
}

typedef struct {
    uint8_t bytes[BUF];
    size_t len;
} Blob;

static int32_t group_output(const lc_mls_group_t *group, size_t i, Blob *out) {
    out->len = BUF;
    return lc_mls_group_output(group, i, out->bytes, &out->len);
}

static int32_t export_group(const lc_mls_group_t *group, const lc_aead_key_t *key, Blob *out) {
    out->len = BUF;
    return lc_mls_group_export(group, key, out->bytes, &out->len);
}

static int32_t export_client(const lc_mls_client_t *client, const lc_aead_key_t *key, Blob *out) {
    out->len = BUF;
    return lc_mls_client_export(client, key, out->bytes, &out->len);
}

static int32_t same_authenticator(const lc_mls_group_t *a, const lc_mls_group_t *b, int *same) {
    uint8_t ea[64], eb[64];
    size_t la = sizeof ea, lb = sizeof eb;
    int32_t status = lc_mls_group_epoch_authenticator(a, ea, &la);
    if (status == LC_OK) {
        status = lc_mls_group_epoch_authenticator(b, eb, &lb);
    }
    *same = status == LC_OK && la == lb && memcmp(ea, eb, la) == 0;
    return status;
}

int main(void) {
    lc_aead_key_t storage_key, other_key;
    lc_mls_client_t *alice = NULL, *bob = NULL;
    lc_mls_group_t *alice_group = NULL, *bob_group = NULL;
    lc_mls_pending_join_t *pending = NULL;
    lc_mls_processed_t kind = 0;
    /* Fingerprints as each member got them from the directory (see task `create-group`). */
    uint8_t alice_fp[FP], bob_fp[FP];
    static Blob key_package, welcome, bob_client_env, alice_env, bob_env, message, plaintext,
        alice_commit;
    const uint8_t *packages[1];
    size_t lengths[1];
    bool has_pending = false;
    int32_t status;
    int result = 0, same = 0;

    /* The storage key is the application's. Keep it apart from the envelopes. */
    TRY(lc_aead_generate_key(&storage_key));
    TRY(lc_aead_generate_key(&other_key));
    TRY(lc_mls_client_generate((const uint8_t *)"alice", 5, &alice));
    TRY(lc_mls_client_generate((const uint8_t *)"bob", 3, &bob));
    TRY(lc_mls_client_fingerprint(alice, &alice_fp));
    TRY(lc_mls_client_fingerprint(bob, &bob_fp));

    /* Bob stores his client after making key packages, so they survive a restart. */
    TRY(lc_mls_client_key_packages(bob, 1));
    key_package.len = BUF;
    TRY(lc_mls_client_output(bob, 0, key_package.bytes, &key_package.len));
    TRY(export_client(bob, &storage_key, &bob_client_env));

    TRY(lc_mls_group_create(alice, &alice_group));
    packages[0] = key_package.bytes;
    lengths[0] = key_package.len;
    TRY(lc_mls_group_add(alice_group, packages, lengths, (const uint8_t(*)[FP])bob_fp, 1));
    TRY(group_output(alice_group, 1, &welcome));
    /* Alice stores the group before she sends the commit and the Welcome. The commit is part of
     * the stored state while it is pending. */
    TRY(export_group(alice_group, &storage_key, &alice_env));
    /* -- crash here: Alice's process dies after storing and before she heard from the server -- */
    lc_mls_group_free(alice_group);
    alice_group = NULL;
    TRY(lc_mls_group_import(&storage_key, alice_env.bytes, alice_env.len, &alice_group));
    /* On reload, a pending commit means "ask the delivery service which commit won this epoch". */
    TRY(lc_mls_group_has_pending_commit(alice_group, &has_pending));
    CHECK(has_pending, "the pending commit did not survive the export");
    /* It accepted hers, so she confirms, and Bob (who got the Welcome) joins at the same epoch. */
    TRY(lc_mls_group_confirm_commit(alice_group));
    lc_mls_client_free(bob);
    bob = NULL;
    TRY(lc_mls_client_import(&storage_key, bob_client_env.bytes, bob_client_env.len, &bob));
    TRY(lc_mls_client_join(bob, welcome.bytes, welcome.len, &pending));
    TRY(lc_mls_pending_join_accept(pending, bob, (const uint8_t(*)[FP])alice_fp, &bob_group));
    /* Bob stores the client (the key package is spent) and the new group. */
    TRY(export_client(bob, &storage_key, &bob_client_env));
    TRY(export_group(bob_group, &storage_key, &bob_env));
    TRY(same_authenticator(bob_group, alice_group, &same));
    CHECK(same, "Bob is not at Alice's epoch");

    /* After a restart both come back and the group goes on. */
    lc_mls_group_free(bob_group);
    bob_group = NULL;
    TRY(lc_mls_group_import(&storage_key, bob_env.bytes, bob_env.len, &bob_group));
    TRY(lc_mls_group_encrypt(alice_group, (const uint8_t *)"welcome back", 12));
    TRY(group_output(alice_group, 0, &message));
    /* Store after every encrypt and process, so a restored copy never repeats message keys. */
    TRY(export_group(alice_group, &storage_key, &alice_env));
    TRY(lc_mls_group_process(bob_group, message.bytes, message.len, &kind));
    TRY(group_output(bob_group, 0, &plaintext));
    CHECK(kind == LC_MLS_PROCESSED_APPLICATION && plaintext.len == 12 &&
              memcmp(plaintext.bytes, "welcome back", 12) == 0,
          "Bob read the wrong message");
    TRY(export_group(bob_group, &storage_key, &bob_env));

    /* A conflict and a crash: both commit from the same epoch, the delivery service accepts
     * Alice's, and Bob crashes with his own commit pending. */
    lc_mls_group_free(alice_group);
    alice_group = NULL;
    TRY(lc_mls_group_import(&storage_key, alice_env.bytes, alice_env.len, &alice_group));
    TRY(lc_mls_group_self_update(alice_group));
    TRY(group_output(alice_group, 0, &alice_commit));
    lc_mls_group_free(bob_group);
    bob_group = NULL;
    TRY(lc_mls_group_import(&storage_key, bob_env.bytes, bob_env.len, &bob_group));
    TRY(lc_mls_group_self_update(bob_group));
    TRY(export_group(bob_group, &storage_key, &bob_env));
    lc_mls_group_free(bob_group);
    bob_group = NULL;
    TRY(lc_mls_group_import(&storage_key, bob_env.bytes, bob_env.len, &bob_group));
    /* Bob asks which commit won: not his. He discards it and processes the winner. */
    TRY(lc_mls_group_has_pending_commit(bob_group, &has_pending));
    CHECK(has_pending, "Bob's pending commit did not survive the export");
    TRY(lc_mls_group_discard_commit(bob_group));
    TRY(lc_mls_group_process(bob_group, alice_commit.bytes, alice_commit.len, &kind));
    CHECK(kind == LC_MLS_PROCESSED_COMMIT, "the winning commit was not a commit");
    /* A staged commit is not stored: export refuses until it is merged or discarded. After a
     * crash here, the previous export plus the same message from the delivery service is the
     * recovery. */
    status = export_group(bob_group, &storage_key, &bob_env);
    CHECK(status == LC_ERROR_INVALID_PARAMETER, "a group with a staged commit was exported");
    TRY(lc_mls_group_merge_staged(bob_group, NULL, 0));
    TRY(lc_mls_group_confirm_commit(alice_group));
    TRY(same_authenticator(bob_group, alice_group, &same));
    CHECK(same, "Bob is not at Alice's epoch after the conflict");
    TRY(export_group(bob_group, &storage_key, &bob_env));

    /* A wrong key, a modified envelope, or a group envelope given to `lc_mls_client_import` (and
     * the reverse) gives `LC_ERROR_REJECTED` and nothing more. */
    {
        lc_mls_group_t *g = NULL;
        lc_mls_client_t *c = NULL;
        CHECK(lc_mls_group_import(&other_key, bob_env.bytes, bob_env.len, &g) == LC_ERROR_REJECTED,
              "a wrong key was accepted");
        CHECK(lc_mls_client_import(&storage_key, bob_env.bytes, bob_env.len, &c) == LC_ERROR_REJECTED,
              "a group envelope was imported as a client");
        CHECK(lc_mls_group_import(&storage_key, bob_client_env.bytes, bob_client_env.len, &g) ==
                  LC_ERROR_REJECTED,
              "a client envelope was imported as a group");
        bob_env.bytes[bob_env.len - 1] ^= 1;
        CHECK(lc_mls_group_import(&storage_key, bob_env.bytes, bob_env.len, &g) == LC_ERROR_REJECTED,
              "a modified envelope was accepted");
    }
    printf("store-groups: ok\n");

cleanup:
    lc_wipe(&storage_key, sizeof storage_key);
    lc_wipe(plaintext.bytes, sizeof plaintext.bytes);
    lc_mls_pending_join_free(pending);
    lc_mls_group_free(alice_group);
    lc_mls_group_free(bob_group);
    lc_mls_client_free(alice);
    lc_mls_client_free(bob);
    return result;
}
