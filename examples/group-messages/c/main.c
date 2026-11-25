/* Task `group-messages`: send and receive in a group, add a member through the merge gate,
 * rotate keys, remove a member and resolve a conflicting commit (C).
 *
 * The same scenario as examples/group-messages/rust/main.rs. Groups and clients are opaque
 * handles: each constructor writes its handle only on success, each `_free` releases one (NULL
 * is a no-op), and one handle is never used by two threads at once.
 *
 * Calls that produce bytes put them in the handle's outbox and return only a status; the bytes
 * are read with `lc_mls_group_output` afterwards, and only after a success status. Export each
 * group after every call that changes it (see task `store-groups`). Plaintexts are wiped after
 * use; nothing secret is printed.
 */
#include <stdbool.h>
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
#define CHECK(condition, what)           \
    do {                                 \
        if (!(condition)) {              \
            result = mismatch(what);     \
            goto cleanup;                \
        }                                \
    } while (0)

static int fail(const char *call, int32_t status) {
    const char *message = lc_error_message(status);
    fprintf(stderr, "group-messages: %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
    return 1;
}

static int mismatch(const char *what) {
    fprintf(stderr, "group-messages: %s\n", what);
    return 1;
}

typedef struct {
    uint8_t bytes[BUF];
    size_t len;
} Blob;

static int32_t client_output(const lc_mls_client_t *client, size_t i, Blob *out) {
    out->len = BUF;
    return lc_mls_client_output(client, i, out->bytes, &out->len);
}

static int32_t group_output(const lc_mls_group_t *group, size_t i, Blob *out) {
    out->len = BUF;
    return lc_mls_group_output(group, i, out->bytes, &out->len);
}

/* `to` receives the application message `message` and it must read `text`, from `from_fp`. */
static int32_t receive_text(lc_mls_group_t *to, const Blob *message, const char *text,
                            const uint8_t *from_fp, int *ok) {
    static Blob plaintext;
    lc_mls_processed_t kind = 0;
    lc_mls_member_t sender;
    int32_t status = lc_mls_group_process(to, message->bytes, message->len, &kind);
    *ok = 0;
    if (status == LC_OK) {
        status = lc_mls_group_sender(to, &sender);
    }
    if (status == LC_OK) {
        status = group_output(to, 0, &plaintext);
    }
    if (status == LC_OK) {
        *ok = kind == LC_MLS_PROCESSED_APPLICATION && plaintext.len == strlen(text) &&
              memcmp(plaintext.bytes, text, plaintext.len) == 0 &&
              memcmp(sender.fingerprint, from_fp, FP) == 0;
    }
    lc_wipe(plaintext.bytes, sizeof plaintext.bytes);
    return status;
}

/* `to` processes `commit`, which must be a commit, and stages it. */
static int32_t stage_commit(lc_mls_group_t *to, const Blob *commit) {
    lc_mls_processed_t kind = 0;
    int32_t status = lc_mls_group_process(to, commit->bytes, commit->len, &kind);
    return status == LC_OK && kind != LC_MLS_PROCESSED_COMMIT ? LC_ERROR_REJECTED : status;
}

/* A commit that adds no member and changes no key needs no fingerprint to merge. */
static int32_t merge_plain(lc_mls_group_t *to, const Blob *commit) {
    int32_t status = stage_commit(to, commit);
    return status == LC_OK ? lc_mls_group_merge_staged(to, NULL, 0) : status;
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

/* Joins `client` through the Welcome in `out` item 1 of `inviter`'s outbox, after checking the
 * inviter's fingerprint against the directory's. */
static int32_t join_through(lc_mls_client_t *client, const lc_mls_group_t *inviter,
                            const uint8_t *inviter_fp, lc_mls_group_t **group) {
    static Blob welcome;
    lc_mls_pending_join_t *pending = NULL;
    int32_t status = group_output(inviter, 1, &welcome);
    if (status == LC_OK) {
        status = lc_mls_client_join(client, welcome.bytes, welcome.len, &pending);
    }
    if (status == LC_OK) {
        status = lc_mls_pending_join_accept(pending, client, (const uint8_t(*)[FP])inviter_fp, group);
    }
    lc_mls_pending_join_free(pending);
    return status;
}

int main(void) {
    lc_mls_client_t *alice = NULL, *bob = NULL, *carol = NULL;
    lc_mls_group_t *alice_group = NULL, *bob_group = NULL, *carol_group = NULL;
    /* Fingerprints as each member got them from the directory (see task `create-group`). */
    uint8_t alice_fp[FP], bob_fp[FP], carol_fp[FP];
    static Blob message, key_package, commit, bob_commit;
    lc_mls_member_t member;
    size_t count = 0, i;
    uint32_t carol_leaf = 0;
    bool removes_self = false, active = true;
    int32_t status;
    int result = 0, ok = 0, same = 0;

    TRY(lc_mls_client_generate((const uint8_t *)"alice", 5, &alice));
    TRY(lc_mls_client_generate((const uint8_t *)"bob", 3, &bob));
    TRY(lc_mls_client_generate((const uint8_t *)"carol", 5, &carol));
    TRY(lc_mls_client_fingerprint(alice, &alice_fp));
    TRY(lc_mls_client_fingerprint(bob, &bob_fp));
    TRY(lc_mls_client_fingerprint(carol, &carol_fp));

    /* Alice and Bob form a group. */
    TRY(lc_mls_client_key_packages(bob, 1));
    TRY(client_output(bob, 0, &key_package));
    TRY(lc_mls_group_create(alice, &alice_group));
    {
        const uint8_t *packages[1];
        size_t lengths[1];
        packages[0] = key_package.bytes;
        lengths[0] = key_package.len;
        TRY(lc_mls_group_add(alice_group, packages, lengths, (const uint8_t(*)[FP])bob_fp, 1));
    }
    TRY(lc_mls_group_confirm_commit(alice_group));
    TRY(join_through(bob, alice_group, alice_fp, &bob_group));

    /* Messages go both ways. Each member exports its state after every call that changes it. */
    TRY(lc_mls_group_encrypt(alice_group, (const uint8_t *)"hello bob", 9));
    TRY(group_output(alice_group, 0, &message));
    TRY(receive_text(bob_group, &message, "hello bob", alice_fp, &ok));
    CHECK(ok, "Bob read the wrong message");
    TRY(lc_mls_group_encrypt(bob_group, (const uint8_t *)"hello alice", 11));
    TRY(group_output(bob_group, 0, &message));
    TRY(receive_text(alice_group, &message, "hello alice", bob_fp, &ok));
    CHECK(ok, "Alice read the wrong message");

    /* Bob adds Carol. Alice stages the commit, sees that it adds a member, and merges it only
     * with Carol's fingerprint from the directory. Without it, the commit stays staged. */
    TRY(lc_mls_client_key_packages(carol, 1));
    TRY(client_output(carol, 0, &key_package));
    {
        const uint8_t *packages[1];
        size_t lengths[1];
        packages[0] = key_package.bytes;
        lengths[0] = key_package.len;
        TRY(lc_mls_group_add(bob_group, packages, lengths, (const uint8_t(*)[FP])carol_fp, 1));
    }
    TRY(group_output(bob_group, 0, &commit));
    TRY(stage_commit(alice_group, &commit));
    TRY(lc_mls_group_staged_count(alice_group, LC_MLS_STAGED_ADDED, &count));
    CHECK(count == 1, "the commit does not add exactly one member");
    status = lc_mls_group_merge_staged(alice_group, NULL, 0);
    CHECK(status == LC_ERROR_REJECTED, "a commit that adds a member merged without a fingerprint");
    TRY(lc_mls_group_merge_staged(alice_group, (const uint8_t(*)[FP])carol_fp, 1));
    TRY(lc_mls_group_confirm_commit(bob_group));
    TRY(join_through(carol, bob_group, bob_fp, &carol_group));
    TRY(same_authenticator(carol_group, alice_group, &same));
    CHECK(same, "Carol is not at Alice's epoch");

    /* Alice rotates her keys. Bob and Carol merge the update; no list is needed for a plain key
     * update. */
    TRY(lc_mls_group_self_update(alice_group));
    TRY(group_output(alice_group, 0, &commit));
    TRY(merge_plain(bob_group, &commit));
    TRY(merge_plain(carol_group, &commit));
    TRY(lc_mls_group_confirm_commit(alice_group));
    TRY(same_authenticator(bob_group, alice_group, &same));
    CHECK(same, "Bob is not at Alice's epoch");

    /* Two members commit from the same epoch. The delivery service accepted Alice's; Bob's commit
     * lost, so he discards it and processes the winner. */
    TRY(lc_mls_group_self_update(alice_group));
    TRY(group_output(alice_group, 0, &commit));
    TRY(lc_mls_group_self_update(bob_group));
    TRY(group_output(bob_group, 0, &bob_commit));
    TRY(lc_mls_group_discard_commit(bob_group));
    TRY(merge_plain(bob_group, &commit));
    TRY(merge_plain(carol_group, &commit));
    TRY(lc_mls_group_confirm_commit(alice_group));
    TRY(same_authenticator(bob_group, alice_group, &same));
    CHECK(same, "Bob is not at Alice's epoch after the race");

    /* Alice removes Carol, whose leaf index her member list shows. Carol learns it from the
     * commit and is out; Bob merges it too. */
    TRY(lc_mls_group_leaf_index(carol_group, &carol_leaf));
    TRY(lc_mls_group_member_count(alice_group, &count));
    for (i = 0; i < count; i++) {
        TRY(lc_mls_group_member(alice_group, i, &member));
        if (memcmp(member.fingerprint, carol_fp, FP) == 0) {
            CHECK(member.leaf_index == carol_leaf, "the member list shows another leaf for Carol");
        }
    }
    TRY(lc_mls_group_remove(alice_group, &carol_leaf, 1));
    TRY(group_output(alice_group, 0, &commit));
    TRY(stage_commit(carol_group, &commit));
    TRY(lc_mls_group_staged_removes_self(carol_group, &removes_self));
    CHECK(removes_self, "the commit does not remove Carol");
    TRY(lc_mls_group_merge_staged(carol_group, NULL, 0));
    TRY(lc_mls_group_is_active(carol_group, &active));
    CHECK(!active, "Carol is still in the group");
    TRY(merge_plain(bob_group, &commit));
    TRY(lc_mls_group_confirm_commit(alice_group));
    TRY(lc_mls_group_member_count(alice_group, &count));
    TRY(same_authenticator(bob_group, alice_group, &same));
    CHECK(count == 2 && same, "the group after the removal differs");
    printf("group-messages: ok\n");

cleanup:
    lc_wipe(message.bytes, sizeof message.bytes);
    lc_mls_group_free(alice_group);
    lc_mls_group_free(bob_group);
    lc_mls_group_free(carol_group);
    lc_mls_client_free(alice);
    lc_mls_client_free(bob);
    lc_mls_client_free(carol);
    return result;
}
