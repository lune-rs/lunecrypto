/* Task `create-group`: create an MLS group, add two members whose key packages were checked
 * against a directory, and join through a Welcome after checking the inviter and the roster (C).
 *
 * The same scenario as examples/create-group/rust/main.rs. Clients, groups and pending joins are
 * opaque handles: each constructor writes its handle only on success, each `_free` releases one
 * (NULL is a no-op), and one handle is never used by two threads at once.
 *
 * Calls that produce bytes put them in the handle's outbox and return only a status; the bytes
 * are read with `*_output_count` and `*_output` afterwards, and only after a success status
 * (a failed call leaves the previous outbox in place). Nothing secret is printed.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define BUF 65536
#define TRY(call)                         \
    do {                                  \
        status = (call);                  \
        if (status != LC_OK) {            \
            result = fail(#call, status); \
            goto cleanup;                 \
        }                                 \
    } while (0)

static int fail(const char *call, int32_t status) {
    const char *message = lc_error_message(status);
    fprintf(stderr, "create-group: %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
    return 1;
}

static int mismatch(const char *what) {
    fprintf(stderr, "create-group: %s\n", what);
    return 1;
}

/* A stand-in for the directory the members trust: identity to fingerprint, filled when each
 * person enrolls and read through a channel the delivery service cannot change (in person, a
 * signed list, a verified profile). It is never filled from the key packages and Welcomes that
 * arrive over the network. */
typedef struct {
    const char *identity;
    uint8_t fingerprint[LC_MLS_FINGERPRINT_LEN];
} Entry;

static Entry directory[3] = {{"alice", {0}}, {"bob", {0}}, {"carol", {0}}};

static const uint8_t *lookup(const uint8_t *identity, size_t identity_len) {
    size_t i;
    for (i = 0; i < 3; i++) {
        if (strlen(directory[i].identity) == identity_len &&
            memcmp(directory[i].identity, identity, identity_len) == 0) {
            return directory[i].fingerprint;
        }
    }
    return NULL;
}

/* Whether every member the Welcome lists is in the directory with that very fingerprint. */
static int roster_matches(const lc_mls_pending_join_t *pending) {
    size_t count = 0, i;
    if (lc_mls_pending_join_member_count(pending, &count) != LC_OK) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        lc_mls_member_t member;
        uint8_t identity[1024];
        size_t identity_len = sizeof identity;
        const uint8_t *expected;
        if (lc_mls_pending_join_member(pending, i, &member) != LC_OK ||
            lc_mls_pending_join_member_identity(pending, i, identity, &identity_len) != LC_OK) {
            return 0;
        }
        expected = lookup(identity, identity_len);
        if (expected == NULL || memcmp(expected, member.fingerprint, LC_MLS_FINGERPRINT_LEN) != 0) {
            return 0;
        }
    }
    return 1;
}

/* Reads output `i` of a client's outbox into `out`. */
static int32_t client_output(const lc_mls_client_t *client, size_t i, uint8_t *out, size_t *len) {
    *len = BUF;
    return lc_mls_client_output(client, i, out, len);
}

static int32_t group_output(const lc_mls_group_t *group, size_t i, uint8_t *out, size_t *len) {
    *len = BUF;
    return lc_mls_group_output(group, i, out, len);
}

/* Compares the epoch authenticators of two groups. */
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
    lc_mls_client_t *clients[3] = {NULL, NULL, NULL}; /* alice, bob, carol */
    lc_mls_group_t *alice_group = NULL;
    lc_mls_group_t *joined[3] = {NULL, NULL, NULL};
    lc_mls_pending_join_t *pending = NULL;
    static uint8_t key_package[2][BUF];
    static uint8_t welcome[BUF];
    size_t key_package_len[2], welcome_len, i, members = 0;
    const uint8_t *key_packages[2];
    uint8_t fingerprints[2][LC_MLS_FINGERPRINT_LEN];
    uint8_t wrong[1][LC_MLS_FINGERPRINT_LEN];
    int32_t status;
    int result = 0, same = 0;
    const char *names[3] = {"alice", "bob", "carol"};

    for (i = 0; i < 3; i++) {
        TRY(lc_mls_client_generate((const uint8_t *)names[i], strlen(names[i]), &clients[i]));
        /* Enrollment: each person's fingerprint goes into the directory (here, read off their own
         * client at the moment they sign up). */
        TRY(lc_mls_client_fingerprint(clients[i], &directory[i].fingerprint));
    }

    /* Bob and Carol publish key packages to a server, which hands each out once. Store each
     * client's `lc_mls_client_export` after making key packages (see task `store-groups`). */
    for (i = 0; i < 2; i++) {
        TRY(lc_mls_client_key_packages(clients[i + 1], 1));
        TRY(client_output(clients[i + 1], 0, key_package[i], &key_package_len[i]));
        key_packages[i] = key_package[i];
        memcpy(fingerprints[i], lookup((const uint8_t *)names[i + 1], strlen(names[i + 1])),
               LC_MLS_FINGERPRINT_LEN);
    }

    /* Alice creates the group. A key package is trusted only when its fingerprint matches the
     * directory's: a key package a server swapped in has another fingerprint and is refused. */
    TRY(lc_mls_group_create(clients[0], &alice_group));
    memcpy(wrong[0], fingerprints[1], LC_MLS_FINGERPRINT_LEN); /* Carol's, offered for Bob's */
    status = lc_mls_group_add(alice_group, key_packages, key_package_len,
                              (const uint8_t(*)[LC_MLS_FINGERPRINT_LEN])wrong, 1);
    if (status != LC_ERROR_REJECTED) {
        result = mismatch("a key package with another member's fingerprint was not refused");
        goto cleanup;
    }

    /* One commit adds both. It is pending: Alice stores her state, sends the commit (item 0) to
     * the existing members (none yet) and the Welcome (item 1) to the new ones, and applies the
     * commit once the delivery service accepted it. */
    TRY(lc_mls_group_add(alice_group, key_packages, key_package_len,
                         (const uint8_t(*)[LC_MLS_FINGERPRINT_LEN])fingerprints, 2));
    TRY(lc_mls_group_confirm_commit(alice_group));
    TRY(group_output(alice_group, 1, welcome, &welcome_len));

    /* Each joiner processes the Welcome, compares the whole roster with the directory, and
     * accepts only the inviter it expects. A joiner that checked only the inviter would trust the
     * other member on Alice's word. */
    for (i = 1; i < 3; i++) {
        TRY(lc_mls_client_join(clients[i], welcome, welcome_len, &pending));
        if (!roster_matches(pending)) {
            result = mismatch("the Welcome's roster is not the directory's");
            goto cleanup;
        }
        /* A fingerprint that is not the inviter's is refused, and the pending join stays usable. */
        status = lc_mls_pending_join_accept(
            pending, clients[i], (const uint8_t(*)[LC_MLS_FINGERPRINT_LEN])directory[i].fingerprint,
            &joined[i]);
        if (status != LC_ERROR_REJECTED) {
            result = mismatch("a wrong inviter fingerprint was not refused");
            goto cleanup;
        }
        TRY(lc_mls_pending_join_accept(
            pending, clients[i], (const uint8_t(*)[LC_MLS_FINGERPRINT_LEN])directory[0].fingerprint,
            &joined[i]));
        TRY(same_authenticator(alice_group, joined[i], &same));
        TRY(lc_mls_group_member_count(joined[i], &members));
        if (!same || members != 3) {
            result = mismatch("the joined group differs from Alice's");
            goto cleanup;
        }
        /* The joiner stores its client (the key package is spent) and the new group now. */
        lc_mls_pending_join_free(pending);
        pending = NULL;
    }
    printf("create-group: ok\n");

cleanup:
    lc_mls_pending_join_free(pending);
    for (i = 0; i < 3; i++) {
        lc_mls_group_free(joined[i]);
        lc_mls_client_free(clients[i]);
    }
    lc_mls_group_free(alice_group);
    return result;
}
