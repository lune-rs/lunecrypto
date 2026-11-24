/* Task `publish-prekeys`: a responder creates an account and publishes prekey bundles, and an
 * initiator checks one before trusting it (C).
 *
 * The same scenario as examples/publish-prekeys/rust/main.rs.
 *
 * An account is an opaque handle: `lc_session_account_generate` writes it only on success and
 * `lc_session_account_free` releases it (NULL is a no-op); one handle is never used by two
 * threads at once. Bundles are public bytes. Secrets never leave the handle here, and nothing
 * secret is printed.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define BATCH 10

static int fail(const char *call, int32_t status) {
    const char *message = lc_error_message(status);
    fprintf(stderr, "publish-prekeys: %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
    return 1;
}

int main(void) {
    lc_session_account_t *bob = NULL;
    lc_session_identity_key_t bob_key;
    lc_session_fingerprint_t bob_fingerprint;
    lc_session_identity_key_t bundle_key;
    lc_session_fingerprint_t bundle_fingerprint;
    lc_session_trusted_identity_t trusted;
    uint8_t bundles[BATCH * LC_SESSION_BUNDLE_LEN];
    size_t bundles_len = sizeof bundles; /* in: capacity; out: bytes written */
    uint8_t last_resort[LC_SESSION_LAST_RESORT_BUNDLE_LEN];
    size_t last_resort_len = sizeof last_resort;
    uint8_t modified[LC_SESSION_BUNDLE_LEN];
    bool needs_rotation = true;
    int32_t status;
    int result = 0;

    /* Bob creates his account once and keeps it (see task `store-sessions`). */
    status = lc_session_account_generate(&bob);
    if (status != LC_OK) {
        return fail("lc_session_account_generate", status);
    }

    /* He publishes a batch of one-time bundles, back to back. A server stores them as opaque
     * bytes and hands out each one once; every bundle uses a fresh one-time key, spent when
     * its message arrives. */
    status = lc_session_account_bundles(bob, BATCH, bundles, &bundles_len);
    if (status != LC_OK) {
        result = fail("lc_session_account_bundles", status);
        goto cleanup;
    }
    if (bundles_len != (size_t)BATCH * LC_SESSION_BUNDLE_LEN) {
        fprintf(stderr, "publish-prekeys: %zu bytes of bundles, expected %d\n", bundles_len,
                BATCH * LC_SESSION_BUNDLE_LEN);
        result = 1;
        goto cleanup;
    }
    /* And one last-resort bundle for when the one-time ones run out. It has no one-time key, so
     * messages to it are replay-checked by the account instead. */
    status = lc_session_account_last_resort_bundle(bob, last_resort, &last_resort_len);
    if (status != LC_OK) {
        result = fail("lc_session_account_last_resort_bundle", status);
        goto cleanup;
    }

    /* Bob's fingerprint travels out of band: read aloud, scanned from a screen, ... */
    status = lc_session_account_identity_key(bob, &bob_key);
    if (status == LC_OK) {
        status = lc_session_identity_fingerprint(&bob_key, &bob_fingerprint);
    }
    if (status != LC_OK) {
        result = fail("bob's fingerprint", status);
        goto cleanup;
    }

    /* Alice fetched a bundle from the server. Reading its identity key checks its three
     * signatures, not whose they are. */
    status = lc_session_bundle_identity_key(bundles, LC_SESSION_BUNDLE_LEN, &bundle_key);
    if (status == LC_OK) {
        status = lc_session_identity_fingerprint(&bundle_key, &bundle_fingerprint);
    }
    if (status != LC_OK) {
        result = fail("the bundle's fingerprint", status);
        goto cleanup;
    }
    /* She compares it with the one she got out of band. A fingerprint is public, so memcmp is
     * fine. */
    if (memcmp(bundle_fingerprint.bytes, bob_fingerprint.bytes, LC_SESSION_FINGERPRINT_LEN) != 0) {
        fprintf(stderr, "publish-prekeys: the bundle's fingerprint is not the one expected\n");
        result = 1;
        goto cleanup;
    }
    /* Only after that comparison does she mark the identity as verified: the trusted type is
     * the identity key, and `lc_session_initiate` takes it. */
    trusted = bundle_key;
    (void)trusted;

    /* A modified bundle is refused, with no detail. */
    memcpy(modified, bundles + LC_SESSION_BUNDLE_LEN, LC_SESSION_BUNDLE_LEN);
    modified[10] ^= 1;
    status = lc_session_bundle_identity_key(modified, sizeof modified, &bundle_key);
    if (status != LC_ERROR_REJECTED) {
        fprintf(stderr, "publish-prekeys: a modified bundle gave code %d, expected %d\n",
                (int)status, LC_ERROR_REJECTED);
        result = 1;
        goto cleanup;
    }

    /* Rotate the signed prekey now and then, and when `needs_rotation` says so. */
    status = lc_session_account_needs_rotation(bob, &needs_rotation);
    if (status != LC_OK) {
        result = fail("lc_session_account_needs_rotation", status);
        goto cleanup;
    }
    if (needs_rotation) {
        fprintf(stderr, "publish-prekeys: a fresh account asks for a rotation\n");
        result = 1;
        goto cleanup;
    }
    status = lc_session_account_rotate_signed_prekeys(bob);
    if (status != LC_OK) {
        result = fail("lc_session_account_rotate_signed_prekeys", status);
        goto cleanup;
    }
    printf("publish-prekeys: ok\n");

cleanup:
    lc_session_account_free(bob);
    return result;
}
