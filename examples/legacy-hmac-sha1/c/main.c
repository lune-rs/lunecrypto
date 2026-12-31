/* Task `legacy-hmac-sha1`: the HMAC-SHA-1 of a one-time code, RFC 4226 (C).
 *
 * Only for one-time codes (RFC 4226, RFC 6238) and protocols that require it; never new designs.
 *
 * The same scenario as examples/legacy-hmac-sha1/rust/main.rs. lunecrypto computes the HMAC only:
 * the application truncates the tag to a code, compares codes in constant time, limits the
 * attempts and refuses a used code.
 *
 * Secrets: the key and the tag are wiped with `lc_wipe` before exit and nothing secret is printed.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "legacy-hmac-sha1"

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

int main(void) {
    /* The secret of RFC 4226 appendix D, so that the result can be checked. A real secret comes
     * from `lc_mac_legacy_hmac_sha1_generate_key` or from the enrolment data. */
    uint8_t key[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9', '0',
                     '1', '2', '3', '4', '5', '6', '7', '8', '9', '0'};
    /* The message is the counter, 8 bytes, big-endian (for TOTP: the time step). */
    const uint8_t counter[8] = {0};
    /* The appendix's HMAC-SHA-1 value for counter 0. */
    static const uint8_t expected[LC_MAC_LEGACY_HMAC_SHA1_TAG_LEN] = {
        0xcc, 0x93, 0xcf, 0x18, 0x50, 0x8d, 0x94, 0x93, 0x4c, 0x64,
        0xb6, 0x5d, 0x8b, 0xa7, 0x66, 0x7f, 0xb7, 0xcd, 0xe4, 0xb0};
    lc_mac_legacy_hmac_sha1_tag_t tag;
    int32_t status;
    int result = 0;

    memset(&tag, 0, sizeof tag);

    TRY(lc_mac_legacy_hmac_sha1_compute(key, sizeof key, counter, sizeof counter, &tag));

    /* Checked in constant time, never with `memcmp`. */
    TRY(lc_mac_legacy_hmac_sha1_verify(key, sizeof key, counter, sizeof counter, expected,
                                       sizeof expected));
    TRY(lc_mac_legacy_hmac_sha1_verify(key, sizeof key, counter, sizeof counter, tag.bytes,
                                       sizeof tag.bytes));

    /* A truncated tag is refused: `verify` never checks a code. */
    EXPECT(lc_mac_legacy_hmac_sha1_verify(key, sizeof key, counter, sizeof counter, expected, 16),
           LC_ERROR_REJECTED);
    printf(TASK ": ok\n");

cleanup:
    lc_wipe(key, sizeof key);
    lc_wipe(&tag, sizeof tag);
    return result;
}
