/* Task `hash`: a fingerprint of data (C).
 *
 * The same scenario as examples/hash/rust/main.rs. A digest is public: nothing here is secret,
 * and nothing is compared with `memcmp`. Each digest is checked against the first four bytes of
 * its published answer for "abc" (FIPS 180-4, FIPS 202, the BLAKE3 paper), which also shows that
 * the four algorithms give different digests and that "abd" differs from "abc".
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

#define TASK "hash"

/* Prints the failing call, its status and the library's message; returns 1 (for `main`). */
static int fail(const char *call, int32_t status) {
    const char *message = lc_error_message(status);
    fprintf(stderr, TASK ": %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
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

/* A string literal as the (pointer, length) pair of a byte input. */
#define BYTES(literal) (const uint8_t *)(literal), sizeof(literal) - 1

/* The first four bytes of a digest as one number, to compare with a known answer. */
static uint32_t prefix(const uint8_t *digest) {
    return ((uint32_t)digest[0] << 24) | ((uint32_t)digest[1] << 16) | ((uint32_t)digest[2] << 8) |
           (uint32_t)digest[3];
}

static int expect_prefix(const char *what, const uint8_t *digest, uint32_t expected) {
    if (prefix(digest) != expected) {
        fprintf(stderr, TASK ": %s starts with %08x, expected %08x\n", what,
                (unsigned)prefix(digest), (unsigned)expected);
        return 1;
    }
    return 0;
}

int main(void) {
    lc_hash_digest_t digest;       /* the default: SHA-256, 32 bytes */
    lc_hash_sha256_digest_t sha256;
    lc_hash_digest_t other;
    lc_hash_sha512_digest_t wide;  /* 64 bytes */
    lc_hash_sha3_256_digest_t sha3;
    lc_hash_blake3_digest_t blake3;
    int32_t status;
    int result = 0;

    memset(&digest, 0, sizeof digest);

    TRY(lc_hash_digest(BYTES("abc"), &digest));
    TRY(lc_hash_sha256_digest(BYTES("abc"), &sha256));
    TRY(lc_hash_digest(BYTES("abd"), &other));
    TRY(lc_hash_sha512_digest(BYTES("abc"), &wide));
    TRY(lc_hash_sha3_256_digest(BYTES("abc"), &sha3));
    TRY(lc_hash_blake3_digest(BYTES("abc"), &blake3));

    if (sizeof digest.bytes != LC_HASH_DIGEST_LEN || sizeof wide.bytes != 64) {
        fprintf(stderr, TASK ": unexpected digest sizes\n");
        result = 1;
        goto cleanup;
    }
    if (expect_prefix("sha-256", digest.bytes, 0xba7816bfu) != 0 ||
        expect_prefix("sha-256 (explicit)", sha256.bytes, 0xba7816bfu) != 0 ||
        prefix(other.bytes) == 0xba7816bfu ||
        expect_prefix("sha-512", wide.bytes, 0xddaf35a1u) != 0 ||
        expect_prefix("sha3-256", sha3.bytes, 0x3a985da7u) != 0 ||
        expect_prefix("blake3", blake3.bytes, 0x6437b3acu) != 0) {
        result = 1;
        goto cleanup;
    }
    /* A prefix of a digest, for display: the first four bytes. */
    printf(TASK ": sha-256 starts with %08x\n", (unsigned)prefix(digest.bytes));
    printf(TASK ": ok\n");

cleanup:
    return result;
}
