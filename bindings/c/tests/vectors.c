/* Runs every case of a cross-language vector file through the C ABI: the primitives file
 * (D63), the session file (D78), the MLS file (D97), the pairing file and the signature and MAC
 * file, with one op table for all five.
 *
 *   vectors <path to cross_language_v1.txt, session_cross_language_v1.txt,
 *            mls_cross_language_v1.txt, pairing_cross_language_v1.txt or
 *            sign_mac_cross_language_v1.txt>
 *
 * Every non-comment line is one case: `<op> <case-id> <arg>... <expect>`. The runner fails
 * on an unknown op, a wrong token count, a mismatch, and when the number of cases it ran
 * differs from the number of non-comment lines. Round trips (`rt_*`) draw their keys and
 * randomness from the library's own generator through the ABI. It prints `cases: N` and
 * exits 0 only when every line passed.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "lunecrypto.h"

#define MAX_TOKENS 12
#define MAX_ALLOCS 24
#define CANARY 0xA5

typedef struct {
    const char *op;
    const char *id;
    char *args[MAX_TOKENS];
    int nargs;
    const char *expect;
    void *allocs[MAX_ALLOCS];
    int nallocs;
} Case;

static int fail(const Case *c, const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "FAIL %s %s: ", c->op, c->id);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    return 1;
}

/* A buffer freed when the case ends. NULL when out of memory or slots (the caller fails). */
static uint8_t *track(Case *c, size_t n) {
    uint8_t *p;
    if (c->nallocs >= MAX_ALLOCS) {
        return NULL;
    }
    p = malloc(n == 0 ? 1 : n);
    if (p != NULL) {
        c->allocs[c->nallocs++] = p;
    }
    return p;
}

static void release(Case *c) {
    int i;
    for (i = 0; i < c->nallocs; i++) {
        free(c->allocs[i]);
    }
    c->nallocs = 0;
}

static int hex_val(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    return -1;
}

/* Lowercase hex to bytes; `-` is no bytes (NULL, 0). */
static int decode(Case *c, const char *tok, uint8_t **out, size_t *len) {
    size_t n, i;
    uint8_t *p;
    if (strcmp(tok, "-") == 0) {
        *out = NULL;
        *len = 0;
        return 0;
    }
    n = strlen(tok);
    if (n == 0 || n % 2 != 0) {
        return fail(c, "bad hex token of length %zu", n);
    }
    p = track(c, n / 2);
    if (p == NULL) {
        return fail(c, "out of memory");
    }
    for (i = 0; i < n / 2; i++) {
        int hi = hex_val(tok[2 * i]);
        int lo = hex_val(tok[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return fail(c, "bad hex digit");
        }
        p[i] = (uint8_t)(hi * 16 + lo);
    }
    *out = p;
    *len = n / 2;
    return 0;
}

static int want_args(const Case *c, int n) {
    if (c->nargs != n) {
        return fail(c, "%d arguments, want %d", c->nargs, n);
    }
    return 0;
}

static int arg_bytes(Case *c, int i, uint8_t **p, size_t *n) {
    if (i >= c->nargs) {
        return fail(c, "missing argument %d", i);
    }
    return decode(c, c->args[i], p, n);
}

/* A typed key struct: the argument must have exactly `size` bytes. */
static int arg_struct(Case *c, int i, void *dst, size_t size) {
    uint8_t *p;
    size_t n;
    if (arg_bytes(c, i, &p, &n)) {
        return 1;
    }
    if (n != size) {
        return fail(c, "argument %d has %zu bytes, want %zu", i, n, size);
    }
    memcpy(dst, p, size);
    return 0;
}

static int arg_size(Case *c, int i, size_t *n) {
    char *end;
    unsigned long long v;
    if (i >= c->nargs) {
        return fail(c, "missing argument %d", i);
    }
    v = strtoull(c->args[i], &end, 10);
    if (*c->args[i] == '\0' || *end != '\0') {
        return fail(c, "argument %d is not a decimal", i);
    }
    *n = (size_t)v;
    return 0;
}

static int in_range(const Case *c, int status) {
    if (status < 0 || status > 3) {
        return fail(c, "status %d is outside {0, 1, 2, 3}", status);
    }
    return 0;
}

/* The expectation is an error: `ERR:<code>`. Returns 1 when it is, with the code. */
static int expects_error(const char *expect, int *code) {
    if (strncmp(expect, "ERR:", 4) != 0) {
        return 0;
    }
    *code = atoi(expect + 4);
    return 1;
}

static int check_status(const Case *c, int status) {
    int code;
    if (in_range(c, status)) {
        return 1;
    }
    if (expects_error(c->expect, &code)) {
        if (status != code) {
            return fail(c, "expected %s, got status %d", c->expect, status);
        }
        return 0;
    }
    if (strcmp(c->expect, "OK") != 0) {
        return fail(c, "a status op expects OK or ERR:n, not %s", c->expect);
    }
    if (status != 0) {
        return fail(c, "expected OK, got status %d", status);
    }
    return 0;
}

static int check_bytes(Case *c, int status, const uint8_t *got, size_t got_len) {
    int code;
    uint8_t *want;
    size_t want_len;
    if (in_range(c, status)) {
        return 1;
    }
    if (expects_error(c->expect, &code)) {
        if (status != code) {
            return fail(c, "expected %s, got status %d", c->expect, status);
        }
        return 0;
    }
    if (status != 0) {
        return fail(c, "expected bytes, got status %d", status);
    }
    if (decode(c, c->expect, &want, &want_len)) {
        return 1;
    }
    if (want_len != got_len || (got_len > 0 && memcmp(want, got, got_len) != 0)) {
        return fail(c, "output differs (%zu bytes, expected %zu)", got_len, want_len);
    }
    return 0;
}

/* Library-sized output: on a rejected input the length is reset and nothing is written. */
static int check_out(Case *c, int status, const uint8_t *out, size_t out_len, size_t cap) {
    size_t i;
    if (status == LC_ERROR_REJECTED) {
        if (out_len != 0) {
            return fail(c, "*out_len is %zu after a rejection, want 0", out_len);
        }
        for (i = 0; i < cap; i++) {
            if (out[i] != CANARY) {
                return fail(c, "output written on failure");
            }
        }
    }
    return check_bytes(c, status, out, out_len);
}

static int bytes_equal(const void *a, const void *b, size_t n) {
    return n == 0 || memcmp(a, b, n) == 0;
}

/* ---------------------------------------------------------------------------------------
 * Deterministic ops
 * ------------------------------------------------------------------------------------- */

#define AEAD_OPEN_OP(NAME, KEYT, FN)                                                        \
    static int NAME(Case *c) {                                                              \
        KEYT key;                                                                           \
        uint8_t *box, *aad, *out;                                                           \
        size_t box_len, aad_len, out_len;                                                   \
        int status, rc;                                                                     \
        if (want_args(c, 3) || arg_struct(c, 0, &key, sizeof key) ||                        \
            arg_bytes(c, 1, &box, &box_len) || arg_bytes(c, 2, &aad, &aad_len)) {           \
            return 1;                                                                       \
        }                                                                                   \
        out = track(c, box_len);                                                            \
        if (out == NULL) {                                                                  \
            return fail(c, "out of memory");                                                \
        }                                                                                   \
        memset(out, CANARY, box_len);                                                       \
        out_len = box_len;                                                                  \
        status = FN(&key, box, box_len, aad, aad_len, out, &out_len);                       \
        rc = check_out(c, status, out, out_len, box_len);                                   \
        lc_wipe(&key, sizeof key);                                                          \
        return rc;                                                                          \
    }

AEAD_OPEN_OP(op_aead_open, lc_aead_key_t, lc_aead_open)
AEAD_OPEN_OP(op_aead_xchacha20poly1305_open, lc_aead_xchacha20poly1305_key_t,
             lc_aead_xchacha20poly1305_open)
AEAD_OPEN_OP(op_aead_aes256gcm_open, lc_aead_aes256gcm_key_t, lc_aead_aes256gcm_open)

#define HASH_OP(NAME, OUTT, FN)                                                             \
    static int NAME(Case *c) {                                                              \
        OUTT out;                                                                           \
        uint8_t *data;                                                                      \
        size_t data_len;                                                                    \
        if (want_args(c, 1) || arg_bytes(c, 0, &data, &data_len)) {                         \
            return 1;                                                                       \
        }                                                                                   \
        memset(&out, CANARY, sizeof out);                                                   \
        return check_bytes(c, FN(data, data_len, &out), out.bytes, sizeof out.bytes);       \
    }

HASH_OP(op_hash_digest, lc_hash_digest_t, lc_hash_digest)
HASH_OP(op_hash_sha256_digest, lc_hash_sha256_digest_t, lc_hash_sha256_digest)
HASH_OP(op_hash_sha512_digest, lc_hash_sha512_digest_t, lc_hash_sha512_digest)
HASH_OP(op_hash_sha3_256_digest, lc_hash_sha3_256_digest_t, lc_hash_sha3_256_digest)
HASH_OP(op_hash_blake3_digest, lc_hash_blake3_digest_t, lc_hash_blake3_digest)

#define MAC_OPS(PRE, TAGT)                                                                  \
    static int op_##PRE##_compute(Case *c) {                                                \
        TAGT tag;                                                                           \
        uint8_t *key, *data;                                                                \
        size_t key_len, data_len;                                                           \
        if (want_args(c, 2) || arg_bytes(c, 0, &key, &key_len) ||                           \
            arg_bytes(c, 1, &data, &data_len)) {                                            \
            return 1;                                                                       \
        }                                                                                   \
        memset(&tag, CANARY, sizeof tag);                                                   \
        return check_bytes(c, lc_##PRE##_compute(key, key_len, data, data_len, &tag),       \
                           tag.bytes, sizeof tag.bytes);                                    \
    }                                                                                       \
    static int op_##PRE##_verify(Case *c) {                                                 \
        uint8_t *key, *data, *tag;                                                          \
        size_t key_len, data_len, tag_len;                                                  \
        if (want_args(c, 3) || arg_bytes(c, 0, &key, &key_len) ||                           \
            arg_bytes(c, 1, &data, &data_len) || arg_bytes(c, 2, &tag, &tag_len)) {         \
            return 1;                                                                       \
        }                                                                                   \
        return check_status(c, lc_##PRE##_verify(key, key_len, data, data_len, tag,         \
                                                 tag_len));                                 \
    }

MAC_OPS(mac, lc_mac_tag_t)
MAC_OPS(mac_hmac_sha256, lc_mac_hmac_sha256_tag_t)
MAC_OPS(mac_hmac_sha512, lc_mac_hmac_sha512_tag_t)
MAC_OPS(mac_legacy_hmac_sha1, lc_mac_legacy_hmac_sha1_tag_t)

/* A caller-sized output of `len` bytes: kdf_derive and kdf_hkdf_sha256_derive. */
#define KDF_DERIVE_OP(NAME, FN)                                                             \
    static int NAME(Case *c) {                                                              \
        uint8_t *ikm, *salt, *info, *out;                                                   \
        size_t ikm_len, salt_len, info_len, len;                                            \
        if (want_args(c, 4) || arg_bytes(c, 0, &ikm, &ikm_len) ||                           \
            arg_bytes(c, 1, &salt, &salt_len) || arg_bytes(c, 2, &info, &info_len) ||       \
            arg_size(c, 3, &len)) {                                                         \
            return 1;                                                                       \
        }                                                                                   \
        out = track(c, len);                                                                \
        if (out == NULL) {                                                                  \
            return fail(c, "out of memory");                                                \
        }                                                                                   \
        memset(out, CANARY, len);                                                           \
        return check_bytes(c, FN(ikm, ikm_len, salt, salt_len, info, info_len, out, len),   \
                           out, len);                                                       \
    }

KDF_DERIVE_OP(op_kdf_derive, lc_kdf_derive)
KDF_DERIVE_OP(op_kdf_hkdf_sha256_derive, lc_kdf_hkdf_sha256_derive)

static int op_kdf_hkdf_sha256_extract(Case *c) {
    lc_kdf_hkdf_sha256_prk_t prk;
    uint8_t *ikm, *salt;
    size_t ikm_len, salt_len;
    int rc;
    if (want_args(c, 2) || arg_bytes(c, 0, &ikm, &ikm_len) || arg_bytes(c, 1, &salt, &salt_len)) {
        return 1;
    }
    memset(&prk, CANARY, sizeof prk);
    rc = check_bytes(c, lc_kdf_hkdf_sha256_extract(ikm, ikm_len, salt, salt_len, &prk),
                     prk.bytes, sizeof prk.bytes);
    lc_wipe(&prk, sizeof prk);
    return rc;
}

static int op_kdf_hkdf_sha256_expand(Case *c) {
    lc_kdf_hkdf_sha256_prk_t prk;
    uint8_t *info, *out;
    size_t info_len, len;
    int rc;
    if (want_args(c, 3) || arg_struct(c, 0, &prk, sizeof prk) ||
        arg_bytes(c, 1, &info, &info_len) || arg_size(c, 2, &len)) {
        return 1;
    }
    out = track(c, len);
    if (out == NULL) {
        return fail(c, "out of memory");
    }
    memset(out, CANARY, len);
    rc = check_bytes(c, lc_kdf_hkdf_sha256_expand(&prk, info, info_len, out, len), out, len);
    lc_wipe(&prk, sizeof prk);
    return rc;
}

#define PASSWORD_VERIFY_OP(NAME, FN)                                                        \
    static int NAME(Case *c) {                                                              \
        uint8_t *password, *phc;                                                            \
        size_t password_len, phc_len;                                                       \
        if (want_args(c, 2) || arg_bytes(c, 0, &password, &password_len) ||                 \
            arg_bytes(c, 1, &phc, &phc_len)) {                                              \
            return 1;                                                                       \
        }                                                                                   \
        return check_status(c, FN(password, password_len, phc, phc_len));                   \
    }

PASSWORD_VERIFY_OP(op_password_verify, lc_password_verify)
PASSWORD_VERIFY_OP(op_password_argon2id_verify, lc_password_argon2id_verify)

/* verifying_key and verify for one signature scheme (and ed25519's deterministic sign). */
#define SIGN_OPS(PRE, SKT, VKT)                                                             \
    static int op_##PRE##_verifying_key(Case *c) {                                          \
        SKT sk;                                                                             \
        VKT vk;                                                                             \
        int rc;                                                                             \
        if (want_args(c, 1) || arg_struct(c, 0, &sk, sizeof sk)) {                          \
            return 1;                                                                       \
        }                                                                                   \
        memset(&vk, CANARY, sizeof vk);                                                     \
        rc = check_bytes(c, lc_##PRE##_verifying_key(&sk, &vk), vk.bytes, sizeof vk.bytes); \
        lc_wipe(&sk, sizeof sk);                                                            \
        return rc;                                                                          \
    }                                                                                       \
    static int op_##PRE##_verify(Case *c) {                                                 \
        VKT vk;                                                                             \
        uint8_t *msg, *sig;                                                                 \
        size_t msg_len, sig_len;                                                            \
        if (want_args(c, 3) || arg_struct(c, 0, &vk, sizeof vk) ||                          \
            arg_bytes(c, 1, &msg, &msg_len) || arg_bytes(c, 2, &sig, &sig_len)) {           \
            return 1;                                                                       \
        }                                                                                   \
        return check_status(c, lc_##PRE##_verify(&vk, msg, msg_len, sig, sig_len));         \
    }

SIGN_OPS(sign, lc_sign_signing_key_t, lc_sign_verifying_key_t)
SIGN_OPS(sign_mldsa65, lc_sign_mldsa65_signing_key_t, lc_sign_mldsa65_verifying_key_t)
SIGN_OPS(sign_mldsa87, lc_sign_mldsa87_signing_key_t, lc_sign_mldsa87_verifying_key_t)
SIGN_OPS(sign_ed25519, lc_sign_ed25519_signing_key_t, lc_sign_ed25519_verifying_key_t)
SIGN_OPS(sign_mldsa44, lc_sign_mldsa44_signing_key_t, lc_sign_mldsa44_verifying_key_t)

static int op_sign_ed25519_sign(Case *c) {
    lc_sign_ed25519_signing_key_t sk;
    uint8_t *msg;
    uint8_t sig[LC_SIGN_ED25519_SIGNATURE_LEN];
    size_t msg_len, sig_len = sizeof sig;
    int rc;
    if (want_args(c, 2) || arg_struct(c, 0, &sk, sizeof sk) || arg_bytes(c, 1, &msg, &msg_len)) {
        return 1;
    }
    memset(sig, CANARY, sizeof sig);
    rc = check_out(c, lc_sign_ed25519_sign(&sk, msg, msg_len, sig, &sig_len), sig, sig_len,
                   sizeof sig);
    lc_wipe(&sk, sizeof sk);
    return rc;
}

#define KEM_OPS(PRE, DKT, EKT, SST)                                                         \
    static int op_##PRE##_encapsulation_key(Case *c) {                                      \
        DKT dk;                                                                             \
        EKT ek;                                                                             \
        int rc;                                                                             \
        if (want_args(c, 1) || arg_struct(c, 0, &dk, sizeof dk)) {                          \
            return 1;                                                                       \
        }                                                                                   \
        memset(&ek, CANARY, sizeof ek);                                                     \
        rc = check_bytes(c, lc_##PRE##_encapsulation_key(&dk, &ek), ek.bytes,               \
                         sizeof ek.bytes);                                                  \
        lc_wipe(&dk, sizeof dk);                                                            \
        return rc;                                                                          \
    }                                                                                       \
    static int op_##PRE##_decapsulate(Case *c) {                                            \
        DKT dk;                                                                             \
        SST ss;                                                                             \
        uint8_t *ct;                                                                        \
        size_t ct_len;                                                                      \
        int rc;                                                                             \
        if (want_args(c, 2) || arg_struct(c, 0, &dk, sizeof dk) ||                          \
            arg_bytes(c, 1, &ct, &ct_len)) {                                                \
            return 1;                                                                       \
        }                                                                                   \
        memset(&ss, CANARY, sizeof ss);                                                     \
        rc = check_bytes(c, lc_##PRE##_decapsulate(&dk, ct, ct_len, &ss), ss.bytes,         \
                         sizeof ss.bytes);                                                  \
        lc_wipe(&dk, sizeof dk);                                                            \
        lc_wipe(&ss, sizeof ss);                                                            \
        return rc;                                                                          \
    }

KEM_OPS(kem, lc_kem_decapsulation_key_t, lc_kem_encapsulation_key_t, lc_kem_shared_secret_t)
KEM_OPS(kem_xwing, lc_kem_xwing_decapsulation_key_t, lc_kem_xwing_encapsulation_key_t,
        lc_kem_xwing_shared_secret_t)
KEM_OPS(kem_mlkem768, lc_kem_mlkem768_decapsulation_key_t,
        lc_kem_mlkem768_encapsulation_key_t, lc_kem_mlkem768_shared_secret_t)
KEM_OPS(kem_mlkem1024, lc_kem_mlkem1024_decapsulation_key_t,
        lc_kem_mlkem1024_encapsulation_key_t, lc_kem_mlkem1024_shared_secret_t)

static int op_kex_public_key(Case *c) {
    lc_kex_secret_key_t sk;
    lc_kex_public_key_t pk;
    int rc;
    if (want_args(c, 1) || arg_struct(c, 0, &sk, sizeof sk)) {
        return 1;
    }
    memset(&pk, CANARY, sizeof pk);
    rc = check_bytes(c, lc_kex_public_key(&sk, &pk), pk.bytes, sizeof pk.bytes);
    lc_wipe(&sk, sizeof sk);
    return rc;
}

static int op_kex_respond(Case *c) {
    lc_kex_secret_key_t sk;
    lc_kex_shared_key_t shared;
    uint8_t *message, *context;
    size_t message_len, context_len;
    int rc;
    if (want_args(c, 3) || arg_struct(c, 0, &sk, sizeof sk) ||
        arg_bytes(c, 1, &message, &message_len) || arg_bytes(c, 2, &context, &context_len)) {
        return 1;
    }
    memset(&shared, CANARY, sizeof shared);
    rc = check_bytes(c, lc_kex_respond(&sk, message, message_len, context, context_len, &shared),
                     shared.bytes, sizeof shared.bytes);
    lc_wipe(&sk, sizeof sk);
    lc_wipe(&shared, sizeof shared);
    return rc;
}

static int op_kex_x25519_public_key(Case *c) {
    lc_kex_x25519_secret_key_t sk;
    lc_kex_x25519_public_key_t pk;
    int rc;
    if (want_args(c, 1) || arg_struct(c, 0, &sk, sizeof sk)) {
        return 1;
    }
    memset(&pk, CANARY, sizeof pk);
    rc = check_bytes(c, lc_kex_x25519_public_key(&sk, &pk), pk.bytes, sizeof pk.bytes);
    lc_wipe(&sk, sizeof sk);
    return rc;
}

static int op_kex_x25519_diffie_hellman(Case *c) {
    lc_kex_x25519_secret_key_t sk;
    lc_kex_x25519_public_key_t peer;
    lc_kex_x25519_shared_secret_t shared;
    int rc;
    if (want_args(c, 2) || arg_struct(c, 0, &sk, sizeof sk) ||
        arg_struct(c, 1, &peer, sizeof peer)) {
        return 1;
    }
    memset(&shared, CANARY, sizeof shared);
    rc = check_bytes(c, lc_kex_x25519_diffie_hellman(&sk, &peer, &shared), shared.bytes,
                     sizeof shared.bytes);
    lc_wipe(&sk, sizeof sk);
    lc_wipe(&shared, sizeof shared);
    return rc;
}

static int op_sealed_public_key(Case *c) {
    lc_sealed_secret_key_t sk;
    lc_sealed_public_key_t pk;
    int rc;
    if (want_args(c, 1) || arg_struct(c, 0, &sk, sizeof sk)) {
        return 1;
    }
    memset(&pk, CANARY, sizeof pk);
    rc = check_bytes(c, lc_sealed_public_key(&sk, &pk), pk.bytes, sizeof pk.bytes);
    lc_wipe(&sk, sizeof sk);
    return rc;
}

static int op_sealed_open(Case *c) {
    lc_sealed_secret_key_t sk;
    uint8_t *box, *aad, *out;
    size_t box_len, aad_len, out_len;
    int status, rc;
    if (want_args(c, 3) || arg_struct(c, 0, &sk, sizeof sk) ||
        arg_bytes(c, 1, &box, &box_len) || arg_bytes(c, 2, &aad, &aad_len)) {
        return 1;
    }
    out = track(c, box_len);
    if (out == NULL) {
        return fail(c, "out of memory");
    }
    memset(out, CANARY, box_len);
    out_len = box_len;
    status = lc_sealed_open(&sk, box, box_len, aad, aad_len, out, &out_len);
    rc = check_out(c, status, out, out_len, box_len);
    lc_wipe(&sk, sizeof sk);
    return rc;
}

/* The message text of an error code as hex, or `-` for a code without one. */
static int op_error_message(Case *c) {
    const char *text;
    char *end;
    long code;
    char *hex;
    size_t n, i;
    int rc;
    if (want_args(c, 1)) {
        return 1;
    }
    code = strtol(c->args[0], &end, 10);
    if (*c->args[0] == '\0' || *end != '\0') {
        return fail(c, "argument 0 is not a decimal");
    }
    text = lc_error_message((int32_t)code);
    if (text == NULL) {
        return strcmp(c->expect, "-") == 0 ? 0 : fail(c, "no message, expected %s", c->expect);
    }
    n = strlen(text);
    hex = malloc(2 * n + 1);
    if (hex == NULL) {
        return fail(c, "out of memory");
    }
    for (i = 0; i < n; i++) {
        sprintf(hex + 2 * i, "%02x", (unsigned)(unsigned char)text[i]);
    }
    rc = strcmp(hex, c->expect) == 0 ? 0 : fail(c, "message hex %s, expected %s", hex, c->expect);
    free(hex);
    return rc;
}

/* ---- sessions (D78) ---------------------------------------------------------------- */

static int op_session_bundle_identity(Case *c) {
    lc_session_identity_key_t key;
    uint8_t *bundle;
    size_t bundle_len;
    if (want_args(c, 1) || arg_bytes(c, 0, &bundle, &bundle_len)) {
        return 1;
    }
    memset(&key, CANARY, sizeof key);
    return check_bytes(c, lc_session_bundle_identity_key(bundle, bundle_len, &key), key.bytes,
                       sizeof key.bytes);
}

/* The identity key is a 65-byte C struct: an argument of another length cannot be passed at
 * all, so the line must expect ERR:1 (the type itself refuses it, as IdentityKey::from_bytes
 * does in Rust). Every 65-byte argument goes through the ABI. */
static int op_session_identity_fingerprint(Case *c) {
    lc_session_identity_key_t key;
    lc_session_fingerprint_t fp;
    uint8_t *raw;
    size_t raw_len;
    int code;
    if (want_args(c, 1) || arg_bytes(c, 0, &raw, &raw_len)) {
        return 1;
    }
    if (raw_len != sizeof key.bytes) {
        if (expects_error(c->expect, &code) && code == LC_ERROR_REJECTED) {
            return 0;
        }
        return fail(c, "a %zu-byte identity key cannot be a C struct; expected ERR:1, not %s",
                    raw_len, c->expect);
    }
    memcpy(key.bytes, raw, sizeof key.bytes);
    memset(&fp, CANARY, sizeof fp);
    return check_bytes(c, lc_session_identity_fingerprint(&key, &fp), fp.bytes, sizeof fp.bytes);
}

static int op_session_message_session_id(Case *c) {
    lc_session_id_t id;
    uint8_t *msg;
    size_t msg_len;
    if (want_args(c, 1) || arg_bytes(c, 0, &msg, &msg_len)) {
        return 1;
    }
    memset(&id, CANARY, sizeof id);
    return check_bytes(c, lc_session_message_session_id(msg, msg_len, &id), id.bytes,
                       sizeof id.bytes);
}

/* Account::import, then accept; the plaintext buffer has the bound R = message length. */
static int op_session_account_accept(Case *c) {
    lc_aead_key_t key;
    lc_session_account_t *account = NULL;
    lc_session_t *session = NULL;
    lc_session_identity_key_t peer;
    uint8_t *env, *msg, *out;
    size_t env_len, msg_len, out_len;
    int status, rc;
    if (want_args(c, 3) || arg_bytes(c, 0, &env, &env_len) ||
        arg_struct(c, 1, &key, sizeof key) || arg_bytes(c, 2, &msg, &msg_len)) {
        return 1;
    }
    out = track(c, msg_len);
    if (out == NULL) {
        return fail(c, "out of memory");
    }
    memset(out, CANARY, msg_len);
    out_len = msg_len;
    status = lc_session_account_import(&key, env, env_len, &account);
    if (status == LC_OK) {
        status = lc_session_account_accept(account, msg, msg_len, &session, &peer, out, &out_len);
        rc = check_out(c, status, out, out_len, msg_len);
    } else {
        rc = check_status(c, status);
    }
    lc_session_free(session);
    lc_session_account_free(account);
    lc_wipe(&key, sizeof key);
    return rc;
}

/* Session::import, then decrypt; the plaintext buffer has the bound R = message length. */
static int op_session_decrypt(Case *c) {
    lc_aead_key_t key;
    lc_session_t *session = NULL;
    uint8_t *env, *msg, *out;
    size_t env_len, msg_len, out_len;
    int status, rc;
    if (want_args(c, 3) || arg_bytes(c, 0, &env, &env_len) ||
        arg_struct(c, 1, &key, sizeof key) || arg_bytes(c, 2, &msg, &msg_len)) {
        return 1;
    }
    out = track(c, msg_len);
    if (out == NULL) {
        return fail(c, "out of memory");
    }
    memset(out, CANARY, msg_len);
    out_len = msg_len;
    status = lc_session_import(&key, env, env_len, &session);
    if (status == LC_OK) {
        status = lc_session_decrypt(session, msg, msg_len, out, &out_len);
        rc = check_out(c, status, out, out_len, msg_len);
    } else {
        rc = check_status(c, status);
    }
    lc_session_free(session);
    lc_wipe(&key, sizeof key);
    return rc;
}

/* ---- MLS (D97) --------------------------------------------------------------------- */

/* Reads output `i` of a client (group NULL) or a group: a size query, then the exact read.
 * `*out` is malloc'd (caller wipes and frees). Returns 0 on success. */
static int mls_read(const lc_mls_client_t *client, const lc_mls_group_t *group, size_t i,
                    uint8_t **out, size_t *out_len) {
    size_t len = 0;
    int s = client != NULL ? lc_mls_client_output(client, i, NULL, &len)
                           : lc_mls_group_output(group, i, NULL, &len);
    *out = NULL;
    if (s != LC_ERROR_INVALID_PARAMETER || len == 0) {
        return 1;
    }
    *out = malloc(len);
    if (*out == NULL) {
        return 1;
    }
    *out_len = len;
    s = client != NULL ? lc_mls_client_output(client, i, *out, out_len)
                       : lc_mls_group_output(group, i, *out, out_len);
    if (s != LC_OK || *out_len != len) {
        free(*out);
        *out = NULL;
        return 1;
    }
    return 0;
}

static int op_mls_member_fingerprint(Case *c) {
    uint8_t key[32], fp[32], *identity;
    size_t identity_len;
    if (want_args(c, 2) || arg_bytes(c, 0, &identity, &identity_len) ||
        arg_struct(c, 1, key, sizeof key)) {
        return 1;
    }
    memset(fp, CANARY, sizeof fp);
    return check_bytes(c, lc_mls_member_fingerprint(identity, identity_len,
                                                    (const uint8_t(*)[32])&key, &fp),
                       fp, sizeof fp);
}

static int op_mls_key_package_info(Case *c) {
    lc_mls_key_package_info_t info;
    uint8_t *kp;
    size_t kp_len;
    if (want_args(c, 1) || arg_bytes(c, 0, &kp, &kp_len)) {
        return 1;
    }
    memset(&info, CANARY, sizeof info);
    return check_bytes(c, lc_mls_parse_key_package(kp, kp_len, &info), info.fingerprint,
                       sizeof info.fingerprint);
}

/* Group import, then process: an application message gives its plaintext, a commit is
 * merged with no verified fingerprints and gives the new epoch authenticator, a proposal is
 * a refusal. A store key that is not 32 bytes cannot be a C struct: the line must expect
 * ERR:1, as aead::Key::try_from_slice refuses it in Rust. */
static int op_mls_group_process(Case *c) {
    lc_aead_key_t key;
    lc_mls_group_t *group = NULL;
    lc_mls_processed_t kind = 0;
    uint8_t *env, *raw_key, *msg, *out = NULL, auth[64];
    size_t env_len, raw_key_len, msg_len, out_len = 0, auth_len = sizeof auth;
    int status, rc, code;
    if (want_args(c, 3) || arg_bytes(c, 0, &env, &env_len) ||
        arg_bytes(c, 1, &raw_key, &raw_key_len) || arg_bytes(c, 2, &msg, &msg_len)) {
        return 1;
    }
    if (raw_key_len != sizeof key.bytes) {
        if (expects_error(c->expect, &code) && code == LC_ERROR_REJECTED) {
            return 0;
        }
        return fail(c, "a %zu-byte store key cannot be a C struct; expected ERR:1, not %s",
                    raw_key_len, c->expect);
    }
    memcpy(key.bytes, raw_key, sizeof key.bytes);
    status = lc_mls_group_import(&key, env, env_len, &group);
    if (status == LC_OK) {
        status = lc_mls_group_process(group, msg, msg_len, &kind);
    }
    if (status != LC_OK) {
        rc = check_status(c, status);
    } else if (kind == LC_MLS_PROCESSED_APPLICATION) {
        if (mls_read(NULL, group, 0, &out, &out_len)) {
            rc = fail(c, "the plaintext could not be read from the outbox");
        } else {
            rc = check_bytes(c, LC_OK, out, out_len);
        }
    } else if (kind == LC_MLS_PROCESSED_COMMIT) {
        status = lc_mls_group_merge_staged(group, NULL, 0);
        if (status == LC_OK) {
            status = lc_mls_group_epoch_authenticator(group, auth, &auth_len);
        }
        rc = check_bytes(c, status, auth, status == LC_OK ? auth_len : 0);
    } else {
        rc = check_status(c, LC_ERROR_REJECTED);
    }
    if (out != NULL) {
        lc_wipe(out, out_len);
        free(out);
    }
    lc_mls_group_free(group);
    lc_wipe(&key, sizeof key);
    return rc;
}

/* ---------------------------------------------------------------------------------------
 * Round trips: keys and randomness come from the library through the ABI
 * ------------------------------------------------------------------------------------- */

static int need_ok(const Case *c, int status, const char *what) {
    if (in_range(c, status)) {
        return 1;
    }
    if (status != 0) {
        return fail(c, "%s failed with status %d", what, status);
    }
    return 0;
}

static int need_status(const Case *c, int status, int want, const char *what) {
    if (in_range(c, status)) {
        return 1;
    }
    if (status != want) {
        return fail(c, "%s: status %d, want %d", what, status, want);
    }
    return 0;
}

#define RT_AEAD_OP(NAME, KEYT, GEN, SEAL, OPEN, OVERHEAD)                                   \
    static int NAME(Case *c) {                                                              \
        KEYT key;                                                                           \
        uint8_t *pt, *aad, *box, *opened;                                                   \
        size_t pt_len, aad_len, box_len, cap, opened_len;                                   \
        int rc = 1;                                                                         \
        if (want_args(c, 2) || arg_bytes(c, 0, &pt, &pt_len) ||                             \
            arg_bytes(c, 1, &aad, &aad_len)) {                                              \
            return 1;                                                                       \
        }                                                                                   \
        cap = pt_len + (OVERHEAD);                                                          \
        box = track(c, cap);                                                                \
        opened = track(c, pt_len);                                                          \
        if (box == NULL || opened == NULL) {                                                \
            return fail(c, "out of memory");                                                \
        }                                                                                   \
        if (need_ok(c, GEN(&key), "generate_key")) {                                        \
            return 1;                                                                       \
        }                                                                                   \
        box_len = cap;                                                                      \
        if (need_ok(c, SEAL(&key, pt, pt_len, aad, aad_len, box, &box_len), "seal")) {      \
            goto done;                                                                      \
        }                                                                                   \
        if (box_len != cap) {                                                               \
            fail(c, "box is %zu bytes, want %zu", box_len, cap);                            \
            goto done;                                                                      \
        }                                                                                   \
        opened_len = pt_len;                                                                \
        if (need_ok(c, OPEN(&key, box, box_len, aad, aad_len, opened, &opened_len), "open")) { \
            goto done;                                                                      \
        }                                                                                   \
        if (opened_len != pt_len || !bytes_equal(opened, pt, pt_len)) {                     \
            fail(c, "the opened plaintext differs");                                        \
            goto done;                                                                      \
        }                                                                                   \
        box[box_len - 1] ^= 1;                                                              \
        opened_len = pt_len;                                                                \
        if (need_status(c, OPEN(&key, box, box_len, aad, aad_len, opened, &opened_len),     \
                        LC_ERROR_REJECTED, "open of a flipped tag")) {                      \
            goto done;                                                                      \
        }                                                                                   \
        if (opened_len != 0) {                                                              \
            fail(c, "*out_len is %zu after a rejection", opened_len);                       \
            goto done;                                                                      \
        }                                                                                   \
        rc = 0;                                                                             \
    done:                                                                                   \
        lc_wipe(&key, sizeof key);                                                          \
        return rc;                                                                          \
    }

RT_AEAD_OP(op_rt_aead, lc_aead_key_t, lc_aead_generate_key, lc_aead_seal, lc_aead_open,
           LC_AEAD_OVERHEAD)
RT_AEAD_OP(op_rt_aead_xchacha20poly1305, lc_aead_xchacha20poly1305_key_t,
           lc_aead_xchacha20poly1305_generate_key, lc_aead_xchacha20poly1305_seal,
           lc_aead_xchacha20poly1305_open, LC_AEAD_XCHACHA20POLY1305_OVERHEAD)
RT_AEAD_OP(op_rt_aead_aes256gcm, lc_aead_aes256gcm_key_t, lc_aead_aes256gcm_generate_key,
           lc_aead_aes256gcm_seal, lc_aead_aes256gcm_open, LC_AEAD_AES256GCM_OVERHEAD)

#define RT_MAC_OP(NAME, PRE, TAGT, KEYLEN)                                                  \
    static int NAME(Case *c) {                                                              \
        uint8_t key[KEYLEN];                                                                \
        size_t key_len = sizeof key;                                                        \
        TAGT tag;                                                                           \
        uint8_t *data;                                                                      \
        size_t data_len;                                                                    \
        int rc = 1;                                                                         \
        if (want_args(c, 1) || arg_bytes(c, 0, &data, &data_len)) {                         \
            return 1;                                                                       \
        }                                                                                   \
        if (need_ok(c, lc_##PRE##_generate_key(key, &key_len), "generate_key")) {           \
            return 1;                                                                       \
        }                                                                                   \
        if (key_len != sizeof key) {                                                        \
            fail(c, "generated key is %zu bytes", key_len);                                 \
            goto done;                                                                      \
        }                                                                                   \
        if (need_ok(c, lc_##PRE##_compute(key, key_len, data, data_len, &tag), "compute") ||\
            need_ok(c, lc_##PRE##_verify(key, key_len, data, data_len, tag.bytes,           \
                                         sizeof tag.bytes),                                 \
                    "verify")) {                                                            \
            goto done;                                                                      \
        }                                                                                   \
        tag.bytes[sizeof tag.bytes - 1] ^= 1;                                               \
        if (need_status(c, lc_##PRE##_verify(key, key_len, data, data_len, tag.bytes,       \
                                             sizeof tag.bytes),                             \
                        LC_ERROR_REJECTED, "verify of a flipped tag")) {                    \
            goto done;                                                                      \
        }                                                                                   \
        rc = 0;                                                                             \
    done:                                                                                   \
        lc_wipe(key, sizeof key);                                                           \
        return rc;                                                                          \
    }

RT_MAC_OP(op_rt_mac, mac, lc_mac_tag_t, LC_MAC_GENERATED_KEY_LEN)
RT_MAC_OP(op_rt_mac_hmac_sha256, mac_hmac_sha256, lc_mac_hmac_sha256_tag_t,
          LC_MAC_HMAC_SHA256_GENERATED_KEY_LEN)

#define RT_PASSWORD_OP(NAME, HASH, VERIFY)                                                  \
    static int NAME(Case *c) {                                                              \
        uint8_t *pw, *other;                                                                \
        size_t pw_len;                                                                      \
        uint8_t phc[LC_PASSWORD_HASH_LEN];                                                  \
        size_t phc_len = sizeof phc;                                                        \
        if (want_args(c, 1) || arg_bytes(c, 0, &pw, &pw_len)) {                             \
            return 1;                                                                       \
        }                                                                                   \
        other = track(c, pw_len + 1);                                                       \
        if (other == NULL) {                                                                \
            return fail(c, "out of memory");                                                \
        }                                                                                   \
        if (pw_len > 0) {                                                                   \
            memcpy(other, pw, pw_len);                                                      \
        }                                                                                   \
        other[pw_len] = 'x';                                                                \
        return need_ok(c, HASH(pw, pw_len, phc, &phc_len), "hash") ||                       \
               (phc_len != sizeof phc && fail(c, "PHC is %zu bytes", phc_len)) ||           \
               need_ok(c, VERIFY(pw, pw_len, phc, phc_len), "verify") ||                    \
               need_status(c, VERIFY(other, pw_len + 1, phc, phc_len), LC_ERROR_REJECTED,   \
                           "verify of another password");                                   \
    }

RT_PASSWORD_OP(op_rt_password, lc_password_hash, lc_password_verify)
RT_PASSWORD_OP(op_rt_password_argon2id, lc_password_argon2id_hash, lc_password_argon2id_verify)

static int op_rt_sealed(Case *c) {
    lc_sealed_secret_key_t sk;
    lc_sealed_public_key_t pk;
    uint8_t *pt, *aad, *box, *opened;
    size_t pt_len, aad_len, box_len, cap, opened_len;
    int rc = 1;
    if (want_args(c, 2) || arg_bytes(c, 0, &pt, &pt_len) || arg_bytes(c, 1, &aad, &aad_len)) {
        return 1;
    }
    cap = pt_len + LC_SEALED_OVERHEAD;
    box = track(c, cap);
    opened = track(c, pt_len);
    if (box == NULL || opened == NULL) {
        return fail(c, "out of memory");
    }
    if (need_ok(c, lc_sealed_generate_key(&sk), "generate_key")) {
        return 1;
    }
    box_len = cap;
    if (need_ok(c, lc_sealed_public_key(&sk, &pk), "public_key") ||
        need_ok(c, lc_sealed_seal(&pk, pt, pt_len, aad, aad_len, box, &box_len), "seal")) {
        goto done;
    }
    if (box_len != cap) {
        fail(c, "box is %zu bytes, want %zu", box_len, cap);
        goto done;
    }
    opened_len = pt_len;
    if (need_ok(c, lc_sealed_open(&sk, box, box_len, aad, aad_len, opened, &opened_len),
                "open")) {
        goto done;
    }
    if (opened_len != pt_len || !bytes_equal(opened, pt, pt_len)) {
        fail(c, "the opened plaintext differs");
        goto done;
    }
    box[box_len - 1] ^= 1;
    opened_len = pt_len;
    if (need_status(c, lc_sealed_open(&sk, box, box_len, aad, aad_len, opened, &opened_len),
                    LC_ERROR_REJECTED, "open of a flipped box")) {
        goto done;
    }
    rc = 0;
done:
    lc_wipe(&sk, sizeof sk);
    return rc;
}

#define RT_SIGN_OP(NAME, PRE, SKT, VKT, SIGLEN)                                             \
    static int NAME(Case *c) {                                                              \
        SKT sk;                                                                             \
        VKT vk;                                                                             \
        uint8_t sig[SIGLEN];                                                                \
        size_t sig_len = sizeof sig, msg_len;                                               \
        uint8_t *msg, *other;                                                               \
        int rc = 1;                                                                         \
        if (strcmp(c->expect, "OK") != 0) {                                                 \
            return fail(c, "a round trip expects OK, not %s", c->expect);                   \
        }                                                                                   \
        if (want_args(c, 1) || arg_bytes(c, 0, &msg, &msg_len)) {                           \
            return 1;                                                                       \
        }                                                                                   \
        other = track(c, msg_len + 1);                                                      \
        if (other == NULL) {                                                                \
            return fail(c, "out of memory");                                                \
        }                                                                                   \
        if (msg_len > 0) {                                                                  \
            memcpy(other, msg, msg_len);                                                    \
        }                                                                                   \
        other[msg_len] = 0;                                                                 \
        if (need_ok(c, lc_##PRE##_generate_key(&sk), "generate_key")) {                     \
            return 1;                                                                       \
        }                                                                                   \
        if (need_ok(c, lc_##PRE##_verifying_key(&sk, &vk), "verifying_key") ||              \
            need_ok(c, lc_##PRE##_sign(&sk, msg, msg_len, sig, &sig_len), "sign")) {        \
            goto done;                                                                      \
        }                                                                                   \
        if (sig_len != sizeof sig) {                                                        \
            fail(c, "signature is %zu bytes", sig_len);                                     \
            goto done;                                                                      \
        }                                                                                   \
        if (need_ok(c, lc_##PRE##_verify(&vk, msg, msg_len, sig, sig_len), "verify")) {     \
            goto done;                                                                      \
        }                                                                                   \
        if (need_status(c, lc_##PRE##_verify(&vk, other, msg_len + 1, sig, sig_len),        \
                        LC_ERROR_REJECTED, "verify of another message")) {                  \
            goto done;                                                                      \
        }                                                                                   \
        sig[sizeof sig - 1] ^= 1;                                                           \
        if (need_status(c, lc_##PRE##_verify(&vk, msg, msg_len, sig, sig_len),              \
                        LC_ERROR_REJECTED, "verify of a flipped signature")) {              \
            goto done;                                                                      \
        }                                                                                   \
        rc = 0;                                                                             \
    done:                                                                                   \
        lc_wipe(&sk, sizeof sk);                                                            \
        return rc;                                                                          \
    }

RT_SIGN_OP(op_rt_sign_mldsa44, sign_mldsa44, lc_sign_mldsa44_signing_key_t,
           lc_sign_mldsa44_verifying_key_t, LC_SIGN_MLDSA44_SIGNATURE_LEN)
RT_SIGN_OP(op_rt_sign, sign, lc_sign_signing_key_t, lc_sign_verifying_key_t,
           LC_SIGN_SIGNATURE_LEN)
RT_SIGN_OP(op_rt_sign_mldsa65, sign_mldsa65, lc_sign_mldsa65_signing_key_t,
           lc_sign_mldsa65_verifying_key_t, LC_SIGN_MLDSA65_SIGNATURE_LEN)
RT_SIGN_OP(op_rt_sign_mldsa87, sign_mldsa87, lc_sign_mldsa87_signing_key_t,
           lc_sign_mldsa87_verifying_key_t, LC_SIGN_MLDSA87_SIGNATURE_LEN)
RT_SIGN_OP(op_rt_sign_ed25519, sign_ed25519, lc_sign_ed25519_signing_key_t,
           lc_sign_ed25519_verifying_key_t, LC_SIGN_ED25519_SIGNATURE_LEN)

/* A one-bit change of a KEM ciphertext gives another secret (implicit rejection), a
 * truncated one is rejected. */
#define RT_KEM_OP(NAME, PRE, DKT, EKT, SST, CTLEN)                                          \
    static int NAME(Case *c) {                                                              \
        DKT dk;                                                                             \
        EKT ek;                                                                             \
        SST secret, back, altered;                                                          \
        uint8_t ct[CTLEN];                                                                  \
        size_t ct_len = sizeof ct;                                                          \
        int rc = 1;                                                                         \
        if (want_args(c, 0)) {                                                              \
            return 1;                                                                       \
        }                                                                                   \
        if (need_ok(c, lc_##PRE##_generate_key(&dk), "generate_key")) {                     \
            return 1;                                                                       \
        }                                                                                   \
        if (need_ok(c, lc_##PRE##_encapsulation_key(&dk, &ek), "encapsulation_key") ||      \
            need_ok(c, lc_##PRE##_encapsulate(&ek, ct, &ct_len, &secret), "encapsulate")) { \
            goto done;                                                                      \
        }                                                                                   \
        if (ct_len != sizeof ct) {                                                          \
            fail(c, "ciphertext is %zu bytes", ct_len);                                     \
            goto done;                                                                      \
        }                                                                                   \
        if (need_ok(c, lc_##PRE##_decapsulate(&dk, ct, ct_len, &back), "decapsulate")) {    \
            goto done;                                                                      \
        }                                                                                   \
        if (memcmp(secret.bytes, back.bytes, sizeof secret.bytes) != 0) {                   \
            fail(c, "the decapsulated secret differs");                                     \
            goto done;                                                                      \
        }                                                                                   \
        ct[0] ^= 1;                                                                         \
        if (need_ok(c, lc_##PRE##_decapsulate(&dk, ct, ct_len, &altered), "decapsulate of " \
                                                                         "an altered "      \
                                                                         "ciphertext")) {   \
            goto done;                                                                      \
        }                                                                                   \
        if (memcmp(secret.bytes, altered.bytes, sizeof secret.bytes) == 0) {                \
            fail(c, "an altered ciphertext gave the same secret");                          \
            goto done;                                                                      \
        }                                                                                   \
        if (need_status(c, lc_##PRE##_decapsulate(&dk, ct, ct_len - 1, &altered),           \
                        LC_ERROR_REJECTED, "decapsulate of a truncated ciphertext")) {      \
            goto done;                                                                      \
        }                                                                                   \
        rc = 0;                                                                             \
    done:                                                                                   \
        lc_wipe(&dk, sizeof dk);                                                            \
        lc_wipe(&secret, sizeof secret);                                                    \
        lc_wipe(&back, sizeof back);                                                        \
        lc_wipe(&altered, sizeof altered);                                                  \
        return rc;                                                                          \
    }

RT_KEM_OP(op_rt_kem, kem, lc_kem_decapsulation_key_t, lc_kem_encapsulation_key_t,
          lc_kem_shared_secret_t, LC_KEM_CIPHERTEXT_LEN)
RT_KEM_OP(op_rt_kem_xwing, kem_xwing, lc_kem_xwing_decapsulation_key_t,
          lc_kem_xwing_encapsulation_key_t, lc_kem_xwing_shared_secret_t,
          LC_KEM_XWING_CIPHERTEXT_LEN)
RT_KEM_OP(op_rt_kem_mlkem768, kem_mlkem768, lc_kem_mlkem768_decapsulation_key_t,
          lc_kem_mlkem768_encapsulation_key_t, lc_kem_mlkem768_shared_secret_t,
          LC_KEM_MLKEM768_CIPHERTEXT_LEN)
RT_KEM_OP(op_rt_kem_mlkem1024, kem_mlkem1024, lc_kem_mlkem1024_decapsulation_key_t,
          lc_kem_mlkem1024_encapsulation_key_t, lc_kem_mlkem1024_shared_secret_t,
          LC_KEM_MLKEM1024_CIPHERTEXT_LEN)

static int op_rt_kex(Case *c) {
    lc_kex_secret_key_t sk;
    lc_kex_public_key_t pk;
    lc_kex_shared_key_t initiator, responder, different;
    uint8_t message[LC_KEX_MESSAGE_LEN];
    size_t message_len = sizeof message, context_len;
    uint8_t *context, *other;
    int rc = 1;
    if (want_args(c, 1) || arg_bytes(c, 0, &context, &context_len)) {
        return 1;
    }
    other = track(c, context_len + 1);
    if (other == NULL) {
        return fail(c, "out of memory");
    }
    if (context_len > 0) {
        memcpy(other, context, context_len);
    }
    other[context_len] = 0;
    if (need_ok(c, lc_kex_generate_key(&sk), "generate_key")) {
        return 1;
    }
    if (need_ok(c, lc_kex_public_key(&sk, &pk), "public_key") ||
        need_ok(c, lc_kex_initiate(&pk, context, context_len, message, &message_len,
                                   &initiator),
                "initiate")) {
        goto done;
    }
    if (message_len != sizeof message) {
        fail(c, "message is %zu bytes", message_len);
        goto done;
    }
    if (need_ok(c, lc_kex_respond(&sk, message, message_len, context, context_len, &responder),
                "respond")) {
        goto done;
    }
    if (memcmp(initiator.bytes, responder.bytes, sizeof initiator.bytes) != 0) {
        fail(c, "the two sides derived different keys");
        goto done;
    }
    if (need_ok(c, lc_kex_respond(&sk, message, message_len, other, context_len + 1,
                                  &different),
                "respond with another context")) {
        goto done;
    }
    if (memcmp(initiator.bytes, different.bytes, sizeof initiator.bytes) == 0) {
        fail(c, "another context gave the same key");
        goto done;
    }
    rc = 0;
done:
    lc_wipe(&sk, sizeof sk);
    lc_wipe(&initiator, sizeof initiator);
    lc_wipe(&responder, sizeof responder);
    lc_wipe(&different, sizeof different);
    return rc;
}

static int op_rt_kex_x25519(Case *c) {
    lc_kex_x25519_secret_key_t a, b;
    lc_kex_x25519_public_key_t pa, pb;
    lc_kex_x25519_shared_secret_t ab, ba;
    int rc = 1;
    if (want_args(c, 0)) {
        return 1;
    }
    if (need_ok(c, lc_kex_x25519_generate_key(&a), "generate_key")) {
        return 1;
    }
    if (need_ok(c, lc_kex_x25519_generate_key(&b), "generate_key") ||
        need_ok(c, lc_kex_x25519_public_key(&a, &pa), "public_key") ||
        need_ok(c, lc_kex_x25519_public_key(&b, &pb), "public_key") ||
        need_ok(c, lc_kex_x25519_diffie_hellman(&a, &pb, &ab), "diffie_hellman") ||
        need_ok(c, lc_kex_x25519_diffie_hellman(&b, &pa, &ba), "diffie_hellman")) {
        goto done;
    }
    if (memcmp(ab.bytes, ba.bytes, sizeof ab.bytes) != 0) {
        fail(c, "the two sides derived different secrets");
        goto done;
    }
    rc = 0;
done:
    lc_wipe(&a, sizeof a);
    lc_wipe(&b, sizeof b);
    lc_wipe(&ab, sizeof ab);
    lc_wipe(&ba, sizeof ba);
    return rc;
}

/* The session round trip of the file's header comment, over the library's own generator. */
#define RT_BUF(name, n)                                                                     \
    name = track(c, (n));                                                                   \
    if (name == NULL) {                                                                     \
        fail(c, "out of memory");                                                           \
        goto done;                                                                          \
    }

static int rt_encrypt(Case *c, lc_session_t *s, const void *pt, size_t pt_len, uint8_t **msg,
                      size_t *msg_len) {
    size_t cap = pt_len + LC_SESSION_MESSAGE_MAX_OVERHEAD;
    *msg = track(c, cap);
    if (*msg == NULL) {
        return fail(c, "out of memory");
    }
    *msg_len = cap;
    if (need_ok(c, lc_session_encrypt(s, pt, pt_len, *msg, msg_len), "encrypt")) {
        return 1;
    }
    if (*msg_len > cap) {
        return fail(c, "a message of %zu bytes over its bound %zu", *msg_len, cap);
    }
    return 0;
}

/* Decrypts `msg` and requires the plaintext `want`. */
static int rt_expect(Case *c, lc_session_t *s, const uint8_t *msg, size_t msg_len,
                     const void *want, size_t want_len) {
    uint8_t *out = track(c, msg_len);
    size_t out_len = msg_len;
    if (out == NULL) {
        return fail(c, "out of memory");
    }
    if (need_ok(c, lc_session_decrypt(s, msg, msg_len, out, &out_len), "decrypt")) {
        return 1;
    }
    if (out_len != want_len || !bytes_equal(out, want, want_len)) {
        return fail(c, "a decrypted plaintext differs");
    }
    return 0;
}

/* Exports with a size query, then imports into `*restored`. */
#define RT_RESTORE(EXPORT, IMPORT, handle, restored)                                        \
    do {                                                                                    \
        size_t env_len_ = 0, want_ = 0;                                                     \
        uint8_t *env_;                                                                      \
        if (need_status(c, EXPORT(handle, &key, NULL, &env_len_), LC_ERROR_INVALID_PARAMETER, \
                        "export size query")) {                                             \
            goto done;                                                                      \
        }                                                                                   \
        want_ = env_len_;                                                                   \
        RT_BUF(env_, want_)                                                                 \
        if (need_ok(c, EXPORT(handle, &key, env_, &env_len_), "export")) {                  \
            goto done;                                                                      \
        }                                                                                   \
        if (env_len_ != want_) {                                                            \
            fail(c, "export wrote %zu bytes, the size query said %zu", env_len_, want_);    \
            goto done;                                                                      \
        }                                                                                   \
        if (need_ok(c, IMPORT(&key, env_, env_len_, restored), "import")) {                 \
            goto done;                                                                      \
        }                                                                                   \
    } while (0)

static int op_rt_session(Case *c) {
    lc_session_account_t *alice = NULL, *bob = NULL, *bob2 = NULL;
    lc_session_t *as = NULL, *bs = NULL, *as2 = NULL, *bs2 = NULL, *extra = NULL;
    lc_session_identity_key_t alice_id, bundle_id, peer;
    lc_session_id_t sid_a, sid_b;
    lc_aead_key_t key;
    uint8_t *pt, *bundles, *first, *second, *third, *reply, *ping, *pong, *out;
    size_t pt_len, len, first_len, second_len, third_len, reply_len, ping_len, pong_len;
    int rc = 1;
    if (want_args(c, 1) || arg_bytes(c, 0, &pt, &pt_len)) {
        return 1;
    }
    if (strcmp(c->expect, "OK") != 0) {
        return fail(c, "a round trip expects OK, not %s", c->expect);
    }
    if (need_ok(c, lc_session_account_generate(&alice), "generate alice") ||
        need_ok(c, lc_session_account_generate(&bob), "generate bob")) {
        goto done;
    }
    RT_BUF(bundles, 2 * LC_SESSION_BUNDLE_LEN)
    len = 2 * LC_SESSION_BUNDLE_LEN;
    if (need_ok(c, lc_session_account_bundles(bob, 2, bundles, &len), "bundles") ||
        need_ok(c, lc_session_bundle_identity_key(bundles, LC_SESSION_BUNDLE_LEN, &bundle_id),
                "bundle identity")) {
        goto done;
    }
    /* Alice trusts the bundle's identity (the runner plays the out-of-band check). */
    first_len = pt_len + LC_SESSION_MESSAGE_MAX_OVERHEAD;
    RT_BUF(first, first_len)
    if (need_ok(c, lc_session_initiate(alice, bundles, LC_SESSION_BUNDLE_LEN, &bundle_id, pt,
                                       pt_len, &as, first, &first_len),
                "initiate") ||
        rt_encrypt(c, as, "second", 6, &second, &second_len) ||
        rt_encrypt(c, as, "third", 5, &third, &third_len)) {
        goto done;
    }
    /* Bob accepts the last, then decrypts the other two in reverse order. */
    RT_BUF(out, third_len)
    len = third_len;
    if (need_ok(c, lc_session_account_accept(bob, third, third_len, &bs, &peer, out, &len),
                "accept")) {
        goto done;
    }
    if (len != 5 || memcmp(out, "third", 5) != 0 ||
        need_ok(c, lc_session_account_identity_key(alice, &alice_id), "identity") ||
        memcmp(&peer, &alice_id, sizeof peer) != 0) {
        fail(c, "accept gave the wrong plaintext or peer");
        goto done;
    }
    if (rt_expect(c, bs, second, second_len, "second", 6) ||
        rt_expect(c, bs, first, first_len, pt, pt_len)) {
        goto done;
    }
    if (need_ok(c, lc_session_session_id(as, &sid_a), "session id") ||
        need_ok(c, lc_session_session_id(bs, &sid_b), "session id")) {
        goto done;
    }
    if (memcmp(&sid_a, &sid_b, sizeof sid_a) != 0) {
        fail(c, "the session ids differ");
        goto done;
    }
    len = third_len;
    if (need_status(c, lc_session_account_accept(bob, third, third_len, &extra, &peer, out, &len),
                    LC_ERROR_REJECTED, "a second accept")) {
        goto done;
    }
    /* Bob replies; a one-bit change of the reply is refused. */
    if (rt_encrypt(c, bs, "reply", 5, &reply, &reply_len) ||
        rt_expect(c, as, reply, reply_len, "reply", 5)) {
        goto done;
    }
    reply[reply_len - 1] ^= 1;
    len = reply_len;
    if (need_status(c, lc_session_decrypt(as, reply, reply_len, out, &len), LC_ERROR_REJECTED,
                    "decrypt of a flipped reply")) {
        goto done;
    }
    /* Export and import everything under a fresh key; the restored copies continue. */
    if (need_ok(c, lc_aead_generate_key(&key), "store key")) {
        goto done;
    }
    RT_RESTORE(lc_session_export, lc_session_import, as, &as2);
    RT_RESTORE(lc_session_export, lc_session_import, bs, &bs2);
    RT_RESTORE(lc_session_account_export, lc_session_account_import, bob, &bob2);
    if (rt_encrypt(c, as2, "ping", 4, &ping, &ping_len) ||
        rt_expect(c, bs2, ping, ping_len, "ping", 4) ||
        rt_encrypt(c, bs2, "pong", 4, &pong, &pong_len) ||
        rt_expect(c, as2, pong, pong_len, "pong", 4)) {
        goto done;
    }
    RT_BUF(out, first_len)
    len = first_len;
    if (need_status(c, lc_session_account_accept(bob2, first, first_len, &extra, &peer, out, &len),
                    LC_ERROR_REJECTED, "the restored account accepting the first message")) {
        goto done;
    }
    rc = 0;
done:
    lc_session_free(extra);
    lc_session_free(as);
    lc_session_free(bs);
    lc_session_free(as2);
    lc_session_free(bs2);
    lc_session_account_free(alice);
    lc_session_account_free(bob);
    lc_session_account_free(bob2);
    lc_wipe(&key, sizeof key);
    return rc;
}

/* The MLS round trip of the file's header comment, over the library's own generator. */

/* `sender` encrypts `text`; each receiver refuses a one-bit change first, then reads it. */
static int mls_send(Case *c, lc_mls_group_t *sender, lc_mls_group_t *r1, lc_mls_group_t *r2,
                    const uint8_t *text, size_t text_len) {
    lc_mls_group_t *receivers[2];
    uint8_t *msg = NULL, *pt = NULL;
    size_t msg_len = 0, pt_len = 0;
    lc_mls_processed_t kind;
    int i, rc = 1;
    receivers[0] = r1;
    receivers[1] = r2;
    if (need_ok(c, lc_mls_group_encrypt(sender, text, text_len), "encrypt")) {
        return 1;
    }
    if (mls_read(NULL, sender, 0, &msg, &msg_len)) {
        return fail(c, "the message could not be read from the outbox");
    }
    for (i = 0; i < 2; i++) {
        msg[msg_len - 1] ^= 1;
        if (need_status(c, lc_mls_group_process(receivers[i], msg, msg_len, &kind),
                        LC_ERROR_REJECTED, "a one-bit change")) {
            goto done;
        }
        msg[msg_len - 1] ^= 1;
        if (need_ok(c, lc_mls_group_process(receivers[i], msg, msg_len, &kind), "process")) {
            goto done;
        }
        if (kind != LC_MLS_PROCESSED_APPLICATION || mls_read(NULL, receivers[i], 0, &pt, &pt_len) ||
            pt_len != text_len || !bytes_equal(pt, text, text_len)) {
            fail(c, "a plaintext differs");
            goto done;
        }
        lc_wipe(pt, pt_len);
        free(pt);
        pt = NULL;
    }
    rc = 0;
done:
    free(msg);
    free(pt);
    return rc;
}

/* `receiver` processes the commit `bytes` and merges it with no fingerprints; `*removes_self`
 * says whether it removed the receiver. */
static int mls_commit(Case *c, lc_mls_group_t *receiver, const uint8_t *bytes, size_t len,
                      bool *removes_self) {
    lc_mls_processed_t kind = 0;
    if (need_ok(c, lc_mls_group_process(receiver, bytes, len, &kind), "process a commit")) {
        return 1;
    }
    if (kind != LC_MLS_PROCESSED_COMMIT) {
        return fail(c, "a commit was processed as kind %u", (unsigned)kind);
    }
    if (need_ok(c, lc_mls_group_staged_removes_self(receiver, removes_self), "removes_self") ||
        need_ok(c, lc_mls_group_merge_staged(receiver, NULL, 0), "merge")) {
        return 1;
    }
    return 0;
}

static int mls_same_auth(Case *c, const lc_mls_group_t *a, const lc_mls_group_t *b) {
    uint8_t ea[64], eb[64];
    size_t la = sizeof ea, lb = sizeof eb;
    if (need_ok(c, lc_mls_group_epoch_authenticator(a, ea, &la), "authenticator") ||
        need_ok(c, lc_mls_group_epoch_authenticator(b, eb, &lb), "authenticator")) {
        return 1;
    }
    if (la != lb || !bytes_equal(ea, eb, la)) {
        return fail(c, "the epoch authenticators differ");
    }
    return 0;
}

/* Exports a client (group NULL) or a group under `key` with a size query; malloc'd. */
static int mls_export(Case *c, const lc_mls_client_t *client, const lc_mls_group_t *group,
                      const lc_aead_key_t *key, uint8_t **env, size_t *env_len) {
    size_t want = 0;
    int s = client != NULL ? lc_mls_client_export(client, key, NULL, &want)
                           : lc_mls_group_export(group, key, NULL, &want);
    *env = NULL;
    if (need_status(c, s, LC_ERROR_INVALID_PARAMETER, "export size query")) {
        return 1;
    }
    *env = malloc(want);
    if (*env == NULL) {
        return fail(c, "out of memory");
    }
    *env_len = want;
    s = client != NULL ? lc_mls_client_export(client, key, *env, env_len)
                       : lc_mls_group_export(group, key, *env, env_len);
    if (need_ok(c, s, "export")) {
        return 1;
    }
    if (*env_len != want) {
        return fail(c, "export wrote %zu bytes, the size query said %zu", *env_len, want);
    }
    return 0;
}

static int op_rt_mls(Case *c) {
    lc_mls_client_t *alice = NULL, *bob = NULL, *carol = NULL, *alice2 = NULL;
    lc_mls_group_t *ga = NULL, *gb = NULL, *gc = NULL, *ga2 = NULL, *gb2 = NULL;
    lc_mls_pending_join_t *pending = NULL;
    lc_mls_key_package_info_t info;
    lc_mls_member_t member;
    lc_aead_key_t key;
    uint8_t fps[2][32], alice_fp[32], fp[32], *pt, *text = NULL, *kp[2] = {NULL, NULL};
    uint8_t *welcome = NULL, *commit = NULL, *env = NULL;
    size_t pt_len, kp_len[2] = {0, 0}, welcome_len = 0, commit_len = 0, env_len = 0, n, i;
    const uint8_t *kps[2];
    uint32_t carol_leaf = 0;
    bool removed = false, active = true;
    int rc = 1, found;
    if (want_args(c, 1) || arg_bytes(c, 0, &pt, &pt_len)) {
        return 1;
    }
    if (strcmp(c->expect, "OK") != 0) {
        return fail(c, "a round trip expects OK, not %s", c->expect);
    }
    if (need_ok(c, lc_mls_client_generate((const uint8_t *)"alice", 5, &alice), "alice") ||
        need_ok(c, lc_mls_client_generate((const uint8_t *)"bob", 3, &bob), "bob") ||
        need_ok(c, lc_mls_client_generate((const uint8_t *)"carol", 5, &carol), "carol") ||
        need_ok(c, lc_mls_client_fingerprint(alice, &alice_fp), "fingerprint") ||
        need_ok(c, lc_mls_client_fingerprint(bob, &fps[0]), "fingerprint") ||
        need_ok(c, lc_mls_client_fingerprint(carol, &fps[1]), "fingerprint") ||
        need_ok(c, lc_mls_client_key_packages(bob, 1), "key package") ||
        need_ok(c, lc_mls_client_key_packages(carol, 1), "key package")) {
        goto done;
    }
    if (mls_read(bob, NULL, 0, &kp[0], &kp_len[0]) || mls_read(carol, NULL, 0, &kp[1], &kp_len[1])) {
        fail(c, "a key package could not be read from the outbox");
        goto done;
    }
    /* Parse each key package and trust it by its own fingerprint. */
    for (i = 0; i < 2; i++) {
        if (need_ok(c, lc_mls_parse_key_package(kp[i], kp_len[i], &info), "parse") ||
            !bytes_equal(info.fingerprint, fps[i], 32)) {
            fail(c, "a key package's fingerprint differs");
            goto done;
        }
        kps[i] = kp[i];
    }
    if (need_ok(c, lc_mls_group_create(alice, &ga), "create") ||
        need_ok(c, lc_mls_group_add(ga, kps, kp_len, (const uint8_t(*)[32])fps, 2), "add") ||
        need_ok(c, lc_mls_group_confirm_commit(ga), "confirm")) {
        goto done;
    }
    if (mls_read(NULL, ga, 1, &welcome, &welcome_len)) {
        fail(c, "the Welcome could not be read from the outbox");
        goto done;
    }
    if (need_ok(c, lc_mls_client_join(bob, welcome, welcome_len, &pending), "join bob") ||
        need_ok(c, lc_mls_pending_join_accept(pending, bob, (const uint8_t(*)[32])&alice_fp, &gb),
                "accept bob")) {
        goto done;
    }
    lc_mls_pending_join_free(pending);
    pending = NULL;
    if (need_ok(c, lc_mls_client_join(carol, welcome, welcome_len, &pending), "join carol") ||
        need_ok(c, lc_mls_pending_join_accept(pending, carol, (const uint8_t(*)[32])&alice_fp,
                                              &gc),
                "accept carol") ||
        mls_same_auth(c, ga, gb) || mls_same_auth(c, ga, gc)) {
        goto done;
    }
    /* Three messages each way, built from the plaintext and a counter. */
    text = track(c, pt_len + 1);
    if (text == NULL) {
        fail(c, "out of memory");
        goto done;
    }
    if (pt_len > 0) {
        memcpy(text, pt, pt_len);
    }
    for (i = 0; i < 3; i++) {
        text[pt_len] = (uint8_t)i;
        if (mls_send(c, ga, gb, gc, text, pt_len + 1) || mls_send(c, gb, ga, gc, text, pt_len + 1) ||
            mls_send(c, gc, ga, gb, text, pt_len + 1)) {
            goto done;
        }
    }
    /* Alice removes Carol; Bob merges it and Carol learns she is out. */
    if (need_ok(c, lc_mls_group_leaf_index(gc, &carol_leaf), "leaf index") ||
        need_ok(c, lc_mls_group_remove(ga, &carol_leaf, 1), "remove")) {
        goto done;
    }
    if (mls_read(NULL, ga, 0, &commit, &commit_len)) {
        fail(c, "the commit could not be read from the outbox");
        goto done;
    }
    if (mls_commit(c, gb, commit, commit_len, &removed)) {
        goto done;
    }
    if (removed) {
        fail(c, "Bob was told he is removed");
        goto done;
    }
    if (mls_commit(c, gc, commit, commit_len, &removed) ||
        need_ok(c, lc_mls_group_is_active(gc, &active), "is_active")) {
        goto done;
    }
    if (!removed || active) {
        fail(c, "Carol did not learn she is out");
        goto done;
    }
    if (need_ok(c, lc_mls_group_confirm_commit(ga), "confirm") ||
        need_ok(c, lc_mls_group_member_count(ga, &n), "member count")) {
        goto done;
    }
    if (lc_mls_group_encrypt(gc, (const uint8_t *)"late", 4) == LC_OK || n != 2) {
        fail(c, "Carol could still send, or Alice has %zu members", n);
        goto done;
    }
    free(commit);
    commit = NULL;
    /* Bob updates his key; Alice merges it. */
    if (need_ok(c, lc_mls_group_self_update(gb), "self update")) {
        goto done;
    }
    if (mls_read(NULL, gb, 0, &commit, &commit_len)) {
        fail(c, "the commit could not be read from the outbox");
        goto done;
    }
    if (mls_commit(c, ga, commit, commit_len, &removed)) {
        goto done;
    }
    if (removed) {
        fail(c, "Alice was told she is removed");
        goto done;
    }
    if (need_ok(c, lc_mls_group_confirm_commit(gb), "confirm") || mls_same_auth(c, ga, gb) ||
        need_ok(c, lc_mls_group_member_count(gb, &n), "member count")) {
        goto done;
    }
    found = 0;
    for (i = 0; i < n; i++) {
        if (need_ok(c, lc_mls_group_member(gb, i, &member), "member")) {
            goto done;
        }
        found |= bytes_equal(member.fingerprint, fps[0], 32);
    }
    if (!found) {
        fail(c, "Bob's fingerprint is not among the members");
        goto done;
    }
    /* Export and import everything under a fresh key; the restored groups continue. */
    if (need_ok(c, lc_aead_generate_key(&key), "generate key") ||
        mls_export(c, alice, NULL, &key, &env, &env_len) ||
        need_ok(c, lc_mls_client_import(&key, env, env_len, &alice2), "import client") ||
        need_ok(c, lc_mls_client_fingerprint(alice2, &fp), "fingerprint")) {
        goto done;
    }
    if (!bytes_equal(fp, alice_fp, 32)) {
        fail(c, "the restored client has another fingerprint");
        goto done;
    }
    free(env);
    env = NULL;
    if (mls_export(c, NULL, ga, &key, &env, &env_len) ||
        need_ok(c, lc_mls_group_import(&key, env, env_len, &ga2), "import group")) {
        goto done;
    }
    free(env);
    env = NULL;
    if (mls_export(c, NULL, gb, &key, &env, &env_len) ||
        need_ok(c, lc_mls_group_import(&key, env, env_len, &gb2), "import group")) {
        goto done;
    }
    {
        lc_mls_processed_t kind = 0;
        uint8_t *msg = NULL, *got = NULL;
        size_t msg_len = 0, got_len = 0;
        int ok = need_ok(c, lc_mls_group_encrypt(ga2, (const uint8_t *)"ping", 4), "ping") == 0 &&
                 mls_read(NULL, ga2, 0, &msg, &msg_len) == 0 &&
                 need_ok(c, lc_mls_group_process(gb2, msg, msg_len, &kind), "read ping") == 0 &&
                 kind == LC_MLS_PROCESSED_APPLICATION && mls_read(NULL, gb2, 0, &got, &got_len) == 0 &&
                 got_len == 4 && bytes_equal(got, "ping", 4);
        free(msg);
        free(got);
        msg = got = NULL;
        ok = ok && need_ok(c, lc_mls_group_encrypt(gb2, (const uint8_t *)"pong", 4), "pong") == 0 &&
             mls_read(NULL, gb2, 0, &msg, &msg_len) == 0 &&
             need_ok(c, lc_mls_group_process(ga2, msg, msg_len, &kind), "read pong") == 0 &&
             kind == LC_MLS_PROCESSED_APPLICATION && mls_read(NULL, ga2, 0, &got, &got_len) == 0 &&
             got_len == 4 && bytes_equal(got, "pong", 4);
        free(msg);
        free(got);
        if (!ok) {
            fail(c, "the restored groups did not continue");
            goto done;
        }
    }
    rc = 0;
done:
    free(kp[0]);
    free(kp[1]);
    free(welcome);
    free(commit);
    free(env);
    lc_mls_pending_join_free(pending);
    lc_mls_group_free(ga);
    lc_mls_group_free(gb);
    lc_mls_group_free(gc);
    lc_mls_group_free(ga2);
    lc_mls_group_free(gb2);
    lc_mls_client_free(alice);
    lc_mls_client_free(bob);
    lc_mls_client_free(carol);
    lc_mls_client_free(alice2);
    lc_wipe(&key, sizeof key);
    return rc;
}

/* ---------------------------------------------------------------------------------------
 * Pairing
 * ------------------------------------------------------------------------------------- */

typedef struct {
    lc_aead_key_t send, receive;
    lc_pairing_comparison_secret_t comparison;
    lc_pairing_saved_key_t saved;
} PairingKeys;

static int pairing_read(const lc_pairing_confirmed_t *confirmed, PairingKeys *keys) {
    int status = lc_pairing_confirmed_send_key(confirmed, &keys->send);
    if (status == LC_OK) {
        status = lc_pairing_confirmed_receive_key(confirmed, &keys->receive);
    }
    if (status == LC_OK) {
        status = lc_pairing_confirmed_comparison_secret(confirmed, &keys->comparison);
    }
    if (status == LC_OK) {
        status = lc_pairing_confirmed_saved_key(confirmed, &keys->saved);
    }
    return status;
}

/* The responder over a key seed: respond (or respond_reconnect), bind_transcript, the tag,
 * confirm. Output: own tag, send key, receive key, comparison secret, saved key. The first
 * failing call gives the status. */
static int op_pairing_respond(Case *c) {
    lc_kem_mlkem1024_decapsulation_key_t key;
    lc_pairing_one_time_secret_t secret;
    lc_pairing_saved_key_t saved;
    lc_hash_sha512_digest_t hash;
    lc_pairing_confirmation_tag_t tag;
    PairingKeys keys;
    lc_pairing_responder_t *responder = NULL;
    lc_pairing_exchange_t *exchange = NULL;
    lc_pairing_unconfirmed_t *unconfirmed = NULL;
    lc_pairing_confirmed_t *confirmed = NULL;
    uint8_t *message, *psk_id, *context, *peer_tag;
    uint8_t out[32 + 32 + 32 + 32 + 48];
    size_t message_len, psk_id_len, context_len, peer_tag_len, kind;
    int status, rc;
    memset(&secret, 0, sizeof secret);
    memset(&saved, 0, sizeof saved);
    if (want_args(c, 8) || arg_struct(c, 0, &key, sizeof key) || arg_size(c, 1, &kind) ||
        arg_bytes(c, 2, &message, &message_len) || arg_bytes(c, 4, &psk_id, &psk_id_len) ||
        arg_bytes(c, 5, &context, &context_len) || arg_struct(c, 6, &hash, sizeof hash) ||
        arg_bytes(c, 7, &peer_tag, &peer_tag_len)) {
        return 1;
    }
    if (kind == 1) {
        if (arg_struct(c, 3, &secret, sizeof secret)) {
            return 1;
        }
    } else if (kind == 2) {
        if (arg_struct(c, 3, &saved, sizeof saved)) {
            return 1;
        }
    } else {
        return fail(c, "kind %zu", kind);
    }
    /* Only the secret of the line's kind was read; lc_wipe below covers both. */
    memset(out, 0, sizeof out);
    memset(&tag, 0, sizeof tag);
    memset(&keys, 0, sizeof keys);
    status = lc_pairing_responder_from_key(&key, &responder);
    if (status == LC_OK) {
        status = kind == 1
                     ? lc_pairing_responder_respond(responder, message, message_len, &secret,
                                                    psk_id, psk_id_len, context, context_len,
                                                    &exchange)
                     : lc_pairing_responder_respond_reconnect(responder, message, message_len,
                                                              &saved, psk_id, psk_id_len,
                                                              context, context_len, &exchange);
    }
    if (status == LC_OK) {
        status = lc_pairing_exchange_bind_transcript(exchange, &hash, &unconfirmed);
    }
    if (status == LC_OK) {
        status = lc_pairing_unconfirmed_confirmation_tag(unconfirmed, &tag);
    }
    if (status == LC_OK) {
        status =
            lc_pairing_unconfirmed_confirm(unconfirmed, peer_tag, peer_tag_len, &confirmed);
    }
    if (status == LC_OK) {
        status = pairing_read(confirmed, &keys);
    }
    if (status == LC_OK) {
        memcpy(out, tag.bytes, 32);
        memcpy(out + 32, keys.send.bytes, 32);
        memcpy(out + 64, keys.receive.bytes, 32);
        memcpy(out + 96, keys.comparison.bytes, 32);
        memcpy(out + 128, keys.saved.bytes, 48);
    }
    rc = check_bytes(c, status, out, status == LC_OK ? sizeof out : 0);
    lc_pairing_responder_free(responder);
    lc_pairing_exchange_free(exchange);
    lc_pairing_unconfirmed_free(unconfirmed);
    lc_pairing_confirmed_free(confirmed);
    lc_wipe(&key, sizeof key);
    lc_wipe(&secret, sizeof secret);
    lc_wipe(&saved, sizeof saved);
    lc_wipe(&keys, sizeof keys);
    lc_wipe(out, sizeof out);
    return rc;
}

/* One exchange with a fresh responder: the first pairing with `secret`, or a reconnect with
 * the two saved keys when `secret` is NULL. `flip_message` changes a bit of the message's
 * last byte and `flip_tag` a bit of the responder's tag; either makes the initiator's confirm
 * return LC_ERROR_REJECTED, which is then the success of this call. */
static int rt_pairing_exchange(Case *c, const lc_pairing_one_time_secret_t *secret,
                               const lc_pairing_saved_key_t *mine,
                               const lc_pairing_saved_key_t *theirs, const uint8_t *psk_id,
                               size_t psk_id_len, const uint8_t *context, size_t context_len,
                               bool flip_message, bool flip_tag, PairingKeys *initiator_keys,
                               PairingKeys *responder_keys) {
    lc_pairing_public_key_t public_key;
    lc_hash_sha512_digest_t hash;
    lc_pairing_confirmation_tag_t initiator_tag, responder_tag;
    lc_pairing_responder_t *responder = NULL;
    lc_pairing_exchange_t *a = NULL, *b = NULL;
    lc_pairing_unconfirmed_t *ua = NULL, *ub = NULL;
    lc_pairing_confirmed_t *ca = NULL, *cb = NULL;
    uint8_t message[LC_PAIRING_MESSAGE_LEN];
    size_t len = sizeof message;
    bool changed = flip_message || flip_tag;
    int rc = 1;
    if (need_ok(c, lc_pairing_responder_generate(&responder), "responder generate") ||
        need_ok(c, lc_pairing_responder_public_key(responder, &public_key), "public key") ||
        need_ok(c,
                secret != NULL
                    ? lc_pairing_initiate(&public_key, secret, psk_id, psk_id_len, context,
                                          context_len, &a, message, &len)
                    : lc_pairing_initiate_reconnect(&public_key, mine, psk_id, psk_id_len,
                                                    context, context_len, &a, message, &len),
                "initiate")) {
        goto done;
    }
    if (len != sizeof message) {
        fail(c, "the message is %zu bytes", len);
        goto done;
    }
    if (flip_message) {
        message[len - 1] ^= 1;
    }
    if (need_ok(c,
                secret != NULL
                    ? lc_pairing_responder_respond(responder, message, len, secret, psk_id,
                                                   psk_id_len, context, context_len, &b)
                    : lc_pairing_responder_respond_reconnect(responder, message, len, theirs,
                                                             psk_id, psk_id_len, context,
                                                             context_len, &b),
                "respond") ||
        need_ok(c, lc_hash_sha512_digest(message, len, &hash), "transcript hash") ||
        need_ok(c, lc_pairing_exchange_bind_transcript(a, &hash, &ua), "bind initiator") ||
        need_ok(c, lc_pairing_exchange_bind_transcript(b, &hash, &ub), "bind responder") ||
        need_ok(c, lc_pairing_unconfirmed_confirmation_tag(ua, &initiator_tag), "tag") ||
        need_ok(c, lc_pairing_unconfirmed_confirmation_tag(ub, &responder_tag), "tag")) {
        goto done;
    }
    if (flip_tag) {
        responder_tag.bytes[0] ^= 1;
    }
    if (need_status(c,
                    lc_pairing_unconfirmed_confirm(ua, responder_tag.bytes,
                                                   sizeof responder_tag.bytes, &ca),
                    changed ? LC_ERROR_REJECTED : LC_OK, "confirm initiator")) {
        goto done;
    }
    if (!changed &&
        (need_ok(c,
                 lc_pairing_unconfirmed_confirm(ub, initiator_tag.bytes,
                                                sizeof initiator_tag.bytes, &cb),
                 "confirm responder") ||
         need_ok(c, pairing_read(ca, initiator_keys), "read initiator") ||
         need_ok(c, pairing_read(cb, responder_keys), "read responder"))) {
        goto done;
    }
    if (!changed &&
        (memcmp(&initiator_keys->send, &responder_keys->receive, sizeof initiator_keys->send) ||
         memcmp(&initiator_keys->receive, &responder_keys->send,
                sizeof initiator_keys->receive) ||
         memcmp(&initiator_keys->comparison, &responder_keys->comparison,
                sizeof initiator_keys->comparison) ||
         memcmp(&initiator_keys->saved, &responder_keys->saved,
                sizeof initiator_keys->saved))) {
        fail(c, "the two sides differ");
        goto done;
    }
    rc = 0;
done:
    lc_pairing_responder_free(responder);
    lc_pairing_exchange_free(a);
    lc_pairing_exchange_free(b);
    lc_pairing_unconfirmed_free(ua);
    lc_pairing_unconfirmed_free(ub);
    lc_pairing_confirmed_free(ca);
    lc_pairing_confirmed_free(cb);
    return rc;
}

static int op_rt_pairing(Case *c) {
    lc_pairing_one_time_secret_t secret;
    PairingKeys first_i, first_r, next_i, next_r;
    uint8_t *psk_id, *context;
    size_t psk_id_len, context_len;
    int rc = 1;
    memset(&first_i, 0, sizeof first_i);
    memset(&first_r, 0, sizeof first_r);
    memset(&next_i, 0, sizeof next_i);
    memset(&next_r, 0, sizeof next_r);
    if (strcmp(c->expect, "OK") != 0) {
        return fail(c, "a round trip expects OK, not %s", c->expect);
    }
    if (want_args(c, 2) || arg_bytes(c, 0, &psk_id, &psk_id_len) ||
        arg_bytes(c, 1, &context, &context_len) ||
        need_ok(c, lc_pairing_generate_one_time_secret(&secret), "generate secret")) {
        return 1;
    }
    if (rt_pairing_exchange(c, &secret, NULL, NULL, psk_id, psk_id_len, context, context_len,
                            false, false, &first_i, &first_r) == 0 &&
        rt_pairing_exchange(c, NULL, &first_i.saved, &first_r.saved, psk_id, psk_id_len, context,
                            context_len, false, false, &next_i, &next_r) == 0 &&
        rt_pairing_exchange(c, &secret, NULL, NULL, psk_id, psk_id_len, context, context_len,
                            true, false, &next_i, &next_r) == 0 &&
        rt_pairing_exchange(c, &secret, NULL, NULL, psk_id, psk_id_len, context, context_len,
                            false, true, &next_i, &next_r) == 0) {
        rc = 0;
    }
    lc_wipe(&secret, sizeof secret);
    lc_wipe(&first_i, sizeof first_i);
    lc_wipe(&first_r, sizeof first_r);
    lc_wipe(&next_i, sizeof next_i);
    lc_wipe(&next_r, sizeof next_r);
    return rc;
}

/* ---------------------------------------------------------------------------------------
 * ES256: keys are checked on their own, and a signature has a variable length
 * ------------------------------------------------------------------------------------- */

static int op_sign_ecdsa_p256_signing_key_import(Case *c) {
    lc_sign_ecdsa_p256_signing_key_t sk;
    int rc;
    if (want_args(c, 1) || arg_struct(c, 0, &sk, sizeof sk)) {
        return 1;
    }
    rc = check_status(c, lc_sign_ecdsa_p256_signing_key_check(&sk));
    lc_wipe(&sk, sizeof sk);
    return rc;
}

static int op_sign_ecdsa_p256_verifying_key_import(Case *c) {
    lc_sign_ecdsa_p256_verifying_key_t vk;
    uint8_t *key;
    size_t key_len;
    if (want_args(c, 1) || arg_bytes(c, 0, &key, &key_len)) {
        return 1;
    }
    /* The struct has one length, so the type refuses any other (see the file's header). */
    if (key_len != sizeof vk) {
        return check_status(c, LC_ERROR_REJECTED);
    }
    memcpy(&vk, key, sizeof vk);
    return check_status(c, lc_sign_ecdsa_p256_verifying_key_check(&vk));
}

static int op_sign_ecdsa_p256_verifying_key(Case *c) {
    lc_sign_ecdsa_p256_signing_key_t sk;
    lc_sign_ecdsa_p256_verifying_key_t vk;
    int rc;
    if (want_args(c, 1) || arg_struct(c, 0, &sk, sizeof sk)) {
        return 1;
    }
    memset(&vk, CANARY, sizeof vk);
    rc = check_bytes(c, lc_sign_ecdsa_p256_verifying_key(&sk, &vk), vk.bytes, sizeof vk.bytes);
    lc_wipe(&sk, sizeof sk);
    return rc;
}

static int op_sign_ecdsa_p256_verify(Case *c) {
    lc_sign_ecdsa_p256_verifying_key_t vk;
    uint8_t *msg, *sig;
    size_t msg_len, sig_len;
    if (want_args(c, 3) || arg_struct(c, 0, &vk, sizeof vk) ||
        arg_bytes(c, 1, &msg, &msg_len) || arg_bytes(c, 2, &sig, &sig_len)) {
        return 1;
    }
    return check_status(c, lc_sign_ecdsa_p256_verify(&vk, msg, msg_len, sig, sig_len));
}

static int op_rt_sign_ecdsa_p256(Case *c) {
    lc_sign_ecdsa_p256_signing_key_t sk;
    lc_sign_ecdsa_p256_verifying_key_t vk;
    uint8_t sig[LC_SIGN_ECDSA_P256_MAX_SIGNATURE_LEN];
    size_t sig_len = sizeof sig, msg_len;
    uint8_t *msg, *other;
    int rc = 1;
    if (strcmp(c->expect, "OK") != 0) {
        return fail(c, "a round trip expects OK, not %s", c->expect);
    }
    if (want_args(c, 1) || arg_bytes(c, 0, &msg, &msg_len)) {
        return 1;
    }
    other = track(c, msg_len + 1);
    if (other == NULL) {
        return fail(c, "out of memory");
    }
    if (msg_len > 0) {
        memcpy(other, msg, msg_len);
    }
    other[msg_len] = 0;
    if (need_ok(c, lc_sign_ecdsa_p256_generate_key(&sk), "generate_key")) {
        return 1;
    }
    if (need_ok(c, lc_sign_ecdsa_p256_verifying_key(&sk, &vk), "verifying_key") ||
        need_ok(c, lc_sign_ecdsa_p256_sign(&sk, msg, msg_len, sig, &sig_len), "sign")) {
        goto done;
    }
    if (sig_len == 0 || sig_len > sizeof sig) {
        fail(c, "signature is %zu bytes", sig_len);
        goto done;
    }
    if (need_ok(c, lc_sign_ecdsa_p256_verify(&vk, msg, msg_len, sig, sig_len), "verify") ||
        need_status(c, lc_sign_ecdsa_p256_verify(&vk, other, msg_len + 1, sig, sig_len),
                    LC_ERROR_REJECTED, "verify of another message")) {
        goto done;
    }
    sig[sig_len - 1] ^= 1;
    if (need_status(c, lc_sign_ecdsa_p256_verify(&vk, msg, msg_len, sig, sig_len),
                    LC_ERROR_REJECTED, "verify of a flipped signature")) {
        goto done;
    }
    rc = 0;
done:
    lc_wipe(&sk, sizeof sk);
    return rc;
}

/* ---------------------------------------------------------------------------------------
 * The table and the driver
 * ------------------------------------------------------------------------------------- */

typedef struct {
    const char *op;
    int (*run)(Case *);
} OpEntry;

#define OP(name) {#name, op_##name}

static const OpEntry OPS[] = {
    OP(aead_open), OP(aead_xchacha20poly1305_open), OP(aead_aes256gcm_open),
    OP(hash_digest), OP(hash_sha256_digest), OP(hash_sha512_digest), OP(hash_sha3_256_digest),
    OP(hash_blake3_digest),
    OP(mac_compute), OP(mac_hmac_sha256_compute), OP(mac_verify), OP(mac_hmac_sha256_verify),
    OP(kdf_derive), OP(kdf_hkdf_sha256_derive), OP(kdf_hkdf_sha256_extract),
    OP(kdf_hkdf_sha256_expand),
    OP(password_verify), OP(password_argon2id_verify),
    OP(sign_verifying_key), OP(sign_mldsa65_verifying_key), OP(sign_mldsa87_verifying_key),
    OP(sign_ed25519_verifying_key),
    OP(sign_verify), OP(sign_mldsa65_verify), OP(sign_mldsa87_verify), OP(sign_ed25519_verify),
    OP(sign_ed25519_sign),
    OP(kem_encapsulation_key), OP(kem_xwing_encapsulation_key),
    OP(kem_mlkem768_encapsulation_key), OP(kem_mlkem1024_encapsulation_key),
    OP(kem_decapsulate), OP(kem_xwing_decapsulate), OP(kem_mlkem768_decapsulate),
    OP(kem_mlkem1024_decapsulate),
    OP(kex_public_key), OP(kex_respond), OP(kex_x25519_public_key),
    OP(kex_x25519_diffie_hellman),
    OP(sealed_public_key), OP(sealed_open),
    OP(error_message),
    OP(rt_aead), OP(rt_aead_xchacha20poly1305), OP(rt_aead_aes256gcm),
    OP(rt_mac), OP(rt_mac_hmac_sha256),
    OP(rt_password), OP(rt_password_argon2id),
    OP(rt_sealed),
    OP(rt_sign), OP(rt_sign_mldsa65), OP(rt_sign_mldsa87), OP(rt_sign_ed25519),
    OP(rt_kem), OP(rt_kem_xwing), OP(rt_kem_mlkem768), OP(rt_kem_mlkem1024),
    OP(rt_kex), OP(rt_kex_x25519),
    OP(session_bundle_identity), OP(session_identity_fingerprint),
    OP(session_message_session_id), OP(session_account_accept), OP(session_decrypt),
    OP(rt_session),
    OP(mls_member_fingerprint), OP(mls_key_package_info), OP(mls_group_process), OP(rt_mls),
    OP(pairing_respond), OP(rt_pairing),
    OP(mac_hmac_sha512_compute), OP(mac_hmac_sha512_verify),
    OP(mac_legacy_hmac_sha1_compute), OP(mac_legacy_hmac_sha1_verify),
    OP(sign_mldsa44_verifying_key), OP(sign_mldsa44_verify),
    OP(sign_ecdsa_p256_signing_key_import), OP(sign_ecdsa_p256_verifying_key_import),
    OP(sign_ecdsa_p256_verifying_key), OP(sign_ecdsa_p256_verify),
    OP(rt_sign_mldsa44), OP(rt_sign_ecdsa_p256),
};

/* Splits a line in place into the case's tokens. Returns 1 (and reports) when it has fewer
 * than three tokens or more than the runner has room for. */
static int parse(Case *c, char *line) {
    char *tokens[MAX_TOKENS + 3];
    int n = 0, i;
    char *p = line;
    for (;;) {
        if (n >= MAX_TOKENS + 3) {
            c->op = "?";
            c->id = "?";
            return fail(c, "too many tokens");
        }
        tokens[n++] = p;
        p = strchr(p, ' ');
        if (p == NULL) {
            break;
        }
        *p++ = '\0';
    }
    c->op = n > 0 ? tokens[0] : "?";
    c->id = n > 1 ? tokens[1] : "?";
    if (n < 3) {
        return fail(c, "fewer than three tokens");
    }
    c->nargs = n - 3;
    for (i = 0; i < c->nargs; i++) {
        c->args[i] = tokens[2 + i];
    }
    c->expect = tokens[n - 1];
    c->nallocs = 0;
    return 0;
}

int main(int argc, char **argv) {
    FILE *f;
    char *line = NULL;
    size_t cap = 0, ran = 0, lines = 0, failed = 0;
    ssize_t got;
    if (argc != 2) {
        fprintf(stderr, "usage: %s <vector file>\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "r");
    if (f == NULL) {
        perror(argv[1]);
        return 2;
    }
    while ((got = getline(&line, &cap, f)) != -1) {
        Case c;
        size_t i;
        int found = 0;
        if (got > 0 && line[got - 1] == '\n') {
            line[--got] = '\0';
        }
        if (line[0] == '#') {
            continue;
        }
        lines++;
        memset(&c, 0, sizeof c);
        if (parse(&c, line)) {
            failed++;
            continue;
        }
        for (i = 0; i < sizeof OPS / sizeof OPS[0]; i++) {
            if (strcmp(OPS[i].op, c.op) == 0) {
                found = 1;
                if (OPS[i].run(&c) == 0) {
                    ran++;
                } else {
                    failed++;
                }
                break;
            }
        }
        if (!found) {
            fail(&c, "unknown op");
            failed++;
        }
        release(&c);
    }
    free(line);
    fclose(f);
    printf("cases: %zu\n", ran);
    if (failed != 0 || ran != lines || lines == 0) {
        fprintf(stderr, "%zu case(s) failed; ran %zu of %zu lines\n", failed, ran, lines);
        return 1;
    }
    return 0;
}
