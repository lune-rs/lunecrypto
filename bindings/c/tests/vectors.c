/* Runs every case of the cross-language vector file (D63) through the C ABI.
 *
 *   vectors <path to cross_language_v1.txt>
 *
 * Every non-comment line is one case: `<op> <case-id> <arg>... <expect>`. The runner fails
 * on an unknown op, a wrong token count, a mismatch, and when the number of cases it ran
 * differs from the number of non-comment lines. Round trips (`rt_*`) draw their keys and
 * randomness from the library's own generator through the ABI. It prints `cases: N` and
 * exits 0 only when every line passed.
 */
#define _POSIX_C_SOURCE 200809L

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
        fprintf(stderr, "usage: %s <cross_language_v1.txt>\n", argv[0]);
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
