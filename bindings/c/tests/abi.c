/* The buffer-protocol edge cases of the C ABI (D60 B1-B6), called from C: NULL with a
 * length, short buffers and the reported length, in-place and partial overlap, canaries on
 * every output that must stay untouched, the two-output shape, the caller-sized shape and
 * the PHC shape. For sessions: the handle rules (D76 H1-H4: the out-pointer untouched on
 * failure, NULL frees), the bounded outputs (B3'), and accept leaving the account unchanged
 * on failure (equal account exports, opened with lc_aead_open). For MLS (D92): the outbox
 * (exact B3 reads, a retry returns the same bytes, replaced by the next producing call, kept
 * by a failed one), the member and staged-commit views, the trust gates leaving state
 * unchanged on refusal, and the crash-recovery path (export with a pending commit, free,
 * import, has_pending_commit, confirm). The Rust-side tests cover every function; this file
 * covers a representative set from the language the ABI is for.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lunecrypto.h"

#define CANARY 0xA5

static int failures = 0;

#define CHECK(cond)                                                                         \
    do {                                                                                    \
        if (!(cond)) {                                                                      \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond);        \
            failures++;                                                                     \
        }                                                                                   \
    } while (0)

/* Every status the ABI returns is 0 or an error code of 1..3. */
static int st(int status) {
    CHECK(status >= 0 && status <= 3);
    return status;
}

static int all_canary(const uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i] != CANARY) {
            return 0;
        }
    }
    return 1;
}

static void test_basics(void) {
    uint8_t buf[8];
    const char *m;
    CHECK(LC_OK == 0 && LC_ERROR_REJECTED == 1 && LC_ERROR_RNG == 2 &&
          LC_ERROR_INVALID_PARAMETER == 3);
    m = lc_error_message(LC_ERROR_REJECTED);
    CHECK(m != NULL && strcmp(m, "rejected") == 0);
    CHECK(lc_error_message(0) == NULL);
    CHECK(lc_error_message(4) == NULL);
    CHECK(lc_error_message(-1) == NULL);
    /* lc_wipe: NULL and zero length are no-ops; otherwise the bytes are zeroed. */
    lc_wipe(NULL, 5);
    memset(buf, 7, sizeof buf);
    lc_wipe(buf, 0);
    CHECK(buf[0] == 7 && buf[7] == 7);
    lc_wipe(buf, sizeof buf);
    CHECK(buf[0] == 0 && buf[7] == 0);
    CHECK(LC_AEAD_OVERHEAD == 43 && LC_SEALED_OVERHEAD == 1139 && LC_PASSWORD_HASH_LEN == 97);
}

static void test_aead(void) {
    lc_aead_key_t key;
    lc_aead_key_t other;
    const uint8_t pt[] = "hello, abi";
    const size_t pt_len = sizeof pt - 1;
    const size_t r = pt_len + LC_AEAD_OVERHEAD;
    uint8_t box[64];
    uint8_t out[64];
    size_t box_len, out_len, big;
    uint8_t *area;

    CHECK(st(lc_aead_generate_key(&key)) == 0);
    CHECK(st(lc_aead_generate_key(&other)) == 0);
    CHECK(st(lc_aead_generate_key(NULL)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(memcmp(key.bytes, other.bytes, sizeof key.bytes) != 0);

    /* Ask for the length with (NULL, 0). */
    box_len = 0;
    CHECK(st(lc_aead_seal(&key, pt, pt_len, NULL, 0, NULL, &box_len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(box_len == r);
    /* Capacity R - 1: 3, *out_len = R, buffer untouched. */
    memset(box, CANARY, sizeof box);
    box_len = r - 1;
    CHECK(st(lc_aead_seal(&key, pt, pt_len, NULL, 0, box, &box_len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(box_len == r && all_canary(box, sizeof box));
    /* NULL out_len; NULL key; NULL out with capacity R. */
    CHECK(st(lc_aead_seal(&key, pt, pt_len, NULL, 0, box, NULL)) == LC_ERROR_INVALID_PARAMETER);
    box_len = r;
    CHECK(st(lc_aead_seal(NULL, pt, pt_len, NULL, 0, box, &box_len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(box_len == 0 && all_canary(box, sizeof box));
    box_len = r;
    CHECK(st(lc_aead_seal(&key, pt, pt_len, NULL, 0, NULL, &box_len)) ==
          LC_ERROR_INVALID_PARAMETER);
    /* NULL with a length: 3. A length near SIZE_MAX: 3 before any randomness. */
    box_len = sizeof box;
    CHECK(st(lc_aead_seal(&key, NULL, 4, NULL, 0, box, &box_len)) == LC_ERROR_INVALID_PARAMETER);
    box_len = sizeof box;
    CHECK(st(lc_aead_seal(&key, pt, SIZE_MAX, NULL, 0, box, &box_len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(box_len == 0 && all_canary(box, sizeof box));
    box_len = sizeof box;
    CHECK(st(lc_aead_seal(&key, pt, SIZE_MAX - 10, NULL, 0, box, &box_len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(all_canary(box, sizeof box));

    /* A good seal, then open. */
    box_len = sizeof box;
    CHECK(st(lc_aead_seal(&key, pt, pt_len, NULL, 0, box, &box_len)) == 0);
    CHECK(box_len == r);
    memset(out, CANARY, sizeof out);
    out_len = sizeof out;
    CHECK(st(lc_aead_open(&key, box, box_len, NULL, 0, out, &out_len)) == 0);
    CHECK(out_len == pt_len && memcmp(out, pt, pt_len) == 0);
    CHECK(all_canary(out + pt_len, sizeof out - pt_len));
    /* Open: capacity short by one, NULL out with R > 0, NULL out_len. */
    memset(out, CANARY, sizeof out);
    out_len = pt_len - 1;
    CHECK(st(lc_aead_open(&key, box, box_len, NULL, 0, out, &out_len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(out_len == pt_len && all_canary(out, sizeof out));
    out_len = pt_len;
    CHECK(st(lc_aead_open(&key, box, box_len, NULL, 0, NULL, &out_len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_aead_open(&key, box, box_len, NULL, 0, out, NULL)) ==
          LC_ERROR_INVALID_PARAMETER);
    /* A box shorter than the overhead is a peer input: 1, *out_len = 0. */
    out_len = sizeof out;
    CHECK(st(lc_aead_open(&key, box, LC_AEAD_OVERHEAD - 1, NULL, 0, out, &out_len)) ==
          LC_ERROR_REJECTED);
    CHECK(out_len == 0 && all_canary(out, sizeof out));
    out_len = sizeof out;
    CHECK(st(lc_aead_open(&key, NULL, 0, NULL, 0, out, &out_len)) == LC_ERROR_REJECTED);
    CHECK(out_len == 0);
    /* A flipped tag, a wrong key and a wrong AAD: 1, canary intact, *out_len = 0. */
    box[box_len - 1] ^= 1;
    out_len = sizeof out;
    CHECK(st(lc_aead_open(&key, box, box_len, NULL, 0, out, &out_len)) == LC_ERROR_REJECTED);
    CHECK(out_len == 0 && all_canary(out, sizeof out));
    box[box_len - 1] ^= 1;
    out_len = sizeof out;
    CHECK(st(lc_aead_open(&other, box, box_len, NULL, 0, out, &out_len)) == LC_ERROR_REJECTED);
    CHECK(out_len == 0 && all_canary(out, sizeof out));
    out_len = sizeof out;
    CHECK(st(lc_aead_open(&key, box, box_len, (const uint8_t *)"x", 1, out, &out_len)) ==
          LC_ERROR_REJECTED);
    CHECK(out_len == 0 && all_canary(out, sizeof out));

    /* An empty plaintext: NULL + 0 in, NULL out with capacity 0 on open (R == 0). */
    box_len = sizeof box;
    CHECK(st(lc_aead_seal(&key, NULL, 0, NULL, 0, box, &box_len)) == 0);
    CHECK(box_len == LC_AEAD_OVERHEAD);
    out_len = 0;
    CHECK(st(lc_aead_open(&key, box, box_len, NULL, 0, NULL, &out_len)) == 0);
    CHECK(out_len == 0);

    /* Overlap (B5): in place (out == sealed) and partial (out == sealed + 1, sealed ==
     * out + 1). */
    big = r + 2;
    area = malloc(big);
    CHECK(area != NULL);
    if (area != NULL) {
        size_t n;
        n = big;
        memset(area, CANARY, big);
        CHECK(st(lc_aead_seal(&key, pt, pt_len, NULL, 0, area, &n)) == 0 && n == r);
        n = r;
        CHECK(st(lc_aead_open(&key, area, r, NULL, 0, area, &n)) == 0);
        CHECK(n == pt_len && memcmp(area, pt, pt_len) == 0);

        n = big;
        CHECK(st(lc_aead_seal(&key, pt, pt_len, NULL, 0, area, &n)) == 0 && n == r);
        n = pt_len;
        CHECK(st(lc_aead_open(&key, area, r, NULL, 0, area + 1, &n)) == 0);
        CHECK(n == pt_len && memcmp(area + 1, pt, pt_len) == 0);

        n = big;
        CHECK(st(lc_aead_seal(&key, pt, pt_len, NULL, 0, area + 1, &n)) == 0 && n == r);
        n = pt_len;
        CHECK(st(lc_aead_open(&key, area + 1, r, NULL, 0, area, &n)) == 0);
        CHECK(n == pt_len && memcmp(area, pt, pt_len) == 0);

        /* Sealing in place: the plaintext sits at the start of the buffer. */
        memcpy(area, pt, pt_len);
        n = big;
        CHECK(st(lc_aead_seal(&key, area, pt_len, NULL, 0, area, &n)) == 0 && n == r);
        out_len = sizeof out;
        CHECK(st(lc_aead_open(&key, area, n, NULL, 0, out, &out_len)) == 0);
        CHECK(out_len == pt_len && memcmp(out, pt, pt_len) == 0);
        free(area);
    }
    lc_wipe(&key, sizeof key);
    lc_wipe(&other, sizeof other);
}

static void test_sealed(void) {
    lc_sealed_secret_key_t sk;
    lc_sealed_public_key_t pk;
    const uint8_t pt[] = "to the owner of the key";
    const size_t pt_len = sizeof pt - 1;
    const size_t r = pt_len + LC_SEALED_OVERHEAD;
    uint8_t box[LC_SEALED_OVERHEAD + 64];
    uint8_t out[64];
    size_t box_len, out_len;

    CHECK(st(lc_sealed_generate_key(&sk)) == 0);
    CHECK(st(lc_sealed_public_key(&sk, &pk)) == 0);
    CHECK(st(lc_sealed_public_key(&sk, NULL)) == LC_ERROR_INVALID_PARAMETER);
    box_len = sizeof box;
    CHECK(st(lc_sealed_seal(&pk, pt, pt_len, NULL, 0, box, &box_len)) == 0 && box_len == r);
    memset(out, CANARY, sizeof out);
    out_len = sizeof out;
    CHECK(st(lc_sealed_open(&sk, box, box_len, NULL, 0, out, &out_len)) == 0);
    CHECK(out_len == pt_len && memcmp(out, pt, pt_len) == 0);
    /* Short capacity, short box, flipped box. */
    memset(out, CANARY, sizeof out);
    out_len = pt_len - 1;
    CHECK(st(lc_sealed_open(&sk, box, box_len, NULL, 0, out, &out_len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(out_len == pt_len && all_canary(out, sizeof out));
    out_len = sizeof out;
    CHECK(st(lc_sealed_open(&sk, box, LC_SEALED_OVERHEAD - 1, NULL, 0, out, &out_len)) ==
          LC_ERROR_REJECTED);
    CHECK(out_len == 0 && all_canary(out, sizeof out));
    box[box_len - 1] ^= 1;
    out_len = sizeof out;
    CHECK(st(lc_sealed_open(&sk, box, box_len, NULL, 0, out, &out_len)) == LC_ERROR_REJECTED);
    CHECK(out_len == 0 && all_canary(out, sizeof out));
    /* In-place open. */
    box_len = sizeof box;
    CHECK(st(lc_sealed_seal(&pk, pt, pt_len, NULL, 0, box, &box_len)) == 0);
    out_len = box_len;
    CHECK(st(lc_sealed_open(&sk, box, box_len, NULL, 0, box, &out_len)) == 0);
    CHECK(out_len == pt_len && memcmp(box, pt, pt_len) == 0);
    lc_wipe(&sk, sizeof sk);
}

static void test_sign(void) {
    lc_sign_signing_key_t sk;
    lc_sign_verifying_key_t vk;
    const uint8_t msg[] = "release v1";
    const size_t msg_len = sizeof msg - 1;
    uint8_t sig[LC_SIGN_SIGNATURE_LEN + 4];
    uint8_t canary[LC_SIGN_SIGNATURE_LEN];
    uint8_t bad[LC_SIGN_SIGNATURE_LEN + 1];
    size_t sig_len;

    CHECK(st(lc_sign_generate_key(&sk)) == 0);
    CHECK(st(lc_sign_verifying_key(&sk, &vk)) == 0);
    sig_len = 0;
    CHECK(st(lc_sign_sign(&sk, msg, msg_len, NULL, &sig_len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(sig_len == LC_SIGN_SIGNATURE_LEN);
    memset(canary, CANARY, sizeof canary);
    sig_len = LC_SIGN_SIGNATURE_LEN - 1;
    CHECK(st(lc_sign_sign(&sk, msg, msg_len, canary, &sig_len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(sig_len == LC_SIGN_SIGNATURE_LEN && all_canary(canary, sizeof canary));
    sig_len = LC_SIGN_SIGNATURE_LEN;
    CHECK(st(lc_sign_sign(NULL, msg, msg_len, canary, &sig_len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(sig_len == 0 && all_canary(canary, sizeof canary));
    CHECK(st(lc_sign_sign(&sk, msg, msg_len, canary, NULL)) == LC_ERROR_INVALID_PARAMETER);
    sig_len = sizeof canary;
    CHECK(st(lc_sign_sign(&sk, NULL, 3, canary, &sig_len)) == LC_ERROR_INVALID_PARAMETER);
    sig_len = sizeof canary;
    CHECK(st(lc_sign_sign(&sk, msg, SIZE_MAX, canary, &sig_len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(all_canary(canary, sizeof canary));

    memset(sig, CANARY, sizeof sig);
    sig_len = sizeof sig;
    CHECK(st(lc_sign_sign(&sk, msg, msg_len, sig, &sig_len)) == 0);
    CHECK(sig_len == LC_SIGN_SIGNATURE_LEN && all_canary(sig + sig_len, 4));
    CHECK(st(lc_sign_verify(&vk, msg, msg_len, sig, sig_len)) == 0);
    /* Everything a peer can get wrong is 1: length, bits, message. */
    CHECK(st(lc_sign_verify(&vk, msg, msg_len, sig, sig_len - 1)) == LC_ERROR_REJECTED);
    memcpy(bad, sig, sig_len);
    bad[sig_len] = 0;
    CHECK(st(lc_sign_verify(&vk, msg, msg_len, bad, sig_len + 1)) == LC_ERROR_REJECTED);
    CHECK(st(lc_sign_verify(&vk, msg, msg_len, NULL, 0)) == LC_ERROR_REJECTED);
    memcpy(bad, sig, sig_len);
    bad[0] ^= 1;
    CHECK(st(lc_sign_verify(&vk, msg, msg_len, bad, sig_len)) == LC_ERROR_REJECTED);
    CHECK(st(lc_sign_verify(&vk, (const uint8_t *)"release v2", msg_len, sig, sig_len)) ==
          LC_ERROR_REJECTED);
    /* Caller mistakes are 3. */
    CHECK(st(lc_sign_verify(NULL, msg, msg_len, sig, sig_len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_sign_verify(&vk, NULL, 1, sig, sig_len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_sign_verify(&vk, msg, msg_len, NULL, 1)) == LC_ERROR_INVALID_PARAMETER);
    /* Signing in place: the message at the start of the output. */
    memset(sig, 0, sizeof sig);
    memcpy(sig, msg, msg_len);
    sig_len = sizeof sig;
    CHECK(st(lc_sign_sign(&sk, sig, msg_len, sig, &sig_len)) == 0);
    CHECK(sig_len == LC_SIGN_SIGNATURE_LEN);
    CHECK(st(lc_sign_verify(&vk, msg, msg_len, sig, sig_len)) == 0);
    lc_wipe(&sk, sizeof sk);
}

/* ES256: the structs are checked, and a signature is at most 72 bytes of varying length. */
static void test_sign_ecdsa_p256(void) {
    lc_sign_ecdsa_p256_signing_key_t sk, zero;
    lc_sign_ecdsa_p256_verifying_key_t vk, built, bad;
    const uint8_t *msg = (const uint8_t *)"release v1";
    const size_t msg_len = 10;
    uint8_t sig[LC_SIGN_ECDSA_P256_MAX_SIGNATURE_LEN];
    size_t sig_len = 0;

    CHECK(st(lc_sign_ecdsa_p256_generate_key(&sk)) == 0);
    CHECK(st(lc_sign_ecdsa_p256_signing_key_check(&sk)) == 0);
    CHECK(st(lc_sign_ecdsa_p256_verifying_key(&sk, &vk)) == 0);
    CHECK(st(lc_sign_ecdsa_p256_verifying_key_check(&vk)) == 0);

    /* The point rebuilt from x and y is the same key. */
    built.bytes[0] = 0x04;
    memcpy(built.bytes + LC_SIGN_ECDSA_P256_X_OFFSET, vk.bytes + LC_SIGN_ECDSA_P256_X_OFFSET, 32);
    memcpy(built.bytes + LC_SIGN_ECDSA_P256_Y_OFFSET, vk.bytes + LC_SIGN_ECDSA_P256_Y_OFFSET, 32);
    CHECK(memcmp(built.bytes, vk.bytes, sizeof vk.bytes) == 0);

    /* A capacity below 72 is refused and names 72. */
    sig_len = sizeof sig - 1;
    CHECK(st(lc_sign_ecdsa_p256_sign(&sk, msg, msg_len, sig, &sig_len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(sig_len == LC_SIGN_ECDSA_P256_MAX_SIGNATURE_LEN);
    sig_len = sizeof sig;
    CHECK(st(lc_sign_ecdsa_p256_sign(&sk, msg, msg_len, sig, &sig_len)) == 0);
    CHECK(sig_len <= sizeof sig);
    CHECK(st(lc_sign_ecdsa_p256_verify(&vk, msg, msg_len, sig, sig_len)) == 0);
    CHECK(st(lc_sign_ecdsa_p256_verify(&vk, msg, msg_len, sig, sig_len - 1)) == LC_ERROR_REJECTED);

    /* A struct that is not a key is refused wherever it is read. */
    memset(&zero, 0, sizeof zero);
    bad = vk;
    bad.bytes[0] = 0x02;
    CHECK(st(lc_sign_ecdsa_p256_signing_key_check(&zero)) == LC_ERROR_REJECTED);
    CHECK(st(lc_sign_ecdsa_p256_verifying_key(&zero, &built)) == LC_ERROR_REJECTED);
    sig_len = sizeof sig;
    CHECK(st(lc_sign_ecdsa_p256_sign(&zero, msg, msg_len, sig, &sig_len)) == LC_ERROR_REJECTED);
    CHECK(sig_len == 0);
    CHECK(st(lc_sign_ecdsa_p256_verifying_key_check(&bad)) == LC_ERROR_REJECTED);
    CHECK(st(lc_sign_ecdsa_p256_verify(&bad, msg, msg_len, sig, sizeof sig)) == LC_ERROR_REJECTED);
    lc_wipe(&sk, sizeof sk);
}

static void test_kem(void) {
    lc_kem_decapsulation_key_t dk;
    lc_kem_encapsulation_key_t ek;
    lc_kem_shared_secret_t ss, back, altered, canary_ss;
    uint8_t ct[LC_KEM_CIPHERTEXT_LEN + 3];
    uint8_t canary[LC_KEM_CIPHERTEXT_LEN];
    size_t ct_len;

    CHECK(st(lc_kem_generate_key(&dk)) == 0);
    CHECK(st(lc_kem_encapsulation_key(&dk, &ek)) == 0);

    /* The two-output shape: a capacity of R - 1 writes neither output. */
    memset(canary, CANARY, sizeof canary);
    memset(&canary_ss, CANARY, sizeof canary_ss);
    ct_len = LC_KEM_CIPHERTEXT_LEN - 1;
    CHECK(st(lc_kem_encapsulate(&ek, canary, &ct_len, &canary_ss)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(ct_len == LC_KEM_CIPHERTEXT_LEN && all_canary(canary, sizeof canary) &&
          all_canary(canary_ss.bytes, sizeof canary_ss.bytes));
    /* NULL arguments: nothing written. */
    ct_len = LC_KEM_CIPHERTEXT_LEN;
    CHECK(st(lc_kem_encapsulate(&ek, canary, &ct_len, NULL)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_kem_encapsulate(NULL, canary, &ct_len, &canary_ss)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_kem_encapsulate(&ek, canary, NULL, &canary_ss)) == LC_ERROR_INVALID_PARAMETER);
    ct_len = LC_KEM_CIPHERTEXT_LEN;
    CHECK(st(lc_kem_encapsulate(&ek, NULL, &ct_len, &canary_ss)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(all_canary(canary, sizeof canary) &&
          all_canary(canary_ss.bytes, sizeof canary_ss.bytes));

    memset(ct, CANARY, sizeof ct);
    ct_len = sizeof ct;
    CHECK(st(lc_kem_encapsulate(&ek, ct, &ct_len, &ss)) == 0);
    CHECK(ct_len == LC_KEM_CIPHERTEXT_LEN && all_canary(ct + ct_len, 3));
    CHECK(st(lc_kem_decapsulate(&dk, ct, ct_len, &back)) == 0);
    CHECK(memcmp(ss.bytes, back.bytes, sizeof ss.bytes) == 0);

    /* A peer's ciphertext of the wrong length is 1, never 3; the output is untouched. */
    memset(&altered, CANARY, sizeof altered);
    CHECK(st(lc_kem_decapsulate(&dk, ct, ct_len - 1, &altered)) == LC_ERROR_REJECTED);
    CHECK(st(lc_kem_decapsulate(&dk, ct, ct_len + 1, &altered)) == LC_ERROR_REJECTED);
    CHECK(st(lc_kem_decapsulate(&dk, NULL, 0, &altered)) == LC_ERROR_REJECTED);
    CHECK(all_canary(altered.bytes, sizeof altered.bytes));
    /* Caller mistakes are 3. */
    CHECK(st(lc_kem_decapsulate(NULL, ct, ct_len, &altered)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_kem_decapsulate(&dk, NULL, 5, &altered)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_kem_decapsulate(&dk, ct, ct_len, NULL)) == LC_ERROR_INVALID_PARAMETER);
    /* An altered ciphertext of the right length gives another secret, not an error. */
    ct[0] ^= 1;
    CHECK(st(lc_kem_decapsulate(&dk, ct, ct_len, &altered)) == 0);
    CHECK(memcmp(ss.bytes, altered.bytes, sizeof ss.bytes) != 0);
    lc_wipe(&dk, sizeof dk);
    lc_wipe(&ss, sizeof ss);
    lc_wipe(&back, sizeof back);
    lc_wipe(&altered, sizeof altered);
}

static void test_kex(void) {
    lc_kex_secret_key_t sk;
    lc_kex_public_key_t pk;
    lc_kex_shared_key_t initiator, responder, canary_key;
    const uint8_t context[] = "example protocol v1 | alice | bob";
    const size_t context_len = sizeof context - 1;
    uint8_t message[LC_KEX_MESSAGE_LEN + 2];
    uint8_t canary[LC_KEX_MESSAGE_LEN];
    size_t message_len;

    CHECK(st(lc_kex_generate_key(&sk)) == 0);
    CHECK(st(lc_kex_public_key(&sk, &pk)) == 0);
    memset(canary, CANARY, sizeof canary);
    memset(&canary_key, CANARY, sizeof canary_key);
    message_len = LC_KEX_MESSAGE_LEN - 1;
    CHECK(st(lc_kex_initiate(&pk, context, context_len, canary, &message_len, &canary_key)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(message_len == LC_KEX_MESSAGE_LEN && all_canary(canary, sizeof canary) &&
          all_canary(canary_key.bytes, sizeof canary_key.bytes));
    message_len = LC_KEX_MESSAGE_LEN;
    CHECK(st(lc_kex_initiate(&pk, NULL, 3, canary, &message_len, &canary_key)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_kex_initiate(NULL, context, context_len, canary, &message_len, &canary_key)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(all_canary(canary, sizeof canary) &&
          all_canary(canary_key.bytes, sizeof canary_key.bytes));

    memset(message, CANARY, sizeof message);
    message_len = sizeof message;
    CHECK(st(lc_kex_initiate(&pk, context, context_len, message, &message_len, &initiator)) ==
          0);
    CHECK(message_len == LC_KEX_MESSAGE_LEN && all_canary(message + message_len, 2));
    CHECK(st(lc_kex_respond(&sk, message, message_len, context, context_len, &responder)) == 0);
    CHECK(memcmp(initiator.bytes, responder.bytes, sizeof initiator.bytes) == 0);
    /* A message of the wrong length is a peer input: 1. Another context: another key. */
    memset(&canary_key, CANARY, sizeof canary_key);
    CHECK(st(lc_kex_respond(&sk, message, message_len - 1, context, context_len,
                            &canary_key)) == LC_ERROR_REJECTED);
    CHECK(all_canary(canary_key.bytes, sizeof canary_key.bytes));
    CHECK(st(lc_kex_respond(&sk, message, message_len, (const uint8_t *)"other", 5,
                            &canary_key)) == 0);
    CHECK(memcmp(initiator.bytes, canary_key.bytes, sizeof initiator.bytes) != 0);
    lc_wipe(&sk, sizeof sk);
    lc_wipe(&initiator, sizeof initiator);
    lc_wipe(&responder, sizeof responder);
    lc_wipe(&canary_key, sizeof canary_key);
}

static void test_kdf(void) {
    const uint8_t ikm[] = "input keying material";
    uint8_t *out = malloc(8161);
    uint8_t second[32];
    uint8_t buf[32];
    size_t i;

    CHECK(out != NULL);
    if (out == NULL) {
        return;
    }
    /* Lengths 0, 32 and 8160 succeed; 8161 is 3 with the output untouched. */
    memset(out, CANARY, 8161);
    CHECK(st(lc_kdf_derive(ikm, sizeof ikm - 1, NULL, 0, NULL, 0, out, 0)) == 0);
    CHECK(st(lc_kdf_derive(NULL, 0, NULL, 0, NULL, 0, NULL, 0)) == 0);
    CHECK(st(lc_kdf_derive(ikm, sizeof ikm - 1, NULL, 0, NULL, 0, out, 32)) == 0);
    CHECK(st(lc_kdf_hkdf_sha256_derive(ikm, sizeof ikm - 1, NULL, 0, NULL, 0, second, 32)) == 0);
    CHECK(memcmp(out, second, 32) == 0);
    CHECK(st(lc_kdf_derive(ikm, sizeof ikm - 1, NULL, 0, NULL, 0, out, LC_KDF_MAX_OUTPUT_LEN)) ==
          0);
    memset(out, CANARY, 8161);
    CHECK(st(lc_kdf_derive(ikm, sizeof ikm - 1, NULL, 0, NULL, 0, out, 8161)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(all_canary(out, 8161));
    /* NULL out with a length, NULL input with a length: 3. */
    CHECK(st(lc_kdf_derive(ikm, sizeof ikm - 1, NULL, 0, NULL, 0, NULL, 32)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_kdf_derive(NULL, 5, NULL, 0, NULL, 0, out, 32)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(all_canary(out, 8161));
    /* The output may be the input (B5). */
    for (i = 0; i < sizeof buf; i++) {
        buf[i] = (uint8_t)i;
    }
    memcpy(second, buf, sizeof buf);
    CHECK(st(lc_kdf_derive(second, 32, (const uint8_t *)"s", 1, (const uint8_t *)"i", 1, out,
                           32)) == 0);
    CHECK(st(lc_kdf_derive(buf, 32, (const uint8_t *)"s", 1, (const uint8_t *)"i", 1, buf,
                           32)) == 0);
    CHECK(memcmp(buf, out, 32) == 0);
    free(out);
}

static void test_password(void) {
    const uint8_t pw[] = "correct horse";
    const size_t pw_len = sizeof pw - 1;
    uint8_t phc[LC_PASSWORD_HASH_LEN + 3];
    uint8_t canary[LC_PASSWORD_HASH_LEN];
    size_t phc_len;
    uint8_t flipped[LC_PASSWORD_HASH_LEN];

    /* Capacity R - 1: 3, *out_len = R, untouched, before any hashing. */
    memset(canary, CANARY, sizeof canary);
    phc_len = LC_PASSWORD_HASH_LEN - 1;
    CHECK(st(lc_password_hash(pw, pw_len, canary, &phc_len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(phc_len == LC_PASSWORD_HASH_LEN && all_canary(canary, sizeof canary));
    phc_len = LC_PASSWORD_HASH_LEN;
    CHECK(st(lc_password_hash(pw, pw_len, canary, NULL)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_password_hash(NULL, 4, canary, &phc_len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(phc_len == 0 && all_canary(canary, sizeof canary));

    memset(phc, CANARY, sizeof phc);
    phc_len = sizeof phc;
    CHECK(st(lc_password_hash(pw, pw_len, phc, &phc_len)) == 0);
    CHECK(phc_len == LC_PASSWORD_HASH_LEN && all_canary(phc + phc_len, 3));
    CHECK(memcmp(phc, "$argon2id$v=19$m=19456,t=2,p=1$", 31) == 0);
    CHECK(st(lc_password_verify(pw, pw_len, phc, phc_len)) == 0);
    CHECK(st(lc_password_verify((const uint8_t *)"wrong", 5, phc, phc_len)) ==
          LC_ERROR_REJECTED);
    /* A flipped character and non-UTF-8 bytes in the PHC are 1; NULL with a length is 3. */
    memcpy(flipped, phc, phc_len);
    flipped[phc_len - 1] = flipped[phc_len - 1] == 'A' ? 'B' : 'A';
    CHECK(st(lc_password_verify(pw, pw_len, flipped, phc_len)) == LC_ERROR_REJECTED);
    memcpy(flipped, phc, phc_len);
    flipped[40] = 0xFF;
    CHECK(st(lc_password_verify(pw, pw_len, flipped, phc_len)) == LC_ERROR_REJECTED);
    CHECK(st(lc_password_verify(pw, pw_len, NULL, 0)) == LC_ERROR_REJECTED);
    CHECK(st(lc_password_verify(pw, pw_len, NULL, 5)) == LC_ERROR_INVALID_PARAMETER);
}

/* ---- sessions (D76) ------------------------------------------------------------------ */

static const uint8_t store_key_bytes[32] = {
    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
};

/* A pointer value that is never dereferenced: what a failed constructor must leave. */
static int sentinel_target;
#define SENTINEL_ACCOUNT ((lc_session_account_t *)(void *)&sentinel_target)
#define SENTINEL_SESSION ((lc_session_t *)(void *)&sentinel_target)

/* The inner layout of an account export (header(4) || AEAD box with aad = header), opened
 * with the store key: equal layouts mean an unchanged account, whatever nonce each export
 * drew. Returns a malloc'd buffer (caller frees) or NULL. */
static uint8_t *account_state(const lc_session_account_t *a, size_t *state_len) {
    lc_aead_key_t key;
    uint8_t *env, *state;
    size_t env_len = 0, cap;
    memcpy(key.bytes, store_key_bytes, sizeof key.bytes);
    /* The size query: NULL out, capacity 0, answers R. */
    if (st(lc_session_account_export(a, &key, NULL, &env_len)) != LC_ERROR_INVALID_PARAMETER ||
        env_len < 4 + LC_AEAD_OVERHEAD) {
        CHECK(0);
        return NULL;
    }
    cap = env_len;
    env = malloc(cap);
    state = malloc(cap);
    if (env == NULL || state == NULL) {
        free(env);
        free(state);
        CHECK(0);
        return NULL;
    }
    CHECK(st(lc_session_account_export(a, &key, env, &env_len)) == LC_OK && env_len == cap);
    *state_len = cap;
    CHECK(st(lc_aead_open(&key, env + 4, env_len - 4, env, 4, state, state_len)) == LC_OK);
    free(env);
    return state;
}

static int same_state(const lc_session_account_t *a, const uint8_t *state, size_t state_len) {
    size_t now_len = 0;
    uint8_t *now = account_state(a, &now_len);
    int same = now != NULL && now_len == state_len && memcmp(now, state, state_len) == 0;
    free(now);
    return same;
}

static void test_session(void) {
    lc_session_account_t *alice = NULL, *bob = NULL, *restored = SENTINEL_ACCOUNT;
    lc_session_t *a = SENTINEL_SESSION, *b = SENTINEL_SESSION, *slot = SENTINEL_SESSION;
    lc_session_identity_key_t bob_id, alice_id, peer, bundle_id;
    lc_session_trusted_identity_t trusted;
    lc_session_fingerprint_t fp;
    lc_session_id_t sid_a, sid_b, mid;
    lc_aead_key_t key;
    bool rotate = true;
    const uint8_t pt[] = "hello bob";
    const size_t pt_len = sizeof pt - 1;
    const size_t r_msg = pt_len + LC_SESSION_MESSAGE_MAX_OVERHEAD;
    uint8_t bundles[2 * LC_SESSION_BUNDLE_LEN];
    uint8_t first[sizeof "hello bob" - 1 + LC_SESSION_MESSAGE_MAX_OVERHEAD];
    uint8_t out[sizeof "hello bob" - 1 + LC_SESSION_MESSAGE_MAX_OVERHEAD];
    uint8_t reply[64 + LC_SESSION_MESSAGE_MAX_OVERHEAD];
    uint8_t *state;
    size_t len, first_len, reply_len, state_len = 0;

    memcpy(key.bytes, store_key_bytes, sizeof key.bytes);
    /* H2: NULL frees are no-ops. H1: a NULL handle output is refused. */
    lc_session_account_free(NULL);
    lc_session_free(NULL);
    CHECK(st(lc_session_account_generate(NULL)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_session_account_generate(&alice)) == LC_OK && alice != NULL);
    CHECK(st(lc_session_account_generate(&bob)) == LC_OK && bob != NULL && bob != alice);
    if (alice == NULL || bob == NULL) {
        return;
    }
    CHECK(st(lc_session_account_identity_key(bob, &bob_id)) == LC_OK);
    CHECK(st(lc_session_account_identity_key(alice, &alice_id)) == LC_OK);
    CHECK(bob_id.bytes[0] == 0x03 && memcmp(&bob_id, &alice_id, sizeof bob_id) != 0);
    CHECK(st(lc_session_account_identity_key(NULL, &bob_id)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_session_account_needs_rotation(bob, &rotate)) == LC_OK && !rotate);
    CHECK(st(lc_session_identity_fingerprint(&bob_id, &fp)) == LC_OK);

    /* Bundles: exact R = n * LC_SESSION_BUNDLE_LEN; a short capacity reports it and changes
     * nothing; n out of range is 3 with *out_len = 0. */
    state = account_state(bob, &state_len);
    memset(bundles, CANARY, sizeof bundles);
    len = sizeof bundles - 1;
    CHECK(st(lc_session_account_bundles(bob, 2, bundles, &len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(len == sizeof bundles && all_canary(bundles, sizeof bundles));
    len = sizeof bundles;
    CHECK(st(lc_session_account_bundles(bob, 0, bundles, &len)) == LC_ERROR_INVALID_PARAMETER &&
          len == 0);
    len = sizeof bundles;
    CHECK(st(lc_session_account_bundles(bob, LC_SESSION_MAX_BUNDLES + 1, bundles, &len)) ==
              LC_ERROR_INVALID_PARAMETER &&
          len == 0);
    CHECK(state != NULL && same_state(bob, state, state_len));
    free(state);
    len = sizeof bundles;
    CHECK(st(lc_session_account_bundles(bob, 2, bundles, &len)) == LC_OK && len == sizeof bundles);
    CHECK(st(lc_session_bundle_identity_key(bundles + LC_SESSION_BUNDLE_LEN, LC_SESSION_BUNDLE_LEN,
                                            &bundle_id)) == LC_OK);
    CHECK(memcmp(&bundle_id, &bob_id, sizeof bob_id) == 0);
    bundles[50] ^= 1;
    CHECK(st(lc_session_bundle_identity_key(bundles, LC_SESSION_BUNDLE_LEN, &bundle_id)) ==
          LC_ERROR_REJECTED);
    bundles[50] ^= 1;

    /* Initiate: B3' bound R = plaintext_len + LC_SESSION_MESSAGE_MAX_OVERHEAD; a short
     * capacity or a wrong trusted identity leaves the session slot untouched. */
    memcpy(&trusted, &bundle_id, sizeof trusted);
    memset(first, CANARY, sizeof first);
    len = r_msg - 1;
    CHECK(st(lc_session_initiate(alice, bundles, LC_SESSION_BUNDLE_LEN, &trusted, pt, pt_len, &a,
                                 first, &len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(len == r_msg && a == SENTINEL_SESSION && all_canary(first, sizeof first));
    len = r_msg;
    CHECK(st(lc_session_initiate(alice, bundles, LC_SESSION_BUNDLE_LEN, &alice_id, pt, pt_len, &a,
                                 first, &len)) == LC_ERROR_REJECTED);
    CHECK(len == 0 && a == SENTINEL_SESSION && all_canary(first, sizeof first));
    len = r_msg;
    CHECK(st(lc_session_initiate(alice, bundles, LC_SESSION_BUNDLE_LEN, &trusted, pt, pt_len, &a,
                                 first, &len)) == LC_OK);
    CHECK(a != SENTINEL_SESSION && a != NULL && len <= r_msg);
    first_len = len;
    CHECK(st(lc_session_message_session_id(first, first_len, &mid)) == LC_OK);
    CHECK(st(lc_session_session_id(a, &sid_a)) == LC_OK && memcmp(&mid, &sid_a, sizeof mid) == 0);

    /* Accept: every failure leaves the account unchanged (equal exports), the handle slot
     * and the outputs untouched; R = message_len. */
    state = account_state(bob, &state_len);
    memset(out, CANARY, sizeof out);
    memset(&peer, CANARY, sizeof peer);
    len = first_len - 1;
    CHECK(st(lc_session_account_accept(bob, first, first_len, &b, &peer, out, &len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(len == first_len && b == SENTINEL_SESSION);
    first[first_len - 1] ^= 1;
    len = first_len;
    CHECK(st(lc_session_account_accept(bob, first, first_len, &b, &peer, out, &len)) ==
          LC_ERROR_REJECTED);
    CHECK(len == 0 && b == SENTINEL_SESSION);
    first[first_len - 1] ^= 1;
    len = first_len;
    CHECK(st(lc_session_account_accept(bob, first, first_len - 1, &b, &peer, out, &len)) ==
          LC_ERROR_REJECTED);
    CHECK(len == 0 && b == SENTINEL_SESSION);
    len = first_len;
    CHECK(st(lc_session_account_accept(bob, NULL, 3, &b, &peer, out, &len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_session_account_accept(bob, first, first_len, NULL, &peer, out, &len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(b == SENTINEL_SESSION && all_canary(out, sizeof out) &&
          all_canary(peer.bytes, sizeof peer.bytes));
    CHECK(state != NULL && same_state(bob, state, state_len));
    /* Success, in place: the plaintext overwrites the message buffer (B5). */
    memcpy(out, first, first_len);
    len = first_len;
    CHECK(st(lc_session_account_accept(bob, out, first_len, &b, &peer, out, &len)) == LC_OK);
    CHECK(b != SENTINEL_SESSION && b != NULL && len == pt_len && memcmp(out, pt, pt_len) == 0);
    CHECK(memcmp(&peer, &alice_id, sizeof peer) == 0);
    CHECK(state != NULL && !same_state(bob, state, state_len));
    free(state);
    /* A replay is refused. */
    slot = SENTINEL_SESSION;
    len = first_len;
    CHECK(st(lc_session_account_accept(bob, first, first_len, &slot, &peer, out, &len)) ==
          LC_ERROR_REJECTED);
    CHECK(slot == SENTINEL_SESSION);
    CHECK(st(lc_session_session_id(b, &sid_b)) == LC_OK && memcmp(&sid_a, &sid_b, sizeof sid_a) == 0);
    CHECK(st(lc_session_peer_identity(b, &peer)) == LC_OK &&
          memcmp(&peer, &alice_id, sizeof peer) == 0);

    /* Encrypt and decrypt: a short capacity reports R and changes nothing; success writes
     * n <= R and leaves the rest of the buffer untouched. */
    memset(reply, CANARY, sizeof reply);
    len = 5 + LC_SESSION_MESSAGE_MAX_OVERHEAD - 1;
    CHECK(st(lc_session_encrypt(b, (const uint8_t *)"reply", 5, reply, &len)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(len == 5 + LC_SESSION_MESSAGE_MAX_OVERHEAD && all_canary(reply, sizeof reply));
    len = sizeof reply;
    CHECK(st(lc_session_encrypt(b, (const uint8_t *)"reply", 5, reply, &len)) == LC_OK);
    reply_len = len;
    CHECK(reply_len < 5 + 85 && all_canary(reply + reply_len, sizeof reply - reply_len));
    memset(out, CANARY, sizeof out);
    len = reply_len - 1;
    CHECK(st(lc_session_decrypt(a, reply, reply_len, out, &len)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(len == reply_len && all_canary(out, sizeof out));
    len = reply_len;
    CHECK(st(lc_session_decrypt(a, reply, reply_len, out, &len)) == LC_OK);
    CHECK(len == 5 && memcmp(out, "reply", 5) == 0 && all_canary(out + 5, reply_len - 5));
    len = reply_len;
    CHECK(st(lc_session_decrypt(a, reply, reply_len, out, &len)) == LC_ERROR_REJECTED && len == 0);
    /* Decrypt in place. */
    len = sizeof reply;
    CHECK(st(lc_session_encrypt(a, (const uint8_t *)"again", 5, reply, &len)) == LC_OK);
    reply_len = len;
    CHECK(st(lc_session_decrypt(b, reply, reply_len, reply, &len)) == LC_OK);
    CHECK(len == 5 && memcmp(reply, "again", 5) == 0);

    /* Export and import a session; the restored copy continues. Import failures leave the
     * slot untouched. */
    {
        uint8_t env[16384];
        size_t env_len = 0;
        CHECK(st(lc_session_export(a, &key, NULL, &env_len)) == LC_ERROR_INVALID_PARAMETER);
        CHECK(env_len > 0 && env_len <= sizeof env);
        if (env_len <= sizeof env) {
            size_t want = env_len;
            env_len = sizeof env;
            CHECK(st(lc_session_export(a, &key, env, &env_len)) == LC_OK && env_len == want);
            slot = SENTINEL_SESSION;
            env[env_len - 1] ^= 1;
            CHECK(st(lc_session_import(&key, env, env_len, &slot)) == LC_ERROR_REJECTED);
            CHECK(slot == SENTINEL_SESSION);
            CHECK(st(lc_session_account_import(&key, env, env_len, &restored)) ==
                  LC_ERROR_REJECTED);
            CHECK(restored == SENTINEL_ACCOUNT);
            env[env_len - 1] ^= 1;
            CHECK(st(lc_session_import(&key, env, env_len, &slot)) == LC_OK);
            CHECK(slot != SENTINEL_SESSION && slot != NULL);
            len = sizeof reply;
            CHECK(st(lc_session_encrypt(slot, (const uint8_t *)"later", 5, reply, &len)) == LC_OK);
            reply_len = len;
            CHECK(st(lc_session_decrypt(b, reply, reply_len, reply, &len)) == LC_OK);
            CHECK(len == 5 && memcmp(reply, "later", 5) == 0);
            lc_session_free(slot);
        }
    }
    /* Rotation calls. */
    CHECK(st(lc_session_account_rotate_signed_prekeys(bob)) == LC_OK);
    CHECK(st(lc_session_account_forget_previous_signed_prekeys(bob)) == LC_OK);
    CHECK(st(lc_session_account_rotate_signed_prekeys(NULL)) == LC_ERROR_INVALID_PARAMETER);
    len = LC_SESSION_LAST_RESORT_BUNDLE_LEN;
    CHECK(st(lc_session_account_last_resort_bundle(bob, bundles, &len)) == LC_OK &&
          len == LC_SESSION_LAST_RESORT_BUNDLE_LEN);

    lc_session_free(a);
    lc_session_free(b);
    lc_session_account_free(alice);
    lc_session_account_free(bob);
}

/* ---- MLS (D92) ----------------------------------------------------------------------- */

#define SENTINEL_MLS_CLIENT ((lc_mls_client_t *)(void *)&sentinel_target)
#define SENTINEL_MLS_GROUP ((lc_mls_group_t *)(void *)&sentinel_target)
#define SENTINEL_MLS_PENDING ((lc_mls_pending_join_t *)(void *)&sentinel_target)

/* The inner state of an MLS envelope (header(4) || AEAD box with aad = header), opened with
 * the store key. `client` or `group` names the handle (the other is NULL). Returns a
 * malloc'd buffer (caller frees) or NULL. */
static uint8_t *mls_state(const lc_mls_client_t *client, const lc_mls_group_t *group,
                          size_t *state_len) {
    lc_aead_key_t key;
    uint8_t *env, *state;
    size_t env_len = 0, cap;
    int s;
    memcpy(key.bytes, store_key_bytes, sizeof key.bytes);
    s = client != NULL ? lc_mls_client_export(client, &key, NULL, &env_len)
                       : lc_mls_group_export(group, &key, NULL, &env_len);
    if (st(s) != LC_ERROR_INVALID_PARAMETER || env_len < 4 + LC_AEAD_OVERHEAD) {
        CHECK(0);
        return NULL;
    }
    cap = env_len;
    env = malloc(cap);
    state = malloc(cap);
    if (env == NULL || state == NULL) {
        free(env);
        free(state);
        CHECK(0);
        return NULL;
    }
    s = client != NULL ? lc_mls_client_export(client, &key, env, &env_len)
                       : lc_mls_group_export(group, &key, env, &env_len);
    CHECK(st(s) == LC_OK && env_len == cap);
    *state_len = cap;
    CHECK(st(lc_aead_open(&key, env + 4, env_len - 4, env, 4, state, state_len)) == LC_OK);
    free(env);
    return state;
}

static int mls_same_state(const lc_mls_client_t *client, const lc_mls_group_t *group,
                          const uint8_t *state, size_t state_len) {
    size_t now_len = 0;
    uint8_t *now = mls_state(client, group, &now_len);
    int same = now != NULL && now_len == state_len && memcmp(now, state, state_len) == 0;
    free(now);
    return same;
}

/* Reads output `i` of a client (group NULL) or a group through the full B3 protocol: a size
 * query, a short buffer that stays untouched, the exact buffer, then a second read that must
 * return the same bytes. Returns a malloc'd copy (caller frees) or NULL. */
static uint8_t *mls_output(const lc_mls_client_t *client, const lc_mls_group_t *group, size_t i,
                           size_t *out_len) {
    size_t len = 0, again_len;
    uint8_t *out, *again;
    int s = client != NULL ? lc_mls_client_output(client, i, NULL, &len)
                           : lc_mls_group_output(group, i, NULL, &len);
    if (st(s) != LC_ERROR_INVALID_PARAMETER || len == 0) {
        CHECK(0);
        return NULL;
    }
    out = malloc(len);
    again = malloc(len);
    if (out == NULL || again == NULL) {
        free(out);
        free(again);
        CHECK(0);
        return NULL;
    }
    memset(out, CANARY, len);
    *out_len = len - 1;
    s = client != NULL ? lc_mls_client_output(client, i, out, out_len)
                       : lc_mls_group_output(group, i, out, out_len);
    CHECK(st(s) == LC_ERROR_INVALID_PARAMETER && *out_len == len && all_canary(out, len));
    *out_len = len;
    s = client != NULL ? lc_mls_client_output(client, i, out, out_len)
                       : lc_mls_group_output(group, i, out, out_len);
    CHECK(st(s) == LC_OK && *out_len == len);
    again_len = len;
    s = client != NULL ? lc_mls_client_output(client, i, again, &again_len)
                       : lc_mls_group_output(group, i, again, &again_len);
    CHECK(st(s) == LC_OK && again_len == len && memcmp(out, again, len) == 0);
    free(again);
    return out;
}

static size_t mls_count(const lc_mls_client_t *client, const lc_mls_group_t *group) {
    size_t n = 99;
    int s = client != NULL ? lc_mls_client_output_count(client, &n)
                           : lc_mls_group_output_count(group, &n);
    CHECK(st(s) == LC_OK);
    return n;
}

static void test_mls(void) {
    lc_mls_client_t *alice = NULL, *bob = NULL, *carol = NULL, *slot = SENTINEL_MLS_CLIENT;
    lc_mls_group_t *ga = NULL, *gb = NULL, *gslot = SENTINEL_MLS_GROUP, *restored = NULL;
    lc_mls_pending_join_t *pending = SENTINEL_MLS_PENDING;
    lc_mls_key_package_info_t info;
    lc_mls_member_t member;
    lc_mls_processed_t kind = 0xA5A5;
    lc_aead_key_t key;
    uint8_t alice_fp[32], bob_fp[32], carol_fp[32], wrong[1][32], ident[16];
    uint8_t *bob_kp = NULL, *carol_kp = NULL, *commit = NULL, *welcome = NULL, *msg = NULL;
    uint8_t *pt = NULL, *state = NULL, *env = NULL;
    size_t bob_kp_len = 0, carol_kp_len = 0, commit_len = 0, welcome_len = 0, msg_len = 0;
    size_t pt_len = 0, state_len = 0, env_len = 0, n = 0, len;
    const uint8_t *kps[1];
    size_t kp_lens[1];
    uint64_t epoch = 0;
    bool flag = false;

    memcpy(key.bytes, store_key_bytes, sizeof key.bytes);
    memset(wrong, 7, sizeof wrong);
    /* H2 and H1. */
    lc_mls_client_free(NULL);
    lc_mls_group_free(NULL);
    lc_mls_pending_join_free(NULL);
    CHECK(st(lc_mls_client_generate((const uint8_t *)"a", 1, NULL)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_mls_client_generate(NULL, 0, &slot)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(slot == SENTINEL_MLS_CLIENT);
    CHECK(st(lc_mls_client_generate((const uint8_t *)"alice", 5, &alice)) == LC_OK);
    CHECK(st(lc_mls_client_generate((const uint8_t *)"bob", 3, &bob)) == LC_OK);
    CHECK(st(lc_mls_client_generate((const uint8_t *)"carol", 5, &carol)) == LC_OK);
    if (alice == NULL || bob == NULL || carol == NULL) {
        CHECK(0);
        goto done;
    }
    CHECK(st(lc_mls_client_fingerprint(alice, &alice_fp)) == LC_OK);
    CHECK(st(lc_mls_client_fingerprint(bob, &bob_fp)) == LC_OK);
    CHECK(st(lc_mls_client_fingerprint(carol, &carol_fp)) == LC_OK);
    len = sizeof ident;
    CHECK(st(lc_mls_client_identity(alice, ident, &len)) == LC_OK && len == 5 &&
          memcmp(ident, "alice", 5) == 0);

    /* Key packages land in the outbox; a failed call keeps it; the next one replaces it. */
    CHECK(mls_count(bob, NULL) == 0);
    CHECK(st(lc_mls_client_key_packages(bob, 1)) == LC_OK && mls_count(bob, NULL) == 1);
    bob_kp = mls_output(bob, NULL, 0, &bob_kp_len);
    CHECK(st(lc_mls_client_key_packages(bob, 0)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(st(lc_mls_client_key_packages_for_suite(bob, 2, 1)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(mls_count(bob, NULL) == 1);
    len = 4;
    memset(ident, CANARY, sizeof ident);
    CHECK(st(lc_mls_client_output(bob, 1, ident, &len)) == LC_ERROR_INVALID_PARAMETER &&
          len == 0 && all_canary(ident, sizeof ident));
    CHECK(st(lc_mls_client_key_packages(carol, 1)) == LC_OK);
    carol_kp = mls_output(carol, NULL, 0, &carol_kp_len);
    if (bob_kp == NULL || carol_kp == NULL) {
        goto done;
    }
    CHECK(st(lc_mls_parse_key_package(bob_kp, bob_kp_len, &info)) == LC_OK &&
          memcmp(info.fingerprint, bob_fp, 32) == 0 &&
          info.suite == LC_MLS_SUITE_X25519_CHACHA20POLY1305_SHA256_ED25519);
    len = sizeof ident;
    CHECK(st(lc_mls_key_package_identity(bob_kp, bob_kp_len, ident, &len)) == LC_OK &&
          len == 3 && memcmp(ident, "bob", 3) == 0);

    /* Add: a wrong fingerprint is refused and changes neither the group nor its outbox. */
    CHECK(st(lc_mls_group_create_for_suite(alice, 2, &gslot)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(gslot == SENTINEL_MLS_GROUP);
    CHECK(st(lc_mls_group_create(alice, &ga)) == LC_OK && ga != NULL);
    if (ga == NULL) {
        goto done;
    }
    state = mls_state(NULL, ga, &state_len);
    kps[0] = bob_kp;
    kp_lens[0] = bob_kp_len;
    CHECK(st(lc_mls_group_add(ga, kps, kp_lens, (const uint8_t(*)[32])wrong, 1)) ==
          LC_ERROR_REJECTED);
    CHECK(st(lc_mls_group_add(ga, NULL, NULL, NULL, 1)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(state != NULL && mls_same_state(NULL, ga, state, state_len));
    CHECK(mls_count(NULL, ga) == 0);
    free(state);
    state = NULL;
    CHECK(st(lc_mls_group_add(ga, kps, kp_lens, (const uint8_t(*)[32])&bob_fp, 1)) == LC_OK);
    CHECK(mls_count(NULL, ga) == 2);
    commit = mls_output(NULL, ga, 0, &commit_len);
    welcome = mls_output(NULL, ga, 1, &welcome_len);
    CHECK(st(lc_mls_group_has_pending_commit(ga, &flag)) == LC_OK && flag);
    CHECK(st(lc_mls_group_confirm_commit(ga)) == LC_OK);
    free(commit);
    commit = NULL;
    if (welcome == NULL) {
        goto done;
    }

    /* Join: the pending join's views, then accept with a wrong inviter (refused, Bob's state
     * unchanged, the group slot untouched) and the right one. */
    CHECK(st(lc_mls_client_join(bob, welcome, welcome_len - 1, &pending)) == LC_ERROR_REJECTED);
    CHECK(pending == SENTINEL_MLS_PENDING);
    CHECK(st(lc_mls_client_join(bob, welcome, welcome_len, &pending)) == LC_OK);
    if (pending == SENTINEL_MLS_PENDING || pending == NULL) {
        pending = NULL;
        goto done;
    }
    CHECK(st(lc_mls_pending_join_inviter(pending, &member)) == LC_OK &&
          memcmp(member.fingerprint, alice_fp, 32) == 0);
    len = sizeof ident;
    CHECK(st(lc_mls_pending_join_inviter_identity(pending, ident, &len)) == LC_OK && len == 5);
    CHECK(st(lc_mls_pending_join_member_count(pending, &n)) == LC_OK && n == 2);
    CHECK(st(lc_mls_pending_join_member(pending, 2, &member)) == LC_ERROR_INVALID_PARAMETER);
    state = mls_state(bob, NULL, &state_len);
    CHECK(st(lc_mls_pending_join_accept(pending, bob, (const uint8_t(*)[32])wrong, &gslot)) ==
          LC_ERROR_REJECTED);
    CHECK(gslot == SENTINEL_MLS_GROUP);
    CHECK(state != NULL && mls_same_state(bob, NULL, state, state_len));
    CHECK(st(lc_mls_pending_join_accept(pending, bob, (const uint8_t(*)[32])&alice_fp, &gb)) ==
          LC_OK);
    CHECK(state != NULL && !mls_same_state(bob, NULL, state, state_len));
    free(state);
    state = NULL;
    lc_mls_pending_join_free(pending);
    pending = NULL;
    if (gb == NULL) {
        goto done;
    }

    /* Messages: the plaintext and the sender come from Bob's outbox. */
    CHECK(st(lc_mls_group_encrypt(ga, (const uint8_t *)"hello bob", 9)) == LC_OK);
    msg = mls_output(NULL, ga, 0, &msg_len);
    if (msg == NULL) {
        goto done;
    }
    msg[msg_len - 1] ^= 1;
    CHECK(st(lc_mls_group_process(gb, msg, msg_len, &kind)) == LC_ERROR_REJECTED && kind == 0xA5A5);
    msg[msg_len - 1] ^= 1;
    CHECK(st(lc_mls_group_process(gb, msg, msg_len, &kind)) == LC_OK &&
          kind == LC_MLS_PROCESSED_APPLICATION);
    pt = mls_output(NULL, gb, 0, &pt_len);
    CHECK(pt != NULL && pt_len == 9 && memcmp(pt, "hello bob", 9) == 0);
    CHECK(st(lc_mls_group_sender(gb, &member)) == LC_OK && member.leaf_index == 0 &&
          memcmp(member.fingerprint, alice_fp, 32) == 0);

    /* A staged add: its view, a refused merge (Rejected, still staged), the right merge. */
    kps[0] = carol_kp;
    kp_lens[0] = carol_kp_len;
    CHECK(st(lc_mls_group_add(ga, kps, kp_lens, (const uint8_t(*)[32])&carol_fp, 1)) == LC_OK);
    commit = mls_output(NULL, ga, 0, &commit_len);
    if (commit == NULL) {
        goto done;
    }
    CHECK(st(lc_mls_group_process(gb, commit, commit_len, &kind)) == LC_OK &&
          kind == LC_MLS_PROCESSED_COMMIT);
    CHECK(mls_count(NULL, gb) == 0);
    CHECK(st(lc_mls_group_staged_count(gb, LC_MLS_STAGED_ADDED, &n)) == LC_OK && n == 1);
    CHECK(st(lc_mls_group_staged_member(gb, LC_MLS_STAGED_ADDED, 0, &member)) == LC_OK &&
          memcmp(member.fingerprint, carol_fp, 32) == 0);
    len = 0;
    CHECK(st(lc_mls_group_export(gb, &key, NULL, &len)) == LC_ERROR_INVALID_PARAMETER && len == 0);
    CHECK(st(lc_mls_group_merge_staged(gb, NULL, 0)) == LC_ERROR_REJECTED);
    CHECK(st(lc_mls_group_merge_staged(gb, (const uint8_t(*)[32])wrong, 1)) == LC_ERROR_REJECTED);
    CHECK(st(lc_mls_group_has_staged_commit(gb, &flag)) == LC_OK && flag);
    CHECK(st(lc_mls_group_epoch(gb, &epoch)) == LC_OK && epoch == 1);
    CHECK(st(lc_mls_group_merge_staged(gb, (const uint8_t(*)[32])&carol_fp, 1)) == LC_OK);
    CHECK(st(lc_mls_group_confirm_commit(ga)) == LC_OK);
    CHECK(st(lc_mls_group_epoch(gb, &epoch)) == LC_OK && epoch == 2);

    /* Crash recovery (D88 rev 1): export with a pending commit, free, import, resolve. */
    CHECK(st(lc_mls_group_self_update(ga)) == LC_OK);
    free(commit);
    commit = mls_output(NULL, ga, 0, &commit_len);
    env_len = 0;
    CHECK(st(lc_mls_group_export(ga, &key, NULL, &env_len)) == LC_ERROR_INVALID_PARAMETER);
    env = malloc(env_len);
    if (env == NULL || commit == NULL) {
        CHECK(0);
        goto done;
    }
    CHECK(st(lc_mls_group_export(ga, &key, env, &env_len)) == LC_OK);
    lc_mls_group_free(ga);
    ga = NULL;
    env[env_len - 1] ^= 1;
    CHECK(st(lc_mls_group_import(&key, env, env_len, &gslot)) == LC_ERROR_REJECTED);
    CHECK(gslot == SENTINEL_MLS_GROUP);
    env[env_len - 1] ^= 1;
    CHECK(st(lc_mls_group_import(&key, env, env_len, &restored)) == LC_OK && restored != NULL);
    if (restored == NULL) {
        goto done;
    }
    CHECK(st(lc_mls_group_has_pending_commit(restored, &flag)) == LC_OK && flag);
    CHECK(mls_count(NULL, restored) == 0);
    CHECK(st(lc_mls_group_confirm_commit(restored)) == LC_OK);
    CHECK(st(lc_mls_group_process(gb, commit, commit_len, &kind)) == LC_OK &&
          kind == LC_MLS_PROCESSED_COMMIT);
    CHECK(st(lc_mls_group_merge_staged(gb, NULL, 0)) == LC_OK);
    {
        uint8_t ea[32], eb[32];
        size_t la = sizeof ea, lb = sizeof eb;
        CHECK(st(lc_mls_group_epoch_authenticator(restored, ea, &la)) == LC_OK &&
              st(lc_mls_group_epoch_authenticator(gb, eb, &lb)) == LC_OK && la == 32 &&
              lb == 32 && memcmp(ea, eb, 32) == 0);
    }

done:
    free(bob_kp);
    free(carol_kp);
    free(commit);
    free(welcome);
    free(msg);
    if (pt != NULL) {
        lc_wipe(pt, pt_len);
    }
    free(pt);
    free(state);
    free(env);
    if (pending != SENTINEL_MLS_PENDING) {
        lc_mls_pending_join_free(pending);
    }
    lc_mls_group_free(ga);
    lc_mls_group_free(gb);
    lc_mls_group_free(restored);
    lc_mls_client_free(alice);
    lc_mls_client_free(bob);
    lc_mls_client_free(carol);
}

/* ---------------------------------------------------------------------------------------
 * Pairing: the four states as handles. A consuming call checks its pointers first (handle
 * intact), then empties the handle whatever the result; every free accepts NULL and an
 * emptied handle.
 * ------------------------------------------------------------------------------------- */

static const uint8_t pairing_id[] = {'d', 'e', 'v', '1'};
static const uint8_t pairing_context[] = {'t', 'e', 's', 't'};

#define SENTINEL_RESPONDER ((lc_pairing_responder_t *)(void *)&sentinel_target)
#define SENTINEL_EXCHANGE ((lc_pairing_exchange_t *)(void *)&sentinel_target)
#define SENTINEL_UNCONFIRMED ((lc_pairing_unconfirmed_t *)(void *)&sentinel_target)
#define SENTINEL_CONFIRMED ((lc_pairing_confirmed_t *)(void *)&sentinel_target)

typedef struct {
    lc_aead_key_t send, receive;
    lc_pairing_comparison_secret_t comparison;
    lc_pairing_saved_key_t saved;
} PairingKeys;

static void pairing_hash(const uint8_t *message, lc_hash_sha512_digest_t *hash) {
    CHECK(st(lc_hash_sha512_digest(message, LC_PAIRING_MESSAGE_LEN, hash)) == LC_OK);
}

static void pairing_read(const lc_pairing_confirmed_t *c, PairingKeys *keys) {
    CHECK(st(lc_pairing_confirmed_send_key(c, &keys->send)) == LC_OK);
    CHECK(st(lc_pairing_confirmed_receive_key(c, &keys->receive)) == LC_OK);
    CHECK(st(lc_pairing_confirmed_comparison_secret(c, &keys->comparison)) == LC_OK);
    CHECK(st(lc_pairing_confirmed_saved_key(c, &keys->saved)) == LC_OK);
}

/* From two exchange handles to the keys of both sides; every handle is freed here. */
static void pairing_finish(const uint8_t *message, lc_pairing_exchange_t *a,
                           lc_pairing_exchange_t *b, PairingKeys *ka, PairingKeys *kb) {
    lc_hash_sha512_digest_t hash;
    lc_pairing_unconfirmed_t *ua = NULL, *ub = NULL, *again = SENTINEL_UNCONFIRMED;
    lc_pairing_confirmed_t *ca = NULL, *cb = NULL, *more = SENTINEL_CONFIRMED;
    lc_pairing_confirmation_tag_t tag_a, tag_b, tag_c;

    pairing_hash(message, &hash);
    CHECK(st(lc_pairing_exchange_bind_transcript(a, &hash, &ua)) == LC_OK && ua != NULL);
    CHECK(st(lc_pairing_exchange_bind_transcript(b, &hash, &ub)) == LC_OK && ub != NULL);
    /* The exchange is consumed. */
    CHECK(st(lc_pairing_exchange_bind_transcript(a, &hash, &again)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(again == SENTINEL_UNCONFIRMED);
    CHECK(st(lc_pairing_unconfirmed_confirmation_tag(ua, &tag_a)) == LC_OK);
    CHECK(st(lc_pairing_unconfirmed_confirmation_tag(ub, &tag_b)) == LC_OK);
    CHECK(memcmp(&tag_a, &tag_b, sizeof tag_a) != 0);
    CHECK(st(lc_pairing_unconfirmed_confirm(ua, tag_b.bytes, sizeof tag_b.bytes, &ca)) == LC_OK &&
          ca != NULL);
    CHECK(st(lc_pairing_unconfirmed_confirm(ub, tag_a.bytes, sizeof tag_a.bytes, &cb)) == LC_OK &&
          cb != NULL);
    /* The unconfirmed state is consumed. */
    CHECK(st(lc_pairing_unconfirmed_confirm(ua, tag_b.bytes, sizeof tag_b.bytes, &more)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(more == SENTINEL_CONFIRMED);
    memset(&tag_c, CANARY, sizeof tag_c);
    CHECK(st(lc_pairing_unconfirmed_confirmation_tag(ua, &tag_c)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(all_canary(tag_c.bytes, sizeof tag_c.bytes));
    if (ca != NULL && cb != NULL) {
        pairing_read(ca, ka);
        pairing_read(cb, kb);
        CHECK(memcmp(&ka->send, &kb->receive, sizeof ka->send) == 0);
        CHECK(memcmp(&ka->receive, &kb->send, sizeof ka->receive) == 0);
        CHECK(memcmp(&ka->send, &ka->receive, sizeof ka->send) != 0);
        CHECK(memcmp(&ka->comparison, &kb->comparison, sizeof ka->comparison) == 0);
        CHECK(memcmp(&ka->saved, &kb->saved, sizeof ka->saved) == 0);
    }
    lc_pairing_exchange_free(a);
    lc_pairing_exchange_free(b);
    lc_pairing_unconfirmed_free(ua);
    lc_pairing_unconfirmed_free(ub);
    lc_pairing_confirmed_free(ca);
    lc_pairing_confirmed_free(cb);
}

/* A new responder and an initiator's message for it: first pairing with `secret`, or a
 * reconnect with `saved` when `saved` is not NULL. */
static void pairing_start(const lc_pairing_one_time_secret_t *secret,
                          const lc_pairing_saved_key_t *saved, lc_pairing_responder_t **r,
                          lc_pairing_exchange_t **x, uint8_t *message) {
    lc_pairing_public_key_t public_key;
    size_t len = LC_PAIRING_MESSAGE_LEN;
    int status;
    CHECK(st(lc_pairing_responder_generate(r)) == LC_OK && *r != NULL);
    CHECK(st(lc_pairing_responder_public_key(*r, &public_key)) == LC_OK);
    if (saved != NULL) {
        status = lc_pairing_initiate_reconnect(&public_key, saved, pairing_id, sizeof pairing_id,
                                               pairing_context, sizeof pairing_context, x,
                                               message, &len);
    } else {
        status = lc_pairing_initiate(&public_key, secret, pairing_id, sizeof pairing_id,
                                     pairing_context, sizeof pairing_context, x, message, &len);
    }
    CHECK(st(status) == LC_OK && len == LC_PAIRING_MESSAGE_LEN && *x != NULL);
}

static int pairing_respond(lc_pairing_responder_t *r, const uint8_t *message, size_t len,
                           const lc_pairing_one_time_secret_t *secret,
                           lc_pairing_exchange_t **x) {
    return st(lc_pairing_responder_respond(r, message, len, secret, pairing_id, sizeof pairing_id,
                                           pairing_context, sizeof pairing_context, x));
}

static int pairing_reconnect(lc_pairing_responder_t *r, const uint8_t *message, size_t len,
                             const lc_pairing_saved_key_t *saved, lc_pairing_exchange_t **x) {
    return st(lc_pairing_responder_respond_reconnect(r, message, len, saved, pairing_id,
                                                     sizeof pairing_id, pairing_context,
                                                     sizeof pairing_context, x));
}

/* A first pairing and two reconnects with one saved key, which stays byte-identical. */
static void test_pairing_flow(void) {
    lc_pairing_one_time_secret_t secret;
    lc_pairing_saved_key_t saved, saved_before;
    lc_pairing_responder_t *r = NULL;
    lc_pairing_exchange_t *a = NULL, *b = NULL;
    PairingKeys first_a, first_b, next_a, next_b, last_a;
    uint8_t message[LC_PAIRING_MESSAGE_LEN];
    int i;

    CHECK(LC_PAIRING_MESSAGE_LEN == 1572 && LC_PAIRING_PUBLIC_KEY_LEN == 1568);
    CHECK(st(lc_pairing_generate_one_time_secret(&secret)) == LC_OK);
    pairing_start(&secret, NULL, &r, &a, message);
    CHECK(pairing_respond(r, message, sizeof message, &secret, &b) == LC_OK);
    memset(&first_a, 0, sizeof first_a);
    memset(&first_b, 0, sizeof first_b);
    pairing_finish(message, a, b, &first_a, &first_b);
    lc_pairing_responder_free(r);

    saved = first_a.saved;
    saved_before = saved;
    last_a = first_a;
    for (i = 0; i < 2; i++) {
        r = NULL;
        a = NULL;
        b = NULL;
        memset(&next_a, 0, sizeof next_a);
        memset(&next_b, 0, sizeof next_b);
        pairing_start(NULL, &saved, &r, &a, message);
        CHECK(pairing_reconnect(r, message, sizeof message, &saved, &b) == LC_OK);
        pairing_finish(message, a, b, &next_a, &next_b);
        CHECK(memcmp(&next_a.send, &last_a.send, sizeof next_a.send) != 0);
        CHECK(memcmp(&next_a.saved, &first_a.saved, sizeof next_a.saved) != 0);
        last_a = next_a;
        lc_pairing_responder_free(r);
    }
    CHECK(memcmp(&saved, &saved_before, sizeof saved) == 0);
    lc_wipe(&secret, sizeof secret);
    lc_wipe(&saved, sizeof saved);
}

/* Use after consumption, failed calls, wrong tags, and freeing every state unused. */
static void test_pairing_states(void) {
    lc_pairing_one_time_secret_t secret;
    lc_pairing_saved_key_t saved;
    lc_pairing_public_key_t public_key;
    lc_pairing_responder_t *r = NULL, *r2 = NULL;
    lc_pairing_exchange_t *a = NULL, *a2 = NULL, *b = SENTINEL_EXCHANGE;
    lc_pairing_unconfirmed_t *u = NULL;
    lc_pairing_confirmed_t *c = SENTINEL_CONFIRMED;
    lc_pairing_confirmation_tag_t tag;
    lc_hash_sha512_digest_t hash;
    uint8_t message[LC_PAIRING_MESSAGE_LEN], other[LC_PAIRING_MESSAGE_LEN];

    CHECK(st(lc_pairing_generate_one_time_secret(&secret)) == LC_OK);
    memcpy(saved.bytes, secret.bytes, sizeof saved.bytes);
    pairing_start(&secret, NULL, &r, &a, message);
    /* A caller mistake leaves the responder usable. */
    CHECK(pairing_respond(r, NULL, sizeof message, &secret, &b) == LC_ERROR_INVALID_PARAMETER);
    CHECK(b == SENTINEL_EXCHANGE);
    CHECK(st(lc_pairing_responder_public_key(r, &public_key)) == LC_OK);
    /* A rejected message consumes it, whichever call comes next. */
    CHECK(pairing_respond(r, message, sizeof message - 1, &secret, &b) == LC_ERROR_REJECTED);
    CHECK(pairing_respond(r, message, sizeof message, &secret, &b) == LC_ERROR_INVALID_PARAMETER);
    CHECK(pairing_reconnect(r, message, sizeof message, &saved, &b) == LC_ERROR_INVALID_PARAMETER);
    memset(&public_key, CANARY, sizeof public_key);
    CHECK(st(lc_pairing_responder_public_key(r, &public_key)) == LC_ERROR_INVALID_PARAMETER);
    CHECK(all_canary(public_key.bytes, sizeof public_key.bytes));
    CHECK(b == SENTINEL_EXCHANGE);
    lc_pairing_responder_free(r);

    /* A reconnect message in the first-pairing call, and the reverse, is rejected. */
    pairing_start(NULL, &saved, &r2, &a2, other);
    CHECK(pairing_respond(r2, other, sizeof other, &secret, &b) == LC_ERROR_REJECTED);
    CHECK(b == SENTINEL_EXCHANGE);
    lc_pairing_responder_free(r2);
    lc_pairing_exchange_free(a2); /* an exchange, unused */
    pairing_start(&secret, NULL, &r2, &a2, other);
    CHECK(pairing_reconnect(r2, other, sizeof other, &saved, &b) == LC_ERROR_REJECTED);
    CHECK(b == SENTINEL_EXCHANGE);
    lc_pairing_responder_free(r2);
    lc_pairing_exchange_free(a2);

    /* A side's own tag is rejected and consumes the unconfirmed state: one guess. */
    pairing_hash(message, &hash);
    CHECK(st(lc_pairing_exchange_bind_transcript(a, &hash, &u)) == LC_OK);
    CHECK(st(lc_pairing_unconfirmed_confirmation_tag(u, &tag)) == LC_OK);
    CHECK(st(lc_pairing_unconfirmed_confirm(u, tag.bytes, sizeof tag.bytes, &c)) ==
          LC_ERROR_REJECTED);
    CHECK(st(lc_pairing_unconfirmed_confirm(u, tag.bytes, sizeof tag.bytes, &c)) ==
          LC_ERROR_INVALID_PARAMETER);
    CHECK(c == SENTINEL_CONFIRMED);
    lc_pairing_unconfirmed_free(u); /* emptied */
    lc_pairing_exchange_free(a);    /* emptied */

    /* Every state unused, and NULL. */
    pairing_start(&secret, NULL, &r, &a, message);
    lc_pairing_responder_free(r);
    u = NULL;
    CHECK(st(lc_pairing_exchange_bind_transcript(a, &hash, &u)) == LC_OK);
    lc_pairing_exchange_free(a);
    lc_pairing_unconfirmed_free(u);
    lc_pairing_responder_free(NULL);
    lc_pairing_exchange_free(NULL);
    lc_pairing_unconfirmed_free(NULL);
    lc_pairing_confirmed_free(NULL);
    lc_wipe(&secret, sizeof secret);
    lc_wipe(&saved, sizeof saved);
}

/* The message buffer: a short capacity reports the length and changes nothing. */
static void test_pairing_buffer(void) {
    lc_pairing_one_time_secret_t secret;
    lc_pairing_saved_key_t saved;
    lc_pairing_public_key_t public_key, bad;
    lc_pairing_responder_t *r = NULL;
    lc_pairing_exchange_t *x = SENTINEL_EXCHANGE;
    uint8_t message[LC_PAIRING_MESSAGE_LEN];
    size_t len;
    int reconnect;

    CHECK(st(lc_pairing_generate_one_time_secret(&secret)) == LC_OK);
    memcpy(saved.bytes, secret.bytes, sizeof saved.bytes);
    memset(bad.bytes, 0xFF, sizeof bad.bytes);
    CHECK(st(lc_pairing_responder_generate(&r)) == LC_OK);
    CHECK(st(lc_pairing_responder_public_key(r, &public_key)) == LC_OK);
    memset(message, CANARY, sizeof message);

#define PAIRING_INITIATE(PEER, ID_LEN)                                                      \
    st(reconnect ? lc_pairing_initiate_reconnect(PEER, &saved, pairing_id, ID_LEN,          \
                                                 pairing_context, sizeof pairing_context,   \
                                                 &x, message, &len)                         \
                 : lc_pairing_initiate(PEER, &secret, pairing_id, ID_LEN, pairing_context,  \
                                       sizeof pairing_context, &x, message, &len))

    for (reconnect = 0; reconnect < 2; reconnect++) {
        len = LC_PAIRING_MESSAGE_LEN - 1;
        CHECK(PAIRING_INITIATE(&public_key, sizeof pairing_id) == LC_ERROR_INVALID_PARAMETER);
        CHECK(len == LC_PAIRING_MESSAGE_LEN);
        len = 0;
        CHECK(PAIRING_INITIATE(&public_key, sizeof pairing_id) == LC_ERROR_INVALID_PARAMETER);
        CHECK(len == LC_PAIRING_MESSAGE_LEN);
        len = LC_PAIRING_MESSAGE_LEN;
        CHECK(PAIRING_INITIATE(&public_key, 0) == LC_ERROR_INVALID_PARAMETER && len == 0);
        len = LC_PAIRING_MESSAGE_LEN;
        CHECK(PAIRING_INITIATE(&bad, sizeof pairing_id) == LC_ERROR_REJECTED && len == 0);
        CHECK(x == SENTINEL_EXCHANGE && all_canary(message, sizeof message));
    }
#undef PAIRING_INITIATE
    lc_pairing_responder_free(r);
    lc_wipe(&secret, sizeof secret);
    lc_wipe(&saved, sizeof saved);
}

/* NULL for each pointer of each function; no output is written and no handle is emptied. */
static void test_pairing_null(void) {
    lc_pairing_one_time_secret_t secret;
    lc_pairing_saved_key_t saved;
    lc_pairing_public_key_t public_key;
    lc_kem_mlkem1024_decapsulation_key_t key;
    lc_pairing_responder_t *r = NULL, *out_r = SENTINEL_RESPONDER;
    lc_pairing_exchange_t *x = NULL, *peer = NULL, *out_x = SENTINEL_EXCHANGE;
    lc_pairing_unconfirmed_t *u = NULL, *pu = NULL, *out_u = SENTINEL_UNCONFIRMED;
    lc_pairing_confirmed_t *c = NULL, *out_c = SENTINEL_CONFIRMED;
    lc_pairing_public_key_t out_public;
    lc_pairing_confirmation_tag_t out_tag, peer_tag;
    lc_aead_key_t out_key;
    lc_pairing_comparison_secret_t out_comparison;
    lc_pairing_saved_key_t out_saved;
    lc_hash_sha512_digest_t hash;
    uint8_t message[LC_PAIRING_MESSAGE_LEN], buffer[LC_PAIRING_MESSAGE_LEN];
    size_t len;
    const size_t mn = sizeof message, idn = sizeof pairing_id, cxn = sizeof pairing_context;
    const uint8_t *id = pairing_id, *cx = pairing_context;

    CHECK(st(lc_pairing_generate_one_time_secret(&secret)) == LC_OK);
    memcpy(saved.bytes, secret.bytes, sizeof saved.bytes);
    memset(key.bytes, 1, sizeof key.bytes);
    pairing_start(&secret, NULL, &r, &x, message);
    CHECK(st(lc_pairing_responder_public_key(r, &public_key)) == LC_OK);
    memset(buffer, CANARY, sizeof buffer);
    memset(&out_public, CANARY, sizeof out_public);
    memset(&out_tag, CANARY, sizeof out_tag);
    memset(&out_key, CANARY, sizeof out_key);
    memset(&out_comparison, CANARY, sizeof out_comparison);
    memset(&out_saved, CANARY, sizeof out_saved);

#define REFUSED(call) CHECK(st(call) == LC_ERROR_INVALID_PARAMETER)
    REFUSED(lc_pairing_generate_one_time_secret(NULL));
    REFUSED(lc_pairing_responder_generate(NULL));
    REFUSED(lc_pairing_responder_from_key(NULL, &out_r));
    REFUSED(lc_pairing_responder_from_key(&key, NULL));
    REFUSED(lc_pairing_responder_public_key(NULL, &out_public));
    REFUSED(lc_pairing_responder_public_key(r, NULL));

    REFUSED(lc_pairing_responder_respond(NULL, message, mn, &secret, id, idn, cx, cxn, &out_x));
    REFUSED(lc_pairing_responder_respond(r, NULL, mn, &secret, id, idn, cx, cxn, &out_x));
    REFUSED(lc_pairing_responder_respond(r, message, mn, NULL, id, idn, cx, cxn, &out_x));
    REFUSED(lc_pairing_responder_respond(r, message, mn, &secret, NULL, idn, cx, cxn, &out_x));
    REFUSED(lc_pairing_responder_respond(r, message, mn, &secret, id, idn, NULL, cxn, &out_x));
    REFUSED(lc_pairing_responder_respond(r, message, mn, &secret, id, idn, cx, cxn, NULL));
    REFUSED(lc_pairing_responder_respond_reconnect(NULL, message, mn, &saved, id, idn, cx, cxn,
                                                   &out_x));
    REFUSED(lc_pairing_responder_respond_reconnect(r, NULL, mn, &saved, id, idn, cx, cxn,
                                                   &out_x));
    REFUSED(lc_pairing_responder_respond_reconnect(r, message, mn, NULL, id, idn, cx, cxn,
                                                   &out_x));
    REFUSED(lc_pairing_responder_respond_reconnect(r, message, mn, &saved, NULL, idn, cx, cxn,
                                                   &out_x));
    REFUSED(lc_pairing_responder_respond_reconnect(r, message, mn, &saved, id, idn, NULL, cxn,
                                                   &out_x));
    REFUSED(lc_pairing_responder_respond_reconnect(r, message, mn, &saved, id, idn, cx, cxn,
                                                   NULL));

    /* Each call gets a full capacity: a failing call resets `len`. */
#define REFUSED_LEN(call)                                                                   \
    do {                                                                                    \
        len = sizeof buffer;                                                                \
        REFUSED(call);                                                                      \
    } while (0)
    REFUSED_LEN(lc_pairing_initiate(NULL, &secret, id, idn, cx, cxn, &out_x, buffer, &len));
    REFUSED_LEN(lc_pairing_initiate(&public_key, NULL, id, idn, cx, cxn, &out_x, buffer, &len));
    REFUSED_LEN(
        lc_pairing_initiate(&public_key, &secret, NULL, idn, cx, cxn, &out_x, buffer, &len));
    REFUSED_LEN(
        lc_pairing_initiate(&public_key, &secret, id, idn, NULL, cxn, &out_x, buffer, &len));
    REFUSED_LEN(lc_pairing_initiate(&public_key, &secret, id, idn, cx, cxn, NULL, buffer, &len));
    REFUSED_LEN(lc_pairing_initiate(&public_key, &secret, id, idn, cx, cxn, &out_x, NULL, &len));
    REFUSED_LEN(lc_pairing_initiate(&public_key, &secret, id, idn, cx, cxn, &out_x, buffer, NULL));
    REFUSED_LEN(
        lc_pairing_initiate_reconnect(NULL, &saved, id, idn, cx, cxn, &out_x, buffer, &len));
    REFUSED_LEN(
        lc_pairing_initiate_reconnect(&public_key, NULL, id, idn, cx, cxn, &out_x, buffer, &len));
    REFUSED_LEN(lc_pairing_initiate_reconnect(&public_key, &saved, NULL, idn, cx, cxn, &out_x,
                                              buffer, &len));
    REFUSED_LEN(lc_pairing_initiate_reconnect(&public_key, &saved, id, idn, NULL, cxn, &out_x,
                                              buffer, &len));
    REFUSED_LEN(lc_pairing_initiate_reconnect(&public_key, &saved, id, idn, cx, cxn, NULL, buffer,
                                              &len));
    REFUSED_LEN(lc_pairing_initiate_reconnect(&public_key, &saved, id, idn, cx, cxn, &out_x, NULL,
                                              &len));
    REFUSED_LEN(lc_pairing_initiate_reconnect(&public_key, &saved, id, idn, cx, cxn, &out_x,
                                              buffer, NULL));
#undef REFUSED_LEN

    pairing_hash(message, &hash);
    REFUSED(lc_pairing_exchange_bind_transcript(NULL, &hash, &out_u));
    REFUSED(lc_pairing_exchange_bind_transcript(x, NULL, &out_u));
    REFUSED(lc_pairing_exchange_bind_transcript(x, &hash, NULL));
    /* The mistakes above left both handles usable. */
    CHECK(st(lc_pairing_exchange_bind_transcript(x, &hash, &u)) == LC_OK);
    CHECK(pairing_respond(r, message, sizeof message, &secret, &peer) == LC_OK);
    CHECK(st(lc_pairing_exchange_bind_transcript(peer, &hash, &pu)) == LC_OK);
    CHECK(st(lc_pairing_unconfirmed_confirmation_tag(pu, &peer_tag)) == LC_OK);

    REFUSED(lc_pairing_unconfirmed_confirmation_tag(NULL, &out_tag));
    REFUSED(lc_pairing_unconfirmed_confirmation_tag(u, NULL));
    REFUSED(lc_pairing_unconfirmed_confirm(NULL, peer_tag.bytes, sizeof peer_tag.bytes, &out_c));
    REFUSED(lc_pairing_unconfirmed_confirm(u, NULL, sizeof peer_tag.bytes, &out_c));
    REFUSED(lc_pairing_unconfirmed_confirm(u, peer_tag.bytes, sizeof peer_tag.bytes, NULL));
    CHECK(st(lc_pairing_unconfirmed_confirm(u, peer_tag.bytes, sizeof peer_tag.bytes, &c)) ==
          LC_OK);

    REFUSED(lc_pairing_confirmed_send_key(NULL, &out_key));
    REFUSED(lc_pairing_confirmed_send_key(c, NULL));
    REFUSED(lc_pairing_confirmed_receive_key(NULL, &out_key));
    REFUSED(lc_pairing_confirmed_receive_key(c, NULL));
    REFUSED(lc_pairing_confirmed_comparison_secret(NULL, &out_comparison));
    REFUSED(lc_pairing_confirmed_comparison_secret(c, NULL));
    REFUSED(lc_pairing_confirmed_saved_key(NULL, &out_saved));
    REFUSED(lc_pairing_confirmed_saved_key(c, NULL));
#undef REFUSED

    /* Nothing was written by any refused call. */
    CHECK(out_r == SENTINEL_RESPONDER && out_x == SENTINEL_EXCHANGE);
    CHECK(out_u == SENTINEL_UNCONFIRMED && out_c == SENTINEL_CONFIRMED);
    CHECK(all_canary(out_public.bytes, sizeof out_public.bytes));
    CHECK(all_canary(out_tag.bytes, sizeof out_tag.bytes));
    CHECK(all_canary(out_key.bytes, sizeof out_key.bytes));
    CHECK(all_canary(out_comparison.bytes, sizeof out_comparison.bytes));
    CHECK(all_canary(out_saved.bytes, sizeof out_saved.bytes));
    CHECK(all_canary(buffer, sizeof buffer));

    lc_pairing_responder_free(r);
    lc_pairing_exchange_free(x);
    lc_pairing_exchange_free(peer);
    lc_pairing_unconfirmed_free(u);
    lc_pairing_unconfirmed_free(pu);
    lc_pairing_confirmed_free(c);
    lc_wipe(&secret, sizeof secret);
    lc_wipe(&saved, sizeof saved);
}

static void test_pairing(void) {
    test_pairing_flow();
    test_pairing_states();
    test_pairing_buffer();
    test_pairing_null();
}

int main(void) {
    test_basics();
    test_aead();
    test_sealed();
    test_sign();
    test_sign_ecdsa_p256();
    test_kem();
    test_kex();
    test_kdf();
    test_password();
    test_session();
    test_mls();
    test_pairing();
    if (failures != 0) {
        fprintf(stderr, "abi: %d check(s) failed\n", failures);
        return 1;
    }
    printf("abi: ok\n");
    return 0;
}
