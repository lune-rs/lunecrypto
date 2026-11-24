/* The buffer-protocol edge cases of the C ABI (D60 B1-B6), called from C: NULL with a
 * length, short buffers and the reported length, in-place and partial overlap, canaries on
 * every output that must stay untouched, the two-output shape, the caller-sized shape and
 * the PHC shape. For sessions: the handle rules (D76 H1-H4: the out-pointer untouched on
 * failure, NULL frees), the bounded outputs (B3'), and accept leaving the account unchanged
 * on failure (equal account exports, opened with lc_aead_open). The Rust-side tests cover every function; this file covers a
 * representative set from the language the ABI is for.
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

int main(void) {
    test_basics();
    test_aead();
    test_sealed();
    test_sign();
    test_kem();
    test_kex();
    test_kdf();
    test_password();
    test_session();
    if (failures != 0) {
        fprintf(stderr, "abi: %d check(s) failed\n", failures);
        return 1;
    }
    printf("abi: ok\n");
    return 0;
}
