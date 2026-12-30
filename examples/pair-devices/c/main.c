/* Task `pair-devices`: two devices that share a 48-byte secret agree on keys, confirm each
 * other and reconnect later (HPKE PSK mode, ML-KEM-1024) (C).
 *
 * The same scenario as examples/pair-devices/rust/main.rs. Both roles run in one process here;
 * in a real application the responder shows its public key and the one-time secret over a
 * channel an attacker cannot read (a QR code), and only public data travels after that.
 *
 * Secrets: every secret struct is wiped with `lc_wipe` before exit, every handle is freed and
 * nothing secret is printed. Keys are never compared with `memcmp`: agreement is shown the way
 * a protocol would see it, by using the key (an AEAD box sealed by one side opens on the
 * other).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lunecrypto.h"

/* The pre-shared key's public name, and the protocol context. */
#define PSK_ID "desktop-1"
#define CONTEXT "example protocol v1"
#define GREETING "hello"
/* The initiating and the responding device, and the longest name this example accepts. */
#define INITIATOR_DEVICE "phone-7"
#define RESPONDER_DEVICE "desktop-1"
#define MAX_DEVICE_LEN 64

/* A consuming call empties its handle even when it fails, and every free accepts NULL and an
 * emptied handle: free all four states of both sides on every path. */
typedef struct {
    lc_pairing_responder_t *responder;
    lc_pairing_exchange_t *initiator_exchange, *responder_exchange;
    lc_pairing_unconfirmed_t *initiator_unconfirmed, *responder_unconfirmed;
    lc_pairing_confirmed_t *initiator, *responder_confirmed;
} Pair;

static void free_pair(Pair *pair) {
    lc_pairing_responder_free(pair->responder);
    lc_pairing_exchange_free(pair->initiator_exchange);
    lc_pairing_exchange_free(pair->responder_exchange);
    lc_pairing_unconfirmed_free(pair->initiator_unconfirmed);
    lc_pairing_unconfirmed_free(pair->responder_unconfirmed);
    lc_pairing_confirmed_free(pair->initiator);
    lc_pairing_confirmed_free(pair->responder_confirmed);
}

static int fail(const char *call, int32_t status) {
    const char *message = lc_error_message(status);
    fprintf(stderr, "pair-devices: %s failed: code %d (%s)\n", call, (int)status,
            message != NULL ? message : "unknown");
    return 1;
}

/* Appends `len` bytes, preceded by the length, to the transcript. */
static void append(uint8_t *transcript, size_t *at, const void *part, size_t len) {
    int i;
    for (i = 0; i < 8; i++) {
        transcript[(*at)++] = (uint8_t)((uint64_t)len >> (56 - 8 * i));
    }
    memcpy(transcript + *at, part, len);
    *at += len;
}

/* The application's transcript: the public key, the message, the names of the initiating and
 * the responding device (in that order), both sides' nonces and `psk_id`, each with its
 * length. Its hash is what both sides bind. Without the names, a device that can take both
 * roles can be relayed into pairing with itself. */
static int32_t transcript_hash(const lc_pairing_public_key_t *public_key, const uint8_t *message,
                               size_t message_len, const char *initiator_device,
                               const char *responder_device, lc_hash_sha512_digest_t *hash) {
    static const char label[] = "example pairing v1";
    static const char initiator_nonce[] = "initiator nonce";
    static const char responder_nonce[] = "responder nonce";
    uint8_t transcript[LC_PAIRING_PUBLIC_KEY_LEN + LC_PAIRING_MESSAGE_LEN + 128 +
                       2 * (8 + MAX_DEVICE_LEN)];
    size_t initiator_len = strlen(initiator_device);
    size_t responder_len = strlen(responder_device);
    size_t at = sizeof label - 1;
    if (initiator_len > MAX_DEVICE_LEN || responder_len > MAX_DEVICE_LEN) {
        return LC_ERROR_INVALID_PARAMETER;
    }
    memcpy(transcript, label, at);
    append(transcript, &at, public_key->bytes, sizeof public_key->bytes);
    append(transcript, &at, message, message_len);
    append(transcript, &at, initiator_device, initiator_len);
    append(transcript, &at, responder_device, responder_len);
    append(transcript, &at, initiator_nonce, sizeof initiator_nonce - 1);
    append(transcript, &at, responder_nonce, sizeof responder_nonce - 1);
    append(transcript, &at, PSK_ID, sizeof PSK_ID - 1);
    return lc_hash_sha512_digest(transcript, at, hash);
}

/* Both sides bind the hash, send each other their tag and check it. */
static int32_t confirm(Pair *pair, const lc_hash_sha512_digest_t *hash) {
    lc_pairing_confirmation_tag_t initiator_tag, responder_tag;
    int32_t status;
    status = lc_pairing_exchange_bind_transcript(pair->initiator_exchange, hash,
                                                 &pair->initiator_unconfirmed);
    if (status == LC_OK) {
        status = lc_pairing_exchange_bind_transcript(pair->responder_exchange, hash,
                                                     &pair->responder_unconfirmed);
    }
    if (status == LC_OK) {
        status = lc_pairing_unconfirmed_confirmation_tag(pair->initiator_unconfirmed,
                                                         &initiator_tag);
    }
    if (status == LC_OK) {
        status = lc_pairing_unconfirmed_confirmation_tag(pair->responder_unconfirmed,
                                                         &responder_tag);
    }
    if (status == LC_OK) {
        status = lc_pairing_unconfirmed_confirm(pair->initiator_unconfirmed, responder_tag.bytes,
                                                sizeof responder_tag.bytes, &pair->initiator);
    }
    if (status == LC_OK) {
        status = lc_pairing_unconfirmed_confirm(pair->responder_unconfirmed, initiator_tag.bytes,
                                                sizeof initiator_tag.bytes,
                                                &pair->responder_confirmed);
    }
    return status;
}

/* Seals with the initiator's send key and opens with the responder's receive key. */
static int32_t use_keys(const Pair *pair) {
    lc_aead_key_t send, receive;
    uint8_t box[sizeof GREETING - 1 + LC_AEAD_OVERHEAD];
    uint8_t opened[sizeof GREETING - 1];
    size_t box_len = sizeof box, opened_len = sizeof opened;
    int32_t status;
    memset(&send, 0, sizeof send);
    memset(&receive, 0, sizeof receive);
    status = lc_pairing_confirmed_send_key(pair->initiator, &send);
    if (status == LC_OK) {
        status = lc_pairing_confirmed_receive_key(pair->responder_confirmed, &receive);
    }
    if (status == LC_OK) {
        status = lc_aead_seal(&send, (const uint8_t *)GREETING, sizeof GREETING - 1, NULL, 0, box,
                              &box_len);
    }
    if (status == LC_OK) {
        status = lc_aead_open(&receive, box, box_len, NULL, 0, opened, &opened_len);
    }
    lc_wipe(&send, sizeof send);
    lc_wipe(&receive, sizeof receive);
    lc_wipe(opened, sizeof opened);
    return status;
}

/* A first pairing (`secret`) or a reconnect (`saved`, one copy per side) with a new
 * responder. `responder_secret` is what the responder believes the one-time secret is. */
static int32_t pair_up(Pair *pair, const lc_pairing_one_time_secret_t *secret,
                       const lc_pairing_one_time_secret_t *responder_secret,
                       const lc_pairing_saved_key_t *initiator_saved,
                       const lc_pairing_saved_key_t *responder_saved) {
    lc_pairing_public_key_t public_key;
    lc_hash_sha512_digest_t hash;
    uint8_t message[LC_PAIRING_MESSAGE_LEN];
    size_t message_len = sizeof message; /* in: capacity; out: bytes written */
    int32_t status;

    /* The responder makes a key pair for this one exchange and shows the public key. */
    status = lc_pairing_responder_generate(&pair->responder);
    if (status == LC_OK) {
        status = lc_pairing_responder_public_key(pair->responder, &public_key);
    }
    if (status != LC_OK) {
        return status;
    }

    /* The initiator sends one message of 1572 bytes; the responder reads it once. */
    if (secret != NULL) {
        status = lc_pairing_initiate(&public_key, secret, (const uint8_t *)PSK_ID,
                                     sizeof PSK_ID - 1, (const uint8_t *)CONTEXT,
                                     sizeof CONTEXT - 1, &pair->initiator_exchange, message,
                                     &message_len);
    } else {
        status = lc_pairing_initiate_reconnect(&public_key, initiator_saved,
                                               (const uint8_t *)PSK_ID, sizeof PSK_ID - 1,
                                               (const uint8_t *)CONTEXT, sizeof CONTEXT - 1,
                                               &pair->initiator_exchange, message, &message_len);
    }
    if (status != LC_OK) {
        return status;
    }
    if (secret != NULL) {
        status = lc_pairing_responder_respond(
            pair->responder, message, message_len, responder_secret, (const uint8_t *)PSK_ID,
            sizeof PSK_ID - 1, (const uint8_t *)CONTEXT, sizeof CONTEXT - 1,
            &pair->responder_exchange);
    } else {
        status = lc_pairing_responder_respond_reconnect(
            pair->responder, message, message_len, responder_saved, (const uint8_t *)PSK_ID,
            sizeof PSK_ID - 1, (const uint8_t *)CONTEXT, sizeof CONTEXT - 1,
            &pair->responder_exchange);
    }
    if (status != LC_OK) {
        return status;
    }

    /* The names are the initiating and the responding device: each side fills in its own role
     * from its own identity, and the other from the device it expects. */
    status = transcript_hash(&public_key, message, message_len, INITIATOR_DEVICE,
                             RESPONDER_DEVICE, &hash);
    if (status != LC_OK) {
        return status;
    }
    return confirm(pair, &hash);
}

int main(void) {
    lc_pairing_one_time_secret_t secret, wrong;
    lc_pairing_comparison_secret_t initiator_code, responder_code;
    lc_pairing_saved_key_t initiator_saved, responder_saved;
    Pair first, again, refused;
    int32_t status;
    int result = 0;

    memset(&secret, 0, sizeof secret);
    memset(&wrong, 0, sizeof wrong);
    memset(&initiator_code, 0, sizeof initiator_code);
    memset(&responder_code, 0, sizeof responder_code);
    memset(&initiator_saved, 0, sizeof initiator_saved);
    memset(&responder_saved, 0, sizeof responder_saved);
    memset(&first, 0, sizeof first);
    memset(&again, 0, sizeof again);
    memset(&refused, 0, sizeof refused);

    /* The one-time secret, shown with the public key (a QR code). */
    status = lc_pairing_generate_one_time_secret(&secret);
    if (status != LC_OK) {
        return fail("lc_pairing_generate_one_time_secret", status);
    }

    status = pair_up(&first, &secret, &secret, NULL, NULL);
    if (status != LC_OK) {
        result = fail("first pairing", status);
        goto cleanup;
    }

    /* In a first pairing, both sides show a long code made from the comparison secret, and
     * neither uses nor stores a key until the user accepted it. */
    status = lc_pairing_confirmed_comparison_secret(first.initiator, &initiator_code);
    if (status == LC_OK) {
        status = lc_pairing_confirmed_comparison_secret(first.responder_confirmed,
                                                        &responder_code);
    }
    if (status != LC_OK) {
        result = fail("lc_pairing_confirmed_comparison_secret", status);
        goto cleanup;
    }

    /* The user accepted the code: now the direction keys protect data, and each side stores
     * its saved key somewhere protected. */
    status = use_keys(&first);
    if (status != LC_OK) {
        result = fail("using the direction keys", status);
        goto cleanup;
    }
    status = lc_pairing_confirmed_saved_key(first.initiator, &initiator_saved);
    if (status == LC_OK) {
        status = lc_pairing_confirmed_saved_key(first.responder_confirmed, &responder_saved);
    }
    if (status != LC_OK) {
        result = fail("lc_pairing_confirmed_saved_key", status);
        goto cleanup;
    }

    /* Later: a reconnect, with a new responder and the saved key both kept. */
    status = pair_up(&again, NULL, NULL, &initiator_saved, &responder_saved);
    if (status == LC_OK) {
        status = use_keys(&again);
    }
    if (status != LC_OK) {
        result = fail("reconnect", status);
        goto cleanup;
    }

    /* A wrong secret is no error when the message is read: it fails at `confirm`. */
    status = lc_pairing_generate_one_time_secret(&wrong);
    if (status != LC_OK) {
        result = fail("lc_pairing_generate_one_time_secret", status);
        goto cleanup;
    }
    status = pair_up(&refused, &secret, &wrong, NULL, NULL);
    if (status != LC_ERROR_REJECTED) {
        result = fail("a wrong secret was expected to be rejected", status);
        goto cleanup;
    }
    printf("pair-devices: ok\n");

cleanup:
    free_pair(&first);
    free_pair(&again);
    free_pair(&refused);
    lc_wipe(&secret, sizeof secret);
    lc_wipe(&wrong, sizeof wrong);
    lc_wipe(&initiator_code, sizeof initiator_code);
    lc_wipe(&responder_code, sizeof responder_code);
    lc_wipe(&initiator_saved, sizeof initiator_saved);
    lc_wipe(&responder_saved, sizeof responder_saved);
    return result;
}
