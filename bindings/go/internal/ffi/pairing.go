// Hand-written wrappers over the lc_pairing_* part of bindings/c/include/lunecrypto.h; the
// constants come from the header through cgo (C.LC_*), so they cannot drift from it.
//
// The four opaque handles (responder, exchange, unconfirmed, confirmed) are held here. A
// handle is C memory: it is freed by its Pairing*Free function and by nothing else, a double
// free or a use after free is undefined behaviour in C, and one handle must not be used by
// two threads at once (H3). The package above this one (pairing) serializes every use of a
// handle with a mutex and makes the free idempotent; this package trusts its caller on that.
//
// A consuming call (respond, respond_reconnect, bind_transcript, confirm) empties its handle
// in C whatever the result, unless a pointer is NULL where none may be. The package above
// refuses a nil secret before it calls, so it can treat every such call as consuming.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

// Lengths from the C header.
const (
	PairingOneTimeSecretLen    = C.LC_PAIRING_ONE_TIME_SECRET_LEN
	PairingSavedKeyLen         = C.LC_PAIRING_SAVED_KEY_LEN
	PairingComparisonSecretLen = C.LC_PAIRING_COMPARISON_SECRET_LEN
	PairingConfirmationTagLen  = C.LC_PAIRING_CONFIRMATION_TAG_LEN
	PairingPublicKeyLen        = C.LC_PAIRING_PUBLIC_KEY_LEN
	PairingMessageLen          = C.LC_PAIRING_MESSAGE_LEN
)

// PairingResponderHandle is a live lc_pairing_responder_t, or the zero value (no handle).
type PairingResponderHandle struct{ p *C.lc_pairing_responder_t }

// Nil reports whether h holds no handle.
func (h PairingResponderHandle) Nil() bool { return h.p == nil }

// PairingExchangeHandle is a live lc_pairing_exchange_t, or the zero value (no handle).
type PairingExchangeHandle struct{ p *C.lc_pairing_exchange_t }

// Nil reports whether h holds no handle.
func (h PairingExchangeHandle) Nil() bool { return h.p == nil }

// PairingUnconfirmedHandle is a live lc_pairing_unconfirmed_t, or the zero value (no handle).
type PairingUnconfirmedHandle struct{ p *C.lc_pairing_unconfirmed_t }

// Nil reports whether h holds no handle.
func (h PairingUnconfirmedHandle) Nil() bool { return h.p == nil }

// PairingConfirmedHandle is a live lc_pairing_confirmed_t, or the zero value (no handle).
type PairingConfirmedHandle struct{ p *C.lc_pairing_confirmed_t }

// Nil reports whether h holds no handle.
func (h PairingConfirmedHandle) Nil() bool { return h.p == nil }

// PairingGenerateOneTimeSecret writes a fresh one-time secret into out.
func PairingGenerateOneTimeSecret(out []byte) int32 {
	return int32(C.lc_pairing_generate_one_time_secret(st[C.lc_pairing_one_time_secret_t](out)))
}

// ---- responder ----------------------------------------------------------------------

// PairingResponderGenerate makes a responder with a fresh key pair. The handle is the zero
// value on failure.
func PairingResponderGenerate() (PairingResponderHandle, int32) {
	var p *C.lc_pairing_responder_t
	code := int32(C.lc_pairing_responder_generate(&p))
	if code != 0 {
		return PairingResponderHandle{}, code
	}
	return PairingResponderHandle{p}, 0
}

// PairingResponderFromKey makes a responder from a 64-byte ML-KEM-1024 decapsulation key.
func PairingResponderFromKey(key []byte) (PairingResponderHandle, int32) {
	var p *C.lc_pairing_responder_t
	code := int32(C.lc_pairing_responder_from_key(st[C.lc_kem_mlkem1024_decapsulation_key_t](key), &p))
	if code != 0 {
		return PairingResponderHandle{}, code
	}
	return PairingResponderHandle{p}, 0
}

// PairingResponderPublicKey writes the responder's public key into out.
func PairingResponderPublicKey(h PairingResponderHandle, out []byte) int32 {
	return int32(C.lc_pairing_responder_public_key(h.p, st[C.lc_pairing_public_key_t](out)))
}

// PairingResponderRespond reads a first-pairing message; it consumes the responder.
func PairingResponderRespond(h PairingResponderHandle, message, secret, pskID, context []byte) (PairingExchangeHandle, int32) {
	var p *C.lc_pairing_exchange_t
	code := int32(C.lc_pairing_responder_respond(h.p, bp(message), sz(message),
		st[C.lc_pairing_one_time_secret_t](secret), bp(pskID), sz(pskID), bp(context), sz(context), &p))
	return exchange(p, code)
}

// PairingResponderRespondReconnect reads a reconnect message; it consumes the responder.
func PairingResponderRespondReconnect(h PairingResponderHandle, message, saved, pskID, context []byte) (PairingExchangeHandle, int32) {
	var p *C.lc_pairing_exchange_t
	code := int32(C.lc_pairing_responder_respond_reconnect(h.p, bp(message), sz(message),
		st[C.lc_pairing_saved_key_t](saved), bp(pskID), sz(pskID), bp(context), sz(context), &p))
	return exchange(p, code)
}

// PairingResponderFree frees a responder handle; the zero value is a no-op.
func PairingResponderFree(h PairingResponderHandle) {
	C.lc_pairing_responder_free(h.p)
}

func exchange(p *C.lc_pairing_exchange_t, code int32) (PairingExchangeHandle, int32) {
	if code != 0 {
		return PairingExchangeHandle{}, code
	}
	return PairingExchangeHandle{p}, 0
}

// ---- initiator ------------------------------------------------------------------------

// PairingInitiate starts a first pairing with the responder that owns peer: it returns the
// exchange handle and the message (PairingMessageLen bytes) to send.
func PairingInitiate(peer, secret, pskID, context []byte) (PairingExchangeHandle, []byte, int32) {
	message := make([]byte, PairingMessageLen)
	n := C.size_t(len(message))
	var p *C.lc_pairing_exchange_t
	code := int32(C.lc_pairing_initiate(st[C.lc_pairing_public_key_t](peer),
		st[C.lc_pairing_one_time_secret_t](secret), bp(pskID), sz(pskID), bp(context), sz(context),
		&p, bp(message), &n))
	return initiated(p, message, n, code)
}

// PairingInitiateReconnect starts a reconnect with the saved key of an earlier exchange.
func PairingInitiateReconnect(peer, saved, pskID, context []byte) (PairingExchangeHandle, []byte, int32) {
	message := make([]byte, PairingMessageLen)
	n := C.size_t(len(message))
	var p *C.lc_pairing_exchange_t
	code := int32(C.lc_pairing_initiate_reconnect(st[C.lc_pairing_public_key_t](peer),
		st[C.lc_pairing_saved_key_t](saved), bp(pskID), sz(pskID), bp(context), sz(context),
		&p, bp(message), &n))
	return initiated(p, message, n, code)
}

func initiated(p *C.lc_pairing_exchange_t, message []byte, n C.size_t, code int32) (PairingExchangeHandle, []byte, int32) {
	message, code = finish(message, n, code)
	if code != 0 {
		if p != nil {
			// Cannot happen: the handle is written only on success. Free it rather than
			// leak it if the contract is ever broken.
			C.lc_pairing_exchange_free(p)
		}
		return PairingExchangeHandle{}, nil, code
	}
	return PairingExchangeHandle{p}, message, 0
}

// ---- the states -----------------------------------------------------------------------

// PairingExchangeBindTranscript binds the 64-byte transcript hash; it consumes the exchange.
func PairingExchangeBindTranscript(h PairingExchangeHandle, transcriptHash []byte) (PairingUnconfirmedHandle, int32) {
	var p *C.lc_pairing_unconfirmed_t
	code := int32(C.lc_pairing_exchange_bind_transcript(h.p, st[C.lc_hash_sha512_digest_t](transcriptHash), &p))
	if code != 0 {
		return PairingUnconfirmedHandle{}, code
	}
	return PairingUnconfirmedHandle{p}, 0
}

// PairingExchangeFree frees an exchange handle; the zero value is a no-op.
func PairingExchangeFree(h PairingExchangeHandle) {
	C.lc_pairing_exchange_free(h.p)
}

// PairingUnconfirmedConfirmationTag writes this side's tag into out.
func PairingUnconfirmedConfirmationTag(h PairingUnconfirmedHandle, out []byte) int32 {
	return int32(C.lc_pairing_unconfirmed_confirmation_tag(h.p, st[C.lc_pairing_confirmation_tag_t](out)))
}

// PairingUnconfirmedConfirm checks the peer's tag; it consumes the unconfirmed state.
func PairingUnconfirmedConfirm(h PairingUnconfirmedHandle, peerTag []byte) (PairingConfirmedHandle, int32) {
	var p *C.lc_pairing_confirmed_t
	code := int32(C.lc_pairing_unconfirmed_confirm(h.p, bp(peerTag), sz(peerTag), &p))
	if code != 0 {
		return PairingConfirmedHandle{}, code
	}
	return PairingConfirmedHandle{p}, 0
}

// PairingUnconfirmedFree frees an unconfirmed handle; the zero value is a no-op.
func PairingUnconfirmedFree(h PairingUnconfirmedHandle) {
	C.lc_pairing_unconfirmed_free(h.p)
}

// PairingConfirmedSendKey writes the 32-byte key for what this side sends into out.
func PairingConfirmedSendKey(h PairingConfirmedHandle, out []byte) int32 {
	return int32(C.lc_pairing_confirmed_send_key(h.p, st[C.lc_aead_key_t](out)))
}

// PairingConfirmedReceiveKey writes the 32-byte key for what this side receives into out.
func PairingConfirmedReceiveKey(h PairingConfirmedHandle, out []byte) int32 {
	return int32(C.lc_pairing_confirmed_receive_key(h.p, st[C.lc_aead_key_t](out)))
}

// PairingConfirmedComparisonSecret writes the input for the comparison code into out.
func PairingConfirmedComparisonSecret(h PairingConfirmedHandle, out []byte) int32 {
	return int32(C.lc_pairing_confirmed_comparison_secret(h.p, st[C.lc_pairing_comparison_secret_t](out)))
}

// PairingConfirmedSavedKey writes the saved key into out.
func PairingConfirmedSavedKey(h PairingConfirmedHandle, out []byte) int32 {
	return int32(C.lc_pairing_confirmed_saved_key(h.p, st[C.lc_pairing_saved_key_t](out)))
}

// PairingConfirmedFree frees a confirmed handle; the zero value is a no-op.
func PairingConfirmedFree(h PairingConfirmedHandle) {
	C.lc_pairing_confirmed_free(h.p)
}
