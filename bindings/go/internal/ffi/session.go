// Hand-written wrappers over the lc_session_* part of bindings/c/include/lunecrypto.h (M5, D76);
// the constants come from the header through cgo (C.LC_*), so they cannot drift from it.
//
// The two opaque handles (an account and a session) are held here as AccountHandle and
// SessionHandle. A handle is C memory: it is freed by AccountFree / SessionFree and by nothing
// else, a double free or a use after free is undefined behaviour in C, and one handle must
// not be used by two threads at once (H3). The package above this one (session) serializes
// every use of a handle with a mutex and makes the free idempotent; this package trusts its
// caller on that and only refuses what it can see (a NULL handle, a wrong-sized struct).
//
// Outputs whose exact length depends on secret state (plaintext, Olm-framed messages) follow
// the bounded rule B3': the wrapper allocates the upper bound R from public lengths, hands it
// to C as the capacity, and keeps the n <= R bytes the library reports. Bundles have exact
// public lengths (B3) and are accepted only when exactly that many bytes were written.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

import "math"

// Lengths from the C header.
const (
	SessionIdentityKeyLen        = C.LC_SESSION_IDENTITY_KEY_LEN
	SessionFingerprintLen        = C.LC_SESSION_FINGERPRINT_LEN
	SessionIDLen                 = C.LC_SESSION_ID_LEN
	SessionBundleLen             = C.LC_SESSION_BUNDLE_LEN
	SessionLastResortBundleLen   = C.LC_SESSION_LAST_RESORT_BUNDLE_LEN
	SessionMaxBundles            = C.LC_SESSION_MAX_BUNDLES
	SessionMessageMaxOverheadLen = C.LC_SESSION_MESSAGE_MAX_OVERHEAD
)

// maxEnvelopeLen bounds the length an export may report: the inner layouts are bounded
// (D74), so a length above this means the library broke its contract and nothing is
// allocated for it.
const maxEnvelopeLen = 1 << 30

// AccountHandle is a live lc_session_account_t, or the zero value (no handle).
type AccountHandle struct{ p *C.lc_session_account_t }

// Nil reports whether h holds no handle.
func (h AccountHandle) Nil() bool { return h.p == nil }

// SessionHandle is a live lc_session_t, or the zero value (no handle).
type SessionHandle struct{ p *C.lc_session_t }

// Nil reports whether h holds no handle.
func (h SessionHandle) Nil() bool { return h.p == nil }

// finishBounded returns the first n bytes of out when the library reported success with
// n <= len(out) (the bounded rule B3'); a success that reports more than the capacity breaks
// the contract of the ABI and gives an invalid parameter, with the buffer wiped. On a failure
// the buffer was not written, and the status is returned with a nil slice.
func finishBounded(out []byte, n C.size_t, code int32) ([]byte, int32) {
	if code != 0 {
		return nil, code
	}
	if uint64(n) > uint64(len(out)) {
		Wipe(out)
		return nil, ErrorInvalidParameter
	}
	return out[:n], 0
}

// ---- accounts -----------------------------------------------------------------------

// SessionAccountGenerate makes an account from the operating system's randomness. The handle
// is the zero value on failure.
func SessionAccountGenerate() (AccountHandle, int32) {
	var p *C.lc_session_account_t
	code := int32(C.lc_session_account_generate(&p))
	if code != 0 {
		return AccountHandle{}, code
	}
	return AccountHandle{p}, 0
}

// SessionAccountFree frees an account handle; the zero value is a no-op.
func SessionAccountFree(h AccountHandle) {
	C.lc_session_account_free(h.p)
}

// SessionAccountIdentityKey writes the account's 65-byte identity key into out.
func SessionAccountIdentityKey(h AccountHandle, out []byte) int32 {
	return int32(C.lc_session_account_identity_key(h.p, st[C.lc_session_identity_key_t](out)))
}

// SessionAccountBundles makes n one-time bundles and returns them back to back
// (n * SessionBundleLen bytes).
func SessionAccountBundles(h AccountHandle, n int) ([]byte, int32) {
	if n < 1 || n > SessionMaxBundles {
		return nil, ErrorInvalidParameter
	}
	out := make([]byte, n*SessionBundleLen)
	got := C.size_t(len(out))
	code := int32(C.lc_session_account_bundles(h.p, C.size_t(n), bp(out), &got))
	return finish(out, got, code)
}

// SessionAccountLastResortBundle returns the last-resort bundle (SessionLastResortBundleLen
// bytes).
func SessionAccountLastResortBundle(h AccountHandle) ([]byte, int32) {
	out := make([]byte, SessionLastResortBundleLen)
	got := C.size_t(len(out))
	code := int32(C.lc_session_account_last_resort_bundle(h.p, bp(out), &got))
	return finish(out, got, code)
}

// SessionAccountRotateSignedPrekeys rotates the signed and last-resort PQ prekeys.
func SessionAccountRotateSignedPrekeys(h AccountHandle) int32 {
	return int32(C.lc_session_account_rotate_signed_prekeys(h.p))
}

// SessionAccountForgetPreviousSignedPrekeys deletes the previous signed prekey generations.
func SessionAccountForgetPreviousSignedPrekeys(h AccountHandle) int32 {
	return int32(C.lc_session_account_forget_previous_signed_prekeys(h.p))
}

// SessionAccountNeedsRotation reports whether a replay set of the current signed prekey is
// full.
func SessionAccountNeedsRotation(h AccountHandle) (bool, int32) {
	var v C.bool
	code := int32(C.lc_session_account_needs_rotation(h.p, &v))
	if code != 0 {
		return false, code
	}
	return bool(v), 0
}

// SessionAccountAccept accepts an initial message. On success it returns the new session
// handle, the sender's 65-byte identity key and the first plaintext (secret); on failure the
// account is unchanged and the handle is the zero value.
func SessionAccountAccept(h AccountHandle, message []byte) (SessionHandle, []byte, []byte, int32) {
	// B3': a plaintext is always shorter than the message that carried it, so R is the
	// message length. One byte of room at least, so an empty message reaches the parser and
	// is rejected there rather than refused for a NULL buffer.
	plaintext := make([]byte, max(len(message), 1))
	n := C.size_t(len(plaintext))
	peer := make([]byte, SessionIdentityKeyLen)
	var p *C.lc_session_t
	code := int32(C.lc_session_account_accept(h.p, bp(message), sz(message), &p,
		st[C.lc_session_identity_key_t](peer), bp(plaintext), &n))
	out, code := finishBounded(plaintext, n, code)
	if code != 0 {
		if p != nil {
			// Cannot happen: the handle is written last and only on success. Free it
			// rather than leak it if the contract is ever broken.
			C.lc_session_free(p)
		}
		return SessionHandle{}, nil, nil, code
	}
	return SessionHandle{p}, peer, out, 0
}

// SessionAccountExport returns the account envelope under key (the 32-byte AEAD key).
func SessionAccountExport(h AccountHandle, key []byte) ([]byte, int32) {
	return export(key, func(k *C.lc_aead_key_t, out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_session_account_export(h.p, k, out, n))
	})
}

// SessionAccountImport restores an account from an envelope made by SessionAccountExport.
func SessionAccountImport(key, envelope []byte) (AccountHandle, int32) {
	var p *C.lc_session_account_t
	code := int32(C.lc_session_account_import(st[C.lc_aead_key_t](key), bp(envelope), sz(envelope), &p))
	if code != 0 {
		return AccountHandle{}, code
	}
	return AccountHandle{p}, 0
}

// export runs an export call twice when the first buffer is too small. The envelope's length
// depends on how many keys the object holds, which the ABI does not show, so the first call
// asks with no buffer (it returns the invalid-parameter status with the length R) and the
// second one gets exactly R bytes. The caller holds the handle's lock between them, so R
// cannot change; if it does anyway, the second call fails and nothing is returned.
func export(key []byte, call func(k *C.lc_aead_key_t, out *C.uint8_t, n *C.size_t) int32) ([]byte, int32) {
	k := st[C.lc_aead_key_t](key)
	var need C.size_t
	code := call(k, nil, &need)
	if code == 0 {
		// An envelope is never empty: a success with no buffer breaks the contract.
		return nil, ErrorInvalidParameter
	}
	if code != ErrorInvalidParameter || need == 0 || uint64(need) > maxEnvelopeLen {
		return nil, code
	}
	out := make([]byte, int(need))
	got := need
	code = call(k, bp(out), &got)
	return finish(out, got, code)
}

// ---- identities, bundles, message ids --------------------------------------------------

// SessionBundleIdentityKey parses and verifies a bundle and writes its 65-byte identity key
// into identityKey.
func SessionBundleIdentityKey(bundle, identityKey []byte) int32 {
	return int32(C.lc_session_bundle_identity_key(bp(bundle), sz(bundle), st[C.lc_session_identity_key_t](identityKey)))
}

// SessionIdentityFingerprint writes the 32-byte fingerprint of a 65-byte identity key into
// fingerprint.
func SessionIdentityFingerprint(identityKey, fingerprint []byte) int32 {
	return int32(C.lc_session_identity_fingerprint(st[C.lc_session_identity_key_t](identityKey), st[C.lc_session_fingerprint_t](fingerprint)))
}

// SessionMessageSessionID writes the 32-byte session id of an initial message into id.
func SessionMessageSessionID(message, id []byte) int32 {
	return int32(C.lc_session_message_session_id(bp(message), sz(message), st[C.lc_session_id_t](id)))
}

// ---- sessions -----------------------------------------------------------------------

// messageBound is the B3' bound of an encrypt or an initiate: the plaintext length plus the
// largest overhead, refused when it would not fit an int.
func messageBound(plaintextLen int) (int, bool) {
	if plaintextLen > math.MaxInt-SessionMessageMaxOverheadLen {
		return 0, false
	}
	return plaintextLen + SessionMessageMaxOverheadLen, true
}

// SessionInitiate starts a session over a bundle and returns its handle and the first
// message. trusted is the 65-byte identity key the caller verified.
func SessionInitiate(account AccountHandle, bundle, trusted, plaintext []byte) (SessionHandle, []byte, int32) {
	bound, ok := messageBound(len(plaintext))
	if !ok {
		return SessionHandle{}, nil, ErrorInvalidParameter
	}
	out := make([]byte, bound)
	n := C.size_t(len(out))
	var p *C.lc_session_t
	code := int32(C.lc_session_initiate(account.p, bp(bundle), sz(bundle), st[C.lc_session_identity_key_t](trusted),
		bp(plaintext), sz(plaintext), &p, bp(out), &n))
	msg, code := finishBounded(out, n, code)
	if code != 0 {
		if p != nil {
			C.lc_session_free(p)
		}
		return SessionHandle{}, nil, code
	}
	return SessionHandle{p}, msg, 0
}

// SessionFree frees a session handle; the zero value is a no-op.
func SessionFree(h SessionHandle) {
	C.lc_session_free(h.p)
}

// SessionEncrypt encrypts plaintext and returns the message.
func SessionEncrypt(h SessionHandle, plaintext []byte) ([]byte, int32) {
	bound, ok := messageBound(len(plaintext))
	if !ok {
		return nil, ErrorInvalidParameter
	}
	out := make([]byte, bound)
	n := C.size_t(len(out))
	code := int32(C.lc_session_encrypt(h.p, bp(plaintext), sz(plaintext), bp(out), &n))
	return finishBounded(out, n, code)
}

// SessionDecrypt decrypts a message and returns the plaintext (secret).
func SessionDecrypt(h SessionHandle, message []byte) ([]byte, int32) {
	// B3': a plaintext is always shorter than its message. One byte of room at least, so an
	// empty message is rejected by the parser rather than refused for a NULL buffer.
	out := make([]byte, max(len(message), 1))
	n := C.size_t(len(out))
	code := int32(C.lc_session_decrypt(h.p, bp(message), sz(message), bp(out), &n))
	return finishBounded(out, n, code)
}

// SessionID writes the 32-byte session id into id.
func SessionID(h SessionHandle, id []byte) int32 {
	return int32(C.lc_session_session_id(h.p, st[C.lc_session_id_t](id)))
}

// SessionPeerIdentity writes the peer's 65-byte identity key into identityKey.
func SessionPeerIdentity(h SessionHandle, identityKey []byte) int32 {
	return int32(C.lc_session_peer_identity(h.p, st[C.lc_session_identity_key_t](identityKey)))
}

// SessionExport returns the session envelope under key (the 32-byte AEAD key).
func SessionExport(h SessionHandle, key []byte) ([]byte, int32) {
	return export(key, func(k *C.lc_aead_key_t, out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_session_export(h.p, k, out, n))
	})
}

// SessionImport restores a session from an envelope made by SessionExport.
func SessionImport(key, envelope []byte) (SessionHandle, int32) {
	var p *C.lc_session_t
	code := int32(C.lc_session_import(st[C.lc_aead_key_t](key), bp(envelope), sz(envelope), &p))
	if code != 0 {
		return SessionHandle{}, code
	}
	return SessionHandle{p}, 0
}
