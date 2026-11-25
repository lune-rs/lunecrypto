// Hand-written wrappers over the lc_mls_* part of bindings/c/include/lunecrypto.h (M6, D92);
// the constants come from the header through cgo (C.LC_*), so they cannot drift from it.
//
// The three opaque handles (a client, a group and a pending join) are held here as
// ClientHandle, GroupHandle and PendingJoinHandle. A handle is C memory: it is freed by the
// matching Free function and by nothing else, a double free or a use after free is undefined
// behaviour in C, and one handle must not be used by two threads at once (H3). The package
// above this one (mls) serializes every use of a handle with a mutex and makes the free
// idempotent; this package trusts its caller on that and only refuses what it can see (a NULL
// handle, a wrong-sized struct).
//
// The outbox protocol (D92): a call that advances state and produces bytes returns only a
// status, and the bytes sit in the handle's outbox. The wrappers here read an outbox item
// (ClientOutput, GroupOutput) only when the caller asks for it, which the package above does
// after a success status and never after an error (a failed call leaves the previous outbox,
// possibly a plaintext, in place). Every library-sized output follows B3: the wrapper asks
// with no buffer to learn the exact length R, allocates R bytes, and accepts the second
// answer only when exactly R bytes were written.

package ffi

/*
#include "lunecrypto.h"
*/
import "C"

import (
	"runtime"
	"unsafe"
)

// Lengths and codes from the C header.
const (
	MlsFingerprintLen  = C.LC_MLS_FINGERPRINT_LEN
	MlsSignatureKeyLen = C.LC_MLS_SIGNATURE_KEY_LEN

	// MlsSuiteChaCha20Poly1305 is suite 0x0003, the default; MlsSuiteAES128GCM is 0x0001.
	MlsSuiteChaCha20Poly1305 = C.LC_MLS_SUITE_X25519_CHACHA20POLY1305_SHA256_ED25519
	MlsSuiteAES128GCM        = C.LC_MLS_SUITE_X25519_AES128GCM_SHA256_ED25519

	// What Process found in a message.
	MlsProcessedApplication = C.LC_MLS_PROCESSED_APPLICATION
	MlsProcessedProposal    = C.LC_MLS_PROCESSED_PROPOSAL
	MlsProcessedCommit      = C.LC_MLS_PROCESSED_COMMIT

	// The staged commit's lists.
	MlsStagedAdded   = C.LC_MLS_STAGED_ADDED
	MlsStagedChanged = C.LC_MLS_STAGED_CHANGED
	MlsStagedRemoved = C.LC_MLS_STAGED_REMOVED
)

// ClientHandle is a live lc_mls_client_t, or the zero value (no handle).
type ClientHandle struct{ p *C.lc_mls_client_t }

// Nil reports whether h holds no handle.
func (h ClientHandle) Nil() bool { return h.p == nil }

// GroupHandle is a live lc_mls_group_t, or the zero value (no handle).
type GroupHandle struct{ p *C.lc_mls_group_t }

// Nil reports whether h holds no handle.
func (h GroupHandle) Nil() bool { return h.p == nil }

// PendingJoinHandle is a live lc_mls_pending_join_t, or the zero value (no handle).
type PendingJoinHandle struct{ p *C.lc_mls_pending_join_t }

// Nil reports whether h holds no handle.
func (h PendingJoinHandle) Nil() bool { return h.p == nil }

// MlsMember is lc_mls_member_t: a leaf index, a member fingerprint and an Ed25519 key. The
// identity has a getter of its own.
type MlsMember struct {
	LeafIndex    uint32
	Fingerprint  [MlsFingerprintLen]byte
	SignatureKey [MlsSignatureKeyLen]byte
}

// MlsKeyPackageInfo is lc_mls_key_package_info_t.
type MlsKeyPackageInfo struct {
	Fingerprint  [MlsFingerprintLen]byte
	SignatureKey [MlsSignatureKeyLen]byte
	Suite        uint16
}

// fp32 returns a C pointer to the 32 bytes of b, or NULL when b is not exactly 32 bytes (the
// library answers a NULL array pointer with the invalid-parameter status, B2).
func fp32(b []byte) *[MlsFingerprintLen]C.uint8_t {
	if len(b) != MlsFingerprintLen {
		return nil
	}
	return (*[MlsFingerprintLen]C.uint8_t)(unsafe.Pointer(&b[0]))
}

// sized runs a call that writes a library-sized output (B3) and returns the bytes. The first
// call has no buffer and capacity 0: an empty output succeeds at once, any other length is
// answered with the invalid-parameter status and the length R, and the second call gets
// exactly R bytes. Whatever the item is, the caller holds the handle's lock between the two
// calls, so R cannot change; if it does anyway, the second call fails and nothing is
// returned. An output never empty-checks here: a plaintext can be empty.
func sized(call func(out *C.uint8_t, n *C.size_t) int32) ([]byte, int32) {
	var need C.size_t
	code := call(nil, &need)
	if code == 0 {
		if need != 0 {
			// A success with no buffer and a length reported breaks the contract.
			return nil, ErrorInvalidParameter
		}
		return []byte{}, 0
	}
	if code != ErrorInvalidParameter || need == 0 || uint64(need) > maxEnvelopeLen {
		return nil, code
	}
	out := make([]byte, int(need))
	got := need
	code = call(bp(out), &got)
	return finish(out, got, code)
}

func member(m *C.lc_mls_member_t) MlsMember {
	out := MlsMember{LeafIndex: uint32(m.leaf_index)}
	copy(out.Fingerprint[:], (*[MlsFingerprintLen]byte)(unsafe.Pointer(&m.fingerprint))[:])
	copy(out.SignatureKey[:], (*[MlsSignatureKeyLen]byte)(unsafe.Pointer(&m.signature_key))[:])
	return out
}

// ---- free functions ------------------------------------------------------------------

// MlsMemberFingerprint writes the member fingerprint of an identity and an Ed25519 key.
func MlsMemberFingerprint(identity, signatureKey []byte) ([]byte, int32) {
	out := make([]byte, MlsFingerprintLen)
	var key *[MlsSignatureKeyLen]C.uint8_t
	if len(signatureKey) == MlsSignatureKeyLen {
		key = (*[MlsSignatureKeyLen]C.uint8_t)(unsafe.Pointer(&signatureKey[0]))
	}
	code := int32(C.lc_mls_member_fingerprint(bp(identity), sz(identity), key, fp32(out)))
	if code != 0 {
		return nil, code
	}
	return out, 0
}

// MlsParseKeyPackage parses and validates a key package.
func MlsParseKeyPackage(keyPackage []byte) (MlsKeyPackageInfo, int32) {
	var info C.lc_mls_key_package_info_t
	code := int32(C.lc_mls_parse_key_package(bp(keyPackage), sz(keyPackage), &info))
	if code != 0 {
		return MlsKeyPackageInfo{}, code
	}
	out := MlsKeyPackageInfo{Suite: uint16(info.suite)}
	copy(out.Fingerprint[:], (*[MlsFingerprintLen]byte)(unsafe.Pointer(&info.fingerprint))[:])
	copy(out.SignatureKey[:], (*[MlsSignatureKeyLen]byte)(unsafe.Pointer(&info.signature_key))[:])
	return out, 0
}

// MlsKeyPackageIdentity returns the identity inside a key package.
func MlsKeyPackageIdentity(keyPackage []byte) ([]byte, int32) {
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_key_package_identity(bp(keyPackage), sz(keyPackage), out, n))
	})
}

// ---- clients -------------------------------------------------------------------------

// MlsClientGenerate makes a client for an application identity.
func MlsClientGenerate(identity []byte) (ClientHandle, int32) {
	var p *C.lc_mls_client_t
	code := int32(C.lc_mls_client_generate(bp(identity), sz(identity), &p))
	if code != 0 {
		return ClientHandle{}, code
	}
	return ClientHandle{p}, 0
}

// MlsClientFree frees a client handle; the zero value is a no-op.
func MlsClientFree(h ClientHandle) {
	C.lc_mls_client_free(h.p)
}

// MlsClientIdentity returns the client's application identity.
func MlsClientIdentity(h ClientHandle) ([]byte, int32) {
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_client_identity(h.p, out, n))
	})
}

// MlsClientFingerprint returns the client's 32-byte member fingerprint.
func MlsClientFingerprint(h ClientHandle) ([]byte, int32) {
	out := make([]byte, MlsFingerprintLen)
	code := int32(C.lc_mls_client_fingerprint(h.p, fp32(out)))
	if code != 0 {
		return nil, code
	}
	return out, 0
}

// MlsClientKeyPackages makes n key packages in the default suite; they go to the outbox.
func MlsClientKeyPackages(h ClientHandle, n int) int32 {
	if n < 0 {
		return ErrorInvalidParameter
	}
	return int32(C.lc_mls_client_key_packages(h.p, C.size_t(n)))
}

// MlsClientKeyPackagesForSuite makes n key packages in a suite; they go to the outbox.
func MlsClientKeyPackagesForSuite(h ClientHandle, suite uint16, n int) int32 {
	if n < 0 {
		return ErrorInvalidParameter
	}
	return int32(C.lc_mls_client_key_packages_for_suite(h.p, C.lc_mls_suite_t(suite), C.size_t(n)))
}

// MlsClientKeyPackageCount returns the number of unused key packages.
func MlsClientKeyPackageCount(h ClientHandle) (int, int32) {
	var n C.size_t
	code := int32(C.lc_mls_client_key_package_count(h.p, &n))
	if code != 0 {
		return 0, code
	}
	return int(n), 0
}

// MlsClientForgetKeyPackagesBefore deletes the key packages valid from before notBefore (Unix
// seconds) and returns how many.
func MlsClientForgetKeyPackagesBefore(h ClientHandle, notBefore uint64) (int, int32) {
	var n C.size_t
	code := int32(C.lc_mls_client_forget_key_packages_before(h.p, C.uint64_t(notBefore), &n))
	if code != 0 {
		return 0, code
	}
	return int(n), 0
}

// MlsClientJoin processes a Welcome and returns the pending join.
func MlsClientJoin(h ClientHandle, welcome []byte) (PendingJoinHandle, int32) {
	var p *C.lc_mls_pending_join_t
	code := int32(C.lc_mls_client_join(h.p, bp(welcome), sz(welcome), &p))
	if code != 0 {
		return PendingJoinHandle{}, code
	}
	return PendingJoinHandle{p}, 0
}

// MlsClientExport returns the client envelope under key (the 32-byte AEAD key).
func MlsClientExport(h ClientHandle, key []byte) ([]byte, int32) {
	return export(key, func(k *C.lc_aead_key_t, out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_client_export(h.p, k, out, n))
	})
}

// MlsClientImport restores a client from an envelope made by MlsClientExport.
func MlsClientImport(key, envelope []byte) (ClientHandle, int32) {
	var p *C.lc_mls_client_t
	code := int32(C.lc_mls_client_import(st[C.lc_aead_key_t](key), bp(envelope), sz(envelope), &p))
	if code != 0 {
		return ClientHandle{}, code
	}
	return ClientHandle{p}, 0
}

// MlsClientOutputCount returns the number of items in the client's outbox.
func MlsClientOutputCount(h ClientHandle) (int, int32) {
	var n C.size_t
	code := int32(C.lc_mls_client_output_count(h.p, &n))
	if code != 0 {
		return 0, code
	}
	return int(n), 0
}

// MlsClientOutput returns item i of the client's outbox. Read it only after a success
// status of the call that produced it.
func MlsClientOutput(h ClientHandle, i int) ([]byte, int32) {
	if i < 0 {
		return nil, ErrorInvalidParameter
	}
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_client_output(h.p, C.size_t(i), out, n))
	})
}

// ---- pending joins -------------------------------------------------------------------

// MlsPendingJoinFree frees a pending-join handle; the zero value is a no-op.
func MlsPendingJoinFree(h PendingJoinHandle) {
	C.lc_mls_pending_join_free(h.p)
}

// MlsPendingJoinInviter returns the member who sent the Welcome.
func MlsPendingJoinInviter(h PendingJoinHandle) (MlsMember, int32) {
	var m C.lc_mls_member_t
	code := int32(C.lc_mls_pending_join_inviter(h.p, &m))
	if code != 0 {
		return MlsMember{}, code
	}
	return member(&m), 0
}

// MlsPendingJoinInviterIdentity returns the inviter's identity.
func MlsPendingJoinInviterIdentity(h PendingJoinHandle) ([]byte, int32) {
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_pending_join_inviter_identity(h.p, out, n))
	})
}

// MlsPendingJoinMemberCount returns the number of members the Welcome lists.
func MlsPendingJoinMemberCount(h PendingJoinHandle) (int, int32) {
	var n C.size_t
	code := int32(C.lc_mls_pending_join_member_count(h.p, &n))
	if code != 0 {
		return 0, code
	}
	return int(n), 0
}

// MlsPendingJoinMember returns member i the Welcome lists.
func MlsPendingJoinMember(h PendingJoinHandle, i int) (MlsMember, int32) {
	if i < 0 {
		return MlsMember{}, ErrorInvalidParameter
	}
	var m C.lc_mls_member_t
	code := int32(C.lc_mls_pending_join_member(h.p, C.size_t(i), &m))
	if code != 0 {
		return MlsMember{}, code
	}
	return member(&m), 0
}

// MlsPendingJoinMemberIdentity returns the identity of member i the Welcome lists.
func MlsPendingJoinMemberIdentity(h PendingJoinHandle, i int) ([]byte, int32) {
	if i < 0 {
		return nil, ErrorInvalidParameter
	}
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_pending_join_member_identity(h.p, C.size_t(i), out, n))
	})
}

// MlsPendingJoinAccept joins the group when the inviter's fingerprint equals expected (32
// bytes, learned out of band; the library compares). On success it returns the group.
func MlsPendingJoinAccept(h PendingJoinHandle, client ClientHandle, expected []byte) (GroupHandle, int32) {
	var p *C.lc_mls_group_t
	code := int32(C.lc_mls_pending_join_accept(h.p, client.p, fp32(expected), &p))
	if code != 0 {
		return GroupHandle{}, code
	}
	return GroupHandle{p}, 0
}

// ---- groups --------------------------------------------------------------------------

// MlsGroupCreate creates a group in the default suite.
func MlsGroupCreate(client ClientHandle) (GroupHandle, int32) {
	var p *C.lc_mls_group_t
	code := int32(C.lc_mls_group_create(client.p, &p))
	if code != 0 {
		return GroupHandle{}, code
	}
	return GroupHandle{p}, 0
}

// MlsGroupCreateForSuite creates a group in a suite.
func MlsGroupCreateForSuite(client ClientHandle, suite uint16) (GroupHandle, int32) {
	var p *C.lc_mls_group_t
	code := int32(C.lc_mls_group_create_for_suite(client.p, C.lc_mls_suite_t(suite), &p))
	if code != 0 {
		return GroupHandle{}, code
	}
	return GroupHandle{p}, 0
}

// MlsGroupFree frees a group handle; the zero value is a no-op.
func MlsGroupFree(h GroupHandle) {
	C.lc_mls_group_free(h.p)
}

// MlsGroupAdd commits adding the members of keyPackages. fingerprints is the expected
// fingerprint of each, back to back (len(keyPackages) * MlsFingerprintLen bytes), learned out
// of band; the library compares them.
func MlsGroupAdd(h GroupHandle, keyPackages [][]byte, fingerprints []byte) int32 {
	n := len(keyPackages)
	if n == 0 || len(fingerprints) != n*MlsFingerprintLen {
		return ErrorInvalidParameter
	}
	// The pointer array lives in Go memory and points into Go memory: every pointee is
	// pinned for the call, which the cgo rules allow.
	var pin runtime.Pinner
	defer pin.Unpin()
	ptrs := make([]*C.uint8_t, n)
	lens := make([]C.size_t, n)
	for i, kp := range keyPackages {
		lens[i] = C.size_t(len(kp))
		if len(kp) > 0 {
			pin.Pin(&kp[0])
			ptrs[i] = (*C.uint8_t)(unsafe.Pointer(&kp[0]))
		}
	}
	return int32(C.lc_mls_group_add(h.p, &ptrs[0], &lens[0],
		(*[MlsFingerprintLen]C.uint8_t)(unsafe.Pointer(&fingerprints[0])), C.size_t(n)))
}

// MlsGroupRemove commits removing the members at the given leaf indices.
func MlsGroupRemove(h GroupHandle, leafIndices []uint32) int32 {
	if len(leafIndices) == 0 {
		return int32(C.lc_mls_group_remove(h.p, nil, 0))
	}
	return int32(C.lc_mls_group_remove(h.p, (*C.uint32_t)(unsafe.Pointer(&leafIndices[0])), C.size_t(len(leafIndices))))
}

// MlsGroupSelfUpdate commits a fresh leaf key.
func MlsGroupSelfUpdate(h GroupHandle) int32 {
	return int32(C.lc_mls_group_self_update(h.p))
}

// MlsGroupHasPendingCommit reports whether this member holds an unresolved commit.
func MlsGroupHasPendingCommit(h GroupHandle) (bool, int32) {
	var v C.bool
	code := int32(C.lc_mls_group_has_pending_commit(h.p, &v))
	if code != 0 {
		return false, code
	}
	return bool(v), 0
}

// MlsGroupConfirmCommit applies this member's pending commit.
func MlsGroupConfirmCommit(h GroupHandle) int32 {
	return int32(C.lc_mls_group_confirm_commit(h.p))
}

// MlsGroupDiscardCommit drops this member's pending commit.
func MlsGroupDiscardCommit(h GroupHandle) int32 {
	return int32(C.lc_mls_group_discard_commit(h.p))
}

// MlsGroupEncrypt encrypts an application message; the message goes to the outbox.
func MlsGroupEncrypt(h GroupHandle, plaintext []byte) int32 {
	return int32(C.lc_mls_group_encrypt(h.p, bp(plaintext), sz(plaintext)))
}

// MlsGroupProcess processes a message from another member and returns what it was
// (MlsProcessed*). An application message's plaintext goes to the outbox.
func MlsGroupProcess(h GroupHandle, message []byte) (uint32, int32) {
	var kind C.lc_mls_processed_t
	code := int32(C.lc_mls_group_process(h.p, bp(message), sz(message), &kind))
	if code != 0 {
		return 0, code
	}
	return uint32(kind), 0
}

// MlsGroupSender returns the member who sent the last processed message.
func MlsGroupSender(h GroupHandle) (MlsMember, int32) {
	var m C.lc_mls_member_t
	code := int32(C.lc_mls_group_sender(h.p, &m))
	if code != 0 {
		return MlsMember{}, code
	}
	return member(&m), 0
}

// MlsGroupSenderIdentity returns the identity of the sender of the last processed message.
func MlsGroupSenderIdentity(h GroupHandle) ([]byte, int32) {
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_group_sender_identity(h.p, out, n))
	})
}

// MlsGroupMergeStaged applies the staged commit when every member it adds or changes has its
// fingerprint among verified (count * MlsFingerprintLen bytes, back to back).
func MlsGroupMergeStaged(h GroupHandle, verified []byte) int32 {
	if len(verified)%MlsFingerprintLen != 0 {
		return ErrorInvalidParameter
	}
	if len(verified) == 0 {
		return int32(C.lc_mls_group_merge_staged(h.p, nil, 0))
	}
	return int32(C.lc_mls_group_merge_staged(h.p,
		(*[MlsFingerprintLen]C.uint8_t)(unsafe.Pointer(&verified[0])), C.size_t(len(verified)/MlsFingerprintLen)))
}

// MlsGroupDiscardStaged drops the staged commit.
func MlsGroupDiscardStaged(h GroupHandle) int32 {
	return int32(C.lc_mls_group_discard_staged(h.p))
}

// MlsGroupHasStagedCommit reports whether an incoming commit is staged.
func MlsGroupHasStagedCommit(h GroupHandle) (bool, int32) {
	var v C.bool
	code := int32(C.lc_mls_group_has_staged_commit(h.p, &v))
	if code != 0 {
		return false, code
	}
	return bool(v), 0
}

// MlsGroupStagedCount returns the number of members on a list of the staged commit.
func MlsGroupStagedCount(h GroupHandle, list uint32) (int, int32) {
	var n C.size_t
	code := int32(C.lc_mls_group_staged_count(h.p, C.uint32_t(list), &n))
	if code != 0 {
		return 0, code
	}
	return int(n), 0
}

// MlsGroupStagedMember returns member i of a list of the staged commit.
func MlsGroupStagedMember(h GroupHandle, list uint32, i int) (MlsMember, int32) {
	if i < 0 {
		return MlsMember{}, ErrorInvalidParameter
	}
	var m C.lc_mls_member_t
	code := int32(C.lc_mls_group_staged_member(h.p, C.uint32_t(list), C.size_t(i), &m))
	if code != 0 {
		return MlsMember{}, code
	}
	return member(&m), 0
}

// MlsGroupStagedMemberIdentity returns the identity of member i of a list of the staged
// commit.
func MlsGroupStagedMemberIdentity(h GroupHandle, list uint32, i int) ([]byte, int32) {
	if i < 0 {
		return nil, ErrorInvalidParameter
	}
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_group_staged_member_identity(h.p, C.uint32_t(list), C.size_t(i), out, n))
	})
}

// MlsGroupStagedRemovesSelf reports whether the staged commit removes this member.
func MlsGroupStagedRemovesSelf(h GroupHandle) (bool, int32) {
	var v C.bool
	code := int32(C.lc_mls_group_staged_removes_self(h.p, &v))
	if code != 0 {
		return false, code
	}
	return bool(v), 0
}

// MlsGroupMemberCount returns the number of current members.
func MlsGroupMemberCount(h GroupHandle) (int, int32) {
	var n C.size_t
	code := int32(C.lc_mls_group_member_count(h.p, &n))
	if code != 0 {
		return 0, code
	}
	return int(n), 0
}

// MlsGroupMember returns current member i.
func MlsGroupMember(h GroupHandle, i int) (MlsMember, int32) {
	if i < 0 {
		return MlsMember{}, ErrorInvalidParameter
	}
	var m C.lc_mls_member_t
	code := int32(C.lc_mls_group_member(h.p, C.size_t(i), &m))
	if code != 0 {
		return MlsMember{}, code
	}
	return member(&m), 0
}

// MlsGroupMemberIdentity returns the identity of current member i.
func MlsGroupMemberIdentity(h GroupHandle, i int) ([]byte, int32) {
	if i < 0 {
		return nil, ErrorInvalidParameter
	}
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_group_member_identity(h.p, C.size_t(i), out, n))
	})
}

// MlsGroupLeafIndex returns this member's leaf index.
func MlsGroupLeafIndex(h GroupHandle) (uint32, int32) {
	var v C.uint32_t
	code := int32(C.lc_mls_group_leaf_index(h.p, &v))
	if code != 0 {
		return 0, code
	}
	return uint32(v), 0
}

// MlsGroupEpoch returns the current epoch.
func MlsGroupEpoch(h GroupHandle) (uint64, int32) {
	var v C.uint64_t
	code := int32(C.lc_mls_group_epoch(h.p, &v))
	if code != 0 {
		return 0, code
	}
	return uint64(v), 0
}

// MlsGroupGroupID returns the group id.
func MlsGroupGroupID(h GroupHandle) ([]byte, int32) {
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_group_group_id(h.p, out, n))
	})
}

// MlsGroupEpochAuthenticator returns the epoch authenticator.
func MlsGroupEpochAuthenticator(h GroupHandle) ([]byte, int32) {
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_group_epoch_authenticator(h.p, out, n))
	})
}

// MlsGroupSuite returns the group's suite code point.
func MlsGroupSuite(h GroupHandle) (uint16, int32) {
	var v C.lc_mls_suite_t
	code := int32(C.lc_mls_group_suite(h.p, &v))
	if code != 0 {
		return 0, code
	}
	return uint16(v), 0
}

// MlsGroupIsActive reports whether this member is still in the group.
func MlsGroupIsActive(h GroupHandle) (bool, int32) {
	var v C.bool
	code := int32(C.lc_mls_group_is_active(h.p, &v))
	if code != 0 {
		return false, code
	}
	return bool(v), 0
}

// MlsGroupExport returns the group envelope under key (the 32-byte AEAD key).
func MlsGroupExport(h GroupHandle, key []byte) ([]byte, int32) {
	return export(key, func(k *C.lc_aead_key_t, out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_group_export(h.p, k, out, n))
	})
}

// MlsGroupImport restores a group from an envelope made by MlsGroupExport.
func MlsGroupImport(key, envelope []byte) (GroupHandle, int32) {
	var p *C.lc_mls_group_t
	code := int32(C.lc_mls_group_import(st[C.lc_aead_key_t](key), bp(envelope), sz(envelope), &p))
	if code != 0 {
		return GroupHandle{}, code
	}
	return GroupHandle{p}, 0
}

// MlsGroupOutputCount returns the number of items in the group's outbox.
func MlsGroupOutputCount(h GroupHandle) (int, int32) {
	var n C.size_t
	code := int32(C.lc_mls_group_output_count(h.p, &n))
	if code != 0 {
		return 0, code
	}
	return int(n), 0
}

// MlsGroupOutput returns item i of the group's outbox. Read it only after a success status
// of the call that produced it: a failed call leaves the previous outbox (possibly a
// plaintext) in place.
func MlsGroupOutput(h GroupHandle, i int) ([]byte, int32) {
	if i < 0 {
		return nil, ErrorInvalidParameter
	}
	return sized(func(out *C.uint8_t, n *C.size_t) int32 {
		return int32(C.lc_mls_group_output(h.p, C.size_t(i), out, n))
	})
}
