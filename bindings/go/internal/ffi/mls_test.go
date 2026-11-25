package ffi

import (
	"bytes"
	"testing"
)

// pairGroups makes two members, Alice's group and Bob's group (after a join), at the ffi level.
func pairGroups(t *testing.T) (alice, bob GroupHandle, aliceClient, bobClient ClientHandle) {
	t.Helper()
	var code int32
	aliceClient, code = MlsClientGenerate([]byte("alice"))
	if code != OK {
		t.Fatalf("generate alice: %d", code)
	}
	bobClient, code = MlsClientGenerate([]byte("bob"))
	if code != OK {
		t.Fatalf("generate bob: %d", code)
	}
	aliceFP, _ := MlsClientFingerprint(aliceClient)
	bobFP, _ := MlsClientFingerprint(bobClient)
	if code = MlsClientKeyPackages(bobClient, 1); code != OK {
		t.Fatalf("key packages: %d", code)
	}
	kp, code := MlsClientOutput(bobClient, 0)
	if code != OK {
		t.Fatalf("key package output: %d", code)
	}
	alice, code = MlsGroupCreate(aliceClient)
	if code != OK {
		t.Fatalf("create: %d", code)
	}
	if code = MlsGroupAdd(alice, [][]byte{kp}, bobFP); code != OK {
		t.Fatalf("add: %d", code)
	}
	welcome, code := MlsGroupOutput(alice, 1)
	if code != OK {
		t.Fatalf("welcome output: %d", code)
	}
	if code = MlsGroupConfirmCommit(alice); code != OK {
		t.Fatalf("confirm: %d", code)
	}
	pending, code := MlsClientJoin(bobClient, welcome)
	if code != OK {
		t.Fatalf("join: %d", code)
	}
	defer MlsPendingJoinFree(pending)
	bob, code = MlsPendingJoinAccept(pending, bobClient, aliceFP)
	if code != OK {
		t.Fatalf("accept: %d", code)
	}
	t.Cleanup(func() {
		MlsGroupFree(alice)
		MlsGroupFree(bob)
		MlsClientFree(aliceClient)
		MlsClientFree(bobClient)
	})
	return alice, bob, aliceClient, bobClient
}

// A failed producing call leaves the previous outbox in the C handle, and after a process
// that is a plaintext. This is why the package above reads an output only after a success
// status: the stale item is really there to be read by mistake.
func TestAFailedCallLeavesTheOutboxInPlace(t *testing.T) {
	alice, bob, _, _ := pairGroups(t)
	if code := MlsGroupEncrypt(alice, []byte("secret one")); code != OK {
		t.Fatalf("encrypt: %d", code)
	}
	msg, _ := MlsGroupOutput(alice, 0)
	if _, code := MlsGroupProcess(bob, msg); code != OK {
		t.Fatalf("process: %d", code)
	}
	if got, code := MlsGroupOutput(bob, 0); code != OK || string(got) != "secret one" {
		t.Fatalf("outbox after a process: %q, %d", got, code)
	}
	// A refused message: an error status, and the old plaintext is still readable by index.
	if _, code := MlsGroupProcess(bob, []byte("garbage")); code != ErrorRejected {
		t.Fatalf("garbage: status %d", code)
	}
	if got, code := MlsGroupOutput(bob, 0); code != OK || string(got) != "secret one" {
		t.Fatalf("the outbox after a failed call changed: %q, %d", got, code)
	}
}

// A zero-length item is a success with an empty, non-nil slice, and a short capacity is the
// invalid-parameter status with the exact length (B3).
func TestSizedOutputs(t *testing.T) {
	alice, bob, _, _ := pairGroups(t)
	if code := MlsGroupEncrypt(alice, nil); code != OK {
		t.Fatalf("encrypt: %d", code)
	}
	msg, code := MlsGroupOutput(alice, 0)
	if code != OK || len(msg) == 0 {
		t.Fatalf("message: %d bytes, status %d", len(msg), code)
	}
	if _, code := MlsGroupProcess(bob, msg); code != OK {
		t.Fatalf("process: %d", code)
	}
	pt, code := MlsGroupOutput(bob, 0)
	if code != OK || pt == nil || len(pt) != 0 {
		t.Fatalf("empty plaintext: %#v, status %d", pt, code)
	}
	// Past the end of the outbox: invalid parameter, no bytes.
	if got, code := MlsGroupOutput(bob, 1); code != ErrorInvalidParameter || got != nil {
		t.Fatalf("item 1: %v, status %d", got, code)
	}
	if got, code := MlsGroupOutput(bob, -1); code != ErrorInvalidParameter || got != nil {
		t.Fatalf("item -1: %v, status %d", got, code)
	}
	// The identity getters follow the same rule.
	id, code := MlsGroupMemberIdentity(bob, 0)
	if code != OK || len(id) == 0 {
		t.Fatalf("member identity: %q, status %d", id, code)
	}
	if got, code := MlsGroupMemberIdentity(bob, 9); code != ErrorInvalidParameter || got != nil {
		t.Fatalf("member 9: %v, status %d", got, code)
	}
}

// The wrappers refuse a wrong-sized fingerprint list before C sees it, and never pass a
// pointer to memory of the wrong size.
func TestMlsWrongSizedArraysAreRefused(t *testing.T) {
	alice, bob, aliceClient, _ := pairGroups(t)
	fp, _ := MlsClientFingerprint(aliceClient)
	for _, n := range []int{0, 1, 31, 33, 64} {
		bad := bytes.Repeat([]byte{0xA5}, n)
		if code := MlsGroupMergeStaged(bob, bad); code != ErrorInvalidParameter {
			t.Errorf("merge with %d fingerprint bytes: status %d", n, code)
		}
		if n != MlsFingerprintLen && n != 64 {
			if _, code := MlsPendingJoinAccept(PendingJoinHandle{}, aliceClient, bad); code != ErrorInvalidParameter {
				t.Errorf("accept with %d fingerprint bytes: status %d", n, code)
			}
		}
		if code := MlsGroupAdd(alice, [][]byte{{1}}, bad); code != ErrorInvalidParameter {
			t.Errorf("add with %d fingerprint bytes: status %d", n, code)
		}
	}
	if code := MlsGroupAdd(alice, nil, nil); code != ErrorInvalidParameter {
		t.Errorf("add of nothing: status %d", code)
	}
	if _, code := MlsMemberFingerprint([]byte("x"), fp[:5]); code != ErrorInvalidParameter {
		t.Errorf("a short signature key: status %d", code)
	}
	// A nil handle is refused by the library, not dereferenced.
	if _, code := MlsGroupEpoch(GroupHandle{}); code != ErrorInvalidParameter {
		t.Errorf("a nil group: status %d", code)
	}
	if code := MlsClientKeyPackages(ClientHandle{}, 1); code != ErrorInvalidParameter {
		t.Errorf("a nil client: status %d", code)
	}
}
