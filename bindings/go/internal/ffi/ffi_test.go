package ffi

import (
	"bytes"
	"testing"
)

// The wrappers refuse a typed struct of the wrong size before C sees it (the library
// answers a NULL struct pointer with the invalid-parameter status, B2), and they never write
// to an output of the wrong size: C reads and writes exactly the struct's size, so a
// mis-sized Go slice must not reach it.
func TestWrongSizedStructsAreRefused(t *testing.T) {
	canary := func(n int) []byte { return bytes.Repeat([]byte{0xA5}, n) }
	for _, n := range []int{0, 1, 31, 33, 64, 1 << 12} {
		key := canary(n)
		if code := AeadGenerateKey(AeadXChaCha20Poly1305, key); code != ErrorInvalidParameter {
			t.Errorf("generate_key into %d bytes: status %d", n, code)
		}
		if n != 0 && !bytes.Equal(key, canary(n)) {
			t.Errorf("generate_key wrote into a %d-byte buffer", n)
		}
		if _, code := AeadSeal(AeadAES256GCM, key, []byte("x"), nil); code != ErrorInvalidParameter {
			t.Errorf("seal with a %d-byte key: status %d", n, code)
		}
		if _, code := AeadOpen(AeadAES256GCM, key, make([]byte, 100), nil); code != ErrorInvalidParameter {
			t.Errorf("open with a %d-byte key: status %d", n, code)
		}
	}
	// A digest output of the wrong size is not written.
	for _, n := range []int{0, 31, 33, 64} {
		out := canary(n)
		if code := HashDigest(HashSHA256, []byte("abc"), out); code != ErrorInvalidParameter {
			t.Errorf("sha256 into %d bytes: status %d", n, code)
		}
		if !bytes.Equal(out, canary(n)) {
			t.Errorf("sha256 wrote into a %d-byte buffer", n)
		}
	}
	// A signature buffer of the wrong size: refused with the buffer untouched.
	sk := make([]byte, SignEd25519SigningKeyLen)
	for _, n := range []int{0, 10, SignEd25519SignatureLen - 1} {
		sig := canary(n)
		if code := SignSign(SignEd25519, sk, []byte("m"), sig); code != ErrorInvalidParameter {
			t.Errorf("sign into %d bytes: status %d", n, code)
		}
		if !bytes.Equal(sig, canary(n)) {
			t.Errorf("sign wrote into a %d-byte buffer", n)
		}
	}
	// The same for a message buffer of the key exchange and a ciphertext buffer of a KEM.
	if code := KexInitiate(make([]byte, KexPublicKeyLen), nil, make([]byte, 10), make([]byte, KexSharedKeyLen)); code != ErrorInvalidParameter {
		t.Errorf("initiate into a short message buffer: status %d", code)
	}
	if code := KemEncapsulate(KemXWing, make([]byte, KemXWingEncapsulationKeyLen), make([]byte, 10), make([]byte, KemXWingSharedSecretLen)); code != ErrorInvalidParameter {
		t.Errorf("encapsulate into a short ciphertext buffer: status %d", code)
	}
}

// A key-derivation length is checked against the library's maximum before anything is
// allocated, and a negative one never reaches C.
func TestKdfLengths(t *testing.T) {
	for _, n := range []int{-1, KdfMaxOutputLen + 1, 1 << 40} {
		if out, code := KdfHKDFDerive([]byte("ikm"), nil, nil, n); code != ErrorInvalidParameter || out != nil {
			t.Errorf("derive %d: %d bytes, status %d", n, len(out), code)
		}
		if out, code := KdfHKDFExpand(make([]byte, KdfPrkLen), nil, n); code != ErrorInvalidParameter || out != nil {
			t.Errorf("expand %d: %d bytes, status %d", n, len(out), code)
		}
	}
	for _, n := range []int{0, 1, KdfMaxOutputLen} {
		if out, code := KdfHKDFDerive([]byte("ikm"), nil, nil, n); code != OK || len(out) != n {
			t.Errorf("derive %d: %d bytes, status %d", n, len(out), code)
		}
	}
}

func TestUnknownAlgorithmIsRefused(t *testing.T) {
	if code := AeadGenerateKey(AeadAlg(200), make([]byte, 32)); code != ErrorInvalidParameter {
		t.Errorf("unknown AEAD: status %d", code)
	}
	if _, code := AeadSeal(AeadAlg(200), make([]byte, 32), nil, nil); code != ErrorInvalidParameter {
		t.Errorf("unknown AEAD seal: status %d", code)
	}
	if code := HashDigest(HashAlg(200), nil, make([]byte, 32)); code != ErrorInvalidParameter {
		t.Errorf("unknown hash: status %d", code)
	}
	if code := SignGenerateKey(SignAlg(200), make([]byte, 32)); code != ErrorInvalidParameter {
		t.Errorf("unknown signature scheme: status %d", code)
	}
	if code := KemGenerateKey(KemAlg(200), make([]byte, 32)); code != ErrorInvalidParameter {
		t.Errorf("unknown KEM: status %d", code)
	}
}

// The session wrappers refuse what they can see before C does any work: a zero handle, a
// count out of range, a wrong-sized struct. A free of the zero handle is a no-op, and a failed
// constructor gives the zero handle.
func TestSessionWrappersRefuseWhatTheyCanSee(t *testing.T) {
	canary := func(n int) []byte { return bytes.Repeat([]byte{0xA5}, n) }
	var account AccountHandle
	var session SessionHandle
	SessionAccountFree(account)
	SessionFree(session)
	if !account.Nil() || !session.Nil() {
		t.Fatal("the zero handles are not Nil")
	}
	for _, n := range []int{-1, 0, SessionMaxBundles + 1, 1 << 40} {
		if out, code := SessionAccountBundles(account, n); code != ErrorInvalidParameter || out != nil {
			t.Errorf("bundles(%d) on no handle: %d bytes, status %d", n, len(out), code)
		}
	}
	if _, code := SessionAccountBundles(account, 1); code != ErrorInvalidParameter {
		t.Errorf("bundles on no handle: status %d", code)
	}
	if _, code := SessionAccountLastResortBundle(account); code != ErrorInvalidParameter {
		t.Errorf("last resort on no handle: status %d", code)
	}
	if code := SessionAccountRotateSignedPrekeys(account); code != ErrorInvalidParameter {
		t.Errorf("rotate on no handle: status %d", code)
	}
	if _, _, _, code := SessionAccountAccept(account, []byte("m")); code != ErrorInvalidParameter {
		t.Errorf("accept on no handle: status %d", code)
	}
	if _, code := SessionEncrypt(session, []byte("m")); code != ErrorInvalidParameter {
		t.Errorf("encrypt on no handle: status %d", code)
	}
	if _, code := SessionDecrypt(session, []byte("m")); code != ErrorInvalidParameter {
		t.Errorf("decrypt on no handle: status %d", code)
	}
	key := make([]byte, AeadXChaCha20Poly1305KeyLen)
	if out, code := SessionExport(session, key); code != ErrorInvalidParameter || out != nil {
		t.Errorf("export on no handle: %d bytes, status %d", len(out), code)
	}
	// A failed import gives the zero handle and the library's status.
	if h, code := SessionImport(key, []byte("not an envelope")); code != ErrorRejected || !h.Nil() {
		t.Errorf("import of garbage: status %d, nil handle %v", code, h.Nil())
	}
	if h, code := SessionAccountImport(key, nil); code != ErrorRejected || !h.Nil() {
		t.Errorf("account import of nothing: status %d, nil handle %v", code, h.Nil())
	}

	// With a live account: wrong-sized structs are refused and never written.
	account, code := SessionAccountGenerate()
	if code != OK || account.Nil() {
		t.Fatalf("generate: status %d", code)
	}
	defer SessionAccountFree(account)
	for _, n := range []int{0, 1, SessionIdentityKeyLen - 1, SessionIdentityKeyLen + 1, 1 << 12} {
		out := canary(n)
		if code := SessionAccountIdentityKey(account, out); code != ErrorInvalidParameter {
			t.Errorf("identity key into %d bytes: status %d", n, code)
		}
		if n != 0 && !bytes.Equal(out, canary(n)) {
			t.Errorf("identity key wrote into a %d-byte buffer", n)
		}
	}
	for _, n := range []int{0, 31, 33} {
		k := canary(n)
		if out, code := SessionAccountExport(account, k); code != ErrorInvalidParameter || out != nil {
			t.Errorf("export under a %d-byte key: %d bytes, status %d", n, len(out), code)
		}
	}
	// A bundle count in range works and has exactly the documented length; an export is
	// stable in length between its two calls and a repeat has the same length.
	bundles, code := SessionAccountBundles(account, 2)
	if code != OK || len(bundles) != 2*SessionBundleLen {
		t.Fatalf("bundles(2): %d bytes, status %d", len(bundles), code)
	}
	first, code := SessionAccountExport(account, key)
	if code != OK || len(first) == 0 {
		t.Fatalf("export: %d bytes, status %d", len(first), code)
	}
	again, code := SessionAccountExport(account, key)
	if code != OK || len(again) != len(first) {
		t.Fatalf("second export: %d bytes (first %d), status %d", len(again), len(first), code)
	}
	// An empty or garbage message reaches the library and is rejected there.
	for _, m := range [][]byte{nil, {}, {1, 2, 3}} {
		if h, _, _, code := SessionAccountAccept(account, m); code != ErrorRejected || !h.Nil() {
			t.Errorf("accept of %d bytes: status %d", len(m), code)
		}
	}
}
