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
