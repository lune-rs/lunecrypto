package lunecrypto_test

// Tests of the binding itself rather than of the library: that every C4 item has its Go
// counterpart, that errors have the one form D61 promises, that the cgo boundary stays in
// internal/ffi, that keys do not print or compare, and that calls from many goroutines are
// safe (run under `go test -race`).

import (
	"bytes"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/aead/aes256gcm"
	"lunecrypto/go/aead/xchacha20poly1305"
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/kdf"
	"lunecrypto/go/kdf/hkdfsha256"
	"lunecrypto/go/kem"
	"lunecrypto/go/kem/mlkem1024"
	"lunecrypto/go/kem/mlkem768"
	"lunecrypto/go/kem/xwing"
	"lunecrypto/go/kex"
	"lunecrypto/go/kex/x25519"
	"lunecrypto/go/mac"
	"lunecrypto/go/mac/hmacsha256"
	"lunecrypto/go/mac/hmacsha512"
	"lunecrypto/go/mac/legacyhmacsha1"
	"lunecrypto/go/password"
	"lunecrypto/go/sealed"
	"lunecrypto/go/sign"
	"lunecrypto/go/sign/ecdsap256"
	"lunecrypto/go/sign/ed25519"
	"lunecrypto/go/sign/mldsa44"
	"lunecrypto/go/sign/mldsa65"
	"lunecrypto/go/sign/mldsa87"
)

// ---------------------------------------------------------------------------------------
// The C4 surface
// ---------------------------------------------------------------------------------------

var indexPath = regexp.MustCompile(`"([A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)+)"`)

// indexPaths returns the quoted `a::b` paths of the API index (a quoted string with spaces
// or without `::` is prose or an id, not a path).
func indexPaths(index string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range indexPath.FindAllStringSubmatch(index, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

func TestIndexScanIsCheckedOnAKnownInput(t *testing.T) {
	got := indexPaths("a = \"kem::xwing::generate_key\"\nb = \"no spaces::allowed here\"\nc = \"encrypt\"\nd = \"kem::xwing::generate_key\"\n")
	if len(got) != 1 || got[0] != "kem::xwing::generate_key" {
		t.Fatalf("indexPaths = %q", got)
	}
}

// Every C4 item minus D59's exclusions has its Go counterpart (the table `surface` compiles
// only when every identifier exists), and the table has nothing the index does not list.
func TestEveryC4ItemHasAGoCounterpart(t *testing.T) {
	data, err := os.ReadFile("../../docs/api-index.toml")
	if err != nil {
		t.Fatal(err)
	}
	paths := indexPaths(string(data))
	if len(paths) <= 100 {
		t.Fatalf("the index scan found only %d paths", len(paths))
	}
	want := map[string]bool{}
	for _, p := range paths {
		// D59: the `_with_rng` twins and rng::Rng / rng::OsRng are not in the bindings.
		if strings.HasSuffix(p, "_with_rng") || strings.HasPrefix(p, "rng::") {
			continue
		}
		want[p] = true
	}
	var missing, extra []string
	for p := range want {
		if _, ok := surface[p]; !ok {
			missing = append(missing, p)
		}
	}
	for p := range surface {
		if !want[p] {
			extra = append(extra, p)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 || len(extra) > 0 {
		t.Fatalf("surface table: missing %q, extra %q", missing, extra)
	}
	for p, ref := range surface {
		last := p[strings.LastIndex(p, ":")+1:]
		kind := reflect.TypeOf(ref).Kind()
		if last == strings.ToUpper(last) {
			if kind != reflect.Int {
				t.Errorf("%s: a constant is referenced by its value, got %v", p, kind)
			}
		} else if last[0] >= 'A' && last[0] <= 'Z' {
			if kind != reflect.Pointer {
				t.Errorf("%s: a type is referenced as (*T)(nil), got %v", p, kind)
			}
		} else if kind != reflect.Func {
			t.Errorf("%s: a function is referenced as a func value, got %v", p, kind)
		}
	}
	// secrets-and-errors: Error is the one error type (Secret and SecretVec are byte values, D59).
	var _ error = (*lunecrypto.Error)(nil)
}

// ---------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------

// Error parity: the Go sentinels and messages equal what the library says, for every code
// from 0 to 255 (the library defines exactly 1, 2 and 3).
func TestErrorParity(t *testing.T) {
	if ffi.OK != 0 || ffi.ErrorRejected != lunecrypto.ErrRejected.Code ||
		ffi.ErrorRng != lunecrypto.ErrRng.Code || ffi.ErrorInvalidParameter != lunecrypto.ErrInvalidParameter.Code {
		t.Fatalf("sentinel codes differ from the header: %d %d %d %d", ffi.OK, ffi.ErrorRejected, ffi.ErrorRng, ffi.ErrorInvalidParameter)
	}
	sentinels := map[int32]*lunecrypto.Error{1: lunecrypto.ErrRejected, 2: lunecrypto.ErrRng, 3: lunecrypto.ErrInvalidParameter}
	for code := int32(0); code <= 255; code++ {
		msg, known := ffi.ErrorMessage(code)
		s, isSentinel := sentinels[code]
		if known != isSentinel {
			t.Fatalf("code %d: the library has a message (%v), the binding has a sentinel (%v)", code, known, isSentinel)
		}
		e := &lunecrypto.Error{Code: code}
		if known {
			if e.Error() != msg {
				t.Errorf("code %d: Error() = %q, the library says %q", code, e.Error(), msg)
			}
			if !errors.Is(e, s) || s.Code != code {
				t.Errorf("code %d: errors.Is does not match its sentinel", code)
			}
		} else if e.Error() != "unknown error" {
			t.Errorf("code %d: Error() = %q for an unknown code", code, e.Error())
		}
		for c2, s2 := range sentinels {
			if c2 != code && errors.Is(e, s2) {
				t.Errorf("code %d matches the sentinel of code %d", code, c2)
			}
		}
	}
	// An unknown code still yields an *Error.
	var e *lunecrypto.Error
	if !errors.As(error(&lunecrypto.Error{Code: 77}), &e) || e.Code != 77 {
		t.Fatal("an unknown code is not an *Error")
	}
}

func mustBeError(t *testing.T, what string, err error, want *lunecrypto.Error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: succeeded, want %v", what, want)
		return
	}
	var e *lunecrypto.Error
	if !errors.As(err, &e) {
		t.Errorf("%s: %v is not a *lunecrypto.Error", what, err)
		return
	}
	if !errors.Is(err, want) {
		t.Errorf("%s: code %d, want %d", what, e.Code, want.Code)
	}
}

// Every failure is an *lunecrypto.Error; a failure caused by bytes from a peer is
// ErrRejected and nothing else; a caller's bad parameter is ErrInvalidParameter.
func TestFailuresHaveTheOneErrorForm(t *testing.T) {
	rej, inv := lunecrypto.ErrRejected, lunecrypto.ErrInvalidParameter

	ak, _ := aead.GenerateKey()
	box, _ := aead.Seal(ak, []byte("hello"), []byte("aad"))
	_, err := aead.Open(ak, box[:10], []byte("aad"))
	mustBeError(t, "aead short box", err, rej)
	_, err = aead.Open(ak, nil, nil)
	mustBeError(t, "aead empty box", err, rej)
	_, err = aead.Open(ak, box, []byte("other"))
	mustBeError(t, "aead wrong aad", err, rej)
	_, err = aead.Seal(nil, []byte("x"), nil)
	mustBeError(t, "aead nil key (seal)", err, inv)
	_, err = aead.Open(nil, box, nil)
	mustBeError(t, "aead nil key (open)", err, inv)
	_, err = aes256gcm.Open(&aes256gcm.Key{}, []byte("short"), nil)
	mustBeError(t, "aes short box", err, rej)

	_, err = kdf.Derive([]byte("ikm"), nil, nil, 8161)
	mustBeError(t, "kdf length above the maximum", err, inv)
	_, err = kdf.Derive([]byte("ikm"), nil, nil, -1)
	mustBeError(t, "kdf negative length", err, inv)
	_, err = hkdfsha256.Expand(nil, nil, 10)
	mustBeError(t, "hkdf expand nil prk", err, inv)
	if out, err := kdf.Derive([]byte("ikm"), nil, nil, 8160); err != nil || len(out) != 8160 {
		t.Errorf("kdf 8160: %d bytes, %v", len(out), err)
	}
	if out, err := kdf.Derive([]byte("ikm"), nil, nil, 0); err != nil || len(out) != 0 {
		t.Errorf("kdf 0: %d bytes, %v", len(out), err)
	}

	sk, _ := mldsa65.GenerateKey()
	vk := sk.VerifyingKey()
	sig, _ := mldsa65.Sign(sk, []byte("m"))
	mustBeError(t, "signature of the wrong length", mldsa65.Verify(vk, []byte("m"), sig[:10]), rej)
	mustBeError(t, "empty signature", mldsa65.Verify(vk, []byte("m"), nil), rej)
	mustBeError(t, "signature of another message", sign.Verify(vk, []byte("n"), sig), rej)
	mustBeError(t, "ed25519 signature of the wrong length", ed25519.Verify(&ed25519.VerifyingKey{}, nil, []byte{1}), rej)
	mustBeError(t, "mldsa44 nil key", mldsa44.Verify(nil, nil, nil), inv)
	mustBeError(t, "mldsa87 nil key", mldsa87.Verify(nil, nil, nil), inv)
	_, err = mldsa65.Sign(nil, []byte("m"))
	mustBeError(t, "sign with a nil key", err, inv)

	dk, _ := xwing.GenerateKey()
	_, err = xwing.Decapsulate(dk, []byte("short"))
	mustBeError(t, "xwing ciphertext of the wrong length", err, rej)
	_, err = kem.Decapsulate(dk, nil)
	mustBeError(t, "kem empty ciphertext", err, rej)
	dk768, _ := mlkem768.GenerateKey()
	_, err = mlkem768.Decapsulate(dk768, make([]byte, 1568))
	mustBeError(t, "mlkem768 ciphertext of the wrong length", err, rej)
	dk1024, _ := mlkem1024.GenerateKey()
	_, err = mlkem1024.Decapsulate(dk1024, make([]byte, 1088))
	mustBeError(t, "mlkem1024 ciphertext of the wrong length", err, rej)
	_, _, err = kem.Encapsulate(nil)
	mustBeError(t, "encapsulate to a nil key", err, inv)

	ksk, _ := kex.GenerateKey()
	_, err = kex.Respond(ksk, []byte("short"), nil)
	mustBeError(t, "kex message of the wrong length", err, rej)
	_, _, err = kex.Initiate(nil, nil)
	mustBeError(t, "kex initiate to a nil key", err, inv)

	xsk, _ := x25519.GenerateKey()
	lowOrder, _ := x25519.PublicKeyFromBytes(make([]byte, 32))
	_, err = x25519.DiffieHellman(xsk, lowOrder)
	mustBeError(t, "x25519 low-order peer", err, rej)

	_, err = sealed.Open(mustSealedKey(t), []byte("short"), nil)
	mustBeError(t, "sealed short box", err, rej)
	_, err = sealed.Seal(nil, []byte("x"), nil)
	mustBeError(t, "sealed to a nil key", err, inv)

	mustBeError(t, "password: not a PHC string", password.Verify([]byte("x"), "not a PHC string"), rej)
	mustBeError(t, "password: not UTF-8", password.Verify([]byte("x"), "\xff\xfe"), rej)
	mustBeError(t, "password: empty PHC string", password.Verify([]byte("x"), ""), rej)

	mk, _ := mac.GenerateKey()
	mustBeError(t, "mac tag of the wrong length", mac.Verify(mk, []byte("d"), []byte{1, 2, 3}), rej)
	mustBeError(t, "mac empty tag", mac.Verify(mk, []byte("d"), nil), rej)
	mustBeError(t, "mac nil key", mac.Verify(nil, []byte("d"), nil), inv)
	_, err = mac.KeyFromBytes(nil)
	mustBeError(t, "mac empty key", err, rej)
	_, err = hmacsha256.Compute(nil, nil)
	mustBeError(t, "hmac nil key", err, inv)
	{
		k, err := hmacsha512.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		tag, err := hmacsha512.Compute(k, []byte("d"))
		if err != nil {
			t.Fatal(err)
		}
		if err := hmacsha512.Verify(k, []byte("d"), tag.Bytes()); err != nil {
			t.Errorf("hmacsha512 round trip: %v", err)
		}
		mustBeError(t, "hmacsha512 truncated tag", hmacsha512.Verify(k, []byte("d"), tag.Bytes()[:len(tag.Bytes())-1]), rej)
		mustBeError(t, "hmacsha512 empty tag", hmacsha512.Verify(k, []byte("d"), nil), rej)
		mustBeError(t, "hmacsha512 nil key", hmacsha512.Verify(nil, []byte("d"), nil), inv)
		_, err = hmacsha512.Compute(nil, nil)
		mustBeError(t, "hmacsha512 compute nil key", err, inv)
		_, err = hmacsha512.KeyFromBytes(nil)
		mustBeError(t, "hmacsha512 empty key", err, rej)
		long, err := hmacsha512.KeyFromBytes(make([]byte, 200))
		if err != nil || len(long.Bytes()) != 200 {
			t.Errorf("hmacsha512 200-byte key: %v", err)
		}
		if s := fmt.Sprintf("%v %s %#v", long, long, long); s != "[redacted] [redacted] [redacted]" {
			t.Errorf("hmacsha512 key printed: %s", s)
		}
		k.Wipe()
		if !bytes.Equal(k.Bytes(), make([]byte, len(k.Bytes()))) {
			t.Error("Wipe left hmacsha512 key bytes behind")
		}
		(*hmacsha512.Key)(nil).Wipe()
	}
	{
		k, err := legacyhmacsha1.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		tag, err := legacyhmacsha1.Compute(k, []byte("d"))
		if err != nil {
			t.Fatal(err)
		}
		if err := legacyhmacsha1.Verify(k, []byte("d"), tag.Bytes()); err != nil {
			t.Errorf("legacyhmacsha1 round trip: %v", err)
		}
		mustBeError(t, "legacyhmacsha1 truncated tag", legacyhmacsha1.Verify(k, []byte("d"), tag.Bytes()[:len(tag.Bytes())-1]), rej)
		mustBeError(t, "legacyhmacsha1 empty tag", legacyhmacsha1.Verify(k, []byte("d"), nil), rej)
		mustBeError(t, "legacyhmacsha1 nil key", legacyhmacsha1.Verify(nil, []byte("d"), nil), inv)
		_, err = legacyhmacsha1.Compute(nil, nil)
		mustBeError(t, "legacyhmacsha1 compute nil key", err, inv)
		_, err = legacyhmacsha1.KeyFromBytes(nil)
		mustBeError(t, "legacyhmacsha1 empty key", err, rej)
		long, err := legacyhmacsha1.KeyFromBytes(make([]byte, 200))
		if err != nil || len(long.Bytes()) != 200 {
			t.Errorf("legacyhmacsha1 200-byte key: %v", err)
		}
		if s := fmt.Sprintf("%v %s %#v", long, long, long); s != "[redacted] [redacted] [redacted]" {
			t.Errorf("legacyhmacsha1 key printed: %s", s)
		}
		k.Wipe()
		if !bytes.Equal(k.Bytes(), make([]byte, len(k.Bytes()))) {
			t.Error("Wipe left legacyhmacsha1 key bytes behind")
		}
		(*legacyhmacsha1.Key)(nil).Wipe()
	}
}

func mustSealedKey(t *testing.T) *sealed.SecretKey {
	t.Helper()
	k, err := sealed.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// FromBytes: any length but the encoding's is ErrRejected, the right one succeeds and the
// result round-trips through Bytes; the input is copied.
func TestFromBytesLengths(t *testing.T) {
	type ctor struct {
		name string
		n    int
		make func([]byte) (interface{ Bytes() []byte }, error)
	}
	wrap := func(name string, n int, f func([]byte) (interface{ Bytes() []byte }, error)) ctor {
		return ctor{name, n, f}
	}
	ctors := []ctor{
		wrap("aead.Key", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return aead.KeyFromBytes(b) }),
		wrap("xchacha20poly1305.Key", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return xchacha20poly1305.KeyFromBytes(b) }),
		wrap("aes256gcm.Key", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return aes256gcm.KeyFromBytes(b) }),
		wrap("hmacsha256.Tag", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return hmacsha256.TagFromBytes(b) }),
		wrap("hmacsha512.Tag", 64, func(b []byte) (interface{ Bytes() []byte }, error) { return hmacsha512.TagFromBytes(b) }),
		wrap("legacyhmacsha1.Tag", 20, func(b []byte) (interface{ Bytes() []byte }, error) { return legacyhmacsha1.TagFromBytes(b) }),
		wrap("hkdfsha256.Prk", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return hkdfsha256.PrkFromBytes(b) }),
		wrap("sign.SigningKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return sign.SigningKeyFromBytes(b) }),
		wrap("sign.VerifyingKey", 1952, func(b []byte) (interface{ Bytes() []byte }, error) { return sign.VerifyingKeyFromBytes(b) }),
		wrap("mldsa65.SigningKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return mldsa65.SigningKeyFromBytes(b) }),
		wrap("mldsa65.VerifyingKey", 1952, func(b []byte) (interface{ Bytes() []byte }, error) { return mldsa65.VerifyingKeyFromBytes(b) }),
		wrap("mldsa44.SigningKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return mldsa44.SigningKeyFromBytes(b) }),
		wrap("mldsa44.VerifyingKey", 1312, func(b []byte) (interface{ Bytes() []byte }, error) { return mldsa44.VerifyingKeyFromBytes(b) }),
		wrap("mldsa87.SigningKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return mldsa87.SigningKeyFromBytes(b) }),
		wrap("mldsa87.VerifyingKey", 2592, func(b []byte) (interface{ Bytes() []byte }, error) { return mldsa87.VerifyingKeyFromBytes(b) }),
		wrap("ed25519.SigningKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return ed25519.SigningKeyFromBytes(b) }),
		wrap("ed25519.VerifyingKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return ed25519.VerifyingKeyFromBytes(b) }),
		wrap("kem.DecapsulationKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return kem.DecapsulationKeyFromBytes(b) }),
		wrap("kem.EncapsulationKey", 1216, func(b []byte) (interface{ Bytes() []byte }, error) { return kem.EncapsulationKeyFromBytes(b) }),
		wrap("xwing.DecapsulationKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return xwing.DecapsulationKeyFromBytes(b) }),
		wrap("xwing.EncapsulationKey", 1216, func(b []byte) (interface{ Bytes() []byte }, error) { return xwing.EncapsulationKeyFromBytes(b) }),
		wrap("mlkem768.DecapsulationKey", 64, func(b []byte) (interface{ Bytes() []byte }, error) { return mlkem768.DecapsulationKeyFromBytes(b) }),
		wrap("mlkem768.EncapsulationKey", 1184, func(b []byte) (interface{ Bytes() []byte }, error) { return mlkem768.EncapsulationKeyFromBytes(b) }),
		wrap("mlkem1024.DecapsulationKey", 64, func(b []byte) (interface{ Bytes() []byte }, error) { return mlkem1024.DecapsulationKeyFromBytes(b) }),
		wrap("mlkem1024.EncapsulationKey", 1568, func(b []byte) (interface{ Bytes() []byte }, error) { return mlkem1024.EncapsulationKeyFromBytes(b) }),
		wrap("kex.SecretKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return kex.SecretKeyFromBytes(b) }),
		wrap("kex.PublicKey", 1216, func(b []byte) (interface{ Bytes() []byte }, error) { return kex.PublicKeyFromBytes(b) }),
		wrap("x25519.SecretKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return x25519.SecretKeyFromBytes(b) }),
		wrap("x25519.PublicKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return x25519.PublicKeyFromBytes(b) }),
		wrap("sealed.SecretKey", 32, func(b []byte) (interface{ Bytes() []byte }, error) { return sealed.SecretKeyFromBytes(b) }),
		wrap("sealed.PublicKey", 1216, func(b []byte) (interface{ Bytes() []byte }, error) { return sealed.PublicKeyFromBytes(b) }),
	}
	for _, c := range ctors {
		for _, n := range []int{0, 1, c.n - 1, c.n + 1, 2 * c.n} {
			if n == c.n {
				continue
			}
			v, err := c.make(make([]byte, n))
			if err == nil || !errors.Is(err, lunecrypto.ErrRejected) {
				t.Errorf("%s: %d bytes: err = %v, want ErrRejected", c.name, n, err)
			}
			if !isNilInterface(v) {
				t.Errorf("%s: %d bytes: a value came back with the error", c.name, n)
			}
		}
		in := make([]byte, c.n)
		for i := range in {
			in[i] = byte(i*7 + 1)
		}
		v, err := c.make(in)
		if err != nil {
			t.Errorf("%s: %d bytes: %v", c.name, c.n, err)
			continue
		}
		if !bytes.Equal(v.Bytes(), in) {
			t.Errorf("%s: Bytes() differs from the input", c.name)
		}
		in[0] ^= 0xff
		if v.Bytes()[0] == in[0] {
			t.Errorf("%s: FromBytes kept a reference to its input", c.name)
		}
		out := v.Bytes()
		out[0] ^= 0xff
		if v.Bytes()[0] == out[0] {
			t.Errorf("%s: Bytes() returned the key's own memory", c.name)
		}
	}
	// The HMAC key is a byte string of at least one byte.
	if _, err := hmacsha256.KeyFromBytes(nil); !errors.Is(err, lunecrypto.ErrRejected) {
		t.Errorf("empty HMAC key: %v", err)
	}
	if k, err := hmacsha256.KeyFromBytes(make([]byte, 100)); err != nil || len(k.Bytes()) != 100 {
		t.Errorf("100-byte HMAC key: %v", err)
	}
}

// ES256 keys are checked when they are built, so a pattern of the right length is not a key and
// TestFromBytesLengths does not cover them.
func TestECDSAP256KeysAreCheckedAtImport(t *testing.T) {
	rej, inv := lunecrypto.ErrRejected, lunecrypto.ErrInvalidParameter
	sk, err := ecdsap256.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	vk, err := sk.VerifyingKey()
	if err != nil {
		t.Fatal(err)
	}

	scalar := sk.Bytes()
	for _, n := range []int{0, 31, 33} {
		k, err := ecdsap256.SigningKeyFromBytes(make([]byte, n))
		mustBeError(t, fmt.Sprintf("signing key of %d bytes", n), err, rej)
		if k != nil {
			t.Errorf("signing key of %d bytes: a value came back", n)
		}
	}
	for _, fill := range []byte{0x00, 0xff} {
		k, err := ecdsap256.SigningKeyFromBytes(bytes.Repeat([]byte{fill}, 32))
		mustBeError(t, fmt.Sprintf("signing key of all %#x", fill), err, rej)
		if k != nil {
			t.Errorf("signing key of all %#x: a value came back", fill)
		}
	}
	copied, err := ecdsap256.SigningKeyFromBytes(scalar)
	if err != nil {
		t.Fatal(err)
	}
	scalar[31] ^= 1
	if bytes.Equal(copied.Bytes(), scalar) {
		t.Error("SigningKeyFromBytes kept a reference to its input")
	}

	point := vk.Bytes()
	compressed := append([]byte{0x02}, point[1:33]...)
	offCurve := bytes.Clone(point)
	offCurve[64] ^= 1
	wrongTag := bytes.Clone(point)
	wrongTag[0] = 0x05
	for name, bad := range map[string][]byte{
		"compressed": compressed, "off the curve": offCurve, "tag 05": wrongTag,
		"all zero": make([]byte, 65), "64 bytes": point[:64],
	} {
		k, err := ecdsap256.VerifyingKeyFromBytes(bad)
		mustBeError(t, "verifying key, "+name, err, rej)
		if k != nil {
			t.Errorf("verifying key, %s: a value came back", name)
		}
	}
	rebuilt, err := ecdsap256.VerifyingKeyFromCoordinates(vk.X(), vk.Y())
	if err != nil || *rebuilt != *vk {
		t.Errorf("the key rebuilt from x and y differs: %v", err)
	}
	_, err = ecdsap256.VerifyingKeyFromCoordinates(vk.X()[:31], vk.Y())
	mustBeError(t, "x of 31 bytes", err, rej)
	_, err = ecdsap256.VerifyingKeyFromCoordinates(make([]byte, 32), make([]byte, 32))
	mustBeError(t, "coordinates of zero", err, rej)

	msg := []byte("m")
	sig, err := ecdsap256.Sign(sk, msg)
	if err != nil || len(sig) > ecdsap256.MaxSignatureLen || ecdsap256.MaxSignatureLen != 72 {
		t.Fatalf("sign: %d bytes, %v", len(sig), err)
	}
	if err := ecdsap256.Verify(vk, msg, sig); err != nil {
		t.Error(err)
	}
	mustBeError(t, "another message", ecdsap256.Verify(vk, []byte("n"), sig), rej)
	mustBeError(t, "truncated", ecdsap256.Verify(vk, msg, sig[:len(sig)-1]), rej)
	mustBeError(t, "nil verifying key", ecdsap256.Verify(nil, msg, sig), inv)
	mustBeError(t, "zero verifying key", ecdsap256.Verify(&ecdsap256.VerifyingKey{}, msg, sig), rej)
	_, err = ecdsap256.Sign(nil, msg)
	mustBeError(t, "sign with a nil key", err, inv)

	// A wiped key is not a key: it is refused, not used.
	sk.Wipe()
	_, err = ecdsap256.Sign(sk, msg)
	mustBeError(t, "sign with a wiped key", err, rej)
	_, err = sk.VerifyingKey()
	mustBeError(t, "verifying key of a wiped key", err, rej)
}

func isNilInterface(v interface{ Bytes() []byte }) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

// ---------------------------------------------------------------------------------------
// Secrets: no printing, no ==, Wipe
// ---------------------------------------------------------------------------------------

func TestSecretsDoNotPrintOrCompare(t *testing.T) {
	k, err := aead.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dk, _ := xwing.GenerateKey()
	pk, _ := mac.GenerateKey()
	prk := hkdfsha256.Extract([]byte("ikm"), nil)
	secrets := map[string]any{"aead.Key": k, "xwing.DecapsulationKey": dk, "mac.Key": pk, "hkdfsha256.Prk": prk}
	for name, s := range secrets {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, s); got != "[redacted]" {
				t.Errorf("%s printed with %s: %q", name, verb, got)
			}
			if got := fmt.Sprintf(verb, reflect.ValueOf(s).Elem().Interface()); got != "[redacted]" {
				t.Errorf("%s (by value) printed with %s: %q", name, verb, got)
			}
		}
		if reflect.TypeOf(s).Elem().Comparable() {
			t.Errorf("%s is comparable with ==, which is not constant time", name)
		}
	}
}

func TestWipe(t *testing.T) {
	k, _ := aead.GenerateKey()
	copyOfKey := k.Bytes()
	if bytes.Equal(copyOfKey, make([]byte, 32)) {
		t.Fatal("a generated key is all zero")
	}
	k.Wipe()
	if !bytes.Equal(k.Bytes(), make([]byte, 32)) {
		t.Error("Wipe left key bytes behind")
	}
	if bytes.Equal(copyOfKey, make([]byte, 32)) {
		t.Error("Wipe changed a copy made by Bytes")
	}
	lunecrypto.Wipe(copyOfKey)
	if !bytes.Equal(copyOfKey, make([]byte, 32)) {
		t.Error("lunecrypto.Wipe left bytes behind")
	}
	mk, _ := mac.GenerateKey()
	mk.Wipe()
	if !bytes.Equal(mk.Bytes(), make([]byte, 32)) {
		t.Error("Wipe left HMAC key bytes behind")
	}
	// Edge cases: nil values and empty slices are no-ops.
	(*aead.Key)(nil).Wipe()
	(*mac.Key)(nil).Wipe()
	lunecrypto.Wipe(nil)
	lunecrypto.Wipe([]byte{})
	// A sub-slice wipes exactly its range.
	b := []byte{1, 2, 3, 4, 5}
	lunecrypto.Wipe(b[1:3])
	if !bytes.Equal(b, []byte{1, 0, 0, 4, 5}) {
		t.Errorf("Wipe of a sub-slice: %v", b)
	}
}

// ---------------------------------------------------------------------------------------
// Boundary hygiene
// ---------------------------------------------------------------------------------------

// forbiddenImports lists the imports of a Go source that only internal/ffi may have.
func forbiddenImports(fset *token.FileSet, name string, src any) ([]string, error) {
	f, err := parser.ParseFile(fset, name, src, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	var bad []string
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return nil, err
		}
		if path == "C" || path == "unsafe" {
			bad = append(bad, path)
		}
	}
	return bad, nil
}

func TestForbiddenImportScanIsCheckedOnKnownInputs(t *testing.T) {
	fset := token.NewFileSet()
	cases := map[string]struct {
		src  string
		want int
	}{
		"clean":          {"package x\nimport \"fmt\"\n", 0},
		"unsafe":         {"package x\nimport \"unsafe\"\n", 1},
		"cgo":            {"package x\n/*\n#include <stdio.h>\n*/\nimport \"C\"\n", 1},
		"both in a list": {"package x\nimport (\n\t\"fmt\"\n\t\"unsafe\"\n\t\"C\"\n)\n", 2},
		"aliased":        {"package x\nimport u \"unsafe\"\n", 1},
		"in a comment":   {"package x\n// import \"unsafe\"\nimport \"fmt\"\n", 0},
	}
	for name, c := range cases {
		got, err := forbiddenImports(fset, name+".go", c.src)
		if err != nil || len(got) != c.want {
			t.Errorf("%s: %v, %v; want %d", name, got, err, c.want)
		}
	}
}

// No `unsafe` and no `import "C"` outside internal/ffi: the one place of the module where
// memory safety is the author's job.
func TestNoUnsafeOrCgoOutsideInternalFFI(t *testing.T) {
	fset := token.NewFileSet()
	ffiDir := filepath.Join(".", "internal", "ffi")
	files, inFFI := 0, 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		files++
		bad, err := forbiddenImports(fset, path, nil)
		if err != nil {
			return err
		}
		if filepath.Dir(path) == ffiDir {
			inFFI += len(bad)
			return nil
		}
		if len(bad) > 0 {
			t.Errorf("%s imports %v; only internal/ffi may", path, bad)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 30 || inFFI == 0 {
		t.Fatalf("the scan saw %d files and %d forbidden imports in internal/ffi; the walk is not looking where it should", files, inFFI)
	}
}

// ---------------------------------------------------------------------------------------
// Behaviour of the packages
// ---------------------------------------------------------------------------------------

// The default package and the explicit one speak the same format, in both directions.
func TestDefaultAndExplicitPackagesAgree(t *testing.T) {
	k, _ := aead.GenerateKey()
	box, err := aead.Seal(k, []byte("hello"), []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	if len(box) != 5+43 {
		t.Fatalf("box is %d bytes, want 48", len(box))
	}
	pt, err := xchacha20poly1305.Open(k, box, []byte("ctx"))
	if err != nil || string(pt) != "hello" {
		t.Fatalf("explicit open of a default box: %q, %v", pt, err)
	}
	if _, err := aes256gcm.Open(&aes256gcm.Key{}, box, []byte("ctx")); !errors.Is(err, lunecrypto.ErrRejected) {
		t.Fatalf("a default box opened with AES-GCM: %v", err)
	}
	// Empty plaintext and aad, and a megabyte.
	empty, err := aead.Seal(k, nil, nil)
	if err != nil || len(empty) != 43 {
		t.Fatalf("empty seal: %d, %v", len(empty), err)
	}
	if got, err := aead.Open(k, empty, nil); err != nil || len(got) != 0 {
		t.Fatalf("empty open: %d, %v", len(got), err)
	}
	big := bytes.Repeat([]byte{0xAB}, 1<<20)
	bigBox, err := aead.Seal(k, big, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := aead.Open(k, bigBox, nil); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("1 MiB round trip: %v", err)
	}
	// The default sign, kem and kex flows.
	sk, _ := sign.GenerateKey()
	sig, _ := sign.Sign(sk, []byte("m"))
	if err := mldsa65.Verify(sk.VerifyingKey(), []byte("m"), sig); err != nil {
		t.Fatal(err)
	}
	dk, _ := kem.GenerateKey()
	ct, ss, err := kem.Encapsulate(dk.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	back, err := xwing.Decapsulate(dk, ct)
	if err != nil || !bytes.Equal(back.Bytes(), ss.Bytes()) {
		t.Fatalf("kem/xwing: %v", err)
	}
}

// Many goroutines call into the library at once on shared keys (the library has no global
// state, B7). Run under `go test -race`.
func TestConcurrentCalls(t *testing.T) {
	ak, err := aead.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := sealed.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := sk.PublicKey()
	const goroutines, rounds = 16, 25
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				pt := []byte(fmt.Sprintf("goroutine %d round %d", g, i))
				aad := []byte{byte(g), byte(i)}
				box, err := aead.Seal(ak, pt, aad)
				if err != nil {
					t.Errorf("aead seal: %v", err)
					return
				}
				got, err := aead.Open(ak, box, aad)
				if err != nil || !bytes.Equal(got, pt) {
					t.Errorf("aead open: %q, %v", got, err)
					return
				}
				if _, err := aead.Open(ak, box, []byte("other")); !errors.Is(err, lunecrypto.ErrRejected) {
					t.Errorf("aead open with another aad: %v", err)
					return
				}
				sbox, err := sealed.Seal(pub, pt, aad)
				if err != nil {
					t.Errorf("sealed seal: %v", err)
					return
				}
				sgot, err := sealed.Open(sk, sbox, aad)
				if err != nil || !bytes.Equal(sgot, pt) {
					t.Errorf("sealed open: %q, %v", sgot, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

// The cgo default stays on: this binding must pass the pointer checks, not switch them off.
func TestCgoChecksStayOn(t *testing.T) {
	if v := os.Getenv("GODEBUG"); strings.Contains(v, "cgocheck=0") {
		t.Fatalf("GODEBUG=%q turns the cgo pointer checks off", v)
	}
}
