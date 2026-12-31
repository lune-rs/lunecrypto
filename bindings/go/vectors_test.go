package lunecrypto_test

// Runs every case of the cross-language vector file (D63), and of the signature and MAC file,
// through the Go packages, which call the C ABI. Every non-comment line is one case: `<op> <case-id> <arg>... <expect>`.
// The runner fails on an unknown op, a wrong token count, a mismatch, and when the number of
// cases it ran differs from the number of non-comment lines. Round trips (`rt_*`) draw their
// keys and randomness from the library's own generator through the ABI.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/aead/aes256gcm"
	"lunecrypto/go/aead/xchacha20poly1305"
	"lunecrypto/go/hash"
	"lunecrypto/go/hash/blake3"
	"lunecrypto/go/hash/sha256"
	"lunecrypto/go/hash/sha3256"
	"lunecrypto/go/hash/sha512"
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
	"lunecrypto/go/password/argon2id"
	"lunecrypto/go/sealed"
	"lunecrypto/go/sign"
	"lunecrypto/go/sign/ecdsap256"
	"lunecrypto/go/sign/ed25519"
	"lunecrypto/go/sign/mldsa44"
	"lunecrypto/go/sign/mldsa65"
	"lunecrypto/go/sign/mldsa87"
)

const vectorFile = "../../crates/lunecrypto-testkit/goldens/cross_language_v1.txt"

const signMacFile = "../../crates/lunecrypto-testkit/goldens/sign_mac_cross_language_v1.txt"

// kase is one parsed line.
type kase struct {
	op, id string
	args   []string
	expect string
}

func (c *kase) fail(format string, a ...any) error {
	return fmt.Errorf("%s %s: %s", c.op, c.id, fmt.Sprintf(format, a...))
}

func (c *kase) want(n int) error {
	if len(c.args) != n {
		return c.fail("%d arguments, want %d", len(c.args), n)
	}
	return nil
}

func unhex(tok string) ([]byte, error) {
	if tok == "-" {
		return []byte{}, nil
	}
	if tok == "" || tok != strings.ToLower(tok) {
		return nil, fmt.Errorf("bad hex token %q", tok)
	}
	return hex.DecodeString(tok)
}

func (c *kase) bytes(i int) ([]byte, error) {
	if i >= len(c.args) {
		return nil, c.fail("missing argument %d", i)
	}
	b, err := unhex(c.args[i])
	if err != nil {
		return nil, c.fail("argument %d: %v", i, err)
	}
	return b, nil
}

func (c *kase) size(i int) (int, error) {
	if i >= len(c.args) {
		return 0, c.fail("missing argument %d", i)
	}
	n, err := strconv.Atoi(c.args[i])
	if err != nil || n < 0 {
		return 0, c.fail("argument %d is not a decimal", i)
	}
	return n, nil
}

// errCode reports whether the expectation is `ERR:<code>`.
func (c *kase) errCode() (int32, bool) {
	rest, ok := strings.CutPrefix(c.expect, "ERR:")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return -1, true
	}
	return int32(n), true
}

// codeOf returns the library code of err: every failure must be a *lunecrypto.Error, and
// errors.Is must agree with it for the three known codes.
func codeOf(err error) (int32, error) {
	var e *lunecrypto.Error
	if !errors.As(err, &e) {
		return 0, fmt.Errorf("error %v is not a *lunecrypto.Error", err)
	}
	for _, s := range []*lunecrypto.Error{lunecrypto.ErrRejected, lunecrypto.ErrRng, lunecrypto.ErrInvalidParameter} {
		if errors.Is(err, s) != (s.Code == e.Code) {
			return 0, fmt.Errorf("errors.Is disagrees with code %d", e.Code)
		}
	}
	return e.Code, nil
}

func (c *kase) expectCode(want int32, err error) error {
	if err == nil {
		return c.fail("expected ERR:%d, got success", want)
	}
	got, cerr := codeOf(err)
	if cerr != nil {
		return c.fail("%v", cerr)
	}
	if got != want {
		return c.fail("expected ERR:%d, got status %d", want, got)
	}
	return nil
}

// expectBytes compares a byte result with the expectation (hex, `-` for none, or ERR).
func (c *kase) expectBytes(got []byte, err error) error {
	if want, isErr := c.errCode(); isErr {
		return c.expectCode(want, err)
	}
	if err != nil {
		return c.fail("expected bytes, got error %v", err)
	}
	want, derr := unhex(c.expect)
	if derr != nil {
		return c.fail("expectation: %v", derr)
	}
	if !bytes.Equal(got, want) {
		return c.fail("output differs (%d bytes, expected %d)", len(got), len(want))
	}
	return nil
}

// expectStatus checks a status-only result against OK or ERR:<code>.
func (c *kase) expectStatus(err error) error {
	if want, isErr := c.errCode(); isErr {
		return c.expectCode(want, err)
	}
	if c.expect != "OK" {
		return c.fail("a status op expects OK or ERR:n, not %s", c.expect)
	}
	if err != nil {
		return c.fail("expected OK, got error %v", err)
	}
	return nil
}

type opFunc func(*kase) error

// wiper is what every secret type offers.
type wiper interface {
	Wipe()
	Bytes() []byte
}

// ----------------------------------------------------------------------------------------
// Deterministic ops
// ----------------------------------------------------------------------------------------

func aeadOpenOp[K wiper](from func([]byte) (K, error), open func(K, []byte, []byte) ([]byte, error)) opFunc {
	return func(c *kase) error {
		if err := c.want(3); err != nil {
			return err
		}
		kb, err := c.bytes(0)
		if err != nil {
			return err
		}
		box, err := c.bytes(1)
		if err != nil {
			return err
		}
		aad, err := c.bytes(2)
		if err != nil {
			return err
		}
		key, kerr := from(kb)
		if kerr != nil {
			return c.fail("key of %d bytes refused: %v", len(kb), kerr)
		}
		defer key.Wipe()
		out, oerr := open(key, box, aad)
		defer lunecrypto.Wipe(out)
		return c.expectBytes(out, oerr)
	}
}

func hashOp(digest func([]byte) []byte) opFunc {
	return func(c *kase) error {
		if err := c.want(1); err != nil {
			return err
		}
		data, err := c.bytes(0)
		if err != nil {
			return err
		}
		return c.expectBytes(digest(data), nil)
	}
}

func h32(f func([]byte) [32]byte) func([]byte) []byte {
	return func(data []byte) []byte { d := f(data); return d[:] }
}

func h64(f func([]byte) [64]byte) func([]byte) []byte {
	return func(data []byte) []byte { d := f(data); return d[:] }
}

// macCompute: a key of no bytes is refused by KeyFromBytes with the same ERR:1 the vector
// file expects.
func macCompute[K any, T interface{ Bytes() []byte }](from func([]byte) (K, error), compute func(K, []byte) (T, error)) opFunc {
	return func(c *kase) error {
		if err := c.want(2); err != nil {
			return err
		}
		kb, err := c.bytes(0)
		if err != nil {
			return err
		}
		data, err := c.bytes(1)
		if err != nil {
			return err
		}
		key, kerr := from(kb)
		if kerr != nil {
			return c.expectBytes(nil, kerr)
		}
		tag, terr := compute(key, data)
		if terr != nil {
			return c.expectBytes(nil, terr)
		}
		return c.expectBytes(tag.Bytes(), nil)
	}
}

func macVerify[K any](from func([]byte) (K, error), verify func(K, []byte, []byte) error) opFunc {
	return func(c *kase) error {
		if err := c.want(3); err != nil {
			return err
		}
		kb, err := c.bytes(0)
		if err != nil {
			return err
		}
		data, err := c.bytes(1)
		if err != nil {
			return err
		}
		tag, err := c.bytes(2)
		if err != nil {
			return err
		}
		key, kerr := from(kb)
		if kerr != nil {
			return c.expectStatus(kerr)
		}
		return c.expectStatus(verify(key, data, tag))
	}
}

func kdfDeriveOp(derive func(ikm, salt, info []byte, n int) ([]byte, error)) opFunc {
	return func(c *kase) error {
		if err := c.want(4); err != nil {
			return err
		}
		ikm, err := c.bytes(0)
		if err != nil {
			return err
		}
		salt, err := c.bytes(1)
		if err != nil {
			return err
		}
		info, err := c.bytes(2)
		if err != nil {
			return err
		}
		n, err := c.size(3)
		if err != nil {
			return err
		}
		out, derr := derive(ikm, salt, info, n)
		defer lunecrypto.Wipe(out)
		return c.expectBytes(out, derr)
	}
}

func opKdfExtract(c *kase) error {
	if err := c.want(2); err != nil {
		return err
	}
	ikm, err := c.bytes(0)
	if err != nil {
		return err
	}
	salt, err := c.bytes(1)
	if err != nil {
		return err
	}
	prk := hkdfsha256.Extract(ikm, salt)
	defer prk.Wipe()
	return c.expectBytes(prk.Bytes(), nil)
}

func opKdfExpand(c *kase) error {
	if err := c.want(3); err != nil {
		return err
	}
	pb, err := c.bytes(0)
	if err != nil {
		return err
	}
	info, err := c.bytes(1)
	if err != nil {
		return err
	}
	n, err := c.size(2)
	if err != nil {
		return err
	}
	prk, perr := hkdfsha256.PrkFromBytes(pb)
	if perr != nil {
		return c.fail("prk of %d bytes refused: %v", len(pb), perr)
	}
	defer prk.Wipe()
	out, eerr := hkdfsha256.Expand(prk, info, n)
	defer lunecrypto.Wipe(out)
	return c.expectBytes(out, eerr)
}

func passwordVerifyOp(verify func([]byte, string) error) opFunc {
	return func(c *kase) error {
		if err := c.want(2); err != nil {
			return err
		}
		pw, err := c.bytes(0)
		if err != nil {
			return err
		}
		phc, err := c.bytes(1)
		if err != nil {
			return err
		}
		return c.expectStatus(verify(pw, string(phc)))
	}
}

func signVerifyingKeyOp[SK wiper, VK interface{ Bytes() []byte }](from func([]byte) (SK, error), derive func(SK) VK) opFunc {
	return func(c *kase) error {
		if err := c.want(1); err != nil {
			return err
		}
		b, err := c.bytes(0)
		if err != nil {
			return err
		}
		sk, kerr := from(b)
		if kerr != nil {
			return c.fail("secret key of %d bytes refused: %v", len(b), kerr)
		}
		defer sk.Wipe()
		return c.expectBytes(derive(sk).Bytes(), nil)
	}
}

func signVerifyOp[VK any](from func([]byte) (VK, error), verify func(VK, []byte, []byte) error) opFunc {
	return func(c *kase) error {
		if err := c.want(3); err != nil {
			return err
		}
		kb, err := c.bytes(0)
		if err != nil {
			return err
		}
		msg, err := c.bytes(1)
		if err != nil {
			return err
		}
		sig, err := c.bytes(2)
		if err != nil {
			return err
		}
		key, kerr := from(kb)
		if kerr != nil {
			return c.fail("verifying key of %d bytes refused: %v", len(kb), kerr)
		}
		return c.expectStatus(verify(key, msg, sig))
	}
}

func opSignEd25519Sign(c *kase) error {
	if err := c.want(2); err != nil {
		return err
	}
	kb, err := c.bytes(0)
	if err != nil {
		return err
	}
	msg, err := c.bytes(1)
	if err != nil {
		return err
	}
	key, kerr := ed25519.SigningKeyFromBytes(kb)
	if kerr != nil {
		return c.fail("signing key of %d bytes refused: %v", len(kb), kerr)
	}
	defer key.Wipe()
	sig, serr := ed25519.Sign(key, msg)
	return c.expectBytes(sig, serr)
}

func kemEncapsulationKeyOp[DK wiper, EK interface{ Bytes() []byte }](from func([]byte) (DK, error), derive func(DK) EK) opFunc {
	return signVerifyingKeyOp(from, derive)
}

func kemDecapsulateOp[DK wiper, SS wiper](from func([]byte) (DK, error), decap func(DK, []byte) (SS, error)) opFunc {
	return func(c *kase) error {
		if err := c.want(2); err != nil {
			return err
		}
		kb, err := c.bytes(0)
		if err != nil {
			return err
		}
		ct, err := c.bytes(1)
		if err != nil {
			return err
		}
		key, kerr := from(kb)
		if kerr != nil {
			return c.fail("decapsulation key of %d bytes refused: %v", len(kb), kerr)
		}
		defer key.Wipe()
		ss, derr := decap(key, ct)
		if derr != nil {
			return c.expectBytes(nil, derr)
		}
		defer ss.Wipe()
		return c.expectBytes(ss.Bytes(), nil)
	}
}

func opKexPublicKey(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	b, err := c.bytes(0)
	if err != nil {
		return err
	}
	sk, kerr := kex.SecretKeyFromBytes(b)
	if kerr != nil {
		return c.fail("secret key of %d bytes refused: %v", len(b), kerr)
	}
	defer sk.Wipe()
	return c.expectBytes(sk.PublicKey().Bytes(), nil)
}

func opKexRespond(c *kase) error {
	if err := c.want(3); err != nil {
		return err
	}
	kb, err := c.bytes(0)
	if err != nil {
		return err
	}
	msg, err := c.bytes(1)
	if err != nil {
		return err
	}
	ctx, err := c.bytes(2)
	if err != nil {
		return err
	}
	sk, kerr := kex.SecretKeyFromBytes(kb)
	if kerr != nil {
		return c.fail("secret key of %d bytes refused: %v", len(kb), kerr)
	}
	defer sk.Wipe()
	shared, rerr := kex.Respond(sk, msg, ctx)
	if rerr != nil {
		return c.expectBytes(nil, rerr)
	}
	defer shared.Wipe()
	return c.expectBytes(shared.Bytes(), nil)
}

func opX25519PublicKey(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	b, err := c.bytes(0)
	if err != nil {
		return err
	}
	sk, kerr := x25519.SecretKeyFromBytes(b)
	if kerr != nil {
		return c.fail("secret key of %d bytes refused: %v", len(b), kerr)
	}
	defer sk.Wipe()
	return c.expectBytes(sk.PublicKey().Bytes(), nil)
}

func opX25519DiffieHellman(c *kase) error {
	if err := c.want(2); err != nil {
		return err
	}
	kb, err := c.bytes(0)
	if err != nil {
		return err
	}
	pb, err := c.bytes(1)
	if err != nil {
		return err
	}
	sk, kerr := x25519.SecretKeyFromBytes(kb)
	if kerr != nil {
		return c.fail("secret key of %d bytes refused: %v", len(kb), kerr)
	}
	defer sk.Wipe()
	peer, perr := x25519.PublicKeyFromBytes(pb)
	if perr != nil {
		return c.fail("public key of %d bytes refused: %v", len(pb), perr)
	}
	shared, derr := x25519.DiffieHellman(sk, peer)
	if derr != nil {
		return c.expectBytes(nil, derr)
	}
	defer shared.Wipe()
	return c.expectBytes(shared.Bytes(), nil)
}

func opSealedPublicKey(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	b, err := c.bytes(0)
	if err != nil {
		return err
	}
	sk, kerr := sealed.SecretKeyFromBytes(b)
	if kerr != nil {
		return c.fail("secret key of %d bytes refused: %v", len(b), kerr)
	}
	defer sk.Wipe()
	return c.expectBytes(sk.PublicKey().Bytes(), nil)
}

func opSealedOpen(c *kase) error {
	if err := c.want(3); err != nil {
		return err
	}
	kb, err := c.bytes(0)
	if err != nil {
		return err
	}
	box, err := c.bytes(1)
	if err != nil {
		return err
	}
	aadb, err := c.bytes(2)
	if err != nil {
		return err
	}
	sk, kerr := sealed.SecretKeyFromBytes(kb)
	if kerr != nil {
		return c.fail("secret key of %d bytes refused: %v", len(kb), kerr)
	}
	defer sk.Wipe()
	out, oerr := sealed.Open(sk, box, aadb)
	defer lunecrypto.Wipe(out)
	return c.expectBytes(out, oerr)
}

// opErrorMessage: the message text of a code as hex, or `-` for a code without one. The
// library's text through lc_error_message must also be what *lunecrypto.Error reports.
func opErrorMessage(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	code, err := strconv.Atoi(c.args[0])
	if err != nil {
		return c.fail("argument 0 is not a decimal")
	}
	msg, ok := ffi.ErrorMessage(int32(code))
	if !ok {
		if c.expect != "-" {
			return c.fail("no message, expected %s", c.expect)
		}
		if got := (&lunecrypto.Error{Code: int32(code)}).Error(); got != "unknown error" {
			return c.fail("Error() for an unknown code is %q", got)
		}
		return nil
	}
	if got := hex.EncodeToString([]byte(msg)); got != c.expect {
		return c.fail("message hex %s, expected %s", got, c.expect)
	}
	if got := (&lunecrypto.Error{Code: int32(code)}).Error(); got != msg {
		return c.fail("Error() is %q, the library says %q", got, msg)
	}
	return nil
}

// ----------------------------------------------------------------------------------------
// Round trips: keys and randomness come from the library through the ABI
// ----------------------------------------------------------------------------------------

func needOK(c *kase, what string, err error) error {
	if err != nil {
		return c.fail("%s failed: %v", what, err)
	}
	return nil
}

func needRejected(c *kase, what string, err error) error {
	if err == nil {
		return c.fail("%s succeeded, want ERR:1", what)
	}
	code, cerr := codeOf(err)
	if cerr != nil {
		return c.fail("%s: %v", what, cerr)
	}
	if code != lunecrypto.ErrRejected.Code {
		return c.fail("%s: status %d, want 1", what, code)
	}
	return nil
}

func flipLast(b []byte) []byte {
	out := bytes.Clone(b)
	out[len(out)-1] ^= 1
	return out
}

func rtAeadOp[K wiper](overhead int, gen func() (K, error), seal func(K, []byte, []byte) ([]byte, error), open func(K, []byte, []byte) ([]byte, error)) opFunc {
	return func(c *kase) error {
		if err := c.want(2); err != nil {
			return err
		}
		pt, err := c.bytes(0)
		if err != nil {
			return err
		}
		aadb, err := c.bytes(1)
		if err != nil {
			return err
		}
		key, err := gen()
		if err := needOK(c, "generate_key", err); err != nil {
			return err
		}
		defer key.Wipe()
		box, err := seal(key, pt, aadb)
		if err := needOK(c, "seal", err); err != nil {
			return err
		}
		if len(box) != len(pt)+overhead {
			return c.fail("box is %d bytes, want %d", len(box), len(pt)+overhead)
		}
		opened, err := open(key, box, aadb)
		if err := needOK(c, "open", err); err != nil {
			return err
		}
		defer lunecrypto.Wipe(opened)
		if !bytes.Equal(opened, pt) {
			return c.fail("the opened plaintext differs")
		}
		_, err = open(key, flipLast(box), aadb)
		return needRejected(c, "open of a flipped tag", err)
	}
}

func rtMacOp[K wiper, T interface{ Bytes() []byte }](gen func() (K, error), compute func(K, []byte) (T, error), verify func(K, []byte, []byte) error) opFunc {
	return func(c *kase) error {
		if err := c.want(1); err != nil {
			return err
		}
		data, err := c.bytes(0)
		if err != nil {
			return err
		}
		key, err := gen()
		if err := needOK(c, "generate_key", err); err != nil {
			return err
		}
		defer key.Wipe()
		if kb := key.Bytes(); len(kb) != 32 {
			return c.fail("generated key is %d bytes", len(kb))
		}
		tag, err := compute(key, data)
		if err := needOK(c, "compute", err); err != nil {
			return err
		}
		if err := needOK(c, "verify", verify(key, data, tag.Bytes())); err != nil {
			return err
		}
		return needRejected(c, "verify of a flipped tag", verify(key, data, flipLast(tag.Bytes())))
	}
}

func rtPasswordOp(hash func([]byte) (string, error), verify func([]byte, string) error) opFunc {
	return func(c *kase) error {
		if err := c.want(1); err != nil {
			return err
		}
		pw, err := c.bytes(0)
		if err != nil {
			return err
		}
		phc, err := hash(pw)
		if err := needOK(c, "hash", err); err != nil {
			return err
		}
		if len(phc) != ffi.PasswordHashLen {
			return c.fail("PHC is %d bytes", len(phc))
		}
		if err := needOK(c, "verify", verify(pw, phc)); err != nil {
			return err
		}
		return needRejected(c, "verify of another password", verify(append(bytes.Clone(pw), 'x'), phc))
	}
}

func opRtSealed(c *kase) error {
	if err := c.want(2); err != nil {
		return err
	}
	pt, err := c.bytes(0)
	if err != nil {
		return err
	}
	aadb, err := c.bytes(1)
	if err != nil {
		return err
	}
	sk, err := sealed.GenerateKey()
	if err := needOK(c, "generate_key", err); err != nil {
		return err
	}
	defer sk.Wipe()
	box, err := sealed.Seal(sk.PublicKey(), pt, aadb)
	if err := needOK(c, "seal", err); err != nil {
		return err
	}
	if len(box) != len(pt)+ffi.SealedOverhead {
		return c.fail("box is %d bytes, want %d", len(box), len(pt)+ffi.SealedOverhead)
	}
	opened, err := sealed.Open(sk, box, aadb)
	if err := needOK(c, "open", err); err != nil {
		return err
	}
	defer lunecrypto.Wipe(opened)
	if !bytes.Equal(opened, pt) {
		return c.fail("the opened plaintext differs")
	}
	_, err = sealed.Open(sk, flipLast(box), aadb)
	return needRejected(c, "open of a flipped box", err)
}

func rtSignOp[SK wiper, VK any](sigLen int, gen func() (SK, error), derive func(SK) VK, sign func(SK, []byte) ([]byte, error), verify func(VK, []byte, []byte) error) opFunc {
	return func(c *kase) error {
		if c.expect != "OK" {
			return c.fail("a round trip expects OK, not %s", c.expect)
		}
		if err := c.want(1); err != nil {
			return err
		}
		msg, err := c.bytes(0)
		if err != nil {
			return err
		}
		sk, err := gen()
		if err := needOK(c, "generate_key", err); err != nil {
			return err
		}
		defer sk.Wipe()
		vk := derive(sk)
		sig, err := sign(sk, msg)
		if err := needOK(c, "sign", err); err != nil {
			return err
		}
		if len(sig) != sigLen {
			return c.fail("signature is %d bytes", len(sig))
		}
		if err := needOK(c, "verify", verify(vk, msg, sig)); err != nil {
			return err
		}
		other := append(bytes.Clone(msg), 0)
		if err := needRejected(c, "verify of another message", verify(vk, other, sig)); err != nil {
			return err
		}
		return needRejected(c, "verify of a flipped signature", verify(vk, msg, flipLast(sig)))
	}
}

// rtKemOp: a one-bit change of a KEM ciphertext gives another secret (implicit rejection),
// a truncated one is rejected.
func rtKemOp[DK wiper, EK any, SS wiper](ctLen int, gen func() (DK, error), derive func(DK) EK, encap func(EK) ([]byte, SS, error), decap func(DK, []byte) (SS, error)) opFunc {
	return func(c *kase) error {
		if err := c.want(0); err != nil {
			return err
		}
		dk, err := gen()
		if err := needOK(c, "generate_key", err); err != nil {
			return err
		}
		defer dk.Wipe()
		ct, secret, err := encap(derive(dk))
		if err := needOK(c, "encapsulate", err); err != nil {
			return err
		}
		defer secret.Wipe()
		if len(ct) != ctLen {
			return c.fail("ciphertext is %d bytes", len(ct))
		}
		back, err := decap(dk, ct)
		if err := needOK(c, "decapsulate", err); err != nil {
			return err
		}
		defer back.Wipe()
		if !bytes.Equal(secret.Bytes(), back.Bytes()) {
			return c.fail("the decapsulated secret differs")
		}
		altered := bytes.Clone(ct)
		altered[0] ^= 1
		other, err := decap(dk, altered)
		if err := needOK(c, "decapsulate of an altered ciphertext", err); err != nil {
			return err
		}
		defer other.Wipe()
		if bytes.Equal(secret.Bytes(), other.Bytes()) {
			return c.fail("an altered ciphertext gave the same secret")
		}
		_, err = decap(dk, ct[:len(ct)-1])
		return needRejected(c, "decapsulate of a truncated ciphertext", err)
	}
}

func opRtKex(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	ctx, err := c.bytes(0)
	if err != nil {
		return err
	}
	sk, err := kex.GenerateKey()
	if err := needOK(c, "generate_key", err); err != nil {
		return err
	}
	defer sk.Wipe()
	msg, initiator, err := kex.Initiate(sk.PublicKey(), ctx)
	if err := needOK(c, "initiate", err); err != nil {
		return err
	}
	defer initiator.Wipe()
	if len(msg) != ffi.KexMessageLen {
		return c.fail("message is %d bytes", len(msg))
	}
	responder, err := kex.Respond(sk, msg, ctx)
	if err := needOK(c, "respond", err); err != nil {
		return err
	}
	defer responder.Wipe()
	if !bytes.Equal(initiator.Bytes(), responder.Bytes()) {
		return c.fail("the two sides derived different keys")
	}
	different, err := kex.Respond(sk, msg, append(bytes.Clone(ctx), 0))
	if err := needOK(c, "respond with another context", err); err != nil {
		return err
	}
	defer different.Wipe()
	if bytes.Equal(initiator.Bytes(), different.Bytes()) {
		return c.fail("another context gave the same key")
	}
	return nil
}

func opRtKexX25519(c *kase) error {
	if err := c.want(0); err != nil {
		return err
	}
	a, err := x25519.GenerateKey()
	if err := needOK(c, "generate_key", err); err != nil {
		return err
	}
	defer a.Wipe()
	b, err := x25519.GenerateKey()
	if err := needOK(c, "generate_key", err); err != nil {
		return err
	}
	defer b.Wipe()
	ab, err := x25519.DiffieHellman(a, b.PublicKey())
	if err := needOK(c, "diffie_hellman", err); err != nil {
		return err
	}
	defer ab.Wipe()
	ba, err := x25519.DiffieHellman(b, a.PublicKey())
	if err := needOK(c, "diffie_hellman", err); err != nil {
		return err
	}
	defer ba.Wipe()
	if !bytes.Equal(ab.Bytes(), ba.Bytes()) {
		return c.fail("the two sides derived different secrets")
	}
	return nil
}

// ----------------------------------------------------------------------------------------
// The table and the driver
// ----------------------------------------------------------------------------------------

func ops() map[string]opFunc {
	return map[string]opFunc{
		"aead_open":                   aeadOpenOp(aead.KeyFromBytes, aead.Open),
		"aead_xchacha20poly1305_open": aeadOpenOp(xchacha20poly1305.KeyFromBytes, xchacha20poly1305.Open),
		"aead_aes256gcm_open":         aeadOpenOp(aes256gcm.KeyFromBytes, aes256gcm.Open),

		"hash_digest":          hashOp(h32(hash.Digest)),
		"hash_sha256_digest":   hashOp(h32(sha256.Digest)),
		"hash_sha512_digest":   hashOp(h64(sha512.Digest)),
		"hash_sha3_256_digest": hashOp(h32(sha3256.Digest)),
		"hash_blake3_digest":   hashOp(h32(blake3.Digest)),

		"mac_compute":             macCompute(mac.KeyFromBytes, mac.Compute),
		"mac_hmac_sha256_compute": macCompute(hmacsha256.KeyFromBytes, hmacsha256.Compute),
		"mac_verify":              macVerify(mac.KeyFromBytes, mac.Verify),
		"mac_hmac_sha256_verify":  macVerify(hmacsha256.KeyFromBytes, hmacsha256.Verify),

		"kdf_derive":              kdfDeriveOp(kdf.Derive),
		"kdf_hkdf_sha256_derive":  kdfDeriveOp(hkdfsha256.Derive),
		"kdf_hkdf_sha256_extract": opKdfExtract,
		"kdf_hkdf_sha256_expand":  opKdfExpand,

		"password_verify":          passwordVerifyOp(password.Verify),
		"password_argon2id_verify": passwordVerifyOp(argon2id.Verify),

		"sign_verifying_key":         signVerifyingKeyOp(sign.SigningKeyFromBytes, (*sign.SigningKey).VerifyingKey),
		"sign_mldsa65_verifying_key": signVerifyingKeyOp(mldsa65.SigningKeyFromBytes, (*mldsa65.SigningKey).VerifyingKey),
		"sign_mldsa87_verifying_key": signVerifyingKeyOp(mldsa87.SigningKeyFromBytes, (*mldsa87.SigningKey).VerifyingKey),
		"sign_ed25519_verifying_key": signVerifyingKeyOp(ed25519.SigningKeyFromBytes, (*ed25519.SigningKey).VerifyingKey),
		"sign_verify":                signVerifyOp(sign.VerifyingKeyFromBytes, sign.Verify),
		"sign_mldsa65_verify":        signVerifyOp(mldsa65.VerifyingKeyFromBytes, mldsa65.Verify),
		"sign_mldsa87_verify":        signVerifyOp(mldsa87.VerifyingKeyFromBytes, mldsa87.Verify),
		"sign_ed25519_verify":        signVerifyOp(ed25519.VerifyingKeyFromBytes, ed25519.Verify),
		"sign_ed25519_sign":          opSignEd25519Sign,

		"kem_encapsulation_key":          kemEncapsulationKeyOp(kem.DecapsulationKeyFromBytes, (*kem.DecapsulationKey).EncapsulationKey),
		"kem_xwing_encapsulation_key":    kemEncapsulationKeyOp(xwing.DecapsulationKeyFromBytes, (*xwing.DecapsulationKey).EncapsulationKey),
		"kem_mlkem768_encapsulation_key": kemEncapsulationKeyOp(mlkem768.DecapsulationKeyFromBytes, (*mlkem768.DecapsulationKey).EncapsulationKey),
		"kem_mlkem1024_encapsulation_key": kemEncapsulationKeyOp(mlkem1024.DecapsulationKeyFromBytes,
			(*mlkem1024.DecapsulationKey).EncapsulationKey),
		"kem_decapsulate":          kemDecapsulateOp(kem.DecapsulationKeyFromBytes, kem.Decapsulate),
		"kem_xwing_decapsulate":    kemDecapsulateOp(xwing.DecapsulationKeyFromBytes, xwing.Decapsulate),
		"kem_mlkem768_decapsulate": kemDecapsulateOp(mlkem768.DecapsulationKeyFromBytes, mlkem768.Decapsulate),
		"kem_mlkem1024_decapsulate": kemDecapsulateOp(mlkem1024.DecapsulationKeyFromBytes,
			mlkem1024.Decapsulate),

		"kex_public_key":            opKexPublicKey,
		"kex_respond":               opKexRespond,
		"kex_x25519_public_key":     opX25519PublicKey,
		"kex_x25519_diffie_hellman": opX25519DiffieHellman,
		"sealed_public_key":         opSealedPublicKey,
		"sealed_open":               opSealedOpen,
		"error_message":             opErrorMessage,
		"rt_aead":                   rtAeadOp(43, aead.GenerateKey, aead.Seal, aead.Open),
		"rt_aead_xchacha20poly1305": rtAeadOp(43, xchacha20poly1305.GenerateKey, xchacha20poly1305.Seal, xchacha20poly1305.Open),
		"rt_aead_aes256gcm":         rtAeadOp(31, aes256gcm.GenerateKey, aes256gcm.Seal, aes256gcm.Open),
		"rt_mac":                    rtMacOp(mac.GenerateKey, mac.Compute, mac.Verify),
		"rt_mac_hmac_sha256":        rtMacOp(hmacsha256.GenerateKey, hmacsha256.Compute, hmacsha256.Verify),
		"rt_password":               rtPasswordOp(password.Hash, password.Verify),
		"rt_password_argon2id":      rtPasswordOp(argon2id.Hash, argon2id.Verify),
		"rt_sealed":                 opRtSealed,
		"rt_sign":                   rtSignOp(3309, sign.GenerateKey, (*sign.SigningKey).VerifyingKey, sign.Sign, sign.Verify),
		"rt_sign_mldsa65":           rtSignOp(3309, mldsa65.GenerateKey, (*mldsa65.SigningKey).VerifyingKey, mldsa65.Sign, mldsa65.Verify),
		"rt_sign_mldsa87":           rtSignOp(4627, mldsa87.GenerateKey, (*mldsa87.SigningKey).VerifyingKey, mldsa87.Sign, mldsa87.Verify),
		"rt_sign_ed25519":           rtSignOp(64, ed25519.GenerateKey, (*ed25519.SigningKey).VerifyingKey, ed25519.Sign, ed25519.Verify),
		"rt_kem":                    rtKemOp(1120, kem.GenerateKey, (*kem.DecapsulationKey).EncapsulationKey, kem.Encapsulate, kem.Decapsulate),
		"rt_kem_xwing":              rtKemOp(1120, xwing.GenerateKey, (*xwing.DecapsulationKey).EncapsulationKey, xwing.Encapsulate, xwing.Decapsulate),
		"rt_kem_mlkem768":           rtKemOp(1088, mlkem768.GenerateKey, (*mlkem768.DecapsulationKey).EncapsulationKey, mlkem768.Encapsulate, mlkem768.Decapsulate),
		"rt_kem_mlkem1024":          rtKemOp(1568, mlkem1024.GenerateKey, (*mlkem1024.DecapsulationKey).EncapsulationKey, mlkem1024.Encapsulate, mlkem1024.Decapsulate),
		"rt_kex":                    opRtKex,
		"rt_kex_x25519":             opRtKexX25519,
	}
}

// parseLine splits a non-comment line into its tokens: at least `<op> <case-id> <expect>`.
func parseLine(line string) (*kase, error) {
	tokens := strings.Split(line, " ")
	if len(tokens) < 3 {
		return nil, fmt.Errorf("fewer than three tokens in %q", line)
	}
	for _, t := range tokens {
		if t == "" {
			return nil, fmt.Errorf("empty token in %q", line)
		}
	}
	return &kase{op: tokens[0], id: tokens[1], args: tokens[2 : len(tokens)-1], expect: tokens[len(tokens)-1]}, nil
}

// runLine runs one case through the table; an unknown op is a failure.
func runLine(table map[string]opFunc, line string) error {
	c, err := parseLine(line)
	if err != nil {
		return err
	}
	run, ok := table[c.op]
	if !ok {
		return c.fail("unknown op")
	}
	return run(c)
}

// runLines runs every non-comment line and returns how many passed and how many there were.
func runLines(t *testing.T, table map[string]opFunc, lines []string) (ran, total int) {
	t.Helper()
	for _, line := range lines {
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		total++
		if err := runLine(table, line); err != nil {
			t.Errorf("FAIL %v", err)
			continue
		}
		ran++
	}
	return ran, total
}

func readVectorLines(t *testing.T) []string {
	t.Helper()
	return readLines(t, vectorFile)
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func TestCrossLanguageVectors(t *testing.T) {
	lines := readVectorLines(t)
	noncomment := 0
	for _, l := range lines {
		if !strings.HasPrefix(l, "#") {
			noncomment++
		}
	}
	if noncomment == 0 {
		t.Fatal("the vector file has no cases")
	}
	ran, total := runLines(t, ops(), lines)
	t.Logf("cases: %d", ran)
	if total != noncomment || ran != noncomment {
		t.Fatalf("ran %d of %d cases, the file has %d non-comment lines", ran, total, noncomment)
	}
}

// Every op of the file has a handler and every handler has a case in the file, so a green
// run means every op ran.
func TestEveryOpIsExercised(t *testing.T) {
	table := ops()
	seen := map[string]bool{}
	for _, l := range readVectorLines(t) {
		if strings.HasPrefix(l, "#") {
			continue
		}
		op, _, _ := strings.Cut(l, " ")
		seen[op] = true
		if _, ok := table[op]; !ok {
			t.Errorf("op %q in the file has no handler", op)
		}
	}
	for op := range table {
		if !seen[op] {
			t.Errorf("handler %q has no case in the file", op)
		}
	}
}

// Instrument checks: the runner accepts a good line and refuses an unknown op, a wrong
// expectation, a short line and a wrong argument count (so a green run means something).
func TestRunnerRefusesWhatItMust(t *testing.T) {
	table := ops()
	var good string
	for _, l := range readVectorLines(t) {
		if strings.HasPrefix(l, "hash_sha256_digest ") {
			good = l
			break
		}
	}
	if good == "" {
		t.Fatal("no hash_sha256_digest line in the file")
	}
	if err := runLine(table, good); err != nil {
		t.Fatalf("the runner refused a good line: %v", err)
	}
	tokens := strings.Split(good, " ")
	wrong := append(bytes.Clone([]byte(strings.Join(tokens[:len(tokens)-1], " "))), " 00"...)
	bad := map[string]string{
		"unknown op":        strings.Replace(good, "hash_sha256_digest", "hash_sha257_digest", 1),
		"wrong expectation": string(wrong),
		"short line":        "hash_sha256_digest",
		"extra argument":    strings.Join(append(append([]string{}, tokens[:len(tokens)-1]...), "00", tokens[len(tokens)-1]), " "),
		"no expectation":    strings.Join(tokens[:len(tokens)-1], " "),
		"wrong error code":  strings.Join(append(append([]string{}, tokens[:len(tokens)-1]...), "ERR:1"), " "),
	}
	for name, line := range bad {
		if err := runLine(table, line); err == nil {
			t.Errorf("the runner accepted a line with %s: %q", name, line)
		}
	}
}

// ----------------------------------------------------------------------------------------
// The signature and MAC file
// ----------------------------------------------------------------------------------------

func opEs256SigningKeyImport(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	b, err := c.bytes(0)
	if err != nil {
		return err
	}
	sk, kerr := ecdsap256.SigningKeyFromBytes(b)
	if kerr == nil {
		sk.Wipe()
	}
	return c.expectStatus(kerr)
}

func opEs256VerifyingKeyImport(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	b, err := c.bytes(0)
	if err != nil {
		return err
	}
	_, kerr := ecdsap256.VerifyingKeyFromBytes(b)
	return c.expectStatus(kerr)
}

func opEs256VerifyingKey(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	b, err := c.bytes(0)
	if err != nil {
		return err
	}
	sk, kerr := ecdsap256.SigningKeyFromBytes(b)
	if kerr != nil {
		return c.expectBytes(nil, kerr)
	}
	defer sk.Wipe()
	vk, verr := sk.VerifyingKey()
	if verr != nil {
		return c.expectBytes(nil, verr)
	}
	return c.expectBytes(vk.Bytes(), nil)
}

// opRtSignEs256: like rtSignOp, but an ES256 signature has a variable length.
func opRtSignEs256(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	msg, err := c.bytes(0)
	if err != nil {
		return err
	}
	if c.expect != "OK" {
		return c.fail("a round trip expects OK, not %s", c.expect)
	}
	sk, err := ecdsap256.GenerateKey()
	if err := needOK(c, "generate_key", err); err != nil {
		return err
	}
	defer sk.Wipe()
	vk, err := sk.VerifyingKey()
	if err := needOK(c, "verifying_key", err); err != nil {
		return err
	}
	sig, err := ecdsap256.Sign(sk, msg)
	if err := needOK(c, "sign", err); err != nil {
		return err
	}
	if len(sig) == 0 || len(sig) > ecdsap256.MaxSignatureLen {
		return c.fail("signature is %d bytes", len(sig))
	}
	if err := needOK(c, "verify", ecdsap256.Verify(vk, msg, sig)); err != nil {
		return err
	}
	other := append(bytes.Clone(msg), 0)
	if err := needRejected(c, "verify of another message", ecdsap256.Verify(vk, other, sig)); err != nil {
		return err
	}
	return needRejected(c, "verify of a flipped signature", ecdsap256.Verify(vk, msg, flipLast(sig)))
}

func signMacOps() map[string]opFunc {
	return map[string]opFunc{
		"mac_hmac_sha512_compute":      macCompute(hmacsha512.KeyFromBytes, hmacsha512.Compute),
		"mac_hmac_sha512_verify":       macVerify(hmacsha512.KeyFromBytes, hmacsha512.Verify),
		"mac_legacy_hmac_sha1_compute": macCompute(legacyhmacsha1.KeyFromBytes, legacyhmacsha1.Compute),
		"mac_legacy_hmac_sha1_verify":  macVerify(legacyhmacsha1.KeyFromBytes, legacyhmacsha1.Verify),

		"sign_mldsa44_verifying_key": signVerifyingKeyOp(mldsa44.SigningKeyFromBytes, (*mldsa44.SigningKey).VerifyingKey),
		"sign_mldsa44_verify":        signVerifyOp(mldsa44.VerifyingKeyFromBytes, mldsa44.Verify),

		"sign_ecdsa_p256_signing_key_import":   opEs256SigningKeyImport,
		"sign_ecdsa_p256_verifying_key_import": opEs256VerifyingKeyImport,
		"sign_ecdsa_p256_verifying_key":        opEs256VerifyingKey,
		"sign_ecdsa_p256_verify":               signVerifyOp(ecdsap256.VerifyingKeyFromBytes, ecdsap256.Verify),

		"rt_sign_mldsa44":    rtSignOp(2420, mldsa44.GenerateKey, (*mldsa44.SigningKey).VerifyingKey, mldsa44.Sign, mldsa44.Verify),
		"rt_sign_ecdsa_p256": opRtSignEs256,
	}
}

func TestSignMacVectors(t *testing.T) {
	lines := readLines(t, signMacFile)
	noncomment := 0
	for _, l := range lines {
		if !strings.HasPrefix(l, "#") {
			noncomment++
		}
	}
	if noncomment == 0 {
		t.Fatal("the signature and MAC file has no cases")
	}
	ran, total := runLines(t, signMacOps(), lines)
	t.Logf("signature and MAC cases: %d", ran)
	if total != noncomment || ran != noncomment {
		t.Fatalf("ran %d of %d cases, the file has %d non-comment lines", ran, total, noncomment)
	}
}

// Every op of the file has a handler and every handler a case; and the runner refuses an
// unknown op, a wrong expectation and a wrong argument count.
func TestSignMacOpsAndRefusals(t *testing.T) {
	table := signMacOps()
	lines := readLines(t, signMacFile)
	seen := map[string]bool{}
	var good string
	for _, l := range lines {
		if strings.HasPrefix(l, "#") {
			continue
		}
		op, _, _ := strings.Cut(l, " ")
		seen[op] = true
		if _, ok := table[op]; !ok {
			t.Errorf("op %q in the file has no handler", op)
		}
		if good == "" && op == "sign_mldsa44_verify" && strings.HasSuffix(l, " OK") {
			good = l
		}
	}
	for op := range table {
		if !seen[op] {
			t.Errorf("handler %q has no case in the file", op)
		}
	}
	if good == "" {
		t.Fatal("no accepted sign_mldsa44_verify line in the file")
	}
	if err := runLine(table, good); err != nil {
		t.Fatalf("the runner refused a good line: %v", err)
	}
	tokens := strings.Split(good, " ")
	head := strings.Join(tokens[:len(tokens)-1], " ")
	bad := map[string]string{
		"unknown op":       strings.Replace(good, "sign_mldsa44_verify", "sign_mldsa44_verif", 1),
		"wrong error code": head + " ERR:1",
		"wrong expected":   head + " 00",
		"short line":       "sign_mldsa44_verify",
		"extra argument":   head + " 00 OK",
	}
	for name, line := range bad {
		if err := runLine(table, line); err == nil {
			t.Errorf("the runner accepted a line with %s", name)
		}
	}
}
