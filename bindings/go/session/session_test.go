package session_test

// Tests of the session package: the session cross-language vector file (D78) run through the
// Go package over the C ABI, a two-party round trip with out-of-order delivery, a reply and
// export/import, the closed-handle contract and concurrent use of one Session (run under
// `go test -race`).

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/session"
)

const vectorFile = "../../../crates/lunecrypto-testkit/goldens/session_cross_language_v1.txt"

// ---------------------------------------------------------------------------------------
// The vector runner
// ---------------------------------------------------------------------------------------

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

// errCode reports whether the expectation is `ERR:<code>`.
func (c *kase) errCode() (int32, bool) {
	rest, ok := strings.CutPrefix(c.expect, "ERR:")
	if !ok {
		return 0, false
	}
	var n int32
	if _, err := fmt.Sscanf(rest, "%d", &n); err != nil || fmt.Sprint(n) != rest {
		return -1, true
	}
	return n, true
}

// codeOf returns the library code of err: every failure must be a *lunecrypto.Error.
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

func (c *kase) expectBytes(got []byte, err error) error {
	if want, isErr := c.errCode(); isErr {
		if err == nil {
			return c.fail("expected ERR:%d, got success", want)
		}
		code, cerr := codeOf(err)
		if cerr != nil {
			return c.fail("%v", cerr)
		}
		if code != want {
			return c.fail("expected ERR:%d, got status %d", want, code)
		}
		return nil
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

type opFunc func(*kase) error

func opBundleIdentity(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	b, err := c.bytes(0)
	if err != nil {
		return err
	}
	parsed, perr := session.ParseBundle(b)
	var got []byte
	if perr == nil {
		got = parsed.IdentityKey().Bytes()
	}
	return c.expectBytes(got, perr)
}

func opIdentityFingerprint(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	b, err := c.bytes(0)
	if err != nil {
		return err
	}
	key, kerr := session.IdentityKeyFromBytes(b)
	if kerr != nil {
		return c.expectBytes(nil, kerr)
	}
	fp, ferr := session.IdentityFingerprint(key)
	return c.expectBytes(fp[:], ferr)
}

func opMessageSessionID(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	b, err := c.bytes(0)
	if err != nil {
		return err
	}
	id, ierr := session.MessageSessionID(b)
	return c.expectBytes(id[:], ierr)
}

func storeKey(c *kase, i int) (*aead.Key, error) {
	kb, err := c.bytes(i)
	if err != nil {
		return nil, err
	}
	k, kerr := aead.KeyFromBytes(kb)
	if kerr != nil {
		return nil, c.fail("store key of %d bytes refused: %v", len(kb), kerr)
	}
	return k, nil
}

func opAccountAccept(c *kase) error {
	if err := c.want(3); err != nil {
		return err
	}
	envelope, err := c.bytes(0)
	if err != nil {
		return err
	}
	key, err := storeKey(c, 1)
	if err != nil {
		return err
	}
	defer key.Wipe()
	message, err := c.bytes(2)
	if err != nil {
		return err
	}
	account, aerr := session.ImportAccount(key, envelope)
	if aerr != nil {
		return c.expectBytes(nil, aerr)
	}
	defer account.Close()
	accepted, xerr := account.Accept(message)
	if xerr != nil {
		return c.expectBytes(nil, xerr)
	}
	defer accepted.Session.Close()
	defer lunecrypto.Wipe(accepted.Plaintext)
	return c.expectBytes(accepted.Plaintext, nil)
}

func opSessionDecrypt(c *kase) error {
	if err := c.want(3); err != nil {
		return err
	}
	envelope, err := c.bytes(0)
	if err != nil {
		return err
	}
	key, err := storeKey(c, 1)
	if err != nil {
		return err
	}
	defer key.Wipe()
	message, err := c.bytes(2)
	if err != nil {
		return err
	}
	s, serr := session.ImportSession(key, envelope)
	if serr != nil {
		return c.expectBytes(nil, serr)
	}
	defer s.Close()
	plaintext, derr := s.Decrypt(message)
	defer lunecrypto.Wipe(plaintext)
	return c.expectBytes(plaintext, derr)
}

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

func (c *kase) expectPlain(what string, got []byte, err error, want []byte) error {
	if err := needOK(c, what, err); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return c.fail("%s: the plaintext differs", what)
	}
	return nil
}

// opRtSession follows the round trip the vector file describes: the runner draws every key and
// every random byte from the library; the line names only the plaintext.
func opRtSession(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	pt, err := c.bytes(0)
	if err != nil {
		return err
	}
	if c.expect != "OK" {
		return c.fail("a round trip expects OK, not %s", c.expect)
	}
	alice, err := session.GenerateAccount()
	if err := needOK(c, "generate alice", err); err != nil {
		return err
	}
	defer alice.Close()
	bob, err := session.GenerateAccount()
	if err := needOK(c, "generate bob", err); err != nil {
		return err
	}
	defer bob.Close()
	bundles, err := bob.Bundles(2)
	if err := needOK(c, "bundles", err); err != nil {
		return err
	}
	bundle, err := session.ParseBundle(bundles[0])
	if err := needOK(c, "parse bundle", err); err != nil {
		return err
	}
	// The runner plays the out-of-band check: Alice trusts the bundle's identity.
	trusted := session.TrustedIdentityFromVerified(bundle.IdentityKey())
	as, first, err := session.Initiate(alice, bundle, trusted, pt)
	if err := needOK(c, "initiate", err); err != nil {
		return err
	}
	defer as.Close()
	second, err := as.Encrypt([]byte("second"))
	if err := needOK(c, "encrypt second", err); err != nil {
		return err
	}
	third, err := as.Encrypt([]byte("third"))
	if err := needOK(c, "encrypt third", err); err != nil {
		return err
	}
	// Bob accepts the last, then decrypts the other two in reverse order.
	accepted, err := bob.Accept(third)
	if err := needOK(c, "accept", err); err != nil {
		return err
	}
	bs := accepted.Session
	defer bs.Close()
	if string(accepted.Plaintext) != "third" {
		return c.fail("accept gave the wrong plaintext")
	}
	aliceID, err := alice.IdentityKey()
	if err := needOK(c, "identity", err); err != nil {
		return err
	}
	if accepted.Peer != aliceID {
		return c.fail("accept gave the wrong peer")
	}
	got, err := bs.Decrypt(second)
	if err := c.expectPlain("decrypt second", got, err, []byte("second")); err != nil {
		return err
	}
	got, err = bs.Decrypt(first)
	if err := c.expectPlain("decrypt first", got, err, pt); err != nil {
		return err
	}
	ida, err := as.ID()
	if err := needOK(c, "session id", err); err != nil {
		return err
	}
	idb, err := bs.ID()
	if err := needOK(c, "session id", err); err != nil {
		return err
	}
	if ida != idb {
		return c.fail("the session ids differ")
	}
	if mid, err := session.MessageSessionID(first); err != nil || mid != ida {
		return c.fail("the message session id differs from the session id (%v)", err)
	}
	if _, err := bob.Accept(third); err == nil {
		return c.fail("a second accept of the same message succeeded")
	} else if err := needRejected(c, "a second accept", err); err != nil {
		return err
	}
	// Bob replies; a one-bit change of the reply is refused.
	reply, err := bs.Encrypt([]byte("reply"))
	if err := needOK(c, "encrypt reply", err); err != nil {
		return err
	}
	flipped := bytes.Clone(reply)
	flipped[len(flipped)-1] ^= 1
	if _, err := as.Decrypt(flipped); err == nil {
		return c.fail("a flipped reply was decrypted")
	} else if err := needRejected(c, "decrypt of a flipped reply", err); err != nil {
		return err
	}
	got, err = as.Decrypt(reply)
	if err := c.expectPlain("decrypt reply", got, err, []byte("reply")); err != nil {
		return err
	}
	// Export and import everything under a fresh key; the restored copies continue.
	key, err := aead.GenerateKey()
	if err := needOK(c, "store key", err); err != nil {
		return err
	}
	defer key.Wipe()
	asEnv, err := as.Export(key)
	if err := needOK(c, "export alice's session", err); err != nil {
		return err
	}
	bsEnv, err := bs.Export(key)
	if err := needOK(c, "export bob's session", err); err != nil {
		return err
	}
	bobEnv, err := bob.Export(key)
	if err := needOK(c, "export bob's account", err); err != nil {
		return err
	}
	as2, err := session.ImportSession(key, asEnv)
	if err := needOK(c, "import alice's session", err); err != nil {
		return err
	}
	defer as2.Close()
	bs2, err := session.ImportSession(key, bsEnv)
	if err := needOK(c, "import bob's session", err); err != nil {
		return err
	}
	defer bs2.Close()
	bob2, err := session.ImportAccount(key, bobEnv)
	if err := needOK(c, "import bob's account", err); err != nil {
		return err
	}
	defer bob2.Close()
	ping, err := as2.Encrypt([]byte("ping"))
	if err := needOK(c, "encrypt ping", err); err != nil {
		return err
	}
	got, err = bs2.Decrypt(ping)
	if err := c.expectPlain("decrypt ping", got, err, []byte("ping")); err != nil {
		return err
	}
	pong, err := bs2.Encrypt([]byte("pong"))
	if err := needOK(c, "encrypt pong", err); err != nil {
		return err
	}
	got, err = as2.Decrypt(pong)
	if err := c.expectPlain("decrypt pong", got, err, []byte("pong")); err != nil {
		return err
	}
	_, err = bob2.Accept(first)
	return needRejected(c, "the restored account accepting the first message", err)
}

func ops() map[string]opFunc {
	return map[string]opFunc{
		"session_bundle_identity":      opBundleIdentity,
		"session_identity_fingerprint": opIdentityFingerprint,
		"session_message_session_id":   opMessageSessionID,
		"session_account_accept":       opAccountAccept,
		"session_decrypt":              opSessionDecrypt,
		"rt_session":                   opRtSession,
	}
}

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

func readVectorLines(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// Every non-comment line is one case; the number of cases run must equal the number of lines.
func TestSessionCrossLanguageVectors(t *testing.T) {
	lines := readVectorLines(t)
	if len(lines) == 0 {
		t.Fatal("the vector file has no cases")
	}
	table := ops()
	ran := 0
	for _, line := range lines {
		if err := runLine(table, line); err != nil {
			t.Errorf("FAIL %v", err)
			continue
		}
		ran++
	}
	t.Logf("cases: %d", ran)
	if ran != len(lines) {
		t.Fatalf("ran %d of %d cases", ran, len(lines))
	}
}

// Every op of the file has a handler and every handler has a case in the file.
func TestEveryOpIsExercised(t *testing.T) {
	table := ops()
	seen := map[string]bool{}
	for _, l := range readVectorLines(t) {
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
// expectation, a short line and a wrong argument count, for a byte op and for a status op.
func TestRunnerRefusesWhatItMust(t *testing.T) {
	table := ops()
	lines := readVectorLines(t)
	for _, prefix := range []string{"session_message_session_id ", "session_account_accept ", "session_decrypt ", "session_bundle_identity "} {
		var good string
		for _, l := range lines {
			if strings.HasPrefix(l, prefix) && !strings.HasSuffix(l, " ERR:1") {
				good = l
				break
			}
		}
		if good == "" {
			t.Fatalf("no positive %sline in the file", prefix)
		}
		if err := runLine(table, good); err != nil {
			t.Fatalf("the runner refused a good line: %v", err)
		}
		tokens := strings.Split(good, " ")
		op := tokens[0]
		bad := map[string]string{
			"unknown op":        strings.Replace(good, op, op+"x", 1),
			"wrong expectation": strings.Join(append(append([]string{}, tokens[:len(tokens)-1]...), "00"), " "),
			"error expected":    strings.Join(append(append([]string{}, tokens[:len(tokens)-1]...), "ERR:1"), " "),
			"short line":        op,
			"extra argument":    strings.Join(append(append([]string{}, tokens[:len(tokens)-1]...), "00", tokens[len(tokens)-1]), " "),
			"no expectation":    strings.Join(tokens[:len(tokens)-1], " "),
		}
		for name, line := range bad {
			if err := runLine(table, line); err == nil {
				t.Errorf("the runner accepted a line with %s: %.80q", name, line)
			}
		}
	}
	// A negative line must fail when its expectation is turned into a success.
	for _, l := range lines {
		if strings.HasPrefix(l, "session_decrypt ") && strings.HasSuffix(l, " ERR:1") {
			tokens := strings.Split(l, " ")
			tokens[len(tokens)-1] = "00"
			if err := runLine(table, strings.Join(tokens, " ")); err == nil {
				t.Error("the runner accepted a refused message as a success")
			}
			return
		}
	}
	t.Error("no negative session_decrypt line in the file")
}

// ---------------------------------------------------------------------------------------
// Behaviour
// ---------------------------------------------------------------------------------------

func mustAccount(t *testing.T) *session.Account {
	t.Helper()
	a, err := session.GenerateAccount()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

func mustKey(t *testing.T) *aead.Key {
	t.Helper()
	k, err := aead.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// pair makes Alice's session (after initiating with "hello") and Bob's (after accepting).
func pair(t *testing.T) (alice, bob *session.Session, bobAccount *session.Account) {
	t.Helper()
	a, b := mustAccount(t), mustAccount(t)
	bundles, err := b.Bundles(1)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := session.ParseBundle(bundles[0])
	if err != nil {
		t.Fatal(err)
	}
	as, first, err := session.Initiate(a, bundle, session.TrustedIdentityFromVerified(bundle.IdentityKey()), []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(as.Close)
	acc, err := b.Accept(first)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(acc.Session.Close)
	if string(acc.Plaintext) != "hello" {
		t.Fatalf("first plaintext %q", acc.Plaintext)
	}
	return as, acc.Session, b
}

func mustBeRejected(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, lunecrypto.ErrRejected) {
		t.Errorf("%s: %v, want ErrRejected", what, err)
	}
}

func mustBeInvalid(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, lunecrypto.ErrInvalidParameter) {
		t.Errorf("%s: %v, want ErrInvalidParameter", what, err)
	}
}

// A conversation with out-of-order delivery, a reply, more messages both ways and an
// export/import of both sessions and the account.
func TestConversation(t *testing.T) {
	a, b := mustAccount(t), mustAccount(t)
	bundles, err := b.Bundles(3)
	if err != nil || len(bundles) != 3 {
		t.Fatalf("bundles: %d, %v", len(bundles), err)
	}
	for i, raw := range bundles {
		if len(raw) != session.BundleLen || cap(raw) != len(raw) {
			t.Errorf("bundle %d: len %d cap %d", i, len(raw), cap(raw))
		}
	}
	bundle, err := session.ParseBundle(bundles[0])
	if err != nil {
		t.Fatal(err)
	}
	bobKey, err := b.IdentityKey()
	if err != nil {
		t.Fatal(err)
	}
	if bundle.IdentityKey() != bobKey {
		t.Fatal("the bundle's identity is not Bob's")
	}
	fa, err := session.IdentityFingerprint(bobKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(fa) != session.FingerprintLen || fa == [session.FingerprintLen]byte{} {
		t.Fatal("bad fingerprint")
	}
	trusted := session.TrustedIdentityFromVerified(bundle.IdentityKey())
	as, m1, err := session.Initiate(a, bundle, trusted, []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	defer as.Close()
	m2, err := as.Encrypt([]byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	m3, err := as.Encrypt([]byte("three"))
	if err != nil {
		t.Fatal(err)
	}
	acc, err := b.Accept(m2)
	if err != nil || string(acc.Plaintext) != "two" {
		t.Fatalf("accept: %q, %v", acc.Plaintext, err)
	}
	bs := acc.Session
	defer bs.Close()
	aliceKey, _ := a.IdentityKey()
	if acc.Peer != aliceKey {
		t.Error("Peer is not Alice's identity")
	}
	if peer, err := bs.PeerIdentity(); err != nil || peer != aliceKey {
		t.Errorf("PeerIdentity: %v", err)
	}
	if peer, err := as.PeerIdentity(); err != nil || peer != bobKey {
		t.Errorf("Alice's PeerIdentity: %v", err)
	}
	for _, c := range []struct {
		msg  []byte
		want string
	}{{m3, "three"}, {m1, "one"}} {
		got, err := bs.Decrypt(c.msg)
		if err != nil || string(got) != c.want {
			t.Fatalf("decrypt %q: %q, %v", c.want, got, err)
		}
	}
	if _, err := bs.Decrypt(m3); err == nil {
		t.Error("a repeated message was decrypted")
	} else {
		mustBeRejected(t, "repeat", err)
	}
	ida, _ := as.ID()
	idb, _ := bs.ID()
	mid, err := session.MessageSessionID(m1)
	if err != nil || ida != idb || mid != ida {
		t.Errorf("session ids: %x %x %x (%v)", ida, idb, mid, err)
	}
	// Reply, then talk both ways.
	reply, err := bs.Encrypt([]byte("hi alice"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.MessageSessionID(reply); err == nil {
		t.Error("a normal message has a session id")
	} else {
		mustBeRejected(t, "message id of a normal message", err)
	}
	if got, err := as.Decrypt(reply); err != nil || string(got) != "hi alice" {
		t.Fatalf("reply: %q, %v", got, err)
	}
	key := mustKey(t)
	asEnv, err := as.Export(key)
	if err != nil {
		t.Fatal(err)
	}
	bsEnv, err := bs.Export(key)
	if err != nil {
		t.Fatal(err)
	}
	as2, err := session.ImportSession(key, asEnv)
	if err != nil {
		t.Fatal(err)
	}
	defer as2.Close()
	bs2, err := session.ImportSession(key, bsEnv)
	if err != nil {
		t.Fatal(err)
	}
	defer bs2.Close()
	m4, err := as2.Encrypt([]byte("again"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := bs2.Decrypt(m4); err != nil || string(got) != "again" {
		t.Fatalf("restored: %q, %v", got, err)
	}
	// A wrong key or a modified envelope is refused.
	_, err = session.ImportSession(mustKey(t), asEnv)
	mustBeRejected(t, "import under another key", err)
	flipped := bytes.Clone(asEnv)
	flipped[len(flipped)/2] ^= 1
	_, err = session.ImportSession(key, flipped)
	mustBeRejected(t, "import of a modified envelope", err)
	_, err = session.ImportAccount(key, asEnv)
	mustBeRejected(t, "an account import of a session envelope", err)
}

func TestAcceptFailureLeavesTheAccountUsable(t *testing.T) {
	a, b := mustAccount(t), mustAccount(t)
	bundles, err := b.Bundles(1)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := session.ParseBundle(bundles[0])
	if err != nil {
		t.Fatal(err)
	}
	as, first, err := session.Initiate(a, bundle, session.TrustedIdentityFromVerified(bundle.IdentityKey()), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	defer as.Close()
	for i := 0; i < len(first); i += len(first)/7 + 1 {
		bad := bytes.Clone(first)
		bad[i] ^= 1
		acc, err := b.Accept(bad)
		if err == nil {
			acc.Session.Close()
			t.Fatalf("a message flipped at byte %d was accepted", i)
		}
		mustBeRejected(t, fmt.Sprintf("accept with byte %d flipped", i), err)
	}
	if acc, err := b.Accept(first); err != nil {
		t.Fatalf("the good message after the failures: %v", err)
	} else {
		acc.Session.Close()
	}
	for _, m := range [][]byte{nil, {}, {1}, make([]byte, 5000)} {
		_, err := b.Accept(m)
		mustBeRejected(t, "accept of garbage", err)
	}
}

func TestPeerBytesAreRejected(t *testing.T) {
	as, bs, _ := pair(t)
	for _, m := range [][]byte{nil, {}, {0}, make([]byte, 100), bytes.Repeat([]byte{0xff}, 3000)} {
		_, err := as.Decrypt(m)
		mustBeRejected(t, "decrypt of garbage", err)
		_, err = bs.Decrypt(m)
		mustBeRejected(t, "decrypt of garbage", err)
		_, err = session.MessageSessionID(m)
		mustBeRejected(t, "message id of garbage", err)
		_, err = session.ParseBundle(m)
		mustBeRejected(t, "parse of garbage", err)
		_, err = session.ImportSession(mustKey(t), m)
		mustBeRejected(t, "import of garbage", err)
		_, err = session.ImportAccount(mustKey(t), m)
		mustBeRejected(t, "import of garbage", err)
	}
	for _, n := range []int{0, 1, 64, 65, 66, 129} {
		_, err := session.IdentityKeyFromBytes(make([]byte, n))
		mustBeRejected(t, fmt.Sprintf("identity key of %d bytes", n), err)
	}
	var zero session.IdentityKey
	_, err := session.IdentityFingerprint(zero)
	mustBeRejected(t, "fingerprint of the zero key", err)
	// An untrusted bundle identity is refused.
	other := mustAccount(t)
	otherKey, _ := other.IdentityKey()
	a, b := mustAccount(t), mustAccount(t)
	bundles, _ := b.Bundles(1)
	bundle, err := session.ParseBundle(bundles[0])
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = session.Initiate(a, bundle, session.TrustedIdentityFromVerified(otherKey), []byte("x"))
	mustBeRejected(t, "initiate to a bundle of an untrusted identity", err)
}

func TestSizesAndBounds(t *testing.T) {
	as, bs, _ := pair(t)
	// Empty and large plaintexts, both ways.
	for _, n := range []int{0, 1, 1000, 1 << 20} {
		pt := bytes.Repeat([]byte{0x5a}, n)
		m, err := as.Encrypt(pt)
		if err != nil {
			t.Fatalf("encrypt %d: %v", n, err)
		}
		if len(m) > n+1871 {
			t.Errorf("encrypt %d: %d bytes, over the bound", n, len(m))
		}
		got, err := bs.Decrypt(m)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("decrypt %d: %v", n, err)
		}
	}
	// A reply and a post-reply message are normal messages: smaller than the bound too.
	reply, err := bs.Encrypt(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := as.Decrypt(reply); err != nil || len(got) != 0 {
		t.Fatalf("empty reply: %d, %v", len(got), err)
	}
	// Bundle counts.
	a := mustAccount(t)
	for _, n := range []int{-1, 0, session.MaxBundles + 1} {
		_, err := a.Bundles(n)
		mustBeInvalid(t, fmt.Sprintf("Bundles(%d)", n), err)
	}
	all, err := a.Bundles(session.MaxBundles)
	if err != nil || len(all) != session.MaxBundles {
		t.Fatalf("Bundles(max): %d, %v", len(all), err)
	}
	last, err := a.LastResortBundle()
	if err != nil || len(last) != session.LastResortBundleLen {
		t.Fatalf("last resort: %d, %v", len(last), err)
	}
	if _, err := session.ParseBundle(last); err != nil {
		t.Errorf("the last-resort bundle does not parse: %v", err)
	}
	// Rotation and the replay state.
	if err := a.RotateSignedPrekeys(); err != nil {
		t.Error(err)
	}
	if err := a.ForgetPreviousSignedPrekeys(); err != nil {
		t.Error(err)
	}
	if v, err := a.NeedsRotation(); err != nil || v {
		t.Errorf("NeedsRotation: %v, %v", v, err)
	}
	// A nil store key is a caller mistake.
	_, err = a.Export(nil)
	mustBeInvalid(t, "export with a nil key", err)
	_, err = as.Export(nil)
	mustBeInvalid(t, "session export with a nil key", err)
	_, err = session.ImportAccount(nil, []byte("x"))
	mustBeInvalid(t, "import with a nil key", err)
	env, err := a.Export(mustKey(t))
	if err != nil || len(env) == 0 {
		t.Fatalf("export: %d, %v", len(env), err)
	}
}

// A use after Close is ErrInvalidParameter, never a crash; Close twice and Close on nil are
// no-ops; nil receivers are refused the same way.
func TestUseAfterClose(t *testing.T) {
	as, bs, bob := pair(t)
	a := mustAccount(t)
	bundles, _ := a.Bundles(1)
	bundle, err := session.ParseBundle(bundles[0])
	if err != nil {
		t.Fatal(err)
	}
	key := mustKey(t)
	trusted := session.TrustedIdentityFromVerified(bundle.IdentityKey())

	as.Close()
	as.Close()
	_, err = as.Encrypt([]byte("x"))
	mustBeInvalid(t, "Encrypt after Close", err)
	_, err = as.Decrypt([]byte("x"))
	mustBeInvalid(t, "Decrypt after Close", err)
	_, err = as.ID()
	mustBeInvalid(t, "ID after Close", err)
	_, err = as.PeerIdentity()
	mustBeInvalid(t, "PeerIdentity after Close", err)
	_, err = as.Export(key)
	mustBeInvalid(t, "Export after Close", err)

	bob.Close()
	bob.Close()
	_, err = bob.IdentityKey()
	mustBeInvalid(t, "IdentityKey after Close", err)
	_, err = bob.Bundles(1)
	mustBeInvalid(t, "Bundles after Close", err)
	_, err = bob.LastResortBundle()
	mustBeInvalid(t, "LastResortBundle after Close", err)
	mustBeInvalid(t, "RotateSignedPrekeys after Close", bob.RotateSignedPrekeys())
	mustBeInvalid(t, "ForgetPreviousSignedPrekeys after Close", bob.ForgetPreviousSignedPrekeys())
	_, err = bob.NeedsRotation()
	mustBeInvalid(t, "NeedsRotation after Close", err)
	_, err = bob.Accept([]byte("x"))
	mustBeInvalid(t, "Accept after Close", err)
	_, err = bob.Export(key)
	mustBeInvalid(t, "account Export after Close", err)
	_, _, err = session.Initiate(bob, bundle, trusted, []byte("x"))
	mustBeInvalid(t, "Initiate with a closed account", err)

	// A closed or nil session or account is refused; a nil bundle too.
	var ns *session.Session
	var na *session.Account
	ns.Close()
	na.Close()
	_, err = ns.Encrypt(nil)
	mustBeInvalid(t, "nil session", err)
	_, err = na.Bundles(1)
	mustBeInvalid(t, "nil account", err)
	_, _, err = session.Initiate(a, nil, trusted, nil)
	mustBeInvalid(t, "nil bundle", err)
	_, _, err = session.Initiate(nil, bundle, trusted, nil)
	mustBeInvalid(t, "nil account in Initiate", err)

	// The other session is unaffected.
	if m, err := bs.Encrypt([]byte("still works")); err != nil || len(m) == 0 {
		t.Errorf("a live session after another was closed: %v", err)
	}
}

// Many goroutines call into one Session and one Account at once, with a Close racing them:
// the wrapper's mutex keeps the C handle single-threaded (H3). Run under `go test -race`.
func TestConcurrentUseOfOneSession(t *testing.T) {
	as, bs, _ := pair(t)
	// The ratchet keeps at most 40 skipped message keys, so out-of-order delivery of this many
	// messages (32) stays inside it.
	const goroutines, rounds = 8, 4
	var wg sync.WaitGroup
	messages := make(chan []byte, goroutines*rounds)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				m, err := as.Encrypt([]byte(fmt.Sprintf("g%d r%d", g, i)))
				if err != nil {
					t.Errorf("encrypt: %v", err)
					return
				}
				messages <- m
				if _, err := as.ID(); err != nil {
					t.Errorf("id: %v", err)
					return
				}
				if _, err := as.PeerIdentity(); err != nil {
					t.Errorf("peer: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(messages)
	// Decrypt them concurrently on Bob's session; every one must open exactly once.
	var all [][]byte
	for m := range messages {
		all = append(all, m)
	}
	var opened sync.Map
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; i < len(all); i += goroutines {
				pt, err := bs.Decrypt(all[i])
				if err != nil {
					t.Errorf("decrypt: %v", err)
					return
				}
				if _, dup := opened.LoadOrStore(string(pt), true); dup {
					t.Errorf("plaintext %q opened twice", pt)
				}
			}
		}(g)
	}
	wg.Wait()
	n := 0
	opened.Range(func(_, _ any) bool { n++; return true })
	if n != goroutines*rounds {
		t.Errorf("%d plaintexts opened, want %d", n, goroutines*rounds)
	}
	// Close racing use: each call either works or reports a closed value, and nothing crashes.
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, err := as.Encrypt([]byte("x")); err != nil && !errors.Is(err, lunecrypto.ErrInvalidParameter) {
					t.Errorf("encrypt racing close: %v", err)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		as.Close()
	}()
	wg.Wait()
	_, err := as.Encrypt([]byte("x"))
	mustBeInvalid(t, "Encrypt after the racing Close", err)
}

// A value that is dropped without Close is freed by its cleanup; this only checks that
// dropping many of them neither crashes nor deadlocks.
func TestUnclosedValuesAreCollected(t *testing.T) {
	for i := 0; i < 20; i++ {
		a, err := session.GenerateAccount()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = a.IdentityKey()
	}
	runtime.GC()
	runtime.GC()
}

// An account and a session print "[redacted]" under every verb.
func TestSecretsDoNotPrint(t *testing.T) {
	as, _, bob := pair(t)
	for _, v := range []any{as, bob} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, v); got != "[redacted]" {
				t.Errorf("%T printed with %s: %q", v, verb, got)
			}
		}
	}
}
