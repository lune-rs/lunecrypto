package mls_test

// Tests of the mls package: the MLS cross-language vector file (D97) run through the Go
// package over the C ABI, a three-member round trip with a commit race, the trust gates, crash
// recovery, the closed-handle contract, concurrent use of one Group (run under `go test -race`),
// and the rule that a failed call hands out nothing (a failed call leaves the previous outbox,
// possibly a plaintext, in the C handle; the wrapper reads it only after a success status).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/mls"
)

const (
	vectorFile  = "../../../crates/lunecrypto-testkit/goldens/mls_cross_language_v1.txt"
	fixtureFile = "../../../crates/lunecrypto-testkit/goldens/mls_fixture_v1.json"
)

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

func opMemberFingerprint(c *kase) error {
	if err := c.want(2); err != nil {
		return err
	}
	identity, err := c.bytes(0)
	if err != nil {
		return err
	}
	key, err := c.bytes(1)
	if err != nil {
		return err
	}
	if len(key) != mls.SignatureKeyLen {
		return c.fail("a %d-byte key cannot be a [32]byte", len(key))
	}
	var k [mls.SignatureKeyLen]byte
	copy(k[:], key)
	fp, ferr := mls.MemberFingerprint(identity, k)
	return c.expectBytes(fp[:], ferr)
}

func opKeyPackageInfo(c *kase) error {
	if err := c.want(1); err != nil {
		return err
	}
	kp, err := c.bytes(0)
	if err != nil {
		return err
	}
	info, perr := mls.ParseKeyPackage(kp)
	if perr != nil {
		return c.expectBytes(nil, perr)
	}
	return c.expectBytes(info.Fingerprint[:], nil)
}

func storeKey(c *kase, i int) (*aead.Key, error) {
	kb, err := c.bytes(i)
	if err != nil {
		return nil, err
	}
	k, kerr := aead.KeyFromBytes(kb)
	if kerr != nil {
		// A store key that is not 32 bytes is refused as aead::Key::try_from_slice refuses it.
		return nil, c.expectBytes(nil, kerr)
	}
	return k, nil
}

// opGroupProcess imports the group, then processes one message: an application message gives
// its plaintext, a commit is merged with no verified fingerprints and gives the new epoch's
// authenticator, a proposal is a refusal.
func opGroupProcess(c *kase) error {
	if err := c.want(3); err != nil {
		return err
	}
	envelope, err := c.bytes(0)
	if err != nil {
		return err
	}
	message, err := c.bytes(2)
	if err != nil {
		return err
	}
	kb, err := c.bytes(1)
	if err != nil {
		return err
	}
	key, kerr := aead.KeyFromBytes(kb)
	if kerr != nil {
		return c.expectBytes(nil, kerr)
	}
	defer key.Wipe()
	g, gerr := mls.ImportGroup(key, envelope)
	if gerr != nil {
		return c.expectBytes(nil, gerr)
	}
	defer g.Close()
	p, perr := g.Process(message)
	if perr != nil {
		return c.expectBytes(nil, perr)
	}
	switch p.Kind {
	case mls.ProcessedApplication:
		defer lunecrypto.Wipe(p.Plaintext)
		return c.expectBytes(p.Plaintext, nil)
	case mls.ProcessedCommit:
		if merr := g.MergeStaged(nil); merr != nil {
			return c.expectBytes(nil, merr)
		}
		auth, aerr := g.EpochAuthenticator()
		return c.expectBytes(auth, aerr)
	default:
		return c.expectBytes(nil, lunecrypto.ErrRejected)
	}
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

// firstErr returns the first non-nil error of the list.
func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func flipLast(b []byte) []byte {
	out := bytes.Clone(b)
	out[len(out)-1] ^= 1
	return out
}

// rtSend: sender encrypts text; each receiver refuses a one-bit change first, then reads it.
func rtSend(c *kase, sender *mls.Group, receivers []*mls.Group, text []byte) error {
	msg, err := sender.Encrypt(text)
	if err := needOK(c, "encrypt", err); err != nil {
		return err
	}
	for _, r := range receivers {
		_, err := r.Process(flipLast(msg))
		if err := needRejected(c, "a one-bit change", err); err != nil {
			return err
		}
		p, err := r.Process(msg)
		if err := needOK(c, "process", err); err != nil {
			return err
		}
		if p.Kind != mls.ProcessedApplication || !bytes.Equal(p.Plaintext, text) {
			return c.fail("a plaintext differs")
		}
		lunecrypto.Wipe(p.Plaintext)
	}
	return nil
}

// rtCommit: receiver processes the commit and merges it with no fingerprints.
func rtCommit(c *kase, receiver *mls.Group, commit []byte) (removesSelf bool, err error) {
	p, err := receiver.Process(commit)
	if err := needOK(c, "process a commit", err); err != nil {
		return false, err
	}
	if p.Kind != mls.ProcessedCommit || p.Commit == nil {
		return false, c.fail("a commit was processed as kind %d", p.Kind)
	}
	if err := needOK(c, "merge", receiver.MergeStaged(nil)); err != nil {
		return false, err
	}
	return p.Commit.RemovesSelf, nil
}

func rtSameAuth(c *kase, a, b *mls.Group) error {
	ea, err := a.EpochAuthenticator()
	if err := needOK(c, "authenticator", err); err != nil {
		return err
	}
	eb, err := b.EpochAuthenticator()
	if err := needOK(c, "authenticator", err); err != nil {
		return err
	}
	if !bytes.Equal(ea, eb) {
		return c.fail("the epoch authenticators differ")
	}
	return nil
}

// opRtMls is the round trip the vector file describes: the line names only the plaintext.
func opRtMls(c *kase) error {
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
	alice, err := mls.GenerateClient([]byte("alice"))
	if err := needOK(c, "alice", err); err != nil {
		return err
	}
	defer alice.Close()
	bob, err := mls.GenerateClient([]byte("bob"))
	if err := needOK(c, "bob", err); err != nil {
		return err
	}
	defer bob.Close()
	carol, err := mls.GenerateClient([]byte("carol"))
	if err := needOK(c, "carol", err); err != nil {
		return err
	}
	defer carol.Close()
	aliceFP, err1 := alice.Fingerprint()
	bobFP, err2 := bob.Fingerprint()
	carolFP, err3 := carol.Fingerprint()
	if err := firstErr(err1, err2, err3); err != nil {
		return c.fail("fingerprint: %v", err)
	}
	// The runner plays the out-of-band check: each key package is trusted by its member's own
	// fingerprint.
	var trusted []mls.TrustedKeyPackage
	for _, side := range []struct {
		client *mls.Client
		fp     [mls.FingerprintLen]byte
	}{{bob, bobFP}, {carol, carolFP}} {
		kps, err := side.client.KeyPackages(1)
		if err := needOK(c, "key package", err); err != nil {
			return err
		}
		info, err := mls.ParseKeyPackage(kps[0])
		if err := needOK(c, "parse", err); err != nil {
			return err
		}
		t, err := mls.VerifyKeyPackage(info, side.fp)
		if err := needOK(c, "verify", err); err != nil {
			return err
		}
		trusted = append(trusted, t)
	}
	ga, err := mls.CreateGroup(alice)
	if err := needOK(c, "create", err); err != nil {
		return err
	}
	defer ga.Close()
	out, err := ga.Add(trusted)
	if err := needOK(c, "add", err); err != nil {
		return err
	}
	if out.Welcome == nil {
		return c.fail("the commit has no Welcome")
	}
	if err := needOK(c, "confirm", ga.ConfirmCommit()); err != nil {
		return err
	}
	join := func(client *mls.Client, name string) (*mls.Group, error) {
		pending, err := client.Join(out.Welcome)
		if err := needOK(c, "join "+name, err); err != nil {
			return nil, err
		}
		defer pending.Close()
		g, err := pending.Accept(client, aliceFP)
		if err := needOK(c, "accept "+name, err); err != nil {
			return nil, err
		}
		return g, nil
	}
	gb, err := join(bob, "bob")
	if err != nil {
		return err
	}
	defer gb.Close()
	gc, err := join(carol, "carol")
	if err != nil {
		return err
	}
	defer gc.Close()
	if err := firstErr(rtSameAuth(c, ga, gb), rtSameAuth(c, ga, gc)); err != nil {
		return err
	}
	// Three messages each way, built from the plaintext and a counter.
	for i := byte(0); i < 3; i++ {
		text := append(bytes.Clone(pt), i)
		if err := firstErr(
			rtSend(c, ga, []*mls.Group{gb, gc}, text),
			rtSend(c, gb, []*mls.Group{ga, gc}, text),
			rtSend(c, gc, []*mls.Group{ga, gb}, text),
		); err != nil {
			return err
		}
	}
	// Alice removes Carol; Bob merges it and Carol learns she is out.
	carolLeaf, err := gc.LeafIndex()
	if err := needOK(c, "leaf index", err); err != nil {
		return err
	}
	rm, err := ga.Remove([]uint32{carolLeaf})
	if err := needOK(c, "remove", err); err != nil {
		return err
	}
	removed, err := rtCommit(c, gb, rm.Commit)
	if err != nil {
		return err
	}
	if removed {
		return c.fail("Bob was told he is removed")
	}
	removed, err = rtCommit(c, gc, rm.Commit)
	if err != nil {
		return err
	}
	active, err := gc.IsActive()
	if err := needOK(c, "is_active", err); err != nil {
		return err
	}
	if !removed || active {
		return c.fail("Carol did not learn she is out")
	}
	if err := needOK(c, "confirm", ga.ConfirmCommit()); err != nil {
		return err
	}
	members, err := ga.Members()
	if err := needOK(c, "members", err); err != nil {
		return err
	}
	if _, serr := gc.Encrypt([]byte("late")); serr == nil || len(members) != 2 {
		return c.fail("Carol could still send, or Alice has %d members", len(members))
	}
	// Bob updates his key; Alice merges it.
	up, err := gb.SelfUpdate()
	if err := needOK(c, "self update", err); err != nil {
		return err
	}
	if removed, err = rtCommit(c, ga, up.Commit); err != nil {
		return err
	}
	if removed {
		return c.fail("Alice was told she is removed")
	}
	if err := firstErr(needOK(c, "confirm", gb.ConfirmCommit()), rtSameAuth(c, ga, gb)); err != nil {
		return err
	}
	bobMembers, err := gb.Members()
	if err := needOK(c, "members", err); err != nil {
		return err
	}
	found := false
	for _, m := range bobMembers {
		found = found || m.Fingerprint == bobFP
	}
	if !found {
		return c.fail("Bob's fingerprint is not among the members")
	}
	// Export and import everything under a fresh key; the restored groups continue.
	key, err := aead.GenerateKey()
	if err := needOK(c, "generate key", err); err != nil {
		return err
	}
	defer key.Wipe()
	clientEnv, err := alice.Export(key)
	if err := needOK(c, "export client", err); err != nil {
		return err
	}
	alice2, err := mls.ImportClient(key, clientEnv)
	if err := needOK(c, "import client", err); err != nil {
		return err
	}
	defer alice2.Close()
	if fp, err := alice2.Fingerprint(); err != nil || fp != aliceFP {
		return c.fail("the restored client has another fingerprint")
	}
	restore := func(g *mls.Group) (*mls.Group, error) {
		env, err := g.Export(key)
		if err := needOK(c, "export group", err); err != nil {
			return nil, err
		}
		g2, err := mls.ImportGroup(key, env)
		if err := needOK(c, "import group", err); err != nil {
			return nil, err
		}
		return g2, nil
	}
	ga2, err := restore(ga)
	if err != nil {
		return err
	}
	defer ga2.Close()
	gb2, err := restore(gb)
	if err != nil {
		return err
	}
	defer gb2.Close()
	for _, leg := range []struct {
		from, to *mls.Group
		text     string
	}{{ga2, gb2, "ping"}, {gb2, ga2, "pong"}} {
		msg, err := leg.from.Encrypt([]byte(leg.text))
		if err := needOK(c, leg.text, err); err != nil {
			return err
		}
		p, err := leg.to.Process(msg)
		if err := needOK(c, "read "+leg.text, err); err != nil {
			return err
		}
		if p.Kind != mls.ProcessedApplication || string(p.Plaintext) != leg.text {
			return c.fail("the restored groups did not continue")
		}
	}
	return nil
}

func ops() map[string]opFunc {
	return map[string]opFunc{
		"mls_member_fingerprint": opMemberFingerprint,
		"mls_key_package_info":   opKeyPackageInfo,
		"mls_group_process":      opGroupProcess,
		"rt_mls":                 opRtMls,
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
func TestMlsCrossLanguageVectors(t *testing.T) {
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
// expectation, a short line and a wrong argument count, for each kind of op.
func TestRunnerRefusesWhatItMust(t *testing.T) {
	table := ops()
	lines := readVectorLines(t)
	for _, prefix := range []string{"mls_member_fingerprint ", "mls_key_package_info ", "mls_group_process ", "rt_mls "} {
		// Every key package line of the file is a refused mutation (the fixture's own key
		// package expires 84 days after it was recorded), so refusing is the good case there.
		refusing := prefix == "mls_key_package_info "
		var good string
		for _, l := range lines {
			if strings.HasPrefix(l, prefix) && strings.HasSuffix(l, " ERR:1") == refusing {
				good = l
				break
			}
		}
		if good == "" {
			t.Fatalf("no usable %sline in the file", prefix)
		}
		if err := runLine(table, good); err != nil {
			t.Fatalf("the runner refused a good line: %v", err)
		}
		tokens := strings.Split(good, " ")
		op := tokens[0]
		withLast := func(last string) string {
			return strings.Join(append(append([]string{}, tokens[:len(tokens)-1]...), last), " ")
		}
		bad := map[string]string{
			"unknown op":     strings.Replace(good, op, op+"x", 1),
			"short line":     op,
			"extra argument": strings.Join(append(append([]string{}, tokens[:len(tokens)-1]...), "00", tokens[len(tokens)-1]), " "),
			"no expectation": strings.Join(tokens[:len(tokens)-1], " "),
		}
		switch {
		case refusing:
			bad["success expected"] = withLast(strings.Repeat("00", 32))
		case prefix == "rt_mls ":
			bad["wrong expectation"] = withLast("ERR:1")
		default:
			bad["wrong expectation"] = withLast("00")
			bad["error expected"] = withLast("ERR:1")
		}
		for name, line := range bad {
			if err := runLine(table, line); err == nil {
				t.Errorf("the runner accepted a line with %s: %.80q", name, line)
			}
		}
	}
	// A refused message must fail when its expectation is turned into a success.
	for _, l := range lines {
		if strings.HasPrefix(l, "mls_group_process ") && strings.HasSuffix(l, " ERR:1") {
			tokens := strings.Split(l, " ")
			tokens[len(tokens)-1] = "00"
			if err := runLine(table, strings.Join(tokens, " ")); err == nil {
				t.Error("the runner accepted a refused message as a success")
			}
			return
		}
	}
	t.Error("no negative mls_group_process line in the file")
}

// ---------------------------------------------------------------------------------------
// Behaviour
// ---------------------------------------------------------------------------------------

func mustClient(t *testing.T, name string) *mls.Client {
	t.Helper()
	c, err := mls.GenerateClient([]byte(name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func mustKey(t *testing.T) *aead.Key {
	t.Helper()
	k, err := aead.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func must[T any](t *testing.T, what string) func(T, error) T {
	t.Helper()
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return v
	}
}

func mustNil(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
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

func fingerprintOf(t *testing.T, c *mls.Client) [mls.FingerprintLen]byte {
	t.Helper()
	return must[[mls.FingerprintLen]byte](t, "fingerprint")(c.Fingerprint())
}

// trust parses a key package of c and trusts it by c's own fingerprint (the test plays the
// out-of-band check).
func trust(t *testing.T, c *mls.Client) mls.TrustedKeyPackage {
	t.Helper()
	kps := must[[][]byte](t, "key packages")(c.KeyPackages(1))
	info := must[*mls.KeyPackageInfo](t, "parse")(mls.ParseKeyPackage(kps[0]))
	return must[mls.TrustedKeyPackage](t, "verify")(mls.VerifyKeyPackage(info, fingerprintOf(t, c)))
}

// join makes joiner join through out's Welcome after checking inviter's fingerprint.
func join(t *testing.T, joiner *mls.Client, out *mls.Outgoing, inviter [mls.FingerprintLen]byte) *mls.Group {
	t.Helper()
	pending := must[*mls.PendingJoin](t, "join")(joiner.Join(out.Welcome))
	defer pending.Close()
	g := must[*mls.Group](t, "accept")(pending.Accept(joiner, inviter))
	t.Cleanup(g.Close)
	return g
}

type trio struct {
	clients [3]*mls.Client
	groups  [3]*mls.Group
	fps     [3][mls.FingerprintLen]byte
}

// newTrio makes Alice, Bob and Carol, with Alice's group holding both after one commit.
func newTrio(t *testing.T, suite mls.Suite) *trio {
	t.Helper()
	var tr trio
	for i, name := range []string{"alice", "bob", "carol"} {
		tr.clients[i] = mustClient(t, name)
		tr.fps[i] = fingerprintOf(t, tr.clients[i])
	}
	ga := must[*mls.Group](t, "create")(mls.CreateGroupForSuite(tr.clients[0], suite))
	t.Cleanup(ga.Close)
	tr.groups[0] = ga
	var added []mls.TrustedKeyPackage
	for i := 1; i < 3; i++ {
		kps := must[[][]byte](t, "key packages")(tr.clients[i].KeyPackagesForSuite(suite, 1))
		info := must[*mls.KeyPackageInfo](t, "parse")(mls.ParseKeyPackage(kps[0]))
		if info.Suite != suite {
			t.Fatalf("key package suite %d, want %d", info.Suite, suite)
		}
		added = append(added, must[mls.TrustedKeyPackage](t, "verify")(mls.VerifyKeyPackage(info, tr.fps[i])))
	}
	out := must[*mls.Outgoing](t, "add")(ga.Add(added))
	mustNil(t, "confirm", ga.ConfirmCommit())
	tr.groups[1] = join(t, tr.clients[1], out, tr.fps[0])
	tr.groups[2] = join(t, tr.clients[2], out, tr.fps[0])
	return &tr
}

func (tr *trio) sameAuthenticator(t *testing.T, groups ...*mls.Group) {
	t.Helper()
	first := must[[]byte](t, "authenticator")(groups[0].EpochAuthenticator())
	for _, g := range groups[1:] {
		if got := must[[]byte](t, "authenticator")(g.EpochAuthenticator()); !bytes.Equal(got, first) {
			t.Fatal("the epoch authenticators differ")
		}
	}
}

func mustApplication(t *testing.T, g *mls.Group, message []byte, want string) {
	t.Helper()
	p := must[*mls.Processed](t, "process")(g.Process(message))
	if p.Kind != mls.ProcessedApplication || string(p.Plaintext) != want {
		t.Fatalf("processed kind %d plaintext %q, want %q", p.Kind, p.Plaintext, want)
	}
}

func testBothSuites(t *testing.T, f func(t *testing.T, suite mls.Suite)) {
	for _, s := range []struct {
		name  string
		suite mls.Suite
	}{{"0x0003", mls.SuiteChaCha20Poly1305}, {"0x0001", mls.SuiteAES128GCM}} {
		t.Run(s.name, func(t *testing.T) { f(t, s.suite) })
	}
}

// Three members, messages both ways, then two commits made at once from one epoch: the loser
// discards its commit and processes the winner, and the third member refuses the loser's.
func TestThreeMembersAndACommitRace(t *testing.T) {
	testBothSuites(t, func(t *testing.T, suite mls.Suite) {
		tr := newTrio(t, suite)
		a, b, c := tr.groups[0], tr.groups[1], tr.groups[2]
		tr.sameAuthenticator(t, a, b, c)
		for i, g := range tr.groups {
			if got := must[mls.Suite](t, "suite")(g.Suite()); got != suite {
				t.Errorf("group %d: suite %d, want %d", i, got, suite)
			}
			if got := must[uint64](t, "epoch")(g.Epoch()); got != 1 {
				t.Errorf("group %d: epoch %d, want 1", i, got)
			}
			if got := must[[]mls.Member](t, "members")(g.Members()); len(got) != 3 {
				t.Errorf("group %d: %d members, want 3", i, len(got))
			}
		}
		for i, sender := range tr.groups {
			msg := must[[]byte](t, "encrypt")(sender.Encrypt([]byte(fmt.Sprintf("from %d", i))))
			for j, receiver := range tr.groups {
				if i != j {
					mustApplication(t, receiver, msg, fmt.Sprintf("from %d", i))
				}
			}
			// The sender cannot read its own message.
			_, err := sender.Process(msg)
			mustBeRejected(t, "own message", err)
		}

		// The race: Alice and Bob each commit a self-update from the same epoch, at once.
		var wg sync.WaitGroup
		var ua, ub *mls.Outgoing
		var ea, eb error
		wg.Add(2)
		go func() { defer wg.Done(); ua, ea = a.SelfUpdate() }()
		go func() { defer wg.Done(); ub, eb = b.SelfUpdate() }()
		wg.Wait()
		mustNil(t, "alice self update", ea)
		mustNil(t, "bob self update", eb)
		// Both are pending; neither can read the other's, and neither can send meanwhile.
		for _, g := range []*mls.Group{a, b} {
			if pending := must[bool](t, "pending")(g.HasPendingCommit()); !pending {
				t.Error("a commit is not pending")
			}
		}
		_, err := b.Process(ua.Commit)
		mustBeInvalid(t, "an incoming commit while one's own is pending", err)
		_, err = a.Encrypt([]byte("x"))
		mustBeInvalid(t, "encrypt with a pending commit", err)
		// The delivery service orders Alice's commit first.
		mustNil(t, "alice confirm", a.ConfirmCommit())
		mustNil(t, "bob discard", b.DiscardCommit())
		for _, g := range []*mls.Group{b, c} {
			p := must[*mls.Processed](t, "process the winner")(g.Process(ua.Commit))
			if p.Kind != mls.ProcessedCommit || p.Commit == nil || p.Commit.Sender.Fingerprint != tr.fps[0] ||
				len(p.Commit.Added) != 0 || len(p.Commit.Removed) != 0 {
				t.Fatalf("the winner's commit: %+v", p)
			}
			if staged := must[bool](t, "staged")(g.HasStagedCommit()); !staged {
				t.Error("no commit is staged")
			}
			mustNil(t, "merge the winner", g.MergeStaged(nil))
		}
		tr.sameAuthenticator(t, a, b, c)
		if got := must[uint64](t, "epoch")(c.Epoch()); got != 2 {
			t.Errorf("epoch %d, want 2", got)
		}
		// The loser's commit is from a past epoch: refused.
		_, err = c.Process(ub.Commit)
		mustBeRejected(t, "the loser's commit", err)
		mustApplication(t, a, must[[]byte](t, "encrypt")(c.Encrypt([]byte("after the race"))), "after the race")
	})
}

// Trust gates: a key package, a Welcome and a commit that adds a member are refused without
// the right fingerprint, and the refusals change nothing.
func TestTrustGates(t *testing.T) {
	alice, bob, carol := mustClient(t, "alice"), mustClient(t, "bob"), mustClient(t, "carol")
	aliceFP, bobFP, carolFP := fingerprintOf(t, alice), fingerprintOf(t, bob), fingerprintOf(t, carol)

	// VerifyKeyPackage compares; a wrong fingerprint is ErrRejected.
	kp := must[[][]byte](t, "key packages")(bob.KeyPackages(2))
	info := must[*mls.KeyPackageInfo](t, "parse")(mls.ParseKeyPackage(kp[0]))
	if info.Fingerprint != bobFP || string(info.Identity) != "bob" || info.Suite != mls.SuiteChaCha20Poly1305 {
		t.Fatalf("parsed key package: %+v", info)
	}
	if want := must[[mls.FingerprintLen]byte](t, "member fingerprint")(mls.MemberFingerprint([]byte("bob"), info.SignatureKey)); want != bobFP {
		t.Error("MemberFingerprint differs from the client's own")
	}
	_, err := mls.VerifyKeyPackage(info, carolFP)
	mustBeRejected(t, "VerifyKeyPackage with another member's fingerprint", err)
	_, err = mls.VerifyKeyPackage(nil, bobFP)
	mustBeInvalid(t, "VerifyKeyPackage of nil", err)
	_, err = mls.VerifyKeyPackage(&mls.KeyPackageInfo{}, bobFP)
	mustBeInvalid(t, "VerifyKeyPackage of a hand-made info", err)
	_, err = mls.ParseKeyPackage(flipLast(kp[0]))
	mustBeRejected(t, "a mutated key package", err)
	_, err = mls.ParseKeyPackage(nil)
	mustBeRejected(t, "an empty key package", err)

	// Add: a TrustedKeyPackage is compared again inside the library, so a value built for one
	// key package cannot vouch for another.
	ga := must[*mls.Group](t, "create")(mls.CreateGroup(alice))
	t.Cleanup(ga.Close)
	trustedBob := must[mls.TrustedKeyPackage](t, "verify")(mls.VerifyKeyPackage(info, bobFP))
	if trustedBob.Fingerprint() != bobFP {
		t.Error("TrustedKeyPackage.Fingerprint")
	}
	_, err = ga.Add(nil)
	mustBeInvalid(t, "Add of nothing", err)
	_, err = ga.Add([]mls.TrustedKeyPackage{{}})
	mustBeRejected(t, "Add of a zero TrustedKeyPackage", err)
	out := must[*mls.Outgoing](t, "add")(ga.Add([]mls.TrustedKeyPackage{trustedBob}))
	if out.Welcome == nil || len(out.Commit) == 0 {
		t.Fatal("add: no commit or Welcome")
	}
	// The commit is pending: no second commit, no messages.
	_, err = ga.SelfUpdate()
	mustBeInvalid(t, "a second commit while one is pending", err)
	mustNil(t, "confirm", ga.ConfirmCommit())
	mustBeInvalid(t, "a second confirm", ga.ConfirmCommit())
	mustBeInvalid(t, "a discard with nothing pending", ga.DiscardCommit())

	// Join: the inviter's fingerprint is compared; a wrong one leaves the pending join usable.
	pending := must[*mls.PendingJoin](t, "join")(bob.Join(out.Welcome))
	defer pending.Close()
	inviter := must[mls.Member](t, "inviter")(pending.Inviter())
	if inviter.Fingerprint != aliceFP || string(inviter.Identity) != "alice" {
		t.Errorf("inviter: %+v", inviter)
	}
	roster := must[[]mls.Member](t, "members")(pending.Members())
	if len(roster) != 2 {
		t.Errorf("the Welcome lists %d members", len(roster))
	}
	_, err = pending.Accept(bob, carolFP)
	mustBeRejected(t, "Accept with another fingerprint", err)
	_, err = pending.Accept(bob, [mls.FingerprintLen]byte{})
	mustBeRejected(t, "Accept with the zero fingerprint", err)
	_, err = pending.Accept(carol, aliceFP)
	mustBeInvalid(t, "Accept with another client", err)
	_, err = pending.Accept(nil, aliceFP)
	mustBeInvalid(t, "Accept with a nil client", err)
	gb := must[*mls.Group](t, "accept")(pending.Accept(bob, aliceFP))
	t.Cleanup(gb.Close)
	_, err = pending.Accept(bob, aliceFP)
	mustBeInvalid(t, "a second Accept", err)
	if left := must[int](t, "count")(bob.KeyPackageCount()); left != 1 {
		t.Errorf("Bob holds %d key packages after joining with one of two, want 1", left)
	}

	// MergeStaged: a commit that adds Carol is merged only with Carol's fingerprint.
	trustedCarol := trust(t, carol)
	add := must[*mls.Outgoing](t, "add carol")(ga.Add([]mls.TrustedKeyPackage{trustedCarol}))
	p := must[*mls.Processed](t, "process")(gb.Process(add.Commit))
	if p.Kind != mls.ProcessedCommit || len(p.Commit.Added) != 1 || p.Commit.Added[0].Fingerprint != carolFP ||
		string(p.Commit.Added[0].Identity) != "carol" || p.Commit.RemovesSelf {
		t.Fatalf("staged commit: %+v", p.Commit)
	}
	epoch := must[uint64](t, "epoch")(gb.Epoch())
	mustBeRejected(t, "merge without a fingerprint", gb.MergeStaged(nil))
	mustBeRejected(t, "merge with another fingerprint", gb.MergeStaged([][mls.FingerprintLen]byte{aliceFP}))
	if staged := must[bool](t, "staged")(gb.HasStagedCommit()); !staged {
		t.Error("a refused merge dropped the staged commit")
	}
	if got := must[uint64](t, "epoch")(gb.Epoch()); got != epoch {
		t.Errorf("a refused merge moved the epoch to %d", got)
	}
	// A staged commit is not stored, and nothing else is processed meanwhile.
	_, err = gb.Export(mustKey(t))
	mustBeInvalid(t, "export with a staged commit", err)
	_, err = gb.Process(add.Commit)
	mustBeInvalid(t, "process with a staged commit", err)
	mustNil(t, "merge with Carol's fingerprint", gb.MergeStaged([][mls.FingerprintLen]byte{carolFP}))
	mustBeInvalid(t, "a second merge", gb.MergeStaged(nil))
	mustBeInvalid(t, "a discard with nothing staged", gb.DiscardStaged())
	mustNil(t, "alice confirm", ga.ConfirmCommit())
	if got := must[uint64](t, "epoch")(gb.Epoch()); got != epoch+1 {
		t.Errorf("epoch %d after the merge, want %d", got, epoch+1)
	}
}

// Crash recovery: a group exported with its own commit pending comes back with the commit
// pending, and either resolution continues the group.
func TestCrashRecovery(t *testing.T) {
	tr := newTrio(t, mls.SuiteChaCha20Poly1305)
	a, b := tr.groups[0], tr.groups[1]
	key := mustKey(t)
	t.Cleanup(key.Wipe)
	up := must[*mls.Outgoing](t, "self update")(a.SelfUpdate())
	env := must[[]byte](t, "export with a pending commit")(a.Export(key))
	a.Close() // the crash
	a2 := must[*mls.Group](t, "import")(mls.ImportGroup(key, env))
	t.Cleanup(a2.Close)
	if pending := must[bool](t, "pending")(a2.HasPendingCommit()); !pending {
		t.Fatal("the pending commit did not survive the export")
	}
	// The delivery service accepted it: confirm, and the others merge it.
	mustNil(t, "confirm", a2.ConfirmCommit())
	p := must[*mls.Processed](t, "process")(b.Process(up.Commit))
	if p.Kind != mls.ProcessedCommit {
		t.Fatalf("kind %d", p.Kind)
	}
	mustNil(t, "merge", b.MergeStaged(nil))
	tr.sameAuthenticator(t, a2, b)
	mustApplication(t, b, must[[]byte](t, "encrypt")(a2.Encrypt([]byte("recovered"))), "recovered")

	// Or another commit won: discard, then process the winner.
	env = must[[]byte](t, "export")(b.Export(key))
	bup := must[*mls.Outgoing](t, "bob update")(b.SelfUpdate())
	pendingEnv := must[[]byte](t, "export pending")(b.Export(key))
	aup := must[*mls.Outgoing](t, "alice update")(a2.SelfUpdate())
	mustNil(t, "alice confirm", a2.ConfirmCommit())
	_ = bup
	b2 := must[*mls.Group](t, "import pending")(mls.ImportGroup(key, pendingEnv))
	t.Cleanup(b2.Close)
	mustNil(t, "discard", b2.DiscardCommit())
	pp := must[*mls.Processed](t, "process the winner")(b2.Process(aup.Commit))
	if pp.Kind != mls.ProcessedCommit {
		t.Fatalf("kind %d", pp.Kind)
	}
	mustNil(t, "merge", b2.MergeStaged(nil))
	tr.sameAuthenticator(t, a2, b2)
	// An older export (before the commit) also loads, and processing the winner again is the
	// recovery of a staged commit that was never stored.
	b3 := must[*mls.Group](t, "import an older export")(mls.ImportGroup(key, env))
	t.Cleanup(b3.Close)
	pp = must[*mls.Processed](t, "process the winner again")(b3.Process(aup.Commit))
	if pp.Kind != mls.ProcessedCommit {
		t.Fatalf("kind %d", pp.Kind)
	}
	mustNil(t, "merge", b3.MergeStaged(nil))
	tr.sameAuthenticator(t, a2, b3)
}

// A client's envelope restores its identity, fingerprint and unused key packages; a wrong key
// or a damaged envelope is ErrRejected.
func TestEnvelopes(t *testing.T) {
	bob := mustClient(t, "bob")
	key := mustKey(t)
	t.Cleanup(key.Wipe)
	kps := must[[][]byte](t, "key packages")(bob.KeyPackages(3))
	if len(kps) != 3 {
		t.Fatalf("%d key packages", len(kps))
	}
	env := must[[]byte](t, "export")(bob.Export(key))
	restored := must[*mls.Client](t, "import")(mls.ImportClient(key, env))
	t.Cleanup(restored.Close)
	if n := must[int](t, "count")(restored.KeyPackageCount()); n != 3 {
		t.Errorf("%d key packages after the import, want 3", n)
	}
	if string(must[[]byte](t, "identity")(restored.Identity())) != "bob" || fingerprintOf(t, restored) != fingerprintOf(t, bob) {
		t.Error("the restored client differs")
	}
	// The restored client can join through a key package the original published.
	alice := mustClient(t, "alice")
	ga := must[*mls.Group](t, "create")(mls.CreateGroup(alice))
	t.Cleanup(ga.Close)
	info := must[*mls.KeyPackageInfo](t, "parse")(mls.ParseKeyPackage(kps[1]))
	tk := must[mls.TrustedKeyPackage](t, "verify")(mls.VerifyKeyPackage(info, fingerprintOf(t, bob)))
	out := must[*mls.Outgoing](t, "add")(ga.Add([]mls.TrustedKeyPackage{tk}))
	mustNil(t, "confirm", ga.ConfirmCommit())
	gb := join(t, restored, out, fingerprintOf(t, alice))
	if n := must[int](t, "count")(restored.KeyPackageCount()); n != 2 {
		t.Errorf("%d key packages after joining, want 2", n)
	}
	genv := must[[]byte](t, "export group")(gb.Export(key))

	_, err := mls.ImportClient(mustKey(t), env)
	mustBeRejected(t, "client import under another key", err)
	_, err = mls.ImportClient(key, flipLast(env))
	mustBeRejected(t, "client import of a damaged envelope", err)
	_, err = mls.ImportClient(key, genv)
	mustBeRejected(t, "client import of a group envelope", err)
	_, err = mls.ImportClient(key, nil)
	mustBeRejected(t, "client import of nothing", err)
	_, err = mls.ImportGroup(key, env)
	mustBeRejected(t, "group import of a client envelope", err)
	_, err = mls.ImportGroup(mustKey(t), genv)
	mustBeRejected(t, "group import under another key", err)
	_, err = mls.ImportGroup(nil, genv)
	mustBeInvalid(t, "group import with a nil key", err)
	_, err = bob.Export(nil)
	mustBeInvalid(t, "export with a nil key", err)

	// ForgetKeyPackagesBefore: the maximum deletes all.
	n := must[int](t, "forget")(restored.ForgetKeyPackagesBefore(^uint64(0)))
	if n != 2 {
		t.Errorf("forgot %d key packages, want 2", n)
	}
	if left := must[int](t, "count")(restored.KeyPackageCount()); left != 0 {
		t.Errorf("%d key packages left", left)
	}
}

// Zero-length outputs: an empty plaintext is a message like any other, and reading it back
// gives an empty, non-error plaintext.
func TestEmptyPlaintext(t *testing.T) {
	tr := newTrio(t, mls.SuiteChaCha20Poly1305)
	msg := must[[]byte](t, "encrypt")(tr.groups[0].Encrypt(nil))
	p := must[*mls.Processed](t, "process")(tr.groups[1].Process(msg))
	if p.Kind != mls.ProcessedApplication || len(p.Plaintext) != 0 || p.Plaintext == nil {
		t.Errorf("empty plaintext: kind %d, %#v", p.Kind, p.Plaintext)
	}
	big := bytes.Repeat([]byte{0x5a}, 200_000)
	mustApplication(t, tr.groups[2], must[[]byte](t, "encrypt")(tr.groups[0].Encrypt(big)), string(big))
}

// A failed call hands out nothing. The C handle keeps the outbox of the last successful
// call, which after a Process is a plaintext: the wrapper must read it only after a success
// status, never after an error.
func TestAFailedCallHandsOutNothing(t *testing.T) {
	tr := newTrio(t, mls.SuiteChaCha20Poly1305)
	a, b := tr.groups[0], tr.groups[1]
	mustApplication(t, b, must[[]byte](t, "encrypt")(a.Encrypt([]byte("secret one"))), "secret one")
	// The outbox of b now holds "secret one". Every failing call below must return no bytes.
	msg := must[[]byte](t, "encrypt")(a.Encrypt([]byte("secret two")))
	for name, bad := range map[string][]byte{"flipped": flipLast(msg), "truncated": msg[:len(msg)/2], "empty": nil, "garbage": []byte("not an MLS message")} {
		p, err := b.Process(bad)
		if err == nil || p != nil {
			t.Errorf("%s: Process returned (%v, %v)", name, p, err)
		}
		mustBeRejected(t, name, err)
	}
	// Encrypt with a pending commit fails and returns nothing.
	must[*mls.Outgoing](t, "self update")(b.SelfUpdate())
	out, err := b.Encrypt([]byte("x"))
	if err == nil || out != nil {
		t.Errorf("Encrypt with a pending commit returned (%q, %v)", out, err)
	}
	// A failing commit-producing call returns no Outgoing, and not the last commit.
	o, err := b.SelfUpdate()
	if err == nil || o != nil {
		t.Errorf("a second SelfUpdate returned (%v, %v)", o, err)
	}
	o, err = b.Remove([]uint32{99})
	if err == nil || o != nil {
		t.Errorf("Remove of a stranger returned (%v, %v)", o, err)
	}
	// Client: a failed KeyPackages call returns nothing, and not the previous key packages.
	c := mustClient(t, "dave")
	must[[][]byte](t, "key packages")(c.KeyPackages(1))
	kps, err := c.KeyPackages(0)
	if err == nil || kps != nil {
		t.Errorf("KeyPackages(0) returned (%d, %v)", len(kps), err)
	}
	// The original message still opens afterwards: no refused call changed the state.
	mustNil(t, "discard", b.DiscardCommit())
	mustApplication(t, b, msg, "secret two")
}

// Peer-caused failures are ErrRejected whatever the cause; caller mistakes are
// ErrInvalidParameter.
func TestErrorCodes(t *testing.T) {
	_, err := mls.GenerateClient(nil)
	mustBeInvalid(t, "an empty identity", err)
	_, err = mls.GenerateClient(bytes.Repeat([]byte{'x'}, 1025))
	mustBeInvalid(t, "an identity of 1025 bytes", err)
	c := must[*mls.Client](t, "identity of 1024")(mls.GenerateClient(bytes.Repeat([]byte{'x'}, 1024)))
	t.Cleanup(c.Close)
	_, err = c.KeyPackages(0)
	mustBeInvalid(t, "zero key packages", err)
	_, err = c.KeyPackages(-1)
	mustBeInvalid(t, "negative key packages", err)
	_, err = c.KeyPackagesForSuite(mls.Suite(2), 1)
	mustBeInvalid(t, "an unsupported suite", err)
	_, err = c.Join([]byte("not a welcome"))
	mustBeRejected(t, "a garbage Welcome", err)
	_, err = c.Join(nil)
	mustBeRejected(t, "an empty Welcome", err)
	_, err = mls.CreateGroupForSuite(c, mls.Suite(2))
	mustBeInvalid(t, "a group in an unsupported suite", err)
	_, err = mls.CreateGroup(nil)
	mustBeInvalid(t, "a group of a nil client", err)
	_, err = mls.ImportGroup(mustKey(t), []byte("short"))
	mustBeRejected(t, "a garbage group envelope", err)
	_, err = mls.MemberFingerprint(nil, [mls.SignatureKeyLen]byte{})
	if err != nil {
		t.Errorf("MemberFingerprint of an empty identity: %v", err)
	}
	g := must[*mls.Group](t, "create")(mls.CreateGroup(c))
	t.Cleanup(g.Close)
	_, err = g.Remove(nil)
	mustBeInvalid(t, "Remove of nothing", err)
	own := must[uint32](t, "leaf")(g.LeafIndex())
	_, err = g.Remove([]uint32{own})
	mustBeInvalid(t, "Remove of oneself", err)
	mustBeInvalid(t, "MergeStaged with nothing staged", g.MergeStaged(nil))
	if active := must[bool](t, "active")(g.IsActive()); !active {
		t.Error("a new group is not active")
	}
	if id := must[[]byte](t, "group id")(g.GroupID()); len(id) == 0 {
		t.Error("an empty group id")
	}
	if auth := must[[]byte](t, "authenticator")(g.EpochAuthenticator()); len(auth) != 32 {
		t.Errorf("an authenticator of %d bytes", len(auth))
	}
}

// Use after Close is ErrInvalidParameter on every method, and a closed or nil value never
// crashes.
func TestUseAfterClose(t *testing.T) {
	tr := newTrio(t, mls.SuiteChaCha20Poly1305)
	key := mustKey(t)
	t.Cleanup(key.Wipe)
	bob := tr.clients[1]
	carol := mustClient(t, "carol2")
	trusted := trust(t, carol)
	pending := must[*mls.PendingJoin](t, "join")(func() (*mls.PendingJoin, error) {
		out, err := tr.groups[0].Add([]mls.TrustedKeyPackage{trusted})
		if err != nil {
			return nil, err
		}
		if err := tr.groups[0].ConfirmCommit(); err != nil {
			return nil, err
		}
		return carol.Join(out.Welcome)
	}())

	g := tr.groups[1]
	g.Close()
	g.Close()
	_, err := g.Add(nil)
	mustBeInvalid(t, "Add after Close", err)
	_, err = g.Remove([]uint32{0})
	mustBeInvalid(t, "Remove after Close", err)
	_, err = g.SelfUpdate()
	mustBeInvalid(t, "SelfUpdate after Close", err)
	_, err = g.HasPendingCommit()
	mustBeInvalid(t, "HasPendingCommit after Close", err)
	mustBeInvalid(t, "ConfirmCommit after Close", g.ConfirmCommit())
	mustBeInvalid(t, "DiscardCommit after Close", g.DiscardCommit())
	_, err = g.Encrypt([]byte("x"))
	mustBeInvalid(t, "Encrypt after Close", err)
	_, err = g.Process([]byte("x"))
	mustBeInvalid(t, "Process after Close", err)
	mustBeInvalid(t, "MergeStaged after Close", g.MergeStaged(nil))
	mustBeInvalid(t, "DiscardStaged after Close", g.DiscardStaged())
	_, err = g.HasStagedCommit()
	mustBeInvalid(t, "HasStagedCommit after Close", err)
	_, err = g.Members()
	mustBeInvalid(t, "Members after Close", err)
	_, err = g.LeafIndex()
	mustBeInvalid(t, "LeafIndex after Close", err)
	_, err = g.Epoch()
	mustBeInvalid(t, "Epoch after Close", err)
	_, err = g.GroupID()
	mustBeInvalid(t, "GroupID after Close", err)
	_, err = g.EpochAuthenticator()
	mustBeInvalid(t, "EpochAuthenticator after Close", err)
	_, err = g.Suite()
	mustBeInvalid(t, "Suite after Close", err)
	_, err = g.IsActive()
	mustBeInvalid(t, "IsActive after Close", err)
	_, err = g.Export(key)
	mustBeInvalid(t, "Export after Close", err)

	bob.Close()
	bob.Close()
	_, err = bob.Identity()
	mustBeInvalid(t, "Identity after Close", err)
	_, err = bob.Fingerprint()
	mustBeInvalid(t, "Fingerprint after Close", err)
	_, err = bob.KeyPackages(1)
	mustBeInvalid(t, "KeyPackages after Close", err)
	_, err = bob.KeyPackagesForSuite(mls.SuiteChaCha20Poly1305, 1)
	mustBeInvalid(t, "KeyPackagesForSuite after Close", err)
	_, err = bob.KeyPackageCount()
	mustBeInvalid(t, "KeyPackageCount after Close", err)
	_, err = bob.ForgetKeyPackagesBefore(0)
	mustBeInvalid(t, "ForgetKeyPackagesBefore after Close", err)
	_, err = bob.Join([]byte("x"))
	mustBeInvalid(t, "Join after Close", err)
	_, err = bob.Export(key)
	mustBeInvalid(t, "Export of a closed client", err)
	_, err = mls.CreateGroup(bob)
	mustBeInvalid(t, "CreateGroup of a closed client", err)

	// A closed client cannot accept, and neither can a closed pending join.
	_, err = pending.Accept(bob, tr.fps[0])
	mustBeInvalid(t, "Accept with a closed client", err)
	pending.Close()
	pending.Close()
	_, err = pending.Inviter()
	mustBeInvalid(t, "Inviter after Close", err)
	_, err = pending.Members()
	mustBeInvalid(t, "Members of a pending join after Close", err)
	_, err = pending.Accept(carol, tr.fps[0])
	mustBeInvalid(t, "Accept after Close", err)

	// Nil values.
	var ng *mls.Group
	var nc *mls.Client
	var np *mls.PendingJoin
	ng.Close()
	nc.Close()
	np.Close()
	_, err = ng.Epoch()
	mustBeInvalid(t, "nil group", err)
	_, err = nc.Identity()
	mustBeInvalid(t, "nil client", err)
	_, err = np.Members()
	mustBeInvalid(t, "nil pending join", err)

	// The other values are unaffected.
	if m := must[[]byte](t, "encrypt")(tr.groups[0].Encrypt([]byte("still works"))); len(m) == 0 {
		t.Error("a live group after another was closed gave an empty message")
	}
}

// Many goroutines call into one Group at once, with a Close racing them: the wrapper's mutex
// keeps the C handle single-threaded (H3). Run under `go test -race`.
func TestConcurrentUseOfOneGroup(t *testing.T) {
	tr := newTrio(t, mls.SuiteChaCha20Poly1305)
	a, b := tr.groups[0], tr.groups[1]
	const goroutines, rounds = 8, 5
	var wg sync.WaitGroup
	// The messages are kept in the order they were made: the receiver's ratchet tolerates only
	// a few messages out of order, and this test is about the handle, not about that.
	var order sync.Mutex
	var all [][]byte
	var plaintexts []string
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				text := fmt.Sprintf("g%d r%d", g, i)
				order.Lock()
				m, err := a.Encrypt([]byte(text))
				if err == nil {
					all = append(all, m)
					plaintexts = append(plaintexts, text)
				}
				order.Unlock()
				if err != nil {
					t.Errorf("encrypt: %v", err)
					return
				}
				if _, err := a.Epoch(); err != nil {
					t.Errorf("epoch: %v", err)
					return
				}
				if _, err := a.Members(); err != nil {
					t.Errorf("members: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if len(all) != goroutines*rounds {
		t.Fatalf("%d messages made, want %d", len(all), goroutines*rounds)
	}
	// Bob reads them in order on one goroutine while others read his state.
	var readers sync.WaitGroup
	done := make(chan struct{})
	for r := 0; r < 4; r++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				if _, err := b.Epoch(); err != nil {
					t.Errorf("epoch: %v", err)
					return
				}
				if _, err := b.EpochAuthenticator(); err != nil {
					t.Errorf("authenticator: %v", err)
					return
				}
				if _, err := b.HasStagedCommit(); err != nil {
					t.Errorf("staged: %v", err)
					return
				}
			}
		}()
	}
	for i, m := range all {
		p, err := b.Process(m)
		if err != nil {
			t.Errorf("process %d: %v", i, err)
			break
		}
		if string(p.Plaintext) != plaintexts[i] {
			t.Errorf("message %d: %q, want %q", i, p.Plaintext, plaintexts[i])
		}
	}
	close(done)
	readers.Wait()
	// Close racing use: each call either works or reports a closed value, and nothing crashes.
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, err := a.Encrypt([]byte("x")); err != nil && !errors.Is(err, lunecrypto.ErrInvalidParameter) {
					t.Errorf("encrypt racing close: %v", err)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		a.Close()
	}()
	wg.Wait()
	_, err := a.Encrypt([]byte("x"))
	mustBeInvalid(t, "Encrypt after the racing Close", err)
}

// A value that is dropped without Close is freed by its cleanup; this only checks that
// dropping many of them neither crashes nor deadlocks.
func TestUnclosedValuesAreCollected(t *testing.T) {
	for i := 0; i < 20; i++ {
		c, err := mls.GenerateClient([]byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.KeyPackages(1)
		g, err := mls.CreateGroup(c)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = g.Epoch()
	}
	runtime.GC()
	runtime.GC()
}

// A client, a pending join and a group print "[redacted]" under every verb.
func TestSecretsDoNotPrint(t *testing.T) {
	tr := newTrio(t, mls.SuiteChaCha20Poly1305)
	carol := mustClient(t, "carol2")
	out := must[*mls.Outgoing](t, "add")(tr.groups[0].Add([]mls.TrustedKeyPackage{trust(t, carol)}))
	pending := must[*mls.PendingJoin](t, "join")(carol.Join(out.Welcome))
	defer pending.Close()
	for _, v := range []any{tr.clients[0], tr.groups[0], pending} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, v); got != "[redacted]" {
				t.Errorf("%T printed with %s: %q", v, verb, got)
			}
		}
	}
}

// ---------------------------------------------------------------------------------------
// The recorded fixture (D97): imported and processed by this binding
// ---------------------------------------------------------------------------------------

type fixture struct {
	Format                          string `json:"format"`
	StoreKey                        string `json:"store_key"`
	Suite                           int    `json:"suite"`
	GroupID                         string `json:"group_id"`
	AliceGroupEnvelope              string `json:"alice_group_envelope"`
	BobGroupEnvelope                string `json:"bob_group_envelope"`
	CarolGroupEnvelope              string `json:"carol_group_envelope"`
	CarolGroupEnvelopePendingUpdate string `json:"carol_group_envelope_pending_update"`
	BobClientEnvelope               string `json:"bob_client_envelope"`
	Epoch1Authenticator             string `json:"epoch1_authenticator"`
	AliceMessage                    string `json:"alice_message"`
	AliceMessagePlaintext           string `json:"alice_message_plaintext"`
	CarolMessage                    string `json:"carol_message"`
	CarolMessagePlaintext           string `json:"carol_message_plaintext"`
	UpdateCommit                    string `json:"update_commit"`
	UpdateAuthenticator             string `json:"update_authenticator"`
	BobFingerprint                  string `json:"bob_fingerprint"`
	BobKeyPackagesLeft              int    `json:"bob_key_packages_left"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The three members of the recorded group read each other's recorded messages, Carol's
// pending update is confirmed after an import, and the group continues. Byte equality with a
// fresh run is never asked (D95).
func TestTheRecordedFixtureImportsAndContinues(t *testing.T) {
	data, err := os.ReadFile(fixtureFile)
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if f.Format != "mls_fixture_v1" || f.Suite != 3 {
		t.Fatalf("fixture %q suite %d", f.Format, f.Suite)
	}
	key := must[*aead.Key](t, "store key")(aead.KeyFromBytes(mustHex(t, f.StoreKey)))
	t.Cleanup(key.Wipe)
	load := func(envelope string) *mls.Group {
		t.Helper()
		g := must[*mls.Group](t, "import")(mls.ImportGroup(key, mustHex(t, envelope)))
		t.Cleanup(g.Close)
		return g
	}
	bobClient := must[*mls.Client](t, "client import")(mls.ImportClient(key, mustHex(t, f.BobClientEnvelope)))
	t.Cleanup(bobClient.Close)
	if hex.EncodeToString(func() []byte { fp := fingerprintOf(t, bobClient); return fp[:] }()) != f.BobFingerprint {
		t.Error("Bob's restored fingerprint differs")
	}
	if n := must[int](t, "count")(bobClient.KeyPackageCount()); n != f.BobKeyPackagesLeft {
		t.Errorf("Bob holds %d key packages, want %d", n, f.BobKeyPackagesLeft)
	}
	alice, bob, carol := load(f.AliceGroupEnvelope), load(f.BobGroupEnvelope), load(f.CarolGroupEnvelope)
	for name, g := range map[string]*mls.Group{"alice": alice, "bob": bob, "carol": carol} {
		if hex.EncodeToString(must[[]byte](t, "group id")(g.GroupID())) != f.GroupID {
			t.Errorf("%s: group id", name)
		}
		if hex.EncodeToString(must[[]byte](t, "authenticator")(g.EpochAuthenticator())) != f.Epoch1Authenticator {
			t.Errorf("%s: epoch authenticator", name)
		}
		if got := must[uint64](t, "epoch")(g.Epoch()); got != 1 {
			t.Errorf("%s: epoch %d", name, got)
		}
		if pending := must[bool](t, "pending")(g.HasPendingCommit()); pending {
			t.Errorf("%s: a commit is pending", name)
		}
	}
	mustApplication(t, bob, mustHex(t, f.AliceMessage), string(mustHex(t, f.AliceMessagePlaintext)))
	mustApplication(t, carol, mustHex(t, f.AliceMessage), string(mustHex(t, f.AliceMessagePlaintext)))
	mustApplication(t, alice, mustHex(t, f.CarolMessage), string(mustHex(t, f.CarolMessagePlaintext)))
	_, err = alice.Process(mustHex(t, f.AliceMessage))
	mustBeRejected(t, "Alice's own message", err)

	// Carol's update: Alice and Bob merge it; Carol, restored with it pending, confirms.
	update := mustHex(t, f.UpdateCommit)
	for _, g := range []*mls.Group{load(f.AliceGroupEnvelope), load(f.BobGroupEnvelope)} {
		p := must[*mls.Processed](t, "process the update")(g.Process(update))
		if p.Kind != mls.ProcessedCommit {
			t.Fatalf("kind %d", p.Kind)
		}
		mustNil(t, "merge", g.MergeStaged(nil))
		if hex.EncodeToString(must[[]byte](t, "authenticator")(g.EpochAuthenticator())) != f.UpdateAuthenticator {
			t.Error("the update's authenticator differs")
		}
	}
	pendingCarol := load(f.CarolGroupEnvelopePendingUpdate)
	if pending := must[bool](t, "pending")(pendingCarol.HasPendingCommit()); !pending {
		t.Fatal("the pending commit did not survive the export")
	}
	mustNil(t, "confirm", pendingCarol.ConfirmCommit())
	if hex.EncodeToString(must[[]byte](t, "authenticator")(pendingCarol.EpochAuthenticator())) != f.UpdateAuthenticator {
		t.Error("Carol's authenticator after the confirm differs")
	}
}
