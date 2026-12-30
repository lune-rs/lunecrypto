package pairing_test

// The pairing cross-language vectors (goldens/pairing_cross_language_v1.txt) run through this
// package, which calls the C ABI, followed by the behaviour of the four states and the
// secrets.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/hash/sha512"
	"lunecrypto/go/kem/mlkem1024"
	"lunecrypto/go/pairing"
)

const vectorFile = "../../../crates/lunecrypto-testkit/goldens/pairing_cross_language_v1.txt"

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

func (c *kase) bytes(i int) ([]byte, error) {
	tok := c.args[i]
	if tok == "-" {
		return []byte{}, nil
	}
	if tok != strings.ToLower(tok) {
		return nil, c.fail("bad hex token in argument %d", i)
	}
	b, err := hex.DecodeString(tok)
	if err != nil {
		return nil, c.fail("argument %d: %v", i, err)
	}
	return b, nil
}

// check compares the outcome of a case with its expectation: the bytes, or the error code.
func (c *kase) check(got []byte, err error) error {
	if code, ok := strings.CutPrefix(c.expect, "ERR:"); ok {
		var e *lunecrypto.Error
		if !errors.As(err, &e) || strconv.Itoa(int(e.Code)) != code {
			return c.fail("got error %v, want code %s", err, code)
		}
		return nil
	}
	if err != nil {
		return c.fail("unexpected error %v", err)
	}
	if c.expect == "OK" {
		return nil
	}
	if hex.EncodeToString(got) != c.expect {
		return c.fail("output differs from the expected bytes")
	}
	return nil
}

func parseLine(line string) (*kase, error) {
	tok := strings.Split(line, " ")
	if len(tok) < 3 {
		return nil, fmt.Errorf("short line %.40q", line)
	}
	return &kase{op: tok[0], id: tok[1], args: tok[2 : len(tok)-1], expect: tok[len(tok)-1]}, nil
}

type opFunc func(*kase) error

// respond runs one pairing_respond case: the responder's own tag, keys and secrets, or the
// error of the first call that failed. A token that cannot be decoded is a broken line, not
// an outcome.
func respond(c *kase) error {
	if len(c.args) != 8 {
		return c.fail("%d arguments, want 8", len(c.args))
	}
	var in [8][]byte
	for _, i := range []int{0, 2, 3, 4, 5, 6, 7} {
		b, err := c.bytes(i)
		if err != nil {
			return err
		}
		in[i] = b
	}
	seed, message, psk, pskID, context, hash, peerTag := in[0], in[2], in[3], in[4], in[5], in[6], in[7]
	if len(hash) != 64 {
		return c.fail("the transcript hash is %d bytes", len(hash))
	}
	out, err := respondBytes(c.args[1], seed, message, psk, pskID, context, [64]byte(hash), peerTag)
	return c.check(out, err)
}

func respondBytes(kind string, seed, message, psk, pskID, context []byte, hash [64]byte, peerTag []byte) ([]byte, error) {
	key, err := mlkem1024.DecapsulationKeyFromBytes(seed)
	if err != nil {
		return nil, err
	}
	defer key.Wipe()
	responder, err := pairing.ResponderFromKey(key)
	if err != nil {
		return nil, err
	}
	defer responder.Close()

	var exchange *pairing.Exchange
	switch kind {
	case "1":
		secret, err := pairing.OneTimeSecretFromBytes(psk)
		if err != nil {
			return nil, err
		}
		exchange, err = responder.Respond(message, secret, pskID, context)
		if err != nil {
			return nil, err
		}
	case "2":
		saved, err := pairing.SavedKeyFromBytes(psk)
		if err != nil {
			return nil, err
		}
		exchange, err = responder.RespondReconnect(message, saved, pskID, context)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("bad kind %q", kind)
	}
	defer exchange.Close()

	unconfirmed, err := exchange.BindTranscript(hash)
	if err != nil {
		return nil, err
	}
	defer unconfirmed.Close()
	own, err := unconfirmed.ConfirmationTag()
	if err != nil {
		return nil, err
	}
	confirmed, err := unconfirmed.Confirm(peerTag)
	if err != nil {
		return nil, err
	}
	defer confirmed.Close()
	v, err := values(confirmed)
	if err != nil {
		return nil, err
	}
	return bytes.Join([][]byte{own[:], v.send, v.receive, v.comparison, v.saved}, nil), nil
}

type confirmedValues struct{ send, receive, comparison, saved []byte }

func values(c *pairing.Confirmed) (confirmedValues, error) {
	var v confirmedValues
	send, err := c.SendKey()
	if err != nil {
		return v, err
	}
	receive, err := c.ReceiveKey()
	if err != nil {
		return v, err
	}
	comparison, err := c.ComparisonSecret()
	if err != nil {
		return v, err
	}
	saved, err := c.SavedKey()
	if err != nil {
		return v, err
	}
	return confirmedValues{send.Bytes(), receive.Bytes(), comparison.Bytes(), saved.Bytes()}, nil
}

// roundTrip runs one rt_pairing case: the line's psk_id and context, everything else drawn
// from the library's own generator.
func roundTrip(c *kase) error {
	if len(c.args) != 2 {
		return c.fail("%d arguments, want 2", len(c.args))
	}
	if c.expect != "OK" {
		return c.fail("a round trip expects OK")
	}
	pskID, err := c.bytes(0)
	if err != nil {
		return err
	}
	context, err := c.bytes(1)
	if err != nil {
		return err
	}
	if err := roundTripRun(pskID, context); err != nil {
		return c.fail("%v", err)
	}
	return nil
}

func roundTripRun(pskID, context []byte) error {
	secret, err := pairing.GenerateOneTimeSecret()
	if err != nil {
		return err
	}
	first, err := pairUp(start{secret: secret, pskID: pskID, context: context})
	if err != nil {
		return err
	}
	if err := first.agrees(); err != nil {
		return err
	}
	again, err := pairUp(start{initiatorSaved: first.initiator.saved, responderSaved: first.responder.saved, pskID: pskID, context: context})
	if err != nil {
		return fmt.Errorf("reconnect: %w", err)
	}
	if err := again.agrees(); err != nil {
		return fmt.Errorf("reconnect: %w", err)
	}
	for name, s := range map[string]start{
		"a changed message": {secret: secret, pskID: pskID, context: context, flipMessage: true},
		"a changed tag":     {secret: secret, pskID: pskID, context: context, flipTag: true},
	} {
		if _, err := pairUp(s); !errors.Is(err, lunecrypto.ErrRejected) {
			return fmt.Errorf("%s gave %v, want ErrRejected", name, err)
		}
	}
	return nil
}

func ops() map[string]opFunc {
	return map[string]opFunc{"pairing_respond": respond, "rt_pairing": roundTrip}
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
func TestPairingCrossLanguageVectors(t *testing.T) {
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
// expectation, a short line and a wrong argument count.
func TestRunnerRefusesWhatItMust(t *testing.T) {
	table := ops()
	lines := readVectorLines(t)
	var positive, negative, round string
	for _, l := range lines {
		isError := strings.HasSuffix(l, " ERR:1")
		switch {
		case strings.HasPrefix(l, "pairing_respond ") && !strings.Contains(l, " ERR:") && positive == "":
			positive = l
		case strings.HasPrefix(l, "pairing_respond ") && isError && negative == "":
			negative = l
		case strings.HasPrefix(l, "rt_pairing ") && round == "":
			round = l
		}
	}
	if positive == "" || negative == "" || round == "" {
		t.Fatal("the vector file lacks a positive, a negative or a round-trip line")
	}
	withExpect := func(line, expect string) string {
		tokens := strings.Split(line, " ")
		tokens[len(tokens)-1] = expect
		return strings.Join(tokens, " ")
	}
	for _, good := range []string{positive, negative, round} {
		if err := runLine(table, good); err != nil {
			t.Fatalf("the runner refused a good line: %v", err)
		}
		tokens := strings.Split(good, " ")
		op := tokens[0]
		bad := map[string]string{
			"unknown op":     op + "x" + strings.TrimPrefix(good, op),
			"short line":     op,
			"extra argument": strings.Join(append(append([]string{}, tokens[:len(tokens)-1]...), "00", tokens[len(tokens)-1]), " "),
			"no expectation": strings.Join(tokens[:len(tokens)-1], " "),
		}
		for name, line := range bad {
			if err := runLine(table, line); err == nil {
				t.Errorf("the runner accepted a line with %s: %.80q", name, line)
			}
		}
	}
	for name, line := range map[string]string{
		"a wrong output":              withExpect(positive, "00"),
		"an error where there is one": withExpect(positive, "ERR:1"),
		"the wrong code":              withExpect(negative, "ERR:3"),
		"a success of a refusal":      withExpect(negative, "00"),
		"a round trip that errors":    withExpect(round, "ERR:1"),
	} {
		if err := runLine(table, line); err == nil {
			t.Errorf("the runner accepted %s: %.80q", name, line)
		}
	}
}

// ---------------------------------------------------------------------------------------
// Behaviour
// ---------------------------------------------------------------------------------------

type start struct {
	secret, responderSecret        *pairing.OneTimeSecret
	initiatorSaved, responderSaved []byte
	pskID, context                 []byte
	flipMessage, flipTag           bool
}

type pair struct{ initiator, responder confirmedValues }

func (p pair) agrees() error {
	switch {
	case !bytes.Equal(p.initiator.send, p.responder.receive):
		return errors.New("the initiator's send key is not the responder's receive key")
	case !bytes.Equal(p.initiator.receive, p.responder.send):
		return errors.New("the responder's send key is not the initiator's receive key")
	case bytes.Equal(p.initiator.send, p.initiator.receive):
		return errors.New("the two directions have one key")
	case !bytes.Equal(p.initiator.comparison, p.responder.comparison):
		return errors.New("the comparison secrets differ")
	case !bytes.Equal(p.initiator.saved, p.responder.saved):
		return errors.New("the saved keys differ")
	}
	return nil
}

// pairUp runs a whole exchange: a first pairing when s.secret is set, else a reconnect.
func pairUp(s start) (pair, error) {
	var p pair
	responder, err := pairing.GenerateResponder()
	if err != nil {
		return p, err
	}
	defer responder.Close()
	public, err := responder.PublicKey()
	if err != nil {
		return p, err
	}

	var initiator, answer *pairing.Exchange
	var message []byte
	if s.secret != nil {
		initiator, message, err = pairing.Initiate(public, s.secret, s.pskID, s.context)
	} else {
		var saved *pairing.SavedKey
		if saved, err = pairing.SavedKeyFromBytes(s.initiatorSaved); err == nil {
			initiator, message, err = pairing.InitiateReconnect(public, saved, s.pskID, s.context)
		}
	}
	if err != nil {
		return p, err
	}
	defer initiator.Close()
	if len(message) != pairing.MessageLen {
		return p, fmt.Errorf("the message is %d bytes", len(message))
	}
	sent := bytes.Clone(message)
	if s.flipMessage {
		sent[len(sent)-1] ^= 1
	}
	if s.secret != nil {
		secret := s.secret
		if s.responderSecret != nil {
			secret = s.responderSecret
		}
		answer, err = responder.Respond(sent, secret, s.pskID, s.context)
	} else {
		var saved *pairing.SavedKey
		if saved, err = pairing.SavedKeyFromBytes(s.responderSaved); err == nil {
			answer, err = responder.RespondReconnect(sent, saved, s.pskID, s.context)
		}
	}
	if err != nil {
		return p, err
	}
	defer answer.Close()

	// A real application hashes the public key, the message, both nonces and psk_id, and names
	// the initiator and the responder (here, or in the context).
	hash := sha512.Digest(message)
	u1, err := initiator.BindTranscript(hash)
	if err != nil {
		return p, err
	}
	defer u1.Close()
	u2, err := answer.BindTranscript(hash)
	if err != nil {
		return p, err
	}
	defer u2.Close()
	tag1, err := u1.ConfirmationTag()
	if err != nil {
		return p, err
	}
	tag2, err := u2.ConfirmationTag()
	if err != nil {
		return p, err
	}
	if s.flipTag {
		tag2[0] ^= 1
	}
	c1, err := u1.Confirm(tag2[:])
	if err != nil {
		return p, err
	}
	defer c1.Close()
	c2, err := u2.Confirm(tag1[:])
	if err != nil {
		return p, err
	}
	defer c2.Close()
	if p.initiator, err = values(c1); err != nil {
		return p, err
	}
	p.responder, err = values(c2)
	return p, err
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func mustBeInvalid(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, lunecrypto.ErrInvalidParameter) {
		t.Errorf("%s: got %v, want ErrInvalidParameter", what, err)
	}
}

func mustBeRejected(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, lunecrypto.ErrRejected) {
		t.Errorf("%s: got %v, want ErrRejected", what, err)
	}
}

// exchanges returns one side of a first pairing each, after the message.
func exchanges(t *testing.T) (*pairing.Exchange, *pairing.Exchange) {
	t.Helper()
	secret := must[*pairing.OneTimeSecret](t)(pairing.GenerateOneTimeSecret())
	responder := must[*pairing.Responder](t)(pairing.GenerateResponder())
	defer responder.Close()
	public := must[*pairing.PublicKey](t)(responder.PublicKey())
	initiator, message, err := pairing.Initiate(public, secret, []byte("id"), nil)
	if err != nil {
		t.Fatal(err)
	}
	answer := must[*pairing.Exchange](t)(responder.Respond(message, secret, []byte("id"), nil))
	return initiator, answer
}

// unconfirmed returns both sides after the transcript step, and each side's tag.
func unconfirmed(t *testing.T) (u1, u2 *pairing.Unconfirmed, tag1, tag2 [32]byte) {
	t.Helper()
	e1, e2 := exchanges(t)
	hash := sha512.Digest([]byte("transcript"))
	u1 = must[*pairing.Unconfirmed](t)(e1.BindTranscript(hash))
	u2 = must[*pairing.Unconfirmed](t)(e2.BindTranscript(hash))
	tag1 = must[[32]byte](t)(u1.ConfirmationTag())
	tag2 = must[[32]byte](t)(u2.ConfirmationTag())
	return u1, u2, tag1, tag2
}

func TestWhatDiffersFailsAtConfirm(t *testing.T) {
	secret := must[*pairing.OneTimeSecret](t)(pairing.GenerateOneTimeSecret())
	other := must[*pairing.OneTimeSecret](t)(pairing.GenerateOneTimeSecret())
	_, err := pairUp(start{secret: secret, responderSecret: other, pskID: []byte("id")})
	mustBeRejected(t, "a different secret", err)

	u1, u2, tag1, tag2 := unconfirmed(t)
	_, err = u1.Confirm(tag1[:])
	mustBeRejected(t, "its own tag sent back", err)
	_, err = u2.Confirm(tag2[:31])
	mustBeRejected(t, "a short tag", err)
	// One guess: the refused states are consumed.
	_, err = u1.Confirm(tag2[:])
	mustBeInvalid(t, "Confirm after a refused Confirm", err)
	_, err = u2.Confirm(tag1[:])
	mustBeInvalid(t, "Confirm after a short tag", err)

	_, u4, _, _ := unconfirmed(t)
	_, err = u4.Confirm(nil)
	mustBeRejected(t, "an empty tag", err)
}

// A consuming call empties the value whatever its result; Close stays safe.
func TestUseAfterConsumption(t *testing.T) {
	secret := must[*pairing.OneTimeSecret](t)(pairing.GenerateOneTimeSecret())
	for name, consume := range map[string]func(r *pairing.Responder, message []byte) error{
		"a good message": func(r *pairing.Responder, message []byte) error {
			_, err := r.Respond(message, secret, []byte("id"), nil)
			return err
		},
		"a short message": func(r *pairing.Responder, message []byte) error {
			_, err := r.Respond(message[1:], secret, []byte("id"), nil)
			mustBeRejected(t, "a short message", err)
			return nil
		},
		"an empty psk_id": func(r *pairing.Responder, message []byte) error {
			_, err := r.Respond(message, secret, nil, nil)
			mustBeInvalid(t, "an empty psk_id", err)
			return nil
		},
		"the wrong flow": func(r *pairing.Responder, message []byte) error {
			saved, err := pairing.SavedKeyFromBytes(secret.Bytes())
			if err != nil {
				return err
			}
			_, err = r.RespondReconnect(message, saved, []byte("id"), nil)
			mustBeRejected(t, "a first-pairing message as a reconnect", err)
			return nil
		},
	} {
		r := must[*pairing.Responder](t)(pairing.GenerateResponder())
		public := must[*pairing.PublicKey](t)(r.PublicKey())
		_, message, err := pairing.Initiate(public, secret, []byte("id"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := consume(r, message); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, err = r.Respond(message, secret, []byte("id"), nil)
		mustBeInvalid(t, name+": Respond again", err)
		saved := must[*pairing.SavedKey](t)(pairing.SavedKeyFromBytes(secret.Bytes()))
		_, err = r.RespondReconnect(message, saved, []byte("id"), nil)
		mustBeInvalid(t, name+": RespondReconnect again", err)
		_, err = r.PublicKey()
		mustBeInvalid(t, name+": PublicKey", err)
		r.Close()
		r.Close()
	}

	e1, e2 := exchanges(t)
	hash := sha512.Digest([]byte("transcript"))
	u1 := must[*pairing.Unconfirmed](t)(e1.BindTranscript(hash))
	_, err := e1.BindTranscript(hash)
	mustBeInvalid(t, "BindTranscript twice", err)
	u2 := must[*pairing.Unconfirmed](t)(e2.BindTranscript(hash))
	tag1 := must[[32]byte](t)(u1.ConfirmationTag())
	tag2 := must[[32]byte](t)(u2.ConfirmationTag())
	c1 := must[*pairing.Confirmed](t)(u1.Confirm(tag2[:]))
	_, err = u1.ConfirmationTag()
	mustBeInvalid(t, "ConfirmationTag after Confirm", err)
	_, err = u1.Confirm(tag2[:])
	mustBeInvalid(t, "Confirm twice", err)
	e1.Close()
	u1.Close()
	u1.Close()
	// Reading a confirmed exchange does not empty it.
	first := must[confirmedValues](t)(values(c1))
	second := must[confirmedValues](t)(values(c1))
	if !bytes.Equal(first.send, second.send) || !bytes.Equal(first.saved, second.saved) {
		t.Error("two reads of one confirmed exchange differ")
	}
	c2 := must[*pairing.Confirmed](t)(u2.Confirm(tag1[:]))
	sealed := must[[]byte](t)(aead.Seal(must[*aead.Key](t)(c1.SendKey()), []byte("hello"), nil))
	opened := must[[]byte](t)(aead.Open(must[*aead.Key](t)(c2.ReceiveKey()), sealed, nil))
	if string(opened) != "hello" {
		t.Error("the direction keys do not carry data")
	}
}

func TestUseAfterClose(t *testing.T) {
	secret := must[*pairing.OneTimeSecret](t)(pairing.GenerateOneTimeSecret())
	r := must[*pairing.Responder](t)(pairing.GenerateResponder())
	r.Close()
	r.Close()
	_, err := r.PublicKey()
	mustBeInvalid(t, "PublicKey", err)
	_, err = r.Respond(make([]byte, pairing.MessageLen), secret, []byte("id"), nil)
	mustBeInvalid(t, "Respond", err)

	e, _ := exchanges(t)
	e.Close()
	e.Close()
	_, err = e.BindTranscript([64]byte{})
	mustBeInvalid(t, "BindTranscript", err)

	u1, u2, _, tag2 := unconfirmed(t)
	u1.Close()
	u1.Close()
	_, err = u1.ConfirmationTag()
	mustBeInvalid(t, "ConfirmationTag", err)
	_, err = u1.Confirm(tag2[:])
	mustBeInvalid(t, "Confirm", err)
	u2.Close()

	u3, u4, _, tag4 := unconfirmed(t)
	c := must[*pairing.Confirmed](t)(u3.Confirm(tag4[:]))
	u4.Close()
	c.Close()
	c.Close()
	_, err = c.SendKey()
	mustBeInvalid(t, "SendKey", err)
	_, err = c.ReceiveKey()
	mustBeInvalid(t, "ReceiveKey", err)
	_, err = c.ComparisonSecret()
	mustBeInvalid(t, "ComparisonSecret", err)
	_, err = c.SavedKey()
	mustBeInvalid(t, "SavedKey", err)
}

// A nil receiver or argument is refused, never a panic; a nil secret leaves the responder
// usable.
func TestNilIsRefused(t *testing.T) {
	var r *pairing.Responder
	var e *pairing.Exchange
	var u *pairing.Unconfirmed
	var c *pairing.Confirmed
	r.Close()
	e.Close()
	u.Close()
	c.Close()
	_, err := r.PublicKey()
	mustBeInvalid(t, "nil Responder.PublicKey", err)
	_, err = e.BindTranscript([64]byte{})
	mustBeInvalid(t, "nil Exchange", err)
	_, err = u.Confirm(nil)
	mustBeInvalid(t, "nil Unconfirmed.Confirm", err)
	_, err = u.ConfirmationTag()
	mustBeInvalid(t, "nil Unconfirmed.ConfirmationTag", err)
	_, err = c.SendKey()
	mustBeInvalid(t, "nil Confirmed.SendKey", err)
	_, err = c.SavedKey()
	mustBeInvalid(t, "nil Confirmed.SavedKey", err)
	_, err = pairing.ResponderFromKey(nil)
	mustBeInvalid(t, "nil key", err)

	secret := must[*pairing.OneTimeSecret](t)(pairing.GenerateOneTimeSecret())
	saved := must[*pairing.SavedKey](t)(pairing.SavedKeyFromBytes(make([]byte, pairing.SavedKeyLen)))
	live := must[*pairing.Responder](t)(pairing.GenerateResponder())
	defer live.Close()
	public := must[*pairing.PublicKey](t)(live.PublicKey())
	_, _, err = pairing.Initiate(nil, secret, []byte("id"), nil)
	mustBeInvalid(t, "Initiate without a peer", err)
	_, _, err = pairing.Initiate(public, nil, []byte("id"), nil)
	mustBeInvalid(t, "Initiate without a secret", err)
	_, _, err = pairing.InitiateReconnect(nil, saved, []byte("id"), nil)
	mustBeInvalid(t, "InitiateReconnect without a peer", err)
	_, _, err = pairing.InitiateReconnect(public, nil, []byte("id"), nil)
	mustBeInvalid(t, "InitiateReconnect without a saved key", err)
	_, message, err := pairing.Initiate(public, secret, []byte("id"), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = live.Respond(message, nil, []byte("id"), nil)
	mustBeInvalid(t, "Respond without a secret", err)
	_, err = live.RespondReconnect(message, nil, []byte("id"), nil)
	mustBeInvalid(t, "RespondReconnect without a saved key", err)
	if _, err := live.Respond(message, secret, []byte("id"), nil); err != nil {
		t.Errorf("Respond after a refused nil secret: %v", err)
	}
}

// One saved key serves many reconnects and no call changes it.
func TestASavedKeyIsReusedUnchanged(t *testing.T) {
	secret := must[*pairing.OneTimeSecret](t)(pairing.GenerateOneTimeSecret())
	first := must[pair](t)(pairUp(start{secret: secret, pskID: []byte("id"), context: []byte("c")}))
	saved := must[*pairing.SavedKey](t)(pairing.SavedKeyFromBytes(first.initiator.saved))
	before := saved.Bytes()
	var keys [][]byte
	for i := 0; i < 2; i++ {
		responder := must[*pairing.Responder](t)(pairing.GenerateResponder())
		public := must[*pairing.PublicKey](t)(responder.PublicKey())
		initiator, message, err := pairing.InitiateReconnect(public, saved, []byte("id"), []byte("c"))
		if err != nil {
			t.Fatal(err)
		}
		answer := must[*pairing.Exchange](t)(responder.RespondReconnect(message, saved, []byte("id"), []byte("c")))
		hash := sha512.Digest(message)
		u1 := must[*pairing.Unconfirmed](t)(initiator.BindTranscript(hash))
		u2 := must[*pairing.Unconfirmed](t)(answer.BindTranscript(hash))
		tag1 := must[[32]byte](t)(u1.ConfirmationTag())
		tag2 := must[[32]byte](t)(u2.ConfirmationTag())
		c1 := must[*pairing.Confirmed](t)(u1.Confirm(tag2[:]))
		c2 := must[*pairing.Confirmed](t)(u2.Confirm(tag1[:]))
		p := pair{must[confirmedValues](t)(values(c1)), must[confirmedValues](t)(values(c2))}
		if err := p.agrees(); err != nil {
			t.Fatalf("reconnect %d: %v", i, err)
		}
		keys = append(keys, p.initiator.send)
		c1.Close()
		c2.Close()
		responder.Close()
		if !bytes.Equal(saved.Bytes(), before) {
			t.Fatalf("reconnect %d changed the saved key", i)
		}
	}
	if bytes.Equal(keys[0], keys[1]) {
		t.Error("two reconnects gave one key")
	}
}

// Goroutines call Confirm on one value at once: one takes the state, the others find it
// consumed. Run under `go test -race`.
func TestConcurrentConfirmSucceedsOnce(t *testing.T) {
	const goroutines = 8
	for round := 0; round < 10; round++ {
		u1, u2, _, tag2 := unconfirmed(t)
		start := make(chan struct{})
		results := make(chan error, goroutines)
		var wg sync.WaitGroup
		for g := 0; g < goroutines; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				c, err := u1.Confirm(tag2[:])
				c.Close()
				results <- err
			}()
		}
		close(start)
		wg.Wait()
		close(results)
		succeeded := 0
		for err := range results {
			if err == nil {
				succeeded++
				continue
			}
			mustBeInvalid(t, "a Confirm that lost the race", err)
		}
		if succeeded != 1 {
			t.Fatalf("%d calls of Confirm succeeded, want 1", succeeded)
		}
		u2.Close()
	}
}

// Close racing Confirm: the call either works or reports a closed value, and nothing
// crashes.
func TestCloseRacingConfirm(t *testing.T) {
	for round := 0; round < 10; round++ {
		u1, u2, _, tag2 := unconfirmed(t)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			c, err := u1.Confirm(tag2[:])
			if err != nil {
				mustBeInvalid(t, "Confirm racing Close", err)
			}
			c.Close()
		}()
		go func() {
			defer wg.Done()
			u1.Close()
		}()
		wg.Wait()
		u2.Close()
	}
}

// Values dropped without Close are freed by their cleanups; this only checks that dropping
// many of them neither crashes nor deadlocks.
func TestUnclosedValuesAreCollected(t *testing.T) {
	for i := 0; i < 10; i++ {
		unconfirmed(t)
		exchanges(t)
		if _, err := pairing.GenerateResponder(); err != nil {
			t.Fatal(err)
		}
	}
	runtime.GC()
	runtime.GC()
}

func TestSecretsDoNotPrintAndHaveFixedLengths(t *testing.T) {
	secret := must[*pairing.OneTimeSecret](t)(pairing.GenerateOneTimeSecret())
	saved := must[*pairing.SavedKey](t)(pairing.SavedKeyFromBytes(secret.Bytes()))
	u1, _, _, tag2 := unconfirmed(t)
	confirmed := must[*pairing.Confirmed](t)(u1.Confirm(tag2[:]))
	defer confirmed.Close()
	comparison := must[*pairing.ComparisonSecret](t)(confirmed.ComparisonSecret())
	responder := must[*pairing.Responder](t)(pairing.GenerateResponder())
	defer responder.Close()
	exchange, _ := exchanges(t)
	defer exchange.Close()
	for name, v := range map[string]any{
		"OneTimeSecret": secret, "OneTimeSecret value": *secret,
		"SavedKey": saved, "SavedKey value": *saved,
		"ComparisonSecret": comparison, "ComparisonSecret value": *comparison,
		"Responder": responder, "Exchange": exchange, "Unconfirmed": u1, "Confirmed": confirmed,
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, v); got != "[redacted]" {
				t.Errorf("%s printed with %s as %.40q", name, verb, got)
			}
		}
	}
	if len(secret.Bytes()) != pairing.OneTimeSecretLen || len(saved.Bytes()) != pairing.SavedKeyLen ||
		len(comparison.Bytes()) != pairing.ComparisonSecretLen {
		t.Error("a secret has the wrong length")
	}
	for _, n := range []int{0, 47, 49} {
		_, err := pairing.OneTimeSecretFromBytes(make([]byte, n))
		mustBeRejected(t, fmt.Sprintf("a %d-byte one-time secret", n), err)
		_, err = pairing.SavedKeyFromBytes(make([]byte, n))
		mustBeRejected(t, fmt.Sprintf("a %d-byte saved key", n), err)
	}
	secret.Wipe()
	saved.Wipe()
	comparison.Wipe()
	for name, b := range map[string][]byte{"secret": secret.Bytes(), "saved": saved.Bytes(), "comparison": comparison.Bytes()} {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Errorf("%s was not wiped", name)
		}
	}
}
