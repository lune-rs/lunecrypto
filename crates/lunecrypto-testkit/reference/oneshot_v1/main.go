// Command oneshot_v1 is the independent reference for lunecrypto's sealed box v1 and
// kex v1 (plan D52, D53, D56). It uses the Go standard library only: crypto/hpke
// (RFC 9180, with the X-Wing KEM MLKEM768X25519 of draft-ietf-hpke-pq, HKDF-SHA256 and
// ChaCha20-Poly1305).
//
// It was written from the format text (docs/guide/formats.md) and reads only each case's
// key seed, public key, inputs and outputs. It does three things:
//
//  1. For every sealed box golden: rebuilds the key from its 32-byte seed, checks the public
//     key, opens the box (header 01 0003, enc, info "lunecrypto sealed box v1", AAD =
//     header || caller AAD) and checks the plaintext. Each verified golden is written to
//     "sealed_verified" (id and bytes), and the Rust test compares that list with the goldens.
//  2. For every kex golden: rebuilds the key, derives the key from the message with
//     info "lunecrypto kex v1" and Export(context, 32), and checks it equals the golden.
//     Each verified golden is written to "kex_verified".
//  3. Writes boxes and kex (message, key) pairs of its own, with Go's own randomness, for
//     fixed key seeds ("go_boxes", "go_kex"); the library must accept them. This section
//     differs on every run, by design.
//
// Run from this directory: go run . > ../oneshot_v1.out.json
//
// Any disagreement exits non-zero with a message and writes nothing.
package main

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const (
	goldensDir   = "../../goldens/"
	sealedInfo   = "lunecrypto sealed box v1"
	kexInfo      = "lunecrypto kex v1"
	encLen       = 1120
	tagLen       = 16
	noteTestData = "test data, not a secret; gitleaks:allow"
)

var header = []byte{0x01, 0x00, 0x03}

type sealedCase struct {
	ID        string `json:"id"`
	Seed      string `json:"seed"`
	Key       string `json:"key"`
	PublicKey string `json:"public_key"`
	AAD       string `json:"aad"`
	Plaintext string `json:"plaintext"`
	Box       string `json:"box"`
}

type kexCase struct {
	ID        string `json:"id"`
	Seed      string `json:"seed"`
	Key       string `json:"key"`
	PublicKey string `json:"public_key"`
	Context   string `json:"context"`
	Message   string `json:"message"`
	SharedKey string `json:"shared_key"`
}

type goldenFile[T any] struct {
	Format string `json:"format"`
	Cases  []T    `json:"cases"`
}

// The records written to the output; each is one line of JSON that carries the gitleaks note.
type verifiedBox struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
	AAD       string `json:"aad"`
	Plaintext string `json:"plaintext"`
	Box       string `json:"box"`
	Note      string `json:"note"`
}

type verifiedKex struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
	Context   string `json:"context"`
	Message   string `json:"message"`
	SharedKey string `json:"shared_key"`
	Note      string `json:"note"`
}

type goBox struct {
	KeySeed   string `json:"key_seed"`
	PublicKey string `json:"public_key"`
	AAD       string `json:"aad"`
	Plaintext string `json:"plaintext"`
	Box       string `json:"box"`
	Note      string `json:"note"`
}

type goKex struct {
	KeySeed   string `json:"key_seed"`
	PublicKey string `json:"public_key"`
	Context   string `json:"context"`
	Message   string `json:"message"`
	SharedKey string `json:"shared_key"`
	Note      string `json:"note"`
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "oneshot_v1: "+format+"\n", args...)
	os.Exit(1)
}

func unhex(label, text string) []byte {
	b, err := hex.DecodeString(text)
	if err != nil {
		fail("%s: not hex: %v", label, err)
	}
	return b
}

func load[T any](name, format string) []T {
	raw, err := os.ReadFile(goldensDir + name)
	if err != nil {
		fail("%v", err)
	}
	var file goldenFile[T]
	if err := json.Unmarshal(raw, &file); err != nil {
		fail("%s: %v", name, err)
	}
	if file.Format != format || len(file.Cases) == 0 {
		fail("%s: format %q with %d cases", name, file.Format, len(file.Cases))
	}
	return file.Cases
}

// privateKey rebuilds the X-Wing key from its 32-byte seed and checks the public key.
func privateKey(id, seedHex, publicHex string) hpke.PrivateKey {
	seed := unhex(id+" key", seedHex)
	if len(seed) != 32 {
		fail("%s: key seed of %d bytes", id, len(seed))
	}
	sk, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		fail("%s: NewPrivateKey: %v", id, err)
	}
	if got := hex.EncodeToString(sk.PublicKey().Bytes()); got != publicHex {
		fail("%s: the public key for the seed differs from the golden", id)
	}
	return sk
}

// openBox opens a sealed box v1 the way docs/guide/formats.md says.
func openBox(sk hpke.PrivateKey, box, aad []byte) ([]byte, error) {
	if len(box) < len(header)+encLen+tagLen {
		return nil, fmt.Errorf("box of %d bytes is too short", len(box))
	}
	if !bytes.Equal(box[:len(header)], header) {
		return nil, fmt.Errorf("header %x is not 010003", box[:len(header)])
	}
	enc, ct := box[len(header):len(header)+encLen], box[len(header)+encLen:]
	r, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(sealedInfo))
	if err != nil {
		return nil, err
	}
	fullAAD := append(append([]byte{}, header...), aad...)
	return r.Open(fullAAD, ct)
}

func sealBox(pk hpke.PublicKey, aad, plaintext []byte) []byte {
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(sealedInfo))
	if err != nil {
		fail("NewSender: %v", err)
	}
	fullAAD := append(append([]byte{}, header...), aad...)
	ct, err := s.Seal(fullAAD, plaintext)
	if err != nil {
		fail("Seal: %v", err)
	}
	if len(enc) != encLen {
		fail("enc of %d bytes", len(enc))
	}
	box := append(append(append([]byte{}, header...), enc...), ct...)
	if len(box) != len(plaintext)+len(header)+encLen+tagLen {
		fail("box of %d bytes for a plaintext of %d", len(box), len(plaintext))
	}
	return box
}

func kexRespond(sk hpke.PrivateKey, message, context []byte) ([]byte, error) {
	r, err := hpke.NewRecipient(message, sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(kexInfo))
	if err != nil {
		return nil, err
	}
	return r.Export(string(context), 32)
}

func kexInitiate(pk hpke.PublicKey, context []byte) (message, key []byte) {
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(kexInfo))
	if err != nil {
		fail("NewSender: %v", err)
	}
	key, err = s.Export(string(context), 32)
	if err != nil {
		fail("Export: %v", err)
	}
	return enc, key
}

// pattern is deterministic filler, different for each salt.
func pattern(n int, salt byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i*13) + salt
	}
	return out
}

// emit writes a JSON array, one record per line.
func emit(b *strings.Builder, name string, records []any, last bool) {
	fmt.Fprintf(b, "  %q: [\n", name)
	for i, r := range records {
		line, err := json.Marshal(r)
		if err != nil {
			fail("%v", err)
		}
		sep := ","
		if i == len(records)-1 {
			sep = ""
		}
		fmt.Fprintf(b, "    %s%s\n", line, sep)
	}
	b.WriteString("  ]")
	if !last {
		b.WriteString(",")
	}
	b.WriteString("\n")
}

func main() {
	var sealedVerified, kexVerified, boxes, pairs []any

	for _, c := range load[sealedCase]("sealed_box_v1.json", "sealed_box_v1") {
		sk := privateKey(c.ID, c.Key, c.PublicKey)
		plaintext, err := openBox(sk, unhex(c.ID+" box", c.Box), unhex(c.ID+" aad", c.AAD))
		if err != nil {
			fail("%s: the box does not open: %v", c.ID, err)
		}
		if hex.EncodeToString(plaintext) != c.Plaintext {
			fail("%s: the opened plaintext differs from the golden", c.ID)
		}
		sealedVerified = append(sealedVerified, verifiedBox{c.ID, c.PublicKey, c.AAD, c.Plaintext, c.Box, noteTestData})
	}

	for _, c := range load[kexCase]("kex_v1.json", "kex_v1") {
		sk := privateKey(c.ID, c.Key, c.PublicKey)
		key, err := kexRespond(sk, unhex(c.ID+" message", c.Message), unhex(c.ID+" context", c.Context))
		if err != nil {
			fail("%s: kex respond: %v", c.ID, err)
		}
		if hex.EncodeToString(key) != c.SharedKey {
			fail("%s: the derived key differs from the golden", c.ID)
		}
		kexVerified = append(kexVerified, verifiedKex{c.ID, c.PublicKey, c.Context, c.Message, c.SharedKey, noteTestData})
	}

	// Go's own boxes and kex pairs, for two fixed key seeds, with Go's own randomness.
	contexts := [][]byte{nil, []byte("lunecrypto example v1 | go | rust"), pattern(300, 7)}
	plaintexts := [][]byte{nil, []byte("sealed by Go"), pattern(1024, 1), []byte("héllo wörld ✓ 世界")}
	aads := [][]byte{nil, []byte("go aad"), pattern(16, 9), []byte("ünï")}
	for _, seedByte := range []byte{0x21, 0x42} {
		seed := bytes.Repeat([]byte{seedByte}, 32)
		sk, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
		if err != nil {
			fail("NewPrivateKey: %v", err)
		}
		pk := sk.PublicKey()
		for i, pt := range plaintexts {
			box := sealBox(pk, aads[i], pt)
			// Go opens its own box too, so a broken sealer cannot reach the output.
			if got, err := openBox(sk, box, aads[i]); err != nil || !bytes.Equal(got, pt) {
				fail("Go does not open its own box: %v", err)
			}
			boxes = append(boxes, goBox{hex.EncodeToString(seed), hex.EncodeToString(pk.Bytes()),
				hex.EncodeToString(aads[i]), hex.EncodeToString(pt), hex.EncodeToString(box), noteTestData})
		}
		for _, context := range contexts {
			message, key := kexInitiate(pk, context)
			if got, err := kexRespond(sk, message, context); err != nil || !bytes.Equal(got, key) {
				fail("Go does not agree with its own kex: %v", err)
			}
			pairs = append(pairs, goKex{hex.EncodeToString(seed), hex.EncodeToString(pk.Bytes()),
				hex.EncodeToString(context), hex.EncodeToString(message), hex.EncodeToString(key), noteTestData})
		}
	}

	var out strings.Builder
	out.WriteString("{\n  \"format\": \"oneshot_v1\",\n  \"reference\": \"oneshot_v1/main.go (Go standard library crypto/hpke)\",\n")
	emit(&out, "sealed_verified", sealedVerified, false)
	emit(&out, "kex_verified", kexVerified, false)
	emit(&out, "go_boxes", boxes, false)
	emit(&out, "go_kex", pairs, true)
	out.WriteString("}\n")
	if _, err := os.Stdout.WriteString(out.String()); err != nil {
		fail("%v", err)
	}
}
