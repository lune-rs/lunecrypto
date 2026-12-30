// Command pairing_v1 is an independent reference for lunecrypto's pairing message v1
// (suite 0x0006). It uses the Go standard library only.
//
// It was written from the format text (docs/guide/formats.md, "Pairing message v1") and
// RFC 9180, and shares no code with the Rust crates. Go's crypto/hpke has no PSK mode, so
// the RFC 9180 section 5.1 key schedule and section 5.3 export are written here over
// crypto/hkdf, and ML-KEM-1024 is crypto/mlkem.
//
//  1. It first checks its own key schedule: every mode-1 (mode_psk) entry of the vendored
//     RFC 9180 test vectors (all 32: exporter secret, key, base nonce and every export),
//     and, in mode 0, its result for this suite (ML-KEM-1024, HKDF-SHA384, AES-256-GCM)
//     against crypto/hpke.
//  2. For every golden of ../../goldens/pairing_v1.json: rebuilds the key from its 64-byte
//     seed, checks the public key and the message header, decapsulates, derives the six
//     exports and the two tags and compares each with the golden. The values it computed are
//     written to "verified", and the Rust test compares that list with the goldens.
//  3. Writes exchanges of its own, one per kind, with Go's own encapsulation randomness, to
//     "exchanges"; the Rust responder must accept them. This section differs on every run.
//
// Run from this directory:
//
//	go run . > ../pairing_v1.out.json.tmp && mv ../pairing_v1.out.json.tmp ../pairing_v1.out.json
//
// Any disagreement exits non-zero with a message and writes nothing.
package main

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"os"
	"strings"
)

const (
	goldenPath  = "../../goldens/pairing_v1.json"
	rfcPath     = "../../vectors/hpke-rfc9180/test-vectors.json"
	rfcPSKCount = 32

	kemMLKEM1024 = 0x0042
	kdfSHA384    = 0x0002
	aeadAES256   = 0x0002

	modeBase = 0x00
	modePSK  = 0x01

	encLen     = 1568
	messageLen = 4 + encLen

	labelPrefix = "lunecrypto pairing v1"
	noteTest    = "test data, not a secret; gitleaks:allow"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "pairing_v1: "+format+"\n", args...)
	os.Exit(1)
}

func must[T any](v T, err error) T {
	if err != nil {
		fail("%v", err)
	}
	return v
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func i2osp2(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }

func unhex(label, text string) []byte {
	b, err := hex.DecodeString(text)
	if err != nil {
		fail("%s: not hex: %v", label, err)
	}
	return b
}

// ---- RFC 9180 key schedule --------------------------------------------------------------

type suite struct {
	newHash func() hash.Hash
	id      []byte // suite_id = "HPKE" || kem_id || kdf_id || aead_id
}

func newSuite(newHash func() hash.Hash, kem, kdf, aead int) suite {
	return suite{newHash, cat([]byte("HPKE"), i2osp2(kem), i2osp2(kdf), i2osp2(aead))}
}

func (s suite) labeledExtract(salt []byte, label string, ikm []byte) []byte {
	return must(hkdf.Extract(s.newHash, cat([]byte("HPKE-v1"), s.id, []byte(label), ikm), salt))
}

func (s suite) labeledExpand(prk []byte, label string, info []byte, n int) []byte {
	full := cat(i2osp2(n), []byte("HPKE-v1"), s.id, []byte(label), info)
	return must(hkdf.Expand(s.newHash, prk, string(full), n))
}

type context struct {
	s                       suite
	exporterSecret, key, iv []byte
}

// schedule is KeySchedule(mode, shared_secret, info, psk, psk_id) of section 5.1.
func (s suite) schedule(mode byte, sharedSecret, info, psk, pskID []byte, nk, nn int) context {
	ksc := cat([]byte{mode},
		s.labeledExtract(nil, "psk_id_hash", pskID),
		s.labeledExtract(nil, "info_hash", info))
	secret := s.labeledExtract(sharedSecret, "secret", psk)
	c := context{s: s, exporterSecret: s.labeledExpand(secret, "exp", ksc, s.newHash().Size())}
	if nk > 0 {
		c.key = s.labeledExpand(secret, "key", ksc, nk)
		c.iv = s.labeledExpand(secret, "base_nonce", ksc, nn)
	}
	return c
}

// export is Context.Export(exporter_context, L) of section 5.3.
func (c context) export(exporterContext []byte, n int) []byte {
	return c.s.labeledExpand(c.exporterSecret, "sec", exporterContext, n)
}

// ---- Self-checks ------------------------------------------------------------------------

type rfcVector struct {
	Mode           int    `json:"mode"`
	KemID          int    `json:"kem_id"`
	KdfID          int    `json:"kdf_id"`
	AeadID         int    `json:"aead_id"`
	Info           string `json:"info"`
	Psk            string `json:"psk"`
	PskID          string `json:"psk_id"`
	SharedSecret   string `json:"shared_secret"`
	ExporterSecret string `json:"exporter_secret"`
	Key            string `json:"key"`
	BaseNonce      string `json:"base_nonce"`
	Exports        []struct {
		ExporterContext string `json:"exporter_context"`
		L               int    `json:"L"`
		ExportedValue   string `json:"exported_value"`
	} `json:"exports"`
}

// checkRFC reproduces every mode-1 entry of the vendored RFC 9180 vectors.
func checkRFC() {
	var vectors []rfcVector
	if err := json.Unmarshal(must(os.ReadFile(rfcPath)), &vectors); err != nil {
		fail("%s: %v", rfcPath, err)
	}
	hashes := map[int]func() hash.Hash{1: sha256.New, 2: sha512.New384, 3: sha512.New}
	n := 0
	for i, v := range vectors {
		if v.Mode != modePSK {
			continue
		}
		newHash, ok := hashes[v.KdfID]
		if !ok {
			fail("RFC vector %d: KDF %d", i, v.KdfID)
		}
		nk, nn := 0, 0
		if v.AeadID != 0xffff {
			nk, nn = len(unhex("key", v.Key)), len(unhex("base_nonce", v.BaseNonce))
		}
		c := newSuite(newHash, v.KemID, v.KdfID, v.AeadID).schedule(modePSK,
			unhex("shared_secret", v.SharedSecret), unhex("info", v.Info),
			unhex("psk", v.Psk), unhex("psk_id", v.PskID), nk, nn)
		if hex.EncodeToString(c.exporterSecret) != v.ExporterSecret ||
			hex.EncodeToString(c.key) != v.Key || hex.EncodeToString(c.iv) != v.BaseNonce ||
			len(v.Exports) == 0 {
			fail("RFC vector %d: the key schedule differs", i)
		}
		for _, e := range v.Exports {
			if hex.EncodeToString(c.export(unhex("exporter_context", e.ExporterContext), e.L)) != e.ExportedValue {
				fail("RFC vector %d: an export differs", i)
			}
		}
		n++
	}
	if n != rfcPSKCount {
		fail("%d mode-1 entries in the RFC 9180 vectors, want %d", n, rfcPSKCount)
	}
}

func pairingSuite() suite { return newSuite(sha512.New384, kemMLKEM1024, kdfSHA384, aeadAES256) }

// checkBaseMode compares the schedule, in mode 0, with crypto/hpke for this suite.
func checkBaseMode() {
	dk := must(mlkem.NewDecapsulationKey1024(bytes.Repeat([]byte{0x5a}, mlkem.SeedSize)))
	recipient := must(hpke.NewMLKEMPrivateKey(dk))
	for _, c := range []struct {
		info, ctx []byte
		n         int
	}{
		{nil, []byte("a"), 32},
		{[]byte("info"), []byte("lunecrypto pairing v1 saved key"), 48},
		{bytes.Repeat([]byte{7}, 1000), bytes.Repeat([]byte{9}, 100), 32},
	} {
		enc, sender, err := hpke.NewSender(recipient.PublicKey(), hpke.HKDFSHA384(), hpke.AES256GCM(), c.info)
		if err != nil {
			fail("NewSender: %v", err)
		}
		want := must(sender.Export(string(c.ctx), c.n))
		ss := must(dk.Decapsulate(enc))
		got := pairingSuite().schedule(modeBase, ss, c.info, nil, nil, 32, 12).export(c.ctx, c.n)
		if !bytes.Equal(got, want) {
			fail("the mode-0 schedule differs from crypto/hpke")
		}
	}
}

// ---- The pairing format -----------------------------------------------------------------

// record is one exchange, in the shape of a golden.
type record struct {
	ID               string `json:"id"`
	Kind             int    `json:"kind"`
	ResponderKeySeed string `json:"responder_key_seed"`
	PublicKey        string `json:"public_key"`
	Psk              string `json:"psk"`
	PskID            string `json:"psk_id"`
	Context          string `json:"context"`
	Message          string `json:"message"`
	TranscriptHash   string `json:"transcript_hash"`
	InitiatorKey     string `json:"initiator_key"`
	ResponderKey     string `json:"responder_key"`
	InitiatorTag     string `json:"initiator_tag"`
	ResponderTag     string `json:"responder_tag"`
	ComparisonSecret string `json:"comparison_secret"`
	SavedKey         string `json:"saved_key"`
	Note             string `json:"note"`
}

func header(kind int) []byte { return []byte{0x01, 0x00, 0x06, byte(kind)} }

func info(kind int, ctx []byte) []byte {
	return cat([]byte(labelPrefix), header(kind), ctx)
}

// derive fills the six derived values of r from the KEM shared secret.
func derive(r *record, ss []byte) {
	psk := unhex(r.ID+" psk", r.Psk)
	pskID := unhex(r.ID+" psk_id", r.PskID)
	ctx := unhex(r.ID+" context", r.Context)
	th := unhex(r.ID+" transcript_hash", r.TranscriptHash)
	if len(psk) != 48 || len(pskID) < 1 || len(pskID) > 255 || len(ctx) > 65000 || len(th) != 64 {
		fail("%s: an input has a length the format does not allow", r.ID)
	}
	c := pairingSuite().schedule(modePSK, ss, info(r.Kind, ctx), psk, pskID, 32, 12)
	x := func(label string, n int) []byte {
		return c.export(cat([]byte(labelPrefix+" "), []byte(label), th), n)
	}
	tag := func(key []byte) string {
		m := hmac.New(sha256.New, key)
		m.Write(th)
		return hex.EncodeToString(m.Sum(nil))
	}
	r.InitiatorKey = hex.EncodeToString(x("initiator key", 32))
	r.ResponderKey = hex.EncodeToString(x("responder key", 32))
	r.InitiatorTag = tag(x("initiator confirmation", 32))
	r.ResponderTag = tag(x("responder confirmation", 32))
	r.ComparisonSecret = hex.EncodeToString(x("comparison secret", 32))
	r.SavedKey = hex.EncodeToString(x("saved key", 48))
	r.Note = noteTest
}

func privateKey(id, seedHex string) *mlkem.DecapsulationKey1024 {
	seed := unhex(id+" seed", seedHex)
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		fail("%s: key seed: %v", id, err)
	}
	return dk
}

// verify recomputes one golden as the responder and compares every output.
func verify(g record) record {
	if g.Kind != 1 && g.Kind != 2 {
		fail("%s: kind %d", g.ID, g.Kind)
	}
	dk := privateKey(g.ID, g.ResponderKeySeed)
	message := unhex(g.ID+" message", g.Message)
	if len(message) != messageLen || !bytes.Equal(message[:4], header(g.Kind)) {
		fail("%s: the message length or header differs from the format", g.ID)
	}
	ss, err := dk.Decapsulate(message[4:])
	if err != nil {
		fail("%s: decapsulate: %v", g.ID, err)
	}
	got := g
	got.PublicKey = hex.EncodeToString(dk.EncapsulationKey().Bytes())
	derive(&got, ss)
	want := g
	want.Note = noteTest
	if got != want {
		fail("%s: the recomputed values differ from the golden", g.ID)
	}
	return got
}

// exchange is an exchange of Go's own: Go initiates, with its own randomness.
func exchange(id string, kind int, seed, psk, pskID, ctx []byte, label string) record {
	dk := must(mlkem.NewDecapsulationKey1024(seed))
	ek := dk.EncapsulationKey()
	ss, enc := ek.Encapsulate()
	th := sha512.Sum512([]byte(label))
	r := record{
		ID:               id,
		Kind:             kind,
		ResponderKeySeed: hex.EncodeToString(seed),
		PublicKey:        hex.EncodeToString(ek.Bytes()),
		Psk:              hex.EncodeToString(psk),
		PskID:            hex.EncodeToString(pskID),
		Context:          hex.EncodeToString(ctx),
		Message:          hex.EncodeToString(cat(header(kind), enc)),
		TranscriptHash:   hex.EncodeToString(th[:]),
	}
	derive(&r, ss)
	// Go checks its own message as the responder before writing it.
	return verify(r)
}

// emit writes a JSON array, one record per line.
func emit(b *strings.Builder, name string, records []record, last bool) {
	fmt.Fprintf(b, "  %q: [\n", name)
	for i, r := range records {
		line := must(json.Marshal(r))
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
	checkRFC()
	checkBaseMode()

	var file struct {
		Format string   `json:"format"`
		Cases  []record `json:"cases"`
	}
	if err := json.Unmarshal(must(os.ReadFile(goldenPath)), &file); err != nil {
		fail("%s: %v", goldenPath, err)
	}
	if file.Format != "pairing_v1" || len(file.Cases) == 0 {
		fail("%s: format %q with %d cases", goldenPath, file.Format, len(file.Cases))
	}
	var verified []record
	for _, g := range file.Cases {
		verified = append(verified, verify(g))
	}

	first := exchange("go-first", 1,
		bytes.Repeat([]byte{0x31}, mlkem.SeedSize), bytes.Repeat([]byte{0x41}, 48),
		[]byte("go-device"), []byte("lunecrypto example v1 | go"), "go first transcript")
	reconnect := exchange("go-reconnect", 2,
		bytes.Repeat([]byte{0x32}, mlkem.SeedSize), unhex("go-first saved_key", first.SavedKey),
		bytes.Repeat([]byte{0x67}, 255), nil, "go reconnect transcript")

	var out strings.Builder
	out.WriteString("{\n  \"format\": \"pairing_v1\",\n  \"reference\": \"pairing_v1/main.go (Go standard library: crypto/mlkem, crypto/hkdf, own RFC 9180 PSK schedule)\",\n")
	emit(&out, "verified", verified, false)
	emit(&out, "exchanges", []record{first, reconnect}, true)
	out.WriteString("}\n")
	if _, err := os.Stdout.WriteString(out.String()); err != nil {
		fail("%v", err)
	}
}
