// Command sign_mac_v1 is the independent reference for ML-DSA-44, ES256, HMAC-SHA-512 and
// HMAC-SHA-1: the Go standard library only (crypto/mldsa, crypto/ecdsa, crypto/hmac).
//
//	go run .              writes the reference values (fixed keys and messages) to stdout
//	go run . check FILE   checks every line of goldens/sign_mac_cross_language_v1.txt
//
// The first output is committed as ../sign_mac_v1.out.json and is the same on every run:
// ML-DSA-44 signs with SignDeterministic and ES256 with a nil random source (RFC 6979).
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"os"
	"strings"
)

// note marks each case line of the output for the repository's secret scan: every value in this
// file comes from the fixed filler of this program and protects nothing.
const note = "public test value, gitleaks:allow"

type hmacCase struct {
	ID   string `json:"id"`
	Alg  string `json:"alg"`
	Key  string `json:"key"`
	Data string `json:"data"`
	Tag  string `json:"tag"`
	Note string `json:"note"`
}

type mldsaCase struct {
	ID           string `json:"id"`
	Seed         string `json:"seed"`
	VerifyingKey string `json:"verifying_key"`
	Message      string `json:"message"`
	Signature    string `json:"signature"`
	Note         string `json:"note"`
}

type es256Case struct {
	ID           string `json:"id"`
	SigningKey   string `json:"signing_key"`
	VerifyingKey string `json:"verifying_key"`
	Message      string `json:"message"`
	Signature    string `json:"signature"`
	HighS        bool   `json:"high_s"`
	Note         string `json:"note"`
}

type derSignature struct {
	R, S *big.Int
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "sign_mac_v1: "+format+"\n", a...)
	os.Exit(1)
}

func must[T any](v T, err error) T {
	if err != nil {
		fail("%v", err)
	}
	return v
}

// fill is deterministic filler: byte i is (i*7 + salt) mod 256.
func fill(n, salt int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + salt)
	}
	return b
}

func hmacTag(alg string, key, data []byte) []byte {
	var h func() hash.Hash
	switch alg {
	case "sha512":
		h = sha512.New
	case "sha1":
		h = sha1.New
	default:
		fail("unknown hmac %q", alg)
	}
	m := hmac.New(h, key)
	m.Write(data)
	return m.Sum(nil)
}

func hmacCases() []hmacCase {
	var out []hmacCase
	for _, alg := range []string{"sha512", "sha1"} {
		size := 64
		if alg == "sha1" {
			size = 20
		}
		for _, c := range []struct {
			id        string
			key, data []byte
		}{
			{"empty-data", fill(size, 1), nil},
			{"jefe", []byte("Jefe"), []byte("what do ya want for nothing?")},
			{"one-byte-key", []byte{0x5a}, fill(64, 3)},
			{"long-key", fill(131, 5), fill(200, 7)},
			{"counter", fill(size, 9), []byte{0, 0, 0, 0, 0, 0, 0, 1}},
		} {
			out = append(out, hmacCase{
				ID:   c.id,
				Alg:  alg,
				Key:  hex.EncodeToString(c.key),
				Data: hex.EncodeToString(c.data),
				Tag:  hex.EncodeToString(hmacTag(alg, c.key, c.data)),
				Note: note,
			})
		}
	}
	return out
}

func mldsaCases() []mldsaCase {
	var out []mldsaCase
	a, b := bytes.Repeat([]byte{0x11}, mldsa.PrivateKeySize), fill(mldsa.PrivateKeySize, 2)
	for _, c := range []struct {
		id        string
		seed, msg []byte
	}{
		{"empty-msg", a, nil},
		{"short-msg", a, []byte("lunecrypto ML-DSA-44 reference")},
		{"other-key", b, fill(300, 11)},
	} {
		sk := must(mldsa.NewPrivateKey(mldsa.MLDSA44(), c.seed))
		sig := must(sk.SignDeterministic(c.msg, nil))
		if err := mldsa.Verify(sk.PublicKey(), c.msg, sig, nil); err != nil {
			fail("%s: the signature does not verify: %v", c.id, err)
		}
		out = append(out, mldsaCase{
			ID:           c.id,
			Seed:         hex.EncodeToString(c.seed),
			VerifyingKey: hex.EncodeToString(sk.PublicKey().Bytes()),
			Message:      hex.EncodeToString(c.msg),
			Signature:    hex.EncodeToString(sig),
			Note:         note,
		})
	}
	return out
}

func parseDER(sig []byte) derSignature {
	var d derSignature
	rest := must(asn1.Unmarshal(sig, &d))
	if len(rest) != 0 {
		fail("bytes after a signature")
	}
	return d
}

func isHigh(s *big.Int) bool {
	half := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	return s.Cmp(half) > 0
}

func es256Cases() []es256Case {
	var out []es256Case
	// Two scalars below the order (their first byte is small).
	a := fill(32, 0x21)
	a[0] = 0x01
	b := bytes.Repeat([]byte{0x42}, 32)
	type input struct {
		id     string
		d, msg []byte
	}
	inputs := []input{{"empty-msg", a, nil}}
	for i := 0; i < 5; i++ {
		inputs = append(inputs, input{fmt.Sprintf("msg-%d", i), a, []byte(fmt.Sprintf("lunecrypto ES256 reference %d", i))})
	}
	inputs = append(inputs, input{"other-key", b, fill(300, 13)})
	var high, low bool
	for _, in := range inputs {
		sk := must(ecdsa.ParseRawPrivateKey(elliptic.P256(), in.d))
		digest := sha256.Sum256(in.msg)
		sig := must(sk.Sign(nil, digest[:], crypto.SHA256))
		if !ecdsa.VerifyASN1(&sk.PublicKey, digest[:], sig) {
			fail("%s: the signature does not verify", in.id)
		}
		h := isHigh(parseDER(sig).S)
		high, low = high || h, low || !h
		out = append(out, es256Case{
			ID:           in.id,
			SigningKey:   hex.EncodeToString(in.d),
			VerifyingKey: hex.EncodeToString(must(sk.PublicKey.Bytes())),
			Message:      hex.EncodeToString(in.msg),
			Signature:    hex.EncodeToString(sig),
			HighS:        h,
			Note:         note,
		})
	}
	// Go does not normalize s, so both forms normally occur; if one is missing, add it by
	// replacing s with n - s.
	if !high || !low {
		other := out[0]
		d := parseDER(must(hex.DecodeString(other.Signature)))
		d.S = new(big.Int).Sub(elliptic.P256().Params().N, d.S)
		other.ID = "negated-s"
		other.Signature = hex.EncodeToString(must(asn1.Marshal(d)))
		other.HighS = !other.HighS
		out = append(out, other)
	}
	return out
}

// emit writes one array of the output, one case per line.
func emit[T any](out *strings.Builder, name string, cases []T, last bool) {
	fmt.Fprintf(out, "  %q: [\n", name)
	for i, c := range cases {
		comma := ","
		if i == len(cases)-1 {
			comma = ""
		}
		fmt.Fprintf(out, "    %s%s\n", must(json.Marshal(c)), comma)
	}
	if last {
		out.WriteString("  ]\n")
	} else {
		out.WriteString("  ],\n")
	}
}

func generate() {
	var out strings.Builder
	out.WriteString("{\n")
	fmt.Fprintf(&out, "  %q: %q,\n", "format", "sign_mac_v1")
	fmt.Fprintf(&out, "  %q: %q,\n", "reference", "sign_mac_v1/main.go (Go standard library: crypto/mldsa, crypto/ecdsa, crypto/hmac)")
	fmt.Fprintf(&out, "  %q: %q,\n", "order", hex.EncodeToString(elliptic.P256().Params().N.FillBytes(make([]byte, 32))))
	emit(&out, "hmac", hmacCases(), false)
	emit(&out, "mldsa44", mldsaCases(), false)
	emit(&out, "es256", es256Cases(), true)
	out.WriteString("}\n")
	if _, err := os.Stdout.WriteString(out.String()); err != nil {
		fail("%v", err)
	}
}

// ---- check mode -------------------------------------------------------------------------------

var errRefused = errors.New("refused")

func arg(token string) ([]byte, error) {
	if token == "-" {
		return nil, nil
	}
	return hex.DecodeString(token)
}

// answer is what Go's standard library says for one deterministic line, in the file's
// expectation syntax. The one rule that is lunecrypto's and not the algorithm's is applied
// here: an HMAC key of no bytes is refused (crypto/hmac accepts it).
func answer(op string, args [][]byte) (string, error) {
	want := func(n int) error {
		if len(args) != n {
			return fmt.Errorf("%s: %d arguments, want %d", op, len(args), n)
		}
		return nil
	}
	status := func(ok bool) string {
		if ok {
			return "OK"
		}
		return "ERR:1"
	}
	switch op {
	case "mac_hmac_sha512_compute", "mac_legacy_hmac_sha1_compute":
		if err := want(2); err != nil {
			return "", err
		}
		if len(args[0]) == 0 {
			return "ERR:1", nil
		}
		return hex.EncodeToString(hmacTag(hmacAlg(op), args[0], args[1])), nil
	case "mac_hmac_sha512_verify", "mac_legacy_hmac_sha1_verify":
		if err := want(3); err != nil {
			return "", err
		}
		return status(len(args[0]) != 0 && hmac.Equal(hmacTag(hmacAlg(op), args[0], args[1]), args[2])), nil
	case "sign_mldsa44_verifying_key":
		if err := want(1); err != nil {
			return "", err
		}
		sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), args[0])
		if err != nil {
			return "ERR:1", nil
		}
		return hex.EncodeToString(sk.PublicKey().Bytes()), nil
	case "sign_mldsa44_verify":
		if err := want(3); err != nil {
			return "", err
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), args[0])
		if err != nil {
			return "ERR:1", nil
		}
		return status(mldsa.Verify(pk, args[1], args[2], nil) == nil), nil
	case "sign_ecdsa_p256_signing_key_import":
		if err := want(1); err != nil {
			return "", err
		}
		_, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), args[0])
		return status(err == nil), nil
	case "sign_ecdsa_p256_verifying_key_import":
		if err := want(1); err != nil {
			return "", err
		}
		_, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), args[0])
		return status(err == nil), nil
	case "sign_ecdsa_p256_verifying_key":
		if err := want(1); err != nil {
			return "", err
		}
		sk, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), args[0])
		if err != nil {
			return "ERR:1", nil
		}
		pub, err := sk.PublicKey.Bytes()
		if err != nil {
			return "", err
		}
		return hex.EncodeToString(pub), nil
	case "sign_ecdsa_p256_verify":
		if err := want(3); err != nil {
			return "", err
		}
		pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), args[0])
		if err != nil {
			return "ERR:1", nil
		}
		digest := sha256.Sum256(args[1])
		return status(ecdsa.VerifyASN1(pk, digest[:], args[2])), nil
	}
	return "", fmt.Errorf("unknown op %q", op)
}

func hmacAlg(op string) string {
	if strings.HasPrefix(op, "mac_legacy_") {
		return "sha1"
	}
	return "sha512"
}

func checkLine(line string) (skipped bool, err error) {
	tokens := strings.Split(line, " ")
	if len(tokens) < 3 {
		return false, errRefused
	}
	op, expect := tokens[0], tokens[len(tokens)-1]
	// A round trip draws its own keys: there is nothing to compare. The other runners run it.
	if op == "rt_sign_mldsa44" || op == "rt_sign_ecdsa_p256" {
		return true, nil
	}
	var args [][]byte
	for _, token := range tokens[2 : len(tokens)-1] {
		b, err := arg(token)
		if err != nil {
			return false, err
		}
		args = append(args, b)
	}
	got, err := answer(op, args)
	if err != nil {
		return false, err
	}
	// An empty output is written '-'.
	if got == "" {
		got = "-"
	}
	if got != expect {
		return false, fmt.Errorf("Go says %.24s, the file says %.24s", got, expect)
	}
	return false, nil
}

func check(path string) {
	f := must(os.Open(path))
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	var checked, skipped, failed int
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		rt, err := checkLine(line)
		switch {
		case err != nil:
			failed++
			fmt.Fprintf(os.Stderr, "FAIL %.60s: %v\n", line, err)
		case rt:
			skipped++
		default:
			checked++
		}
	}
	if err := scanner.Err(); err != nil {
		fail("%v", err)
	}
	fmt.Printf("checked %d lines (%d round-trip lines have nothing to compare)\n", checked, skipped)
	if failed != 0 || checked == 0 {
		fail("%d line(s) failed", failed)
	}
}

func main() {
	switch {
	case len(os.Args) == 1:
		generate()
	case len(os.Args) == 3 && os.Args[1] == "check":
		check(os.Args[2])
	default:
		fail("usage: sign_mac_v1 [check <file>]")
	}
}
