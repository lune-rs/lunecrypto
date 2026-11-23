// Task `hash`: a fingerprint of data (Go).
//
// The same scenario as examples/hash/rust/main.rs. A digest is public: nothing here is secret
// and nothing is compared with == or bytes.Equal. Each digest is checked against the first four
// bytes of its published answer for "abc" (FIPS 180-4, FIPS 202, the BLAKE3 paper), which also
// shows that the four algorithms give different digests and that "abd" differs from "abc".
package main

import (
	"fmt"
	"os"

	"lunecrypto/go/hash"
	"lunecrypto/go/hash/blake3"
	"lunecrypto/go/hash/sha256"
	"lunecrypto/go/hash/sha3256"
	"lunecrypto/go/hash/sha512"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "hash:", err)
		os.Exit(1)
	}
}

// prefix is the first four bytes of a digest in hex, for display and for known answers.
func prefix(digest []byte) string { return fmt.Sprintf("%x", digest[:4]) }

func expect(what string, digest []byte, want string) error {
	if got := prefix(digest); got != want {
		return fmt.Errorf("%s starts with %s, expected %s", what, got, want)
	}
	return nil
}

func run() error {
	data := []byte("abc")
	digest := hash.Digest(data) // the default: SHA-256, 32 bytes
	explicit := sha256.Digest(data)
	other := hash.Digest([]byte("abd"))
	wide := sha512.Digest(data) // 64 bytes
	sha3 := sha3256.Digest(data)
	b3 := blake3.Digest(data)

	for _, c := range []struct {
		what   string
		digest []byte
		want   string
	}{
		{"sha-256", digest[:], "ba7816bf"},
		{"sha-256 (explicit)", explicit[:], "ba7816bf"},
		{"sha-512", wide[:], "ddaf35a1"},
		{"sha3-256", sha3[:], "3a985da7"},
		{"blake3", b3[:], "6437b3ac"},
	} {
		if err := expect(c.what, c.digest, c.want); err != nil {
			return err
		}
	}
	if prefix(other[:]) == "ba7816bf" {
		return fmt.Errorf(`"abd" has the digest of "abc"`)
	}
	// A prefix of a digest, for display: the first four bytes.
	fmt.Println("hash: sha-256 starts with", prefix(digest[:]))
	fmt.Println("hash: ok")
	return nil
}
