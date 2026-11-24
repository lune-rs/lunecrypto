// Task `encrypt`: encrypt and authenticate data with the default suite (Go).
//
// The same scenario as examples/encrypt/rust/main.rs: generate a key, seal, open, and see that
// a changed aad is refused. Every call returns an error; this example checks every one and
// exits non-zero on the first failure.
//
// Secrets: the key and the opened plaintext are wiped before the program ends, and nothing
// secret is printed. The plaintext is not compared with bytes.Equal: a successful Open already
// proves the box is authentic, so only the (public) length is checked.
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "encrypt:", err)
		os.Exit(1)
	}
}

func run() error {
	// A fresh random key. Keep it somewhere protected; never log it.
	key, err := aead.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer key.Wipe()

	// The aad is authenticated but not stored: Open needs the same value.
	message := []byte("attack at dawn")
	defer lunecrypto.Wipe(message)
	sealed, err := aead.Seal(key, message, []byte("example record 1"))
	if err != nil {
		return fmt.Errorf("Seal: %w", err)
	}

	// Open returns the plaintext as a plain []byte: wipe it when done.
	opened, err := aead.Open(key, sealed, []byte("example record 1"))
	if err != nil {
		return fmt.Errorf("Open: %w", err)
	}
	defer lunecrypto.Wipe(opened)
	if len(opened) != len(message) {
		return fmt.Errorf("opened %d bytes, expected %d", len(opened), len(message))
	}

	// Any change (wrong key, wrong aad, damaged box) is ErrRejected and nothing more.
	if _, err := aead.Open(key, sealed, []byte("example record 2")); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a wrong aad gave %v, expected ErrRejected", err)
	}
	fmt.Printf("encrypt: ok (%d byte box)\n", len(sealed))
	return nil
}
