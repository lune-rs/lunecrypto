// Task `encrypt-aes-gcm`: AES-256-GCM, for protocols that name it (Go).
//
// The same scenario as examples/encrypt-aes-gcm/rust/main.rs. One key must seal at most 2^32
// messages (random 96-bit nonces): retire it before then.
//
// Secrets: the keys and the opened plaintext are wiped before the program ends and nothing
// secret is printed. The plaintext is not compared with bytes.Equal: a successful Open already
// proves the box is authentic, so only the (public) length is checked.
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/aead/aes256gcm"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "encrypt-aes-gcm:", err)
		os.Exit(1)
	}
}

func run() error {
	key, err := aes256gcm.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer key.Wipe()
	message := []byte("attack at dawn")
	defer lunecrypto.Wipe(message)

	sealed, err := aes256gcm.Seal(key, message, []byte("example record 1"))
	if err != nil {
		return fmt.Errorf("Seal: %w", err)
	}
	opened, err := aes256gcm.Open(key, sealed, []byte("example record 1"))
	if err != nil {
		return fmt.Errorf("Open: %w", err)
	}
	defer lunecrypto.Wipe(opened)
	if len(opened) != len(message) {
		return fmt.Errorf("opened %d bytes, expected %d", len(opened), len(message))
	}

	// A box sealed with the default suite is refused: the suite id is in the header.
	defaultKey, err := aead.GenerateKey()
	if err != nil {
		return fmt.Errorf("aead.GenerateKey: %w", err)
	}
	defer defaultKey.Wipe()
	other, err := aead.Seal(defaultKey, message, []byte("example record 1"))
	if err != nil {
		return fmt.Errorf("aead.Seal: %w", err)
	}
	if _, err := aes256gcm.Open(key, other, []byte("example record 1")); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a box of the default suite gave %v, expected ErrRejected", err)
	}
	fmt.Println("encrypt-aes-gcm: ok")
	return nil
}
