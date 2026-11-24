// Task `secrets-and-errors`: handle secrets and the error type (Go).
//
// The same scenario as examples/secrets-and-errors/rust/main.rs: key types never print their
// bytes, errors have fixed numeric codes and messages, and the one error a caller gets from
// Open is ErrRejected, which says nothing about why.
//
// Secrets: every key and plaintext is wiped before the program ends. Nothing secret is
// printed: the only values printed are the "[redacted]" a key type prints for itself and the
// error code and message.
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
		fmt.Fprintln(os.Stderr, "secrets-and-errors:", err)
		os.Exit(1)
	}
}

func run() error {
	key, err := aead.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	// Wipe zeroes this value's own memory. It is best effort: the Go runtime may have copied
	// the value (stack growth, escape analysis) and the collector does not erase what it frees.
	defer key.Wipe()

	// A key type never prints its bytes, whatever the verb.
	if shown := fmt.Sprintf("%v %+v %#v %s", key, key, key, key); shown != "[redacted] [redacted] [redacted] [redacted]" {
		return fmt.Errorf("a key printed %q, expected only [redacted]", shown)
	}

	sealed, err := aead.Seal(key, []byte("hello"), nil)
	if err != nil {
		return fmt.Errorf("Seal: %w", err)
	}

	// Plaintexts are plain []byte: wipe them when done.
	plaintext, err := aead.Open(key, sealed, nil)
	if err != nil {
		return fmt.Errorf("Open: %w", err)
	}
	lunecrypto.Wipe(plaintext)

	// Errors have fixed numeric codes and messages. Open with the wrong aad is ErrRejected: a
	// wrong key, a wrong aad and a damaged box all give this one error, so do not try to tell
	// the causes apart, and do not retry with other inputs to find out.
	_, err = aead.Open(key, sealed, []byte("other aad"))
	if !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a wrong aad gave %v, expected ErrRejected", err)
	}
	var libraryError *lunecrypto.Error
	if !errors.As(err, &libraryError) {
		return fmt.Errorf("the error is not a *lunecrypto.Error: %v", err)
	}
	if libraryError.Code != 1 || libraryError.Error() != "rejected" {
		return fmt.Errorf("code %d, message %q; expected 1 and %q", libraryError.Code, libraryError.Error(), "rejected")
	}
	fmt.Printf("secrets-and-errors: ok (code %d: %s)\n", libraryError.Code, libraryError)
	return nil
}
