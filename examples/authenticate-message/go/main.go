// Task `authenticate-message`: prove a message came from a holder of a shared key (Go).
//
// The same scenario as examples/authenticate-message/rust/main.rs.
//
// Secrets: the key is wiped before the program ends and nothing secret is printed. A tag is
// never compared with == or bytes.Equal (not constant time): a received tag is checked with
// mac.Verify, which is.
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/mac"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "authenticate-message:", err)
		os.Exit(1)
	}
}

func run() error {
	key, err := mac.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer key.Wipe()
	tag, err := mac.Compute(key, []byte("message"))
	if err != nil {
		return fmt.Errorf("Compute: %w", err)
	}
	received := tag.Bytes() // a tag travels as bytes next to the message

	// Check a received tag with Verify: constant time, and a truncated tag is refused.
	if err := mac.Verify(key, []byte("message"), received); err != nil {
		return fmt.Errorf("Verify: %w", err)
	}
	if err := mac.Verify(key, []byte("other"), received); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("another message gave %v, expected ErrRejected", err)
	}
	if err := mac.Verify(key, []byte("message"), received[:16]); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a truncated tag gave %v, expected ErrRejected", err)
	}
	fmt.Println("authenticate-message: ok")
	return nil
}
