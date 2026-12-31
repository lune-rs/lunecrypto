// Task `authenticate-hmac-sha512`: authenticate a message with HMAC-SHA-512 (Go).
//
// The same scenario as examples/authenticate-hmac-sha512/rust/main.rs.
//
// Secrets: the key is wiped before the program ends and nothing secret is printed. A tag is
// never compared with == or bytes.Equal (not constant time): a received tag is checked with
// hmacsha512.Verify, which is.
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/mac/hmacsha512"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "authenticate-hmac-sha512:", err)
		os.Exit(1)
	}
}

func run() error {
	key, err := hmacsha512.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer key.Wipe()
	tag, err := hmacsha512.Compute(key, []byte("message"))
	if err != nil {
		return fmt.Errorf("Compute: %w", err)
	}
	received := tag.Bytes() // a tag travels as bytes next to the message

	// Check a received tag with Verify: constant time, and a truncated tag is refused.
	if err := hmacsha512.Verify(key, []byte("message"), received); err != nil {
		return fmt.Errorf("Verify: %w", err)
	}
	if err := hmacsha512.Verify(key, []byte("other"), received); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("another message gave %v, expected ErrRejected", err)
	}
	if err := hmacsha512.Verify(key, []byte("message"), received[:16]); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a truncated tag gave %v, expected ErrRejected", err)
	}
	fmt.Println("authenticate-hmac-sha512: ok")
	return nil
}
