// Task `hash-password`: store a password, then check login attempts against it (Go).
//
// The same scenario as examples/hash-password/rust/main.rs. The stored value is an ASCII PHC
// string that holds the salt and the costs.
//
// Secrets: the passwords are []byte wiped before the program ends; nothing secret is printed.
// A password is never compared, only passed to password.Verify. The stored string is not secret,
// so checking its prefix with strings.HasPrefix is fine.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/password"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "hash-password:", err)
		os.Exit(1)
	}
}

func run() error {
	attempt := []byte("correct horse battery staple") // from a form field, in real code
	defer lunecrypto.Wipe(attempt)
	wrong := []byte("Correct horse battery staple")
	defer lunecrypto.Wipe(wrong)

	// At sign-up: hash, and store the returned string (ASCII) with the user record.
	stored, err := password.Hash(attempt)
	if err != nil {
		return fmt.Errorf("Hash: %w", err)
	}
	if !strings.HasPrefix(stored, "$argon2id$v=19$m=19456,t=2,p=1$") {
		return fmt.Errorf("unexpected PHC string %q", stored)
	}

	// At login: verify the attempt against the stored string.
	if err := password.Verify(attempt, stored); err != nil {
		return fmt.Errorf("Verify: %w", err)
	}
	if err := password.Verify(wrong, stored); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a wrong password gave %v, expected ErrRejected", err)
	}

	// A stored string that is malformed, another algorithm or too costly is refused the same
	// way, before any hashing.
	argon2i := strings.Replace(stored, "$argon2id$", "$argon2i$", 1)
	if err := password.Verify(attempt, argon2i); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("another algorithm gave %v, expected ErrRejected", err)
	}
	fmt.Println("hash-password: ok")
	return nil
}
