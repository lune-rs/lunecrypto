// Task `sign-mldsa44`: sign a message with ML-DSA-44, for a protocol that names it, such as a
// passkey with COSE algorithm -48 (Go). It is the smallest and weakest ML-DSA parameter set.
//
// The same scenario as examples/sign-mldsa44/rust/main.rs.
//
// Secrets: the signing key is wiped before the program ends and nothing secret is printed.
// Signatures and verifying keys are public; the one comparison of two signatures (bytes.Equal)
// is of public values, to show that signing is hedged.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/sign/mldsa44"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sign-mldsa44:", err)
		os.Exit(1)
	}
}

func run() error {
	key, err := mldsa44.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer key.Wipe()
	verifyingKey := key.VerifyingKey()

	message := []byte("release v1.2.3")
	signature, err := mldsa44.Sign(key, message)
	if err != nil {
		return fmt.Errorf("Sign: %w", err)
	}
	// An ML-DSA-44 signature is 2420 bytes and a verifying key 1312.
	if len(signature) != 2420 || len(verifyingKey.Bytes()) != 1312 {
		return fmt.Errorf("unexpected sizes (%d-byte signature)", len(signature))
	}
	if err := mldsa44.Verify(verifyingKey, message, signature); err != nil {
		return fmt.Errorf("Verify: %w", err)
	}

	// Signing is hedged: a second signature differs, and verifies too.
	second, err := mldsa44.Sign(key, message)
	if err != nil {
		return fmt.Errorf("Sign (second): %w", err)
	}
	if bytes.Equal(signature, second) {
		return fmt.Errorf("two signatures of one message are equal")
	}
	if err := mldsa44.Verify(verifyingKey, message, second); err != nil {
		return fmt.Errorf("Verify (second): %w", err)
	}

	// A changed message is refused, with no detail.
	if err := mldsa44.Verify(verifyingKey, []byte("release v1.2.4"), signature); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a changed message gave %v, expected ErrRejected", err)
	}
	fmt.Println("sign-mldsa44: ok")
	return nil
}
