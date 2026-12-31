// Task `sign-ecdsa-p256`: sign with ES256 (ECDSA over P-256 with SHA-256), only for a protocol
// that requires it, such as a passkey (COSE algorithm -7) (Go). NIST deprecated P-256 on
// 2026-12-30 and disallows new signatures with it after 2027: for anything new use ML-DSA (task
// `sign`).
//
// The same scenario as examples/sign-ecdsa-p256/rust/main.rs.
//
// Secrets: the signing key is wiped before the program ends and nothing secret is printed.
// Signatures and verifying keys are public; the comparisons below (bytes.Equal) are of public
// values.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/sign/ecdsap256"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sign-ecdsa-p256:", err)
		os.Exit(1)
	}
}

func run() error {
	key, err := ecdsap256.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer key.Wipe()
	verifyingKey, err := key.VerifyingKey()
	if err != nil {
		return fmt.Errorf("VerifyingKey: %w", err)
	}

	message := []byte("authenticator data and client data hash")
	signature, err := ecdsap256.Sign(key, message)
	if err != nil {
		return fmt.Errorf("Sign: %w", err)
	}
	// A DER signature of at most 72 bytes; a public key is the point 04 || x || y.
	if len(signature) > ecdsap256.MaxSignatureLen || len(verifyingKey.Bytes()) != 65 {
		return fmt.Errorf("unexpected sizes (%d-byte signature)", len(signature))
	}
	if err := ecdsap256.Verify(verifyingKey, message, signature); err != nil {
		return fmt.Errorf("Verify: %w", err)
	}

	// A COSE EC2 key holds x and y; build the public key back from them.
	rebuilt, err := ecdsap256.VerifyingKeyFromCoordinates(verifyingKey.X(), verifyingKey.Y())
	if err != nil {
		return fmt.Errorf("VerifyingKeyFromCoordinates: %w", err)
	}
	if !bytes.Equal(rebuilt.Bytes(), verifyingKey.Bytes()) {
		return fmt.Errorf("the key rebuilt from x and y differs")
	}

	// Signing is hedged: a second signature differs, and verifies too.
	second, err := ecdsap256.Sign(key, message)
	if err != nil {
		return fmt.Errorf("Sign (second): %w", err)
	}
	if bytes.Equal(signature, second) {
		return fmt.Errorf("two signatures of one message are equal")
	}
	if err := ecdsap256.Verify(verifyingKey, message, second); err != nil {
		return fmt.Errorf("Verify (second): %w", err)
	}

	// A changed message is refused, with no detail.
	if err := ecdsap256.Verify(verifyingKey, []byte("another message"), signature); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a changed message gave %v, expected ErrRejected", err)
	}
	fmt.Println("sign-ecdsa-p256: ok")
	return nil
}
