// Task `sign-ed25519`: sign a message with Ed25519 and verify it (Go).
//
// The same scenario as examples/sign-ed25519/rust/main.rs. Ed25519 is not post-quantum: use
// package sign (ML-DSA-65) unless size or a verifier you do not control says otherwise. NIST
// deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is
// the replacement.
//
// Secrets: the signing keys are wiped before the program ends and nothing secret is printed.
// Signatures and verifying keys are public and never compared.
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/sign/ed25519"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sign-ed25519:", err)
		os.Exit(1)
	}
}

func run() error {
	// The signer keeps the signing key; the verifier needs only the verifying key.
	key, err := ed25519.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer key.Wipe()
	verifyingKey := key.VerifyingKey()

	message := []byte("release v1.2.3")
	signature, err := ed25519.Sign(key, message)
	if err != nil {
		return fmt.Errorf("Sign: %w", err)
	}
	// An Ed25519 signature is 64 bytes and a verifying key 32.
	if len(signature) != 64 || len(verifyingKey.Bytes()) != 32 {
		return fmt.Errorf("unexpected sizes (%d-byte signature)", len(signature))
	}
	if err := ed25519.Verify(verifyingKey, message, signature); err != nil {
		return fmt.Errorf("Verify: %w", err)
	}

	// A changed message, a changed signature or another key is refused, with no detail.
	if err := ed25519.Verify(verifyingKey, []byte("release v1.2.4"), signature); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a changed message gave %v, expected ErrRejected", err)
	}
	otherKey, err := ed25519.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey (other): %w", err)
	}
	defer otherKey.Wipe()
	if err := ed25519.Verify(otherKey.VerifyingKey(), message, signature); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("another key gave %v, expected ErrRejected", err)
	}

	// Keys travel as bytes: rebuild the verifying key on the other side.
	received, err := ed25519.VerifyingKeyFromBytes(verifyingKey.Bytes())
	if err != nil {
		return fmt.Errorf("VerifyingKeyFromBytes: %w", err)
	}
	if err := ed25519.Verify(received, message, signature); err != nil {
		return fmt.Errorf("Verify (received key): %w", err)
	}
	fmt.Println("sign-ed25519: ok")
	return nil
}
