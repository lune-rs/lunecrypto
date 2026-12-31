// Task `sign`: sign a message with the default post-quantum signature (ML-DSA-65) (Go).
//
// The same scenario as examples/sign/rust/main.rs. The signer keeps the signing key; the
// verifier needs only the verifying key.
//
// Secrets: the signing keys are wiped before the program ends and nothing secret is printed.
// Signatures and verifying keys are public; the one comparison of two signatures (bytes.Equal)
// is of public values, to show that signing is hedged.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/sign"
	"lunecrypto/go/sign/mldsa65"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func run() error {
	// The signer keeps the signing key; the verifier needs only the verifying key.
	key, err := sign.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer key.Wipe()
	verifyingKey := key.VerifyingKey()

	message := []byte("release v1.2.3")
	signature, err := sign.Sign(key, message)
	if err != nil {
		return fmt.Errorf("Sign: %w", err)
	}
	// An ML-DSA-65 signature is 3309 bytes and a verifying key 1952, against 64 and 32 for
	// Ed25519 (task sign-ed25519). NIST deprecated Ed25519 on 2026-12-30 and disallows new
	// signatures with it after 2027; ML-DSA is the replacement.
	if len(signature) != 3309 || len(verifyingKey.Bytes()) != 1952 {
		return fmt.Errorf("unexpected sizes (%d-byte signature)", len(signature))
	}
	if err := sign.Verify(verifyingKey, message, signature); err != nil {
		return fmt.Errorf("Verify: %w", err)
	}

	// Signing is hedged: a second signature of the same message differs, and verifies too.
	second, err := sign.Sign(key, message)
	if err != nil {
		return fmt.Errorf("Sign (second): %w", err)
	}
	if bytes.Equal(signature, second) {
		return fmt.Errorf("two signatures of one message are equal")
	}
	if err := sign.Verify(verifyingKey, message, second); err != nil {
		return fmt.Errorf("Verify (second): %w", err)
	}

	// A changed message, a changed signature or another key is refused, with no detail.
	if err := sign.Verify(verifyingKey, []byte("release v1.2.4"), signature); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a changed message gave %v, expected ErrRejected", err)
	}
	otherKey, err := sign.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey (other): %w", err)
	}
	defer otherKey.Wipe()
	if err := sign.Verify(otherKey.VerifyingKey(), message, signature); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("another key gave %v, expected ErrRejected", err)
	}

	// The default is exactly sign/mldsa65: the two interoperate.
	if err := mldsa65.Verify(verifyingKey, message, signature); err != nil {
		return fmt.Errorf("mldsa65.Verify: %w", err)
	}
	viaMldsa65, err := mldsa65.Sign(key, message)
	if err != nil {
		return fmt.Errorf("mldsa65.Sign: %w", err)
	}
	if err := sign.Verify(verifyingKey, message, viaMldsa65); err != nil {
		return fmt.Errorf("Verify (mldsa65 signature): %w", err)
	}

	// Keys travel as bytes: rebuild the verifying key on the other side.
	received, err := sign.VerifyingKeyFromBytes(verifyingKey.Bytes())
	if err != nil {
		return fmt.Errorf("VerifyingKeyFromBytes: %w", err)
	}
	if err := sign.Verify(received, message, signature); err != nil {
		return fmt.Errorf("Verify (received key): %w", err)
	}
	fmt.Println("sign: ok")
	return nil
}
