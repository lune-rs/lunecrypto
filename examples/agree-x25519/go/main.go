// Task `agree-x25519`: two parties compute the same X25519 shared secret (Go).
//
// The same scenario as examples/agree-x25519/rust/main.rs. X25519 authenticates nobody: use it
// only with public keys you have authenticated, and run the secret through a KDF before use.
//
// Secrets: the secret keys, the raw shared secrets, the session keys and every Bytes copy are
// wiped before the program ends and nothing secret is printed. Shared secrets and session keys
// are never compared with == or bytes.Equal: agreement is shown by using the keys (a box sealed
// under Alice's session key opens under Bob's).
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/kdf"
	"lunecrypto/go/kex/x25519"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "agree-x25519:", err)
		os.Exit(1)
	}
}

// sessionKey turns the raw shared secret into an AEAD key, binding both public keys. The raw
// secret is not a key.
func sessionKey(shared *x25519.SharedSecret, alicePublic, bobPublic *x25519.PublicKey) (*aead.Key, error) {
	info := append([]byte("example v1 session "), alicePublic.Bytes()...)
	info = append(info, bobPublic.Bytes()...)
	raw := shared.Bytes()
	defer lunecrypto.Wipe(raw)
	derived, err := kdf.Derive(raw, []byte("salt"), info, 32)
	if err != nil {
		return nil, err
	}
	defer lunecrypto.Wipe(derived)
	return aead.KeyFromBytes(derived)
}

func run() error {
	// Each side keeps its secret key and sends its public key to the other.
	alice, err := x25519.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey (alice): %w", err)
	}
	defer alice.Wipe()
	bob, err := x25519.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey (bob): %w", err)
	}
	defer bob.Wipe()
	alicePublic := alice.PublicKey()
	bobPublic := bob.PublicKey()

	aliceShared, err := x25519.DiffieHellman(alice, bobPublic)
	if err != nil {
		return fmt.Errorf("DiffieHellman (alice): %w", err)
	}
	defer aliceShared.Wipe()
	bobShared, err := x25519.DiffieHellman(bob, alicePublic)
	if err != nil {
		return fmt.Errorf("DiffieHellman (bob): %w", err)
	}
	defer bobShared.Wipe()

	// Both sides derive the session key the same way; a box sealed by Alice opens for Bob only
	// when the two shared secrets are equal.
	aliceKey, err := sessionKey(aliceShared, alicePublic, bobPublic)
	if err != nil {
		return fmt.Errorf("alice's session key: %w", err)
	}
	defer aliceKey.Wipe()
	bobKey, err := sessionKey(bobShared, alicePublic, bobPublic)
	if err != nil {
		return fmt.Errorf("bob's session key: %w", err)
	}
	defer bobKey.Wipe()
	sealed, err := aead.Seal(aliceKey, []byte("hello"), nil)
	if err != nil {
		return fmt.Errorf("Seal: %w", err)
	}
	plaintext, err := aead.Open(bobKey, sealed, nil)
	if err != nil {
		return fmt.Errorf("Open (bob's session key): %w", err)
	}
	lunecrypto.Wipe(plaintext)

	// A public key of small order is refused, with no detail.
	weak, err := x25519.PublicKeyFromBytes(make([]byte, 32))
	if err != nil {
		return fmt.Errorf("PublicKeyFromBytes: %w", err)
	}
	if _, err := x25519.DiffieHellman(alice, weak); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a small-order key gave %v, expected ErrRejected", err)
	}
	fmt.Println("agree-x25519: ok")
	return nil
}
