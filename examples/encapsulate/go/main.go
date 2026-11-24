// Task `encapsulate`: send a fresh shared secret to the holder of a public key (X-Wing) (Go).
//
// The same scenario as examples/encapsulate/rust/main.rs.
//
// Secrets: both shared secrets, the decapsulation key and every derived key (and Bytes copy) are
// wiped before the program ends and nothing secret is printed. Shared secrets are never compared
// with == or bytes.Equal: agreement is shown by using them (a box sealed under a key derived
// from one opens under a key derived from the other).
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/kdf"
	"lunecrypto/go/kem"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "encapsulate:", err)
		os.Exit(1)
	}
}

// aeadKey derives an AEAD key from a shared secret: the secret is not a key for one use.
func aeadKey(secret *kem.SharedSecret) (*aead.Key, error) {
	raw := secret.Bytes()
	defer lunecrypto.Wipe(raw)
	derived, err := kdf.Derive(raw, []byte("salt"), []byte("example v1 aead"), 32)
	if err != nil {
		return nil, err
	}
	defer lunecrypto.Wipe(derived)
	return aead.KeyFromBytes(derived)
}

// openWith opens box under the key derived from secret and returns the error of aead.Open.
func openWith(secret *kem.SharedSecret, box []byte) error {
	key, err := aeadKey(secret)
	if err != nil {
		return err
	}
	defer key.Wipe()
	plaintext, err := aead.Open(key, box, nil)
	lunecrypto.Wipe(plaintext)
	return err
}

func run() error {
	// The receiver generates a key pair and publishes the encapsulation key (1216 bytes).
	key, err := kem.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer key.Wipe()
	public := key.EncapsulationKey()
	if len(public.Bytes()) != 1216 {
		return fmt.Errorf("the public key is %d bytes, expected 1216", len(public.Bytes()))
	}

	// The sender gets the public key as bytes, creates a secret and a ciphertext (1120 bytes)
	// for it, and sends the ciphertext.
	received, err := kem.EncapsulationKeyFromBytes(public.Bytes())
	if err != nil {
		return fmt.Errorf("EncapsulationKeyFromBytes: %w", err)
	}
	ciphertext, senderSecret, err := kem.Encapsulate(received)
	if err != nil {
		return fmt.Errorf("Encapsulate: %w", err)
	}
	defer senderSecret.Wipe()
	if len(ciphertext) != 1120 {
		return fmt.Errorf("the ciphertext is %d bytes, expected 1120", len(ciphertext))
	}

	// The receiver recovers the same secret.
	receiverSecret, err := kem.Decapsulate(key, ciphertext)
	if err != nil {
		return fmt.Errorf("Decapsulate: %w", err)
	}
	defer receiverSecret.Wipe()

	// The sender protects data with a key derived from its secret; the receiver opens it with a
	// key derived from the secret it recovered.
	sealKey, err := aeadKey(senderSecret)
	if err != nil {
		return fmt.Errorf("sender key: %w", err)
	}
	defer sealKey.Wipe()
	sealed, err := aead.Seal(sealKey, []byte("hello"), nil)
	if err != nil {
		return fmt.Errorf("Seal: %w", err)
	}
	if err := openWith(receiverSecret, sealed); err != nil {
		return fmt.Errorf("Open (receiver secret): %w", err)
	}

	// A modified ciphertext is not an error here: it gives a different secret, and the mismatch
	// shows up where the secret is used (Open is ErrRejected).
	modified := append([]byte(nil), ciphertext...)
	modified[0] ^= 1
	other, err := kem.Decapsulate(key, modified)
	if err != nil {
		return fmt.Errorf("Decapsulate (modified): %w", err)
	}
	defer other.Wipe()
	if err := openWith(other, sealed); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a modified ciphertext gave %v, expected ErrRejected", err)
	}

	// A ciphertext of the wrong length is refused.
	if _, err := kem.Decapsulate(key, make([]byte, 5)); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a short ciphertext gave %v, expected ErrRejected", err)
	}
	fmt.Println("encapsulate: ok")
	return nil
}
