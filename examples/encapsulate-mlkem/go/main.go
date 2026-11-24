// Task `encapsulate-mlkem`: key encapsulation with plain ML-KEM, for a protocol that names it (Go).
//
// The same scenario as examples/encapsulate-mlkem/rust/main.rs, with ML-KEM-768 and ML-KEM-1024.
//
// Secrets: every shared secret, decapsulation key and Bytes copy is wiped before the program
// ends and nothing secret is printed. Shared secrets are never compared with == or bytes.Equal:
// agreement is shown by using them (agree seals under a key derived from one and opens under a
// key derived from the other).
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/kdf"
	"lunecrypto/go/kem/mlkem1024"
	"lunecrypto/go/kem/mlkem768"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "encapsulate-mlkem:", err)
		os.Exit(1)
	}
}

// secretBytes is what both ML-KEM shared secret types offer.
type secretBytes interface{ Bytes() []byte }

// aeadKey derives an AEAD key from a shared secret: the secret is not a key for one use.
func aeadKey(secret secretBytes) (*aead.Key, error) {
	raw := secret.Bytes()
	defer lunecrypto.Wipe(raw)
	derived, err := kdf.Derive(raw, []byte("salt"), []byte("example v1 aead"), 32)
	if err != nil {
		return nil, err
	}
	defer lunecrypto.Wipe(derived)
	return aead.KeyFromBytes(derived)
}

// agree seals under a key derived from sender and opens under a key derived from receiver. It
// returns nil when the two secrets are equal and the error of aead.Open otherwise.
func agree(sender, receiver secretBytes) error {
	sealKey, err := aeadKey(sender)
	if err != nil {
		return err
	}
	defer sealKey.Wipe()
	sealed, err := aead.Seal(sealKey, []byte("hello"), nil)
	if err != nil {
		return err
	}
	openKey, err := aeadKey(receiver)
	if err != nil {
		return err
	}
	defer openKey.Wipe()
	plaintext, err := aead.Open(openKey, sealed, nil)
	lunecrypto.Wipe(plaintext)
	return err
}

func run() error {
	// ML-KEM-768: 1184-byte encapsulation key, 1088-byte ciphertext.
	key768, err := mlkem768.GenerateKey()
	if err != nil {
		return fmt.Errorf("mlkem768.GenerateKey: %w", err)
	}
	defer key768.Wipe()
	public768 := key768.EncapsulationKey()
	ciphertext768, sender768, err := mlkem768.Encapsulate(public768)
	if err != nil {
		return fmt.Errorf("mlkem768.Encapsulate: %w", err)
	}
	defer sender768.Wipe()
	if len(public768.Bytes()) != 1184 || len(ciphertext768) != 1088 {
		return fmt.Errorf("unexpected ML-KEM-768 sizes")
	}
	receiver768, err := mlkem768.Decapsulate(key768, ciphertext768)
	if err != nil {
		return fmt.Errorf("mlkem768.Decapsulate: %w", err)
	}
	defer receiver768.Wipe()
	if err := agree(sender768, receiver768); err != nil {
		return fmt.Errorf("ML-KEM-768 secrets differ: %w", err)
	}

	// ML-KEM-1024: 1568-byte encapsulation key, 1568-byte ciphertext.
	key1024, err := mlkem1024.GenerateKey()
	if err != nil {
		return fmt.Errorf("mlkem1024.GenerateKey: %w", err)
	}
	defer key1024.Wipe()
	public1024 := key1024.EncapsulationKey()
	ciphertext1024, sender1024, err := mlkem1024.Encapsulate(public1024)
	if err != nil {
		return fmt.Errorf("mlkem1024.Encapsulate: %w", err)
	}
	defer sender1024.Wipe()
	if len(public1024.Bytes()) != 1568 || len(ciphertext1024) != 1568 {
		return fmt.Errorf("unexpected ML-KEM-1024 sizes")
	}
	receiver1024, err := mlkem1024.Decapsulate(key1024, ciphertext1024)
	if err != nil {
		return fmt.Errorf("mlkem1024.Decapsulate: %w", err)
	}
	defer receiver1024.Wipe()
	if err := agree(sender1024, receiver1024); err != nil {
		return fmt.Errorf("ML-KEM-1024 secrets differ: %w", err)
	}

	// A key that is not valid is refused before anything is drawn.
	bad, err := mlkem1024.EncapsulationKeyFromBytes(bytes.Repeat([]byte{0xff}, 1568))
	if err != nil {
		return fmt.Errorf("EncapsulationKeyFromBytes: %w", err)
	}
	if _, _, err := mlkem1024.Encapsulate(bad); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("an invalid key gave %v, expected ErrRejected", err)
	}

	// A modified ciphertext gives a different secret, not an error (implicit rejection).
	modified := append([]byte(nil), ciphertext1024...)
	modified[0] ^= 1
	other, err := mlkem1024.Decapsulate(key1024, modified)
	if err != nil {
		return fmt.Errorf("Decapsulate (modified): %w", err)
	}
	defer other.Wipe()
	if err := agree(sender1024, other); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a modified ciphertext gave %v, expected a different secret", err)
	}
	fmt.Println("encapsulate-mlkem: ok")
	return nil
}
