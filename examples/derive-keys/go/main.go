// Task `derive-keys`: turn one secret into several independent keys (Go).
//
// The same scenario as examples/derive-keys/rust/main.rs. Derived keys are never compared with
// == or bytes.Equal. Whether two derivations gave the same key, or different ones, is shown by
// using them: a box sealed under one key opens under an equal key and is refused under another.
//
// Secrets: the input secret and every derived key (and the Bytes copies) are wiped before the
// program ends, and nothing secret is printed.
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/kdf"
	"lunecrypto/go/kdf/hkdfsha256"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "derive-keys:", err)
		os.Exit(1)
	}
}

// aeadKey takes derived bytes as an AEAD key and wipes the derived bytes.
func aeadKey(derived []byte) (*aead.Key, error) {
	defer lunecrypto.Wipe(derived)
	return aead.KeyFromBytes(derived)
}

func run() error {
	secret := []byte("a high-entropy input secret")
	defer lunecrypto.Wipe(secret)

	// One info string per purpose: equal info would give equal keys.
	encryptionBytes, err := kdf.Derive(secret, []byte("salt"), []byte("example v1 encryption"), 32)
	if err != nil {
		return fmt.Errorf("Derive (encryption): %w", err)
	}
	macBytes, err := kdf.Derive(secret, []byte("salt"), []byte("example v1 mac"), 32)
	if err != nil {
		return fmt.Errorf("Derive (mac): %w", err)
	}

	// Two steps, when one secret yields many outputs.
	prk := hkdfsha256.Extract(secret, []byte("salt"))
	defer prk.Wipe()
	firstBytes, err := hkdfsha256.Expand(prk, []byte("example v1 encryption"), 32)
	if err != nil {
		return fmt.Errorf("Expand: %w", err)
	}

	// Show the three keys by using them: seal under the encryption key; the two-step key opens
	// the box (it is the same key), the mac key does not (it is a different one).
	encryptionKey, err := aeadKey(encryptionBytes)
	if err != nil {
		return fmt.Errorf("encryption key: %w", err)
	}
	defer encryptionKey.Wipe()
	first, err := aeadKey(firstBytes)
	if err != nil {
		return fmt.Errorf("two-step key: %w", err)
	}
	defer first.Wipe()
	macKey, err := aeadKey(macBytes)
	if err != nil {
		return fmt.Errorf("mac key: %w", err)
	}
	defer macKey.Wipe()
	sealed, err := aead.Seal(encryptionKey, []byte("hello"), nil)
	if err != nil {
		return fmt.Errorf("Seal: %w", err)
	}
	plaintext, err := aead.Open(first, sealed, nil)
	if err != nil {
		return fmt.Errorf("Open (two-step key): %w", err)
	}
	lunecrypto.Wipe(plaintext)
	if _, err := aead.Open(macKey, sealed, nil); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("the mac key gave %v, expected ErrRejected", err)
	}

	// The output is at most 8160 bytes.
	if _, err := kdf.Derive(secret, []byte("salt"), []byte("info"), 8161); !errors.Is(err, lunecrypto.ErrInvalidParameter) {
		return fmt.Errorf("8161 bytes gave %v, expected ErrInvalidParameter", err)
	}
	fmt.Println("derive-keys: ok")
	return nil
}
