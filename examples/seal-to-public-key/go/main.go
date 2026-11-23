// Task `seal-to-public-key`: encrypt one message to someone's public key (HPKE, X-Wing) (Go).
//
// The same scenario as examples/seal-to-public-key/rust/main.rs. The recipient publishes the
// public key (1216 bytes); anyone can seal to it; only the holder of the secret key opens.
//
// Secrets: both secret keys and every plaintext are wiped before the program ends and nothing
// secret is printed. Plaintexts are never compared with bytes.Equal: a successful Open already
// proves the box is authentic, so only the (public) length is checked.
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/sealed"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "seal-to-public-key:", err)
		os.Exit(1)
	}
}

func run() error {
	// The recipient generates a key pair and publishes the public key (1216 bytes).
	secret, err := sealed.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer secret.Wipe()
	public := secret.PublicKey()
	if len(public.Bytes()) != 1216 {
		return fmt.Errorf("the public key is %d bytes, expected 1216", len(public.Bytes()))
	}

	// The sender gets the public key as bytes and seals a message to it. aad is bound to the
	// box but not stored: the recipient must supply the same one.
	received, err := sealed.PublicKeyFromBytes(public.Bytes())
	if err != nil {
		return fmt.Errorf("PublicKeyFromBytes: %w", err)
	}
	message := []byte("attack at dawn")
	defer lunecrypto.Wipe(message)
	boxed, err := sealed.Seal(received, message, []byte("report v1"))
	if err != nil {
		return fmt.Errorf("Seal: %w", err)
	}
	// The box is 1139 bytes longer than the plaintext: the plaintext length is not hidden.
	if len(boxed) != len(message)+1139 {
		return fmt.Errorf("the box is %d bytes, expected %d", len(boxed), len(message)+1139)
	}

	// The recipient opens it, offline, whenever it likes.
	opened, err := sealed.Open(secret, boxed, []byte("report v1"))
	if err != nil {
		return fmt.Errorf("Open: %w", err)
	}
	defer lunecrypto.Wipe(opened)
	if len(opened) != len(message) {
		return fmt.Errorf("opened %d bytes, expected %d", len(opened), len(message))
	}

	// Anyone with the public key can seal, so a box does not say who made it.
	// A wrong key, a wrong aad or any modified byte gives ErrRejected and nothing more.
	other, err := sealed.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey (other): %w", err)
	}
	defer other.Wipe()
	refused := func(what string, key *sealed.SecretKey, box, aad []byte) error {
		plaintext, err := sealed.Open(key, box, aad)
		lunecrypto.Wipe(plaintext)
		if !errors.Is(err, lunecrypto.ErrRejected) {
			return fmt.Errorf("%s gave %v, expected ErrRejected", what, err)
		}
		return nil
	}
	if err := refused("another key", other, boxed, []byte("report v1")); err != nil {
		return err
	}
	if err := refused("another aad", secret, boxed, []byte("report v2")); err != nil {
		return err
	}
	modified := append([]byte(nil), boxed...)
	modified[len(modified)-1] ^= 1
	if err := refused("a modified box", secret, modified, []byte("report v1")); err != nil {
		return err
	}
	fmt.Println("seal-to-public-key: ok")
	return nil
}
