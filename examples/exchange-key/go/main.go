// Task `exchange-key`: two parties agree on a 32-byte key with one message (HPKE, X-Wing) (Go).
//
// The same scenario as examples/exchange-key/rust/main.rs. Both roles run in one process here;
// in a real protocol the responder holds the secret key and only the message and the public
// key travel.
//
// Secrets: every key and every Bytes copy is wiped before the program ends and nothing secret
// is printed. Keys are never compared with == or bytes.Equal; agreement is shown by using the
// key (a box sealed by one side opens on the other), as a protocol would see it.
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/kex"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "exchange-key:", err)
		os.Exit(1)
	}
}

// aeadKey turns the 32 bytes of a key exchange into an AEAD key. The Bytes copy is secret too.
func aeadKey(shared *kex.SharedKey) (*aead.Key, error) {
	raw := shared.Bytes()
	defer lunecrypto.Wipe(raw)
	return aead.KeyFromBytes(raw)
}

func run() error {
	// The responder generates a key pair and publishes the public key.
	secret, err := kex.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer secret.Wipe()
	public := secret.PublicKey()

	// The context names the protocol, its version and both parties; it is bound into the key.
	context := []byte("example protocol v1 | alice -> bob")

	// The initiator derives a key and a message (1120 bytes) and sends the message.
	message, initiatorKey, err := kex.Initiate(public, context)
	if err != nil {
		return fmt.Errorf("Initiate: %w", err)
	}
	defer initiatorKey.Wipe()
	if len(message) != 1120 {
		return fmt.Errorf("message is %d bytes, expected 1120", len(message))
	}

	// The responder derives the same key from the message and the same context.
	responderKey, err := kex.Respond(secret, message, context)
	if err != nil {
		return fmt.Errorf("Respond: %w", err)
	}
	defer responderKey.Wipe()

	// The key is for one use: protect data with it. Neither side is authenticated and nothing
	// confirms the key, so the first use is what proves both sides agree: what the initiator
	// seals, the responder opens.
	sealKey, err := aeadKey(initiatorKey)
	if err != nil {
		return fmt.Errorf("initiator key: %w", err)
	}
	defer sealKey.Wipe()
	sealed, err := aead.Seal(sealKey, []byte("hello"), nil)
	if err != nil {
		return fmt.Errorf("Seal: %w", err)
	}
	openKey, err := aeadKey(responderKey)
	if err != nil {
		return fmt.Errorf("responder key: %w", err)
	}
	defer openKey.Wipe()
	plaintext, err := aead.Open(openKey, sealed, nil)
	if err != nil {
		return fmt.Errorf("Open (responder key): %w", err)
	}
	lunecrypto.Wipe(plaintext)

	// A different context, or a modified message, is not an error here: it gives a different
	// key, and the mismatch shows up where the key is used (Open is ErrRejected).
	otherKey, err := kex.Respond(secret, message, []byte("example protocol v2"))
	if err != nil {
		return fmt.Errorf("Respond (other context): %w", err)
	}
	defer otherKey.Wipe()
	otherAead, err := aeadKey(otherKey)
	if err != nil {
		return fmt.Errorf("other key: %w", err)
	}
	defer otherAead.Wipe()
	if _, err := aead.Open(otherAead, sealed, nil); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a different context gave %v, expected ErrRejected", err)
	}

	// A message of the wrong length is refused.
	if _, err := kex.Respond(secret, message[:len(message)-1], context); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a short message gave %v, expected ErrRejected", err)
	}
	fmt.Println("exchange-key: ok")
	return nil
}
