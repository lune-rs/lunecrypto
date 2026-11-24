// Task `start-session`: PQXDH from a prekey bundle, then a Double Ratchet conversation (Go).
//
// The same scenario as examples/start-session/rust/main.rs. Accounts and sessions own memory in
// the C library: Close each one when done. Plaintexts are wiped after use; nothing secret is
// printed.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/session"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "start-session:", err)
		os.Exit(1)
	}
}

// expect decrypts message on s and checks the plaintext.
func expect(s *session.Session, message []byte, want string) error {
	got, err := s.Decrypt(message)
	if err != nil {
		return err
	}
	defer lunecrypto.Wipe(got)
	if !bytes.Equal(got, []byte(want)) {
		return errors.New("the plaintext is not the one expected")
	}
	return nil
}

func run() error {
	alice, err := session.GenerateAccount()
	if err != nil {
		return fmt.Errorf("GenerateAccount (alice): %w", err)
	}
	defer alice.Close()
	bob, err := session.GenerateAccount()
	if err != nil {
		return fmt.Errorf("GenerateAccount (bob): %w", err)
	}
	defer bob.Close()
	published, err := bob.Bundles(3)
	if err != nil {
		return fmt.Errorf("Bundles: %w", err)
	}
	aliceKey, err := alice.IdentityKey()
	if err != nil {
		return fmt.Errorf("IdentityKey (alice): %w", err)
	}
	bobKey, err := bob.IdentityKey()
	if err != nil {
		return fmt.Errorf("IdentityKey (bob): %w", err)
	}

	// Bob's fingerprint reached Alice out of band (see task publish-prekeys).
	expected, err := session.IdentityFingerprint(bobKey)
	if err != nil {
		return fmt.Errorf("IdentityFingerprint: %w", err)
	}

	// Alice parses a bundle and compares its fingerprint with that one before trusting it.
	bundle, err := session.ParseBundle(published[0])
	if err != nil {
		return fmt.Errorf("ParseBundle: %w", err)
	}
	seen, err := session.IdentityFingerprint(bundle.IdentityKey())
	if err != nil {
		return fmt.Errorf("IdentityFingerprint (bundle): %w", err)
	}
	if seen != expected {
		return errors.New("the bundle's fingerprint is not the one expected")
	}
	trusted := session.TrustedIdentityFromVerified(bundle.IdentityKey())
	aliceSession, first, err := session.Initiate(alice, bundle, trusted, []byte("hello bob"))
	if err != nil {
		return fmt.Errorf("Initiate: %w", err)
	}
	defer aliceSession.Close()

	// Until Alice has heard back, each message she sends is an initial message: it carries the
	// key-agreement header, so any of them can start the session at Bob's end, in any order.
	second, err := aliceSession.Encrypt([]byte("are you there?"))
	if err != nil {
		return fmt.Errorf("Encrypt: %w", err)
	}
	messageID, err := session.MessageSessionID(first)
	if err != nil {
		return fmt.Errorf("MessageSessionID: %w", err)
	}
	sessionID, err := aliceSession.ID()
	if err != nil {
		return fmt.Errorf("ID: %w", err)
	}
	if messageID != sessionID {
		return errors.New("the message's session id differs from the session's")
	}

	// Bob accepts the second message first. Accepting spends the one-time keys.
	accepted, err := bob.Accept(second)
	if err != nil {
		return fmt.Errorf("Accept: %w", err)
	}
	bobSession := accepted.Session
	defer bobSession.Close()
	defer lunecrypto.Wipe(accepted.Plaintext)
	if !bytes.Equal(accepted.Plaintext, []byte("are you there?")) {
		return errors.New("accept gave the wrong plaintext")
	}
	// He checks who wrote it before acting on it.
	if accepted.Peer != aliceKey {
		return errors.New("the first message is not from Alice")
	}
	// The late first message still decrypts, on the session he just got.
	if err := expect(bobSession, first, "hello bob"); err != nil {
		return fmt.Errorf("Decrypt (first): %w", err)
	}

	// Bob replies; from Alice's first decrypt on, both sides send normal messages.
	reply, err := bobSession.Encrypt([]byte("yes"))
	if err != nil {
		return fmt.Errorf("Encrypt (reply): %w", err)
	}
	if err := expect(aliceSession, reply, "yes"); err != nil {
		return fmt.Errorf("Decrypt (reply): %w", err)
	}
	next, err := aliceSession.Encrypt([]byte("great"))
	if err != nil {
		return fmt.Errorf("Encrypt (next): %w", err)
	}
	if err := expect(bobSession, next, "great"); err != nil {
		return fmt.Errorf("Decrypt (next): %w", err)
	}

	// A modified message, or a replay of one, gives ErrRejected and nothing more.
	if _, err := bobSession.Decrypt(next); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a replay gave %v, expected ErrRejected", err)
	}
	fmt.Println("start-session: ok")
	return nil
}
