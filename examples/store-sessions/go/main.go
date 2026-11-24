// Task `store-sessions`: persist an account and a session as encrypted envelopes (Go).
//
// The same scenario as examples/store-sessions/rust/main.rs. The storage key is the
// application's: keep it apart from the envelopes. Keys and plaintexts are wiped after use;
// nothing secret is printed.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/session"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "store-sessions:", err)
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
	// The storage key is the application's. Keep it apart from the envelopes.
	storageKey, err := aead.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey: %w", err)
	}
	defer storageKey.Wipe()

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
	published, err := bob.Bundles(1)
	if err != nil {
		return fmt.Errorf("Bundles: %w", err)
	}

	// Alice compares the bundle's fingerprint with Bob's, which she got out of band, before
	// trusting it (see task publish-prekeys).
	bobKey, err := bob.IdentityKey()
	if err != nil {
		return fmt.Errorf("IdentityKey: %w", err)
	}
	expected, err := session.IdentityFingerprint(bobKey)
	if err != nil {
		return fmt.Errorf("IdentityFingerprint: %w", err)
	}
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
	aliceSession, first, err := session.Initiate(alice, bundle, trusted, []byte("hello"))
	if err != nil {
		return fmt.Errorf("Initiate: %w", err)
	}
	defer aliceSession.Close()

	// Bob's accept spends one-time keys in his account. Store the account (replacing the old
	// copy atomically) before acting on the plaintext: a crash in between would let the same
	// message be accepted again.
	accepted, err := bob.Accept(first)
	if err != nil {
		return fmt.Errorf("Accept: %w", err)
	}
	defer lunecrypto.Wipe(accepted.Plaintext)
	bobSession := accepted.Session
	defer bobSession.Close()
	accountEnvelope, err := bob.Export(storageKey)
	if err != nil {
		return fmt.Errorf("Export (account): %w", err)
	}
	// A session is stored after every encrypt and decrypt, so a restored copy never repeats
	// message keys.
	reply, err := bobSession.Encrypt([]byte("hi"))
	if err != nil {
		return fmt.Errorf("Encrypt: %w", err)
	}
	bobEnvelope, err := bobSession.Export(storageKey)
	if err != nil {
		return fmt.Errorf("Export (bob's session): %w", err)
	}
	aliceEnvelope, err := aliceSession.Export(storageKey)
	if err != nil {
		return fmt.Errorf("Export (alice's session): %w", err)
	}

	// After a restart both come back from their envelopes and the conversation goes on.
	restoredBob, err := session.ImportAccount(storageKey, accountEnvelope)
	if err != nil {
		return fmt.Errorf("ImportAccount: %w", err)
	}
	defer restoredBob.Close()
	restoredKey, err := restoredBob.IdentityKey()
	if err != nil {
		return fmt.Errorf("IdentityKey (restored): %w", err)
	}
	if restoredKey != bobKey {
		return errors.New("the restored account has another identity")
	}
	restoredAlice, err := session.ImportSession(storageKey, aliceEnvelope)
	if err != nil {
		return fmt.Errorf("ImportSession (alice): %w", err)
	}
	defer restoredAlice.Close()
	if err := expect(restoredAlice, reply, "hi"); err != nil {
		return fmt.Errorf("Decrypt (reply): %w", err)
	}
	restoredBobSession, err := session.ImportSession(storageKey, bobEnvelope)
	if err != nil {
		return fmt.Errorf("ImportSession (bob): %w", err)
	}
	defer restoredBobSession.Close()
	next, err := restoredAlice.Encrypt([]byte("welcome back"))
	if err != nil {
		return fmt.Errorf("Encrypt (restored): %w", err)
	}
	if err := expect(restoredBobSession, next, "welcome back"); err != nil {
		return fmt.Errorf("Decrypt (restored): %w", err)
	}

	// A wrong key, a modified envelope, or an account envelope given to ImportSession (and the
	// reverse) gives ErrRejected and nothing more.
	otherKey, err := aead.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey (other): %w", err)
	}
	defer otherKey.Wipe()
	if _, err := session.ImportAccount(otherKey, accountEnvelope); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("an account envelope under another key gave %v, expected ErrRejected", err)
	}
	if _, err := session.ImportSession(storageKey, accountEnvelope); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("an account envelope given to ImportSession gave %v, expected ErrRejected", err)
	}
	fmt.Println("store-sessions: ok")
	return nil
}
