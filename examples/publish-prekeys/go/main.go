// Task `publish-prekeys`: a responder creates an account and publishes prekey bundles, and an
// initiator checks one before trusting it (Go).
//
// The same scenario as examples/publish-prekeys/rust/main.rs. An Account owns memory in the C
// library: Close it when done. Bundles and fingerprints are public bytes.
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/session"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "publish-prekeys:", err)
		os.Exit(1)
	}
}

func run() error {
	// Bob creates his account once and keeps it (see task store-sessions).
	bob, err := session.GenerateAccount()
	if err != nil {
		return fmt.Errorf("GenerateAccount: %w", err)
	}
	defer bob.Close()

	// He publishes a batch of one-time bundles. A server stores them as opaque bytes and hands
	// out each one once; every bundle uses a fresh one-time key, spent when its message arrives.
	oneTime, err := bob.Bundles(10)
	if err != nil {
		return fmt.Errorf("Bundles: %w", err)
	}
	if len(oneTime) != 10 {
		return fmt.Errorf("%d bundles, expected 10", len(oneTime))
	}
	// And one last-resort bundle for when the one-time ones run out. It has no one-time key, so
	// messages to it are replay-checked by the account instead.
	lastResort, err := bob.LastResortBundle()
	if err != nil {
		return fmt.Errorf("LastResortBundle: %w", err)
	}
	if len(lastResort) >= len(oneTime[0]) {
		return errors.New("the last-resort bundle is not shorter than a one-time bundle")
	}

	// Bob's fingerprint travels out of band: read aloud, scanned from a screen, ...
	bobKey, err := bob.IdentityKey()
	if err != nil {
		return fmt.Errorf("IdentityKey: %w", err)
	}
	fingerprint, err := session.IdentityFingerprint(bobKey)
	if err != nil {
		return fmt.Errorf("IdentityFingerprint: %w", err)
	}

	// Alice fetched a bundle from the server. Parsing checks its three signatures, not whose
	// they are.
	bundle, err := session.ParseBundle(oneTime[0])
	if err != nil {
		return fmt.Errorf("ParseBundle: %w", err)
	}
	seen, err := session.IdentityFingerprint(bundle.IdentityKey())
	if err != nil {
		return fmt.Errorf("IdentityFingerprint (bundle): %w", err)
	}
	// She compares it with the one she got out of band. A fingerprint is public, so == is fine.
	if seen != fingerprint {
		return errors.New("the bundle's fingerprint is not the one expected")
	}
	// Only after that comparison does she mark the identity as verified.
	trusted := session.TrustedIdentityFromVerified(bundle.IdentityKey())
	_ = trusted

	// A modified bundle is refused, with no detail.
	modified := append([]byte(nil), oneTime[1]...)
	modified[10] ^= 1
	if _, err := session.ParseBundle(modified); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a modified bundle gave %v, expected ErrRejected", err)
	}

	// Rotate the signed prekey now and then, and when NeedsRotation says so.
	needs, err := bob.NeedsRotation()
	if err != nil {
		return fmt.Errorf("NeedsRotation: %w", err)
	}
	if needs {
		return errors.New("a fresh account asks for a rotation")
	}
	if err := bob.RotateSignedPrekeys(); err != nil {
		return fmt.Errorf("RotateSignedPrekeys: %w", err)
	}
	fmt.Println("publish-prekeys: ok")
	return nil
}
