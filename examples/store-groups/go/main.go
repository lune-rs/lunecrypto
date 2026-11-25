// Task `store-groups`: persist a client and a group as encrypted envelopes, and recover from a
// crash that left a commit unresolved (Go).
//
// The same scenario as examples/store-groups/rust/main.rs. Every export is an envelope encrypted
// under the application's own key (an aead.Key); keep that key apart from the envelopes. Replace
// the stored copy atomically after every call that changes the object, before acting on its
// output. Close each value when done.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/mls"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "store-groups:", err)
		os.Exit(1)
	}
}

func same(a, b *mls.Group) error {
	ea, err := a.EpochAuthenticator()
	if err != nil {
		return err
	}
	eb, err := b.EpochAuthenticator()
	if err != nil {
		return err
	}
	if !bytes.Equal(ea, eb) {
		return errors.New("the epoch authenticators differ")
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
	otherKey, err := aead.GenerateKey()
	if err != nil {
		return fmt.Errorf("GenerateKey (other): %w", err)
	}
	defer otherKey.Wipe()

	alice, err := mls.GenerateClient([]byte("alice"))
	if err != nil {
		return fmt.Errorf("GenerateClient (alice): %w", err)
	}
	defer alice.Close()
	bob, err := mls.GenerateClient([]byte("bob"))
	if err != nil {
		return fmt.Errorf("GenerateClient (bob): %w", err)
	}
	defer bob.Close()
	// Fingerprints as each member got them from the directory (see task create-group).
	aliceFP, err := alice.Fingerprint()
	if err != nil {
		return fmt.Errorf("Fingerprint (alice): %w", err)
	}
	bobFP, err := bob.Fingerprint()
	if err != nil {
		return fmt.Errorf("Fingerprint (bob): %w", err)
	}

	// Bob stores his client after making key packages, so they survive a restart.
	packages, err := bob.KeyPackages(1)
	if err != nil {
		return fmt.Errorf("KeyPackages: %w", err)
	}
	bobClientEnvelope, err := bob.Export(storageKey)
	if err != nil {
		return fmt.Errorf("Export (bob client): %w", err)
	}

	info, err := mls.ParseKeyPackage(packages[0])
	if err != nil {
		return fmt.Errorf("ParseKeyPackage: %w", err)
	}
	trusted, err := mls.VerifyKeyPackage(info, bobFP)
	if err != nil {
		return fmt.Errorf("VerifyKeyPackage: %w", err)
	}
	aliceGroup, err := mls.CreateGroup(alice)
	if err != nil {
		return fmt.Errorf("CreateGroup: %w", err)
	}
	defer func() { aliceGroup.Close() }()
	out, err := aliceGroup.Add([]mls.TrustedKeyPackage{trusted})
	if err != nil {
		return fmt.Errorf("Add: %w", err)
	}
	// Alice stores the group before she sends the commit and the Welcome. The commit is part of
	// the stored state while it is pending.
	aliceEnvelope, err := aliceGroup.Export(storageKey)
	if err != nil {
		return fmt.Errorf("Export (alice group): %w", err)
	}
	// -- crash here: Alice's process dies after storing and before she heard from the server --
	aliceGroup.Close()
	if aliceGroup, err = mls.ImportGroup(storageKey, aliceEnvelope); err != nil {
		return fmt.Errorf("ImportGroup (alice): %w", err)
	}
	// On reload, a pending commit means "ask the delivery service which commit won this epoch".
	if pending, err := aliceGroup.HasPendingCommit(); err != nil || !pending {
		return errors.New("the pending commit did not survive the export")
	}
	// It accepted hers, so she confirms, and Bob (who got the Welcome) joins at the same epoch.
	if err := aliceGroup.ConfirmCommit(); err != nil {
		return fmt.Errorf("ConfirmCommit: %w", err)
	}
	bob.Close()
	if bob, err = mls.ImportClient(storageKey, bobClientEnvelope); err != nil {
		return fmt.Errorf("ImportClient (bob): %w", err)
	}
	defer func() { bob.Close() }()
	pending, err := bob.Join(out.Welcome)
	if err != nil {
		return fmt.Errorf("Join: %w", err)
	}
	defer pending.Close()
	bobGroup, err := pending.Accept(bob, aliceFP)
	if err != nil {
		return fmt.Errorf("Accept: %w", err)
	}
	defer func() { bobGroup.Close() }()
	// Bob stores the client (the key package is spent) and the new group.
	if bobClientEnvelope, err = bob.Export(storageKey); err != nil {
		return fmt.Errorf("Export (bob client): %w", err)
	}
	bobEnvelope, err := bobGroup.Export(storageKey)
	if err != nil {
		return fmt.Errorf("Export (bob group): %w", err)
	}
	if err := same(bobGroup, aliceGroup); err != nil {
		return fmt.Errorf("Bob is not at Alice's epoch: %w", err)
	}

	// After a restart both come back and the group goes on.
	bobGroup.Close()
	if bobGroup, err = mls.ImportGroup(storageKey, bobEnvelope); err != nil {
		return fmt.Errorf("ImportGroup (bob): %w", err)
	}
	message, err := aliceGroup.Encrypt([]byte("welcome back"))
	if err != nil {
		return fmt.Errorf("Encrypt: %w", err)
	}
	// Store after every encrypt and process, so a restored copy never repeats message keys.
	if aliceEnvelope, err = aliceGroup.Export(storageKey); err != nil {
		return fmt.Errorf("Export (alice group): %w", err)
	}
	p, err := bobGroup.Process(message)
	if err != nil {
		return fmt.Errorf("Process: %w", err)
	}
	defer lunecrypto.Wipe(p.Plaintext)
	if p.Kind != mls.ProcessedApplication || string(p.Plaintext) != "welcome back" {
		return errors.New("Bob read the wrong message")
	}
	if bobEnvelope, err = bobGroup.Export(storageKey); err != nil {
		return fmt.Errorf("Export (bob group): %w", err)
	}

	// A conflict and a crash: both commit from the same epoch, the delivery service accepts
	// Alice's, and Bob crashes with his own commit pending.
	aliceGroup.Close()
	if aliceGroup, err = mls.ImportGroup(storageKey, aliceEnvelope); err != nil {
		return fmt.Errorf("ImportGroup (alice): %w", err)
	}
	aliceCommit, err := aliceGroup.SelfUpdate()
	if err != nil {
		return fmt.Errorf("SelfUpdate (alice): %w", err)
	}
	bobGroup.Close()
	if bobGroup, err = mls.ImportGroup(storageKey, bobEnvelope); err != nil {
		return fmt.Errorf("ImportGroup (bob): %w", err)
	}
	if _, err := bobGroup.SelfUpdate(); err != nil {
		return fmt.Errorf("SelfUpdate (bob): %w", err)
	}
	if bobEnvelope, err = bobGroup.Export(storageKey); err != nil {
		return fmt.Errorf("Export (bob group): %w", err)
	}
	bobGroup.Close()
	if bobGroup, err = mls.ImportGroup(storageKey, bobEnvelope); err != nil {
		return fmt.Errorf("ImportGroup (bob): %w", err)
	}
	// Bob asks which commit won: not his. He discards it and processes the winner.
	if pending, err := bobGroup.HasPendingCommit(); err != nil || !pending {
		return errors.New("Bob's pending commit did not survive the export")
	}
	if err := bobGroup.DiscardCommit(); err != nil {
		return fmt.Errorf("DiscardCommit: %w", err)
	}
	won, err := bobGroup.Process(aliceCommit.Commit)
	if err != nil || won.Kind != mls.ProcessedCommit {
		return fmt.Errorf("Process (the winning commit): %v", err)
	}
	// A staged commit is not stored: export refuses until it is merged or discarded. After a
	// crash here, the previous export plus the same message from the delivery service is the
	// recovery.
	if _, err := bobGroup.Export(storageKey); !errors.Is(err, lunecrypto.ErrInvalidParameter) {
		return fmt.Errorf("a group with a staged commit was exported: %v", err)
	}
	if err := bobGroup.MergeStaged(nil); err != nil {
		return fmt.Errorf("MergeStaged: %w", err)
	}
	if err := aliceGroup.ConfirmCommit(); err != nil {
		return fmt.Errorf("ConfirmCommit (alice): %w", err)
	}
	if err := same(bobGroup, aliceGroup); err != nil {
		return fmt.Errorf("Bob is not at Alice's epoch after the conflict: %w", err)
	}
	if bobEnvelope, err = bobGroup.Export(storageKey); err != nil {
		return fmt.Errorf("Export (bob group): %w", err)
	}

	// A wrong key, a modified envelope, or a group envelope given to ImportClient (and the
	// reverse) gives ErrRejected and nothing more.
	damaged := bytes.Clone(bobEnvelope)
	damaged[len(damaged)-1] ^= 1
	for name, call := range map[string]func() error{
		"a wrong key":                func() error { _, err := mls.ImportGroup(otherKey, bobEnvelope); return err },
		"a group envelope as client": func() error { _, err := mls.ImportClient(storageKey, bobEnvelope); return err },
		"a client envelope as group": func() error { _, err := mls.ImportGroup(storageKey, bobClientEnvelope); return err },
		"a modified envelope":        func() error { _, err := mls.ImportGroup(storageKey, damaged); return err },
	} {
		if err := call(); !errors.Is(err, lunecrypto.ErrRejected) {
			return fmt.Errorf("%s gave %v, expected ErrRejected", name, err)
		}
	}
	fmt.Println("store-groups: ok")
	return nil
}
