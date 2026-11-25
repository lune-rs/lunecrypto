// Task `create-group`: create an MLS group, add two members whose key packages were checked
// against a directory, and join through a Welcome after checking the inviter and the roster (Go).
//
// The same scenario as examples/create-group/rust/main.rs. Clients, groups and pending joins own
// memory in the C library: Close each one when done.
package main

import (
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/mls"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "create-group:", err)
		os.Exit(1)
	}
}

// directory is a stand-in for the directory the members trust: identity to fingerprint, filled
// when each person enrolls and read through a channel the delivery service cannot change (in
// person, a signed list, a verified profile). It is never filled from the key packages and
// Welcomes that arrive over the network.
type directory map[string][mls.FingerprintLen]byte

// rosterMatches reports whether every member a Welcome lists is in the directory with that very
// fingerprint.
func (d directory) rosterMatches(members []mls.Member) bool {
	for _, m := range members {
		if expected, ok := d[string(m.Identity)]; !ok || expected != m.Fingerprint {
			return false
		}
	}
	return true
}

func run() error {
	names := []string{"alice", "bob", "carol"}
	clients := map[string]*mls.Client{}
	dir := directory{}
	for _, name := range names {
		c, err := mls.GenerateClient([]byte(name))
		if err != nil {
			return fmt.Errorf("GenerateClient (%s): %w", name, err)
		}
		defer c.Close()
		clients[name] = c
		// Enrollment: each person's fingerprint goes into the directory (here, read off their own
		// client at the moment they sign up).
		if dir[name], err = c.Fingerprint(); err != nil {
			return fmt.Errorf("Fingerprint (%s): %w", name, err)
		}
	}

	// Bob and Carol publish key packages to a server, which hands each out once. Export each
	// client after making key packages (see task store-groups).
	packages := map[string][]byte{}
	for _, name := range names[1:] {
		kps, err := clients[name].KeyPackages(1)
		if err != nil {
			return fmt.Errorf("KeyPackages (%s): %w", name, err)
		}
		packages[name] = kps[0]
	}

	// Alice creates the group. She trusts a key package only when its fingerprint matches the
	// directory's; a key package a server swapped in has another fingerprint and is refused.
	group, err := mls.CreateGroup(clients["alice"])
	if err != nil {
		return fmt.Errorf("CreateGroup: %w", err)
	}
	defer group.Close()
	trusted := make([]mls.TrustedKeyPackage, 0, 2)
	for _, name := range names[1:] {
		info, err := mls.ParseKeyPackage(packages[name])
		if err != nil {
			return fmt.Errorf("ParseKeyPackage (%s): %w", name, err)
		}
		if _, err := mls.VerifyKeyPackage(info, dir["carol"]); name == "bob" && !errors.Is(err, lunecrypto.ErrRejected) {
			return errors.New("a key package with another member's fingerprint was not refused")
		}
		t, err := mls.VerifyKeyPackage(info, dir[name])
		if err != nil {
			return fmt.Errorf("VerifyKeyPackage (%s): %w", name, err)
		}
		trusted = append(trusted, t)
	}

	// One commit adds both. It is pending: Alice stores her state, sends Commit to the existing
	// members (none yet) and Welcome to the new ones, and applies the commit once the delivery
	// service accepted it.
	out, err := group.Add(trusted)
	if err != nil {
		return fmt.Errorf("Add: %w", err)
	}
	if err := group.ConfirmCommit(); err != nil {
		return fmt.Errorf("ConfirmCommit: %w", err)
	}

	// Each joiner processes the Welcome, compares the whole roster with the directory, and
	// accepts only the inviter it expects. A joiner that checked only the inviter would trust the
	// other member on Alice's word.
	for _, name := range names[1:] {
		client := clients[name]
		pending, err := client.Join(out.Welcome)
		if err != nil {
			return fmt.Errorf("Join (%s): %w", name, err)
		}
		defer pending.Close()
		members, err := pending.Members()
		if err != nil {
			return fmt.Errorf("Members (%s): %w", name, err)
		}
		if !dir.rosterMatches(members) {
			return errors.New("the Welcome's roster is not the directory's")
		}
		// A fingerprint that is not the inviter's is refused, and the pending join stays usable.
		if _, err := pending.Accept(client, dir[name]); !errors.Is(err, lunecrypto.ErrRejected) {
			return fmt.Errorf("a wrong inviter fingerprint gave %v, expected ErrRejected", err)
		}
		joined, err := pending.Accept(client, dir["alice"])
		if err != nil {
			return fmt.Errorf("Accept (%s): %w", name, err)
		}
		defer joined.Close()
		mine, err := joined.EpochAuthenticator()
		if err != nil {
			return fmt.Errorf("EpochAuthenticator (%s): %w", name, err)
		}
		theirs, err := group.EpochAuthenticator()
		if err != nil {
			return fmt.Errorf("EpochAuthenticator (alice): %w", err)
		}
		all, err := joined.Members()
		if err != nil {
			return fmt.Errorf("Members (%s): %w", name, err)
		}
		if string(mine) != string(theirs) || len(all) != 3 {
			return errors.New("the joined group differs from Alice's")
		}
		// The joiner exports its client (the key package is spent) and the new group now.
	}
	fmt.Println("create-group: ok")
	return nil
}
