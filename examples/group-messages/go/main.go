// Task `group-messages`: send and receive in a group, add a member through the merge gate,
// rotate keys, remove a member and resolve a conflicting commit (Go).
//
// The same scenario as examples/group-messages/rust/main.rs. Clients and groups own memory in the
// C library: Close each one when done. Export each group after every call that changes it (see
// task store-groups). Plaintexts are wiped after use; nothing secret is printed.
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
		fmt.Fprintln(os.Stderr, "group-messages:", err)
		os.Exit(1)
	}
}

type fingerprint = [mls.FingerprintLen]byte

// receiveText reads one application message on g and checks its text and its sender.
func receiveText(g *mls.Group, message []byte, text string, from fingerprint) error {
	p, err := g.Process(message)
	if err != nil {
		return err
	}
	defer lunecrypto.Wipe(p.Plaintext)
	if p.Kind != mls.ProcessedApplication || string(p.Plaintext) != text || p.Sender.Fingerprint != from {
		return errors.New("the message is not the one expected, or not from the expected member")
	}
	return nil
}

// stage processes a commit, which must be a commit, and returns what it does.
func stage(g *mls.Group, commit []byte) (*mls.CommitView, error) {
	p, err := g.Process(commit)
	if err != nil {
		return nil, err
	}
	if p.Kind != mls.ProcessedCommit {
		return nil, errors.New("not a commit")
	}
	return p.Commit, nil
}

// mergePlain merges a commit that adds no member and changes no key: no fingerprint is needed.
func mergePlain(g *mls.Group, commit []byte) error {
	if _, err := stage(g, commit); err != nil {
		return err
	}
	return g.MergeStaged(nil)
}

// joinThrough joins client through a Welcome, after checking the inviter against the directory.
func joinThrough(client *mls.Client, welcome []byte, inviter fingerprint) (*mls.Group, error) {
	pending, err := client.Join(welcome)
	if err != nil {
		return nil, err
	}
	defer pending.Close()
	return pending.Accept(client, inviter)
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
	if string(ea) != string(eb) {
		return errors.New("the epoch authenticators differ")
	}
	return nil
}

func run() error {
	var clients [3]*mls.Client
	var fps [3]fingerprint // as each member got them from the directory (see task create-group)
	for i, name := range []string{"alice", "bob", "carol"} {
		c, err := mls.GenerateClient([]byte(name))
		if err != nil {
			return fmt.Errorf("GenerateClient (%s): %w", name, err)
		}
		defer c.Close()
		clients[i] = c
		if fps[i], err = c.Fingerprint(); err != nil {
			return fmt.Errorf("Fingerprint (%s): %w", name, err)
		}
	}
	alice, bob, carol := clients[0], clients[1], clients[2]
	aliceFP, bobFP, carolFP := fps[0], fps[1], fps[2]

	trust := func(c *mls.Client, expected fingerprint) (mls.TrustedKeyPackage, error) {
		kps, err := c.KeyPackages(1)
		if err != nil {
			return mls.TrustedKeyPackage{}, err
		}
		info, err := mls.ParseKeyPackage(kps[0])
		if err != nil {
			return mls.TrustedKeyPackage{}, err
		}
		return mls.VerifyKeyPackage(info, expected)
	}

	// Alice and Bob form a group.
	bobKP, err := trust(bob, bobFP)
	if err != nil {
		return fmt.Errorf("trust Bob's key package: %w", err)
	}
	aliceGroup, err := mls.CreateGroup(alice)
	if err != nil {
		return fmt.Errorf("CreateGroup: %w", err)
	}
	defer aliceGroup.Close()
	out, err := aliceGroup.Add([]mls.TrustedKeyPackage{bobKP})
	if err != nil {
		return fmt.Errorf("Add (bob): %w", err)
	}
	if err := aliceGroup.ConfirmCommit(); err != nil {
		return fmt.Errorf("ConfirmCommit: %w", err)
	}
	bobGroup, err := joinThrough(bob, out.Welcome, aliceFP)
	if err != nil {
		return fmt.Errorf("join (bob): %w", err)
	}
	defer bobGroup.Close()

	// Messages go both ways. Each member exports its state after every call that changes it.
	message, err := aliceGroup.Encrypt([]byte("hello bob"))
	if err != nil {
		return fmt.Errorf("Encrypt: %w", err)
	}
	if err := receiveText(bobGroup, message, "hello bob", aliceFP); err != nil {
		return fmt.Errorf("Bob reads: %w", err)
	}
	reply, err := bobGroup.Encrypt([]byte("hello alice"))
	if err != nil {
		return fmt.Errorf("Encrypt (reply): %w", err)
	}
	if err := receiveText(aliceGroup, reply, "hello alice", bobFP); err != nil {
		return fmt.Errorf("Alice reads: %w", err)
	}

	// Bob adds Carol. Alice stages the commit, sees that it adds a member, and merges it only with
	// Carol's fingerprint from the directory. Without it, the commit stays staged.
	carolKP, err := trust(carol, carolFP)
	if err != nil {
		return fmt.Errorf("trust Carol's key package: %w", err)
	}
	add, err := bobGroup.Add([]mls.TrustedKeyPackage{carolKP})
	if err != nil {
		return fmt.Errorf("Add (carol): %w", err)
	}
	view, err := stage(aliceGroup, add.Commit)
	if err != nil {
		return fmt.Errorf("stage the addition: %w", err)
	}
	if len(view.Added) != 1 {
		return errors.New("the commit does not add exactly one member")
	}
	if err := aliceGroup.MergeStaged(nil); !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a commit that adds a member merged without a fingerprint: %v", err)
	}
	if err := aliceGroup.MergeStaged([]fingerprint{carolFP}); err != nil {
		return fmt.Errorf("MergeStaged: %w", err)
	}
	if err := bobGroup.ConfirmCommit(); err != nil {
		return fmt.Errorf("ConfirmCommit (bob): %w", err)
	}
	carolGroup, err := joinThrough(carol, add.Welcome, bobFP)
	if err != nil {
		return fmt.Errorf("join (carol): %w", err)
	}
	defer carolGroup.Close()
	if err := same(carolGroup, aliceGroup); err != nil {
		return fmt.Errorf("Carol is not at Alice's epoch: %w", err)
	}

	// Alice rotates her keys. Bob and Carol merge the update; no list is needed for a plain key
	// update.
	update, err := aliceGroup.SelfUpdate()
	if err != nil {
		return fmt.Errorf("SelfUpdate: %w", err)
	}
	for _, g := range []*mls.Group{bobGroup, carolGroup} {
		if err := mergePlain(g, update.Commit); err != nil {
			return fmt.Errorf("merge the update: %w", err)
		}
	}
	if err := aliceGroup.ConfirmCommit(); err != nil {
		return fmt.Errorf("ConfirmCommit (alice): %w", err)
	}
	if err := same(bobGroup, aliceGroup); err != nil {
		return fmt.Errorf("Bob is not at Alice's epoch: %w", err)
	}

	// Two members commit from the same epoch. The delivery service accepted Alice's; Bob's commit
	// lost, so he discards it and processes the winner.
	winner, err := aliceGroup.SelfUpdate()
	if err != nil {
		return fmt.Errorf("SelfUpdate (alice): %w", err)
	}
	if _, err := bobGroup.SelfUpdate(); err != nil {
		return fmt.Errorf("SelfUpdate (bob): %w", err)
	}
	if err := bobGroup.DiscardCommit(); err != nil {
		return fmt.Errorf("DiscardCommit: %w", err)
	}
	for _, g := range []*mls.Group{bobGroup, carolGroup} {
		if err := mergePlain(g, winner.Commit); err != nil {
			return fmt.Errorf("merge the winner: %w", err)
		}
	}
	if err := aliceGroup.ConfirmCommit(); err != nil {
		return fmt.Errorf("ConfirmCommit (alice): %w", err)
	}
	if err := same(bobGroup, aliceGroup); err != nil {
		return fmt.Errorf("Bob is not at Alice's epoch after the race: %w", err)
	}

	// Alice removes Carol, whose leaf index her member list shows. Carol learns it from the commit
	// and is out; Bob merges it too.
	members, err := aliceGroup.Members()
	if err != nil {
		return fmt.Errorf("Members: %w", err)
	}
	var carolLeaf uint32
	found := false
	for _, m := range members {
		if m.Fingerprint == carolFP {
			carolLeaf, found = m.LeafIndex, true
		}
	}
	if !found {
		return errors.New("Carol is not in Alice's member list")
	}
	removal, err := aliceGroup.Remove([]uint32{carolLeaf})
	if err != nil {
		return fmt.Errorf("Remove: %w", err)
	}
	view, err = stage(carolGroup, removal.Commit)
	if err != nil {
		return fmt.Errorf("stage the removal: %w", err)
	}
	if !view.RemovesSelf {
		return errors.New("the commit does not remove Carol")
	}
	if err := carolGroup.MergeStaged(nil); err != nil {
		return fmt.Errorf("MergeStaged (carol): %w", err)
	}
	if active, err := carolGroup.IsActive(); err != nil || active {
		return errors.New("Carol is still in the group")
	}
	if err := mergePlain(bobGroup, removal.Commit); err != nil {
		return fmt.Errorf("merge the removal: %w", err)
	}
	if err := aliceGroup.ConfirmCommit(); err != nil {
		return fmt.Errorf("ConfirmCommit (alice): %w", err)
	}
	left, err := aliceGroup.Members()
	if err != nil || len(left) != 2 {
		return errors.New("Alice does not have two members left")
	}
	if err := same(bobGroup, aliceGroup); err != nil {
		return fmt.Errorf("the group after the removal differs: %w", err)
	}
	fmt.Println("group-messages: ok")
	return nil
}
