// Task `pair-devices`: two devices that share a 48-byte secret agree on keys, confirm each
// other and reconnect later (HPKE PSK mode, ML-KEM-1024) (Go).
//
// The same scenario as examples/pair-devices/rust/main.rs. Both roles run in one process here;
// in a real application the responder shows its public key and the one-time secret over a
// channel an attacker cannot read (a QR code), and only public data travels after that.
//
// The handles own memory in the C library: Close each one when done, also the consumed ones.
// Secrets are wiped after use and nothing secret is printed. Secrets are never compared with
// ==: agreement is shown with a constant-time comparison and by using the keys.
package main

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/hash/sha512"
	"lunecrypto/go/pairing"
)

// The pre-shared key's public name, and the protocol context.
var (
	pskID   = []byte("desktop-1")
	context = []byte("example protocol v1")
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "pair-devices:", err)
		os.Exit(1)
	}
	fmt.Println("pair-devices: ok")
}

// The initiating and the responding device. Each side fills in its own role from its own
// identity, and the other from the device it expects.
const (
	initiatorDevice = "phone-7"
	responderDevice = "desktop-1"
)

// transcript is the application's transcript: the public key, the message, the names of the
// initiating and the responding device (in that order), both sides' nonces and psk_id, each
// with its length. Its hash is what both sides bind. Without the names, a device that can
// take both roles can be relayed into pairing with itself.
func transcript(public, message []byte, initiator, responder string) [64]byte {
	out := []byte("example pairing v1")
	for _, part := range [][]byte{public, message, []byte(initiator), []byte(responder),
		[]byte("initiator nonce"), []byte("responder nonce"), pskID} {
		out = binary.BigEndian.AppendUint64(out, uint64(len(part)))
		out = append(out, part...)
	}
	return sha512.Digest(out)
}

// confirm makes both sides bind the hash, send each other their tag and check it. The caller
// closes the two results.
func confirm(initiator, responder *pairing.Exchange, hash [64]byte) (*pairing.Confirmed, *pairing.Confirmed, error) {
	u1, err := initiator.BindTranscript(hash)
	if err != nil {
		return nil, nil, err
	}
	defer u1.Close()
	u2, err := responder.BindTranscript(hash)
	if err != nil {
		return nil, nil, err
	}
	defer u2.Close()
	initiatorTag, err := u1.ConfirmationTag()
	if err != nil {
		return nil, nil, err
	}
	responderTag, err := u2.ConfirmationTag()
	if err != nil {
		return nil, nil, err
	}
	c1, err := u1.Confirm(responderTag[:])
	if err != nil {
		return nil, nil, err
	}
	c2, err := u2.Confirm(initiatorTag[:])
	if err != nil {
		c1.Close()
		return nil, nil, err
	}
	return c1, c2, nil
}

// useKeys seals with the sender's send key and opens with the receiver's receive key.
func useKeys(sender, receiver *pairing.Confirmed) error {
	send, err := sender.SendKey()
	if err != nil {
		return err
	}
	defer send.Wipe()
	receive, err := receiver.ReceiveKey()
	if err != nil {
		return err
	}
	defer receive.Wipe()
	sealed, err := aead.Seal(send, []byte("hello"), nil)
	if err != nil {
		return err
	}
	opened, err := aead.Open(receive, sealed, nil)
	if err != nil {
		return err
	}
	defer lunecrypto.Wipe(opened)
	if string(opened) != "hello" {
		return errors.New("the plaintext is not the one sent")
	}
	return nil
}

// comparisonMatches reports whether both sides would show the same comparison code. A real
// application shows the code to the user on both devices instead.
func comparisonMatches(a, b *pairing.Confirmed) (bool, error) {
	x, err := a.ComparisonSecret()
	if err != nil {
		return false, err
	}
	defer x.Wipe()
	y, err := b.ComparisonSecret()
	if err != nil {
		return false, err
	}
	defer y.Wipe()
	xb, yb := x.Bytes(), y.Bytes()
	defer lunecrypto.Wipe(xb)
	defer lunecrypto.Wipe(yb)
	return subtle.ConstantTimeCompare(xb, yb) == 1, nil
}

func run() error {
	// The responder shows its public key and a one-time secret (a QR code); the initiator
	// reads both. The nonces are the application's.
	secret, err := pairing.GenerateOneTimeSecret()
	if err != nil {
		return err
	}
	defer secret.Wipe()
	responder, err := pairing.GenerateResponder()
	if err != nil {
		return err
	}
	defer responder.Close()
	public, err := responder.PublicKey()
	if err != nil {
		return err
	}

	// The initiator sends one message of pairing.MessageLen bytes; the responder reads it
	// once.
	initiator, message, err := pairing.Initiate(public, secret, pskID, context)
	if err != nil {
		return err
	}
	defer initiator.Close()
	answer, err := responder.Respond(message, secret, pskID, context)
	if err != nil {
		return err
	}
	defer answer.Close()
	hash := transcript(public.Bytes(), message, initiatorDevice, responderDevice)
	first, second, err := confirm(initiator, answer, hash)
	if err != nil {
		return err
	}
	defer first.Close()
	defer second.Close()

	// In a first pairing, both sides show a code made from the comparison secret, and use no
	// key until the user accepted it.
	same, err := comparisonMatches(first, second)
	if err != nil {
		return err
	}
	if !same {
		return errors.New("the comparison secrets differ")
	}

	// Then the direction keys protect data.
	if err := useKeys(first, second); err != nil {
		return err
	}

	// Later: a reconnect, with a new responder and the saved key both kept.
	initiatorSaved, err := first.SavedKey()
	if err != nil {
		return err
	}
	defer initiatorSaved.Wipe()
	responderSaved, err := second.SavedKey()
	if err != nil {
		return err
	}
	defer responderSaved.Wipe()
	if err := reconnect(initiatorSaved, responderSaved); err != nil {
		return fmt.Errorf("reconnect: %w", err)
	}

	// A wrong secret is no error when the message is read: it fails at Confirm.
	return wrongSecret(secret)
}

func reconnect(initiatorSaved, responderSaved *pairing.SavedKey) error {
	responder, err := pairing.GenerateResponder()
	if err != nil {
		return err
	}
	defer responder.Close()
	public, err := responder.PublicKey()
	if err != nil {
		return err
	}
	initiator, message, err := pairing.InitiateReconnect(public, initiatorSaved, pskID, context)
	if err != nil {
		return err
	}
	defer initiator.Close()
	answer, err := responder.RespondReconnect(message, responderSaved, pskID, context)
	if err != nil {
		return err
	}
	defer answer.Close()
	hash := transcript(public.Bytes(), message, initiatorDevice, responderDevice)
	first, second, err := confirm(initiator, answer, hash)
	if err != nil {
		return err
	}
	defer first.Close()
	defer second.Close()
	return useKeys(first, second)
}

func wrongSecret(secret *pairing.OneTimeSecret) error {
	wrong, err := pairing.GenerateOneTimeSecret()
	if err != nil {
		return err
	}
	defer wrong.Wipe()
	responder, err := pairing.GenerateResponder()
	if err != nil {
		return err
	}
	defer responder.Close()
	public, err := responder.PublicKey()
	if err != nil {
		return err
	}
	initiator, message, err := pairing.Initiate(public, secret, pskID, context)
	if err != nil {
		return err
	}
	defer initiator.Close()
	answer, err := responder.Respond(message, wrong, pskID, context)
	if err != nil {
		return err
	}
	defer answer.Close()
	hash := transcript(public.Bytes(), message, initiatorDevice, responderDevice)
	_, _, err = confirm(initiator, answer, hash)
	if !errors.Is(err, lunecrypto.ErrRejected) {
		return fmt.Errorf("a wrong secret gave %v, not a rejection", err)
	}
	return nil
}
