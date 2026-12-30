// Package pairing lets two devices that share a 48-byte random secret agree on keys through
// ML-KEM-1024, confirm each other, and keep a key for reconnecting.
//
// # The flow
//
// The responder makes a Responder (GenerateResponder) and gives its public key to the
// initiator. Both know a OneTimeSecret (GenerateOneTimeSecret, shown for example as a QR
// code) and agree on a psk_id and a context. Then:
//
//  1. The initiator calls Initiate and sends the message (MessageLen bytes).
//  2. The responder calls Responder.Respond with it. Each side now holds an Exchange, which
//     has no keys.
//  3. Each side hashes the transcript with SHA-512 and calls Exchange.BindTranscript, then
//     sends its Unconfirmed.ConfirmationTag to the other.
//  4. Each side calls Unconfirmed.Confirm with the peer's tag and gets Confirmed: a key for
//     each direction, a secret for the application's comparison code, and a SavedKey for a
//     later InitiateReconnect.
//
// The exchange is HPKE (RFC 9180) PSK mode with ML-KEM-1024, HKDF-SHA384 and six standard
// secret exports, so no key schedule of lunecrypto's own is involved; the bytes are in
// docs/guide/formats.md, "Pairing message v1". The protocol around it (the QR code, what the
// transcript holds, expiry, approval, counters) is the application's.
//
// # Security
//
// The composition is unaudited: lunecrypto defines the message header, the info string, the
// export labels and the confirmation tags on top of HPKE and HMAC, and nobody outside this
// project has reviewed it (docs/guide/security.md). ML-KEM in HPKE is still an
// Internet-Draft.
//
// The one-time secret must be random and used for one pairing. The transcript must cover the
// public key, the message, both sides' nonces and psk_id: what it leaves out, an attacker
// can change. Trust the peer only after Unconfirmed.Confirm; before it, a wrong secret or a
// modified message is not an error. A short comparison code can be ground by an attacker who
// knows the one-time secret, so the application needs a long code or a commitment to nonces.
//
// The transcript or the context must also name which device is the initiator and which the
// responder, each side filling in its own role from its own identity, or one device always
// initiates for a given key. Otherwise a device that can take both roles can be relayed into
// pairing with itself, and Unconfirmed.Confirm succeeds.
//
// The responder accepts one message per one-time secret, and does so before it reveals its
// nonce. The library enforces one message per Responder; not making a second one for the
// same secret, and the order of the nonce, are the application's job.
//
// No key before the code is accepted: see Confirmed. A SavedKey may be used for many
// reconnects: see SavedKey.
//
// Not without a shared secret (package kex, which authenticates nobody), not with a password
// or a short code as the secret (nothing here slows a guesser), and not for a conversation
// with forward secrecy (package session) or a group (package mls).
//
// # Handles and concurrency
//
// A Responder, an Exchange, an Unconfirmed and a Confirmed each own memory in the C library.
// Close frees it at once; if you forget, a finalizer-style cleanup frees it after the value
// becomes unreachable, so close promptly. Respond, RespondReconnect, BindTranscript and
// Confirm consume their receiver: whatever the result, a later call on it returns
// lunecrypto.ErrInvalidParameter, and Close is still safe. The one exception is a nil secret
// argument, which is refused before the call and leaves the value usable. A call on a closed
// value returns lunecrypto.ErrInvalidParameter and never crashes. Every method takes the
// value's own mutex, so goroutines may share a value; calls on it are then serialized.
//
// Secrets are values with Bytes and Wipe: wipe them when done. The Go runtime may copy
// memory, so wiping is best effort.
package pairing

import (
	"runtime"
	"sync"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
	"lunecrypto/go/kem/mlkem1024"
)

// Lengths of the pairing objects, from the C header.
const (
	// OneTimeSecretLen is the length of a OneTimeSecret.
	OneTimeSecretLen = ffi.PairingOneTimeSecretLen
	// SavedKeyLen is the length of a SavedKey.
	SavedKeyLen = ffi.PairingSavedKeyLen
	// ComparisonSecretLen is the length of a ComparisonSecret.
	ComparisonSecretLen = ffi.PairingComparisonSecretLen
	// ConfirmationTagLen is the length of a confirmation tag.
	ConfirmationTagLen = ffi.PairingConfirmationTagLen
	// PublicKeyLen is the length of a PublicKey.
	PublicKeyLen = ffi.PairingPublicKeyLen
	// MessageLen is the length of the message Initiate and InitiateReconnect make.
	MessageLen = ffi.PairingMessageLen
)

var errInvalid = func() error { return status.Err(ffi.ErrorInvalidParameter) }

// PublicKey is the responder's public key: an ML-KEM-1024 encapsulation key (PublicKeyLen
// bytes). It is public data; nothing in it says who holds the secret key.
type PublicKey = mlkem1024.EncapsulationKey

// ---------------------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------------------

// OneTimeSecret is the secret of a first pairing: 48 random bytes both devices learn over a
// channel an attacker cannot read, such as a QR code one shows and the other scans. Make it
// with GenerateOneTimeSecret and use it for one pairing only. The responder accepts one
// message per one-time secret, and does so before it reveals its nonce; the library enforces
// one message per Responder, and not making a second one for the same secret is the
// application's job.
//
// The Go runtime may copy memory (stack growth, escape to the heap) and the garbage
// collector does not erase what it frees, so Wipe is best effort: it zeroes this value's own
// memory and nothing the runtime may have copied earlier. Never print or log a secret: its
// String and GoString methods return "[redacted]". Values of this type cannot be compared
// with ==; compare secrets with crypto/subtle.ConstantTimeCompare on their Bytes.
type OneTimeSecret struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.PairingOneTimeSecretLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (OneTimeSecret) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (OneTimeSecret) GoString() string { return "[redacted]" }

// OneTimeSecretFromBytes returns the OneTimeSecret with the given bytes. It returns
// lunecrypto.ErrRejected when b is not exactly OneTimeSecretLen bytes. b is copied; the
// caller still owns b and should wipe it (lunecrypto.Wipe).
func OneTimeSecretFromBytes(b []byte) (*OneTimeSecret, error) {
	s := new(OneTimeSecret)
	if len(b) != len(s.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(s.b[:], b)
	return s, nil
}

// Bytes returns a copy of the secret. The copy is secret too: wipe it with lunecrypto.Wipe
// when it is no longer needed.
func (s *OneTimeSecret) Bytes() []byte {
	out := make([]byte, len(s.b))
	copy(out, s.b[:])
	return out
}

// Wipe overwrites the value with zeros (lc_wipe). It is a no-op on a nil pointer. See the
// type's note on what it cannot reach.
func (s *OneTimeSecret) Wipe() {
	if s != nil {
		ffi.Wipe(s.b[:])
	}
}

// GenerateOneTimeSecret returns a fresh random one-time secret from the operating system's
// generator. Give it to the peer over a channel an attacker cannot read.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateOneTimeSecret() (*OneTimeSecret, error) {
	s := new(OneTimeSecret)
	if code := ffi.PairingGenerateOneTimeSecret(s.b[:]); code != ffi.OK {
		return nil, status.Err(code)
	}
	return s, nil
}

// SavedKey is the 48-byte key both sides keep after a confirmed exchange, the pre-shared key
// of a later reconnect. Store it somewhere protected.
//
// It may be used for many reconnects: the application either keeps one and ignores the new
// ones, or rotates to the new one after each reconnect. Both ways use fresh ML-KEM keys each
// time (a new Responder per reconnect), so a saved key stolen later does not open recorded
// earlier connections. Keeping one is simple and the two sides cannot get out of step, but a
// stolen key lets the thief pose as either device until the devices pair again. Rotating
// makes an old copy useless once both sides have moved on, but if a connection drops at the
// end one side may hold the new key and the other the old one, so the application must keep
// the old key until a reconnect with the new one is confirmed. A OneTimeSecret stays limited
// to one pairing.
//
// Wiping is best effort, as for OneTimeSecret, and its String and GoString methods return
// "[redacted]". Values cannot be compared with ==.
type SavedKey struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.PairingSavedKeyLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (SavedKey) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (SavedKey) GoString() string { return "[redacted]" }

// SavedKeyFromBytes returns the SavedKey with the given bytes, read from protected storage.
// It returns lunecrypto.ErrRejected when b is not exactly SavedKeyLen bytes. b is copied; the
// caller still owns b and should wipe it (lunecrypto.Wipe).
func SavedKeyFromBytes(b []byte) (*SavedKey, error) {
	s := new(SavedKey)
	if len(b) != len(s.b) {
		return nil, status.Err(ffi.ErrorRejected)
	}
	copy(s.b[:], b)
	return s, nil
}

// Bytes returns a copy of the key. The copy is secret too: wipe it with lunecrypto.Wipe when
// it is no longer needed.
func (s *SavedKey) Bytes() []byte {
	out := make([]byte, len(s.b))
	copy(out, s.b[:])
	return out
}

// Wipe overwrites the value with zeros (lc_wipe). It is a no-op on a nil pointer. See the
// note on OneTimeSecret on what it cannot reach.
func (s *SavedKey) Wipe() {
	if s != nil {
		ffi.Wipe(s.b[:])
	}
}

func (s *SavedKey) raw() []byte {
	if s == nil {
		return nil
	}
	return s.b[:]
}

func (s *OneTimeSecret) raw() []byte {
	if s == nil {
		return nil
	}
	return s.b[:]
}

// ComparisonSecret is the 32-byte input for the application's comparison code: both sides
// derive the same one. Show only a code made from it. A short code can be ground by an
// attacker who knows the one-time secret, so use a long code or a commitment to nonces.
//
// Wiping is best effort, as for OneTimeSecret, and its String and GoString methods return
// "[redacted]". Values cannot be compared with ==.
type ComparisonSecret struct {
	_ [0]func() // not comparable: == on secrets is not constant time
	b [ffi.PairingComparisonSecretLen]byte
}

// String returns "[redacted]": a secret is never printed.
func (ComparisonSecret) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (ComparisonSecret) GoString() string { return "[redacted]" }

// Bytes returns a copy of the secret. The copy is secret too: wipe it with lunecrypto.Wipe
// when it is no longer needed.
func (s *ComparisonSecret) Bytes() []byte {
	out := make([]byte, len(s.b))
	copy(out, s.b[:])
	return out
}

// Wipe overwrites the value with zeros (lc_wipe). It is a no-op on a nil pointer. See the
// note on OneTimeSecret on what it cannot reach.
func (s *ComparisonSecret) Wipe() {
	if s != nil {
		ffi.Wipe(s.b[:])
	}
}

// ---------------------------------------------------------------------------------------
// Handle ownership
// ---------------------------------------------------------------------------------------

type handle interface {
	comparable
	Nil() bool
}

// owned is one C handle and the mutex that keeps every use of it single-threaded.
type owned[H handle] struct {
	mu      sync.Mutex
	h       H
	free    func(H)
	cleanup runtime.Cleanup
}

// lock returns the handle with mu held, or an error with mu not held.
func (o *owned[H]) lock() (H, error) {
	var none H
	o.mu.Lock()
	if o.h.Nil() {
		o.mu.Unlock()
		return none, errInvalid()
	}
	return o.h, nil
}

// drop frees the handle and empties o; it does nothing when o is already empty. The caller
// holds mu.
func (o *owned[H]) drop() {
	if o.h.Nil() {
		return
	}
	var none H
	o.cleanup.Stop()
	o.free(o.h)
	o.h = none
}

func (o *owned[H]) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.drop()
}

// ---------------------------------------------------------------------------------------
// Responder
// ---------------------------------------------------------------------------------------

// Responder is an ML-KEM-1024 key pair that reads one message. Its secret key stays in C
// memory and cannot be read. Respond and RespondReconnect consume it; make a new one for
// every pairing and reconnect.
type Responder struct {
	state owned[ffi.PairingResponderHandle]
}

// String returns "[redacted]": a responder is never printed.
func (*Responder) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (*Responder) GoString() string { return "[redacted]" }

func newResponder(h ffi.PairingResponderHandle) *Responder {
	r := &Responder{state: owned[ffi.PairingResponderHandle]{h: h, free: ffi.PairingResponderFree}}
	r.state.cleanup = runtime.AddCleanup(r, ffi.PairingResponderFree, h)
	return r
}

// GenerateResponder returns a responder with a fresh key pair from the operating system's
// generator.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateResponder() (*Responder, error) {
	h, code := ffi.PairingResponderGenerate()
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newResponder(h), nil
}

// ResponderFromKey returns a responder with a key the caller holds, for an application that
// must survive a restart between showing the public key and reading the message. Use the key
// for one pairing only, and never also for package kem. A nil key is
// lunecrypto.ErrInvalidParameter.
func ResponderFromKey(key *mlkem1024.DecapsulationKey) (*Responder, error) {
	if key == nil {
		return nil, errInvalid()
	}
	kb := key.Bytes()
	defer lunecrypto.Wipe(kb)
	h, code := ffi.PairingResponderFromKey(kb)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newResponder(h), nil
}

func (r *Responder) lock() (ffi.PairingResponderHandle, error) {
	if r == nil {
		return ffi.PairingResponderHandle{}, errInvalid()
	}
	return r.state.lock()
}

// PublicKey returns the public key to give the initiator.
func (r *Responder) PublicKey() (*PublicKey, error) {
	h, err := r.lock()
	if err != nil {
		return nil, err
	}
	defer r.state.mu.Unlock()
	out := make([]byte, PublicKeyLen)
	if code := ffi.PairingResponderPublicKey(h, out); code != ffi.OK {
		return nil, status.Err(code)
	}
	return mlkem1024.EncapsulationKeyFromBytes(out)
}

// Respond reads the initiator's first-pairing message. A wrong secret, psk_id or context, or
// a modified message of the right shape, gives no error here: it fails at
// Unconfirmed.Confirm. message comes from outside and may be hostile.
//
// It consumes the responder, also on failure; a nil secret is refused first and leaves it
// usable. It returns lunecrypto.ErrRejected if message is not a first-pairing message of
// MessageLen bytes, and lunecrypto.ErrInvalidParameter if pskID is not 1 to 255 bytes,
// context is over 65000 bytes, secret is nil or the responder was consumed or closed.
func (r *Responder) Respond(message []byte, secret *OneTimeSecret, pskID, context []byte) (*Exchange, error) {
	if secret == nil {
		return nil, errInvalid()
	}
	h, err := r.lock()
	if err != nil {
		return nil, err
	}
	defer r.state.mu.Unlock()
	eh, code := ffi.PairingResponderRespond(h, message, secret.raw(), pskID, context)
	r.state.drop() // consumed whatever the result
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newExchange(eh), nil
}

// RespondReconnect reads the initiator's reconnect message, with the saved key of an earlier
// exchange. The saved key is read, never changed. message comes from outside and may be
// hostile.
//
// It consumes the responder, as Respond does, and returns the same errors, with a reconnect
// message in place of a first-pairing one.
func (r *Responder) RespondReconnect(message []byte, saved *SavedKey, pskID, context []byte) (*Exchange, error) {
	if saved == nil {
		return nil, errInvalid()
	}
	h, err := r.lock()
	if err != nil {
		return nil, err
	}
	defer r.state.mu.Unlock()
	eh, code := ffi.PairingResponderRespondReconnect(h, message, saved.raw(), pskID, context)
	r.state.drop() // consumed whatever the result
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newExchange(eh), nil
}

// Close wipes and frees the responder. It is safe to call twice, after the responder was
// consumed and on a nil pointer.
func (r *Responder) Close() {
	if r != nil {
		r.state.close()
	}
}

// ---------------------------------------------------------------------------------------
// Initiator
// ---------------------------------------------------------------------------------------

// Initiate starts a first pairing with the responder that owns peer and returns the exchange
// and the message (MessageLen bytes) to send. Nothing is authenticated until
// Unconfirmed.Confirm.
//
// It returns lunecrypto.ErrRejected if peer is not a valid ML-KEM-1024 key,
// lunecrypto.ErrRng if the randomness source fails and lunecrypto.ErrInvalidParameter for a
// nil peer or secret, a pskID that is not 1 to 255 bytes or a context over 65000 bytes.
func Initiate(peer *PublicKey, secret *OneTimeSecret, pskID, context []byte) (*Exchange, []byte, error) {
	if peer == nil || secret == nil {
		return nil, nil, errInvalid()
	}
	h, message, code := ffi.PairingInitiate(peer.Bytes(), secret.raw(), pskID, context)
	if code != ffi.OK {
		return nil, nil, status.Err(code)
	}
	return newExchange(h), message, nil
}

// InitiateReconnect starts a reconnect with the saved key of an earlier exchange; the
// responder is a new one and calls RespondReconnect. The saved key is read, never changed;
// the confirmed exchange has a new one, which the application may use or ignore. A stolen
// saved key lets the thief pose as either device until the devices pair again.
//
// It returns the errors of Initiate.
func InitiateReconnect(peer *PublicKey, saved *SavedKey, pskID, context []byte) (*Exchange, []byte, error) {
	if peer == nil || saved == nil {
		return nil, nil, errInvalid()
	}
	h, message, code := ffi.PairingInitiateReconnect(peer.Bytes(), saved.raw(), pskID, context)
	if code != ffi.OK {
		return nil, nil, status.Err(code)
	}
	return newExchange(h), message, nil
}

// ---------------------------------------------------------------------------------------
// The states
// ---------------------------------------------------------------------------------------

// Exchange is one side after the message, with no keys. BindTranscript consumes it.
type Exchange struct {
	state owned[ffi.PairingExchangeHandle]
}

// String returns "[redacted]": an exchange is never printed.
func (*Exchange) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (*Exchange) GoString() string { return "[redacted]" }

func newExchange(h ffi.PairingExchangeHandle) *Exchange {
	e := &Exchange{state: owned[ffi.PairingExchangeHandle]{h: h, free: ffi.PairingExchangeFree}}
	e.state.cleanup = runtime.AddCleanup(e, ffi.PairingExchangeFree, h)
	return e
}

func (e *Exchange) lock() (ffi.PairingExchangeHandle, error) {
	if e == nil {
		return ffi.PairingExchangeHandle{}, errInvalid()
	}
	return e.state.lock()
}

// BindTranscript binds the SHA-512 hash of the application's transcript and derives the keys
// and this side's confirmation tag. The transcript must cover the public key, the message,
// both sides' nonces and psk_id; a hash that differs between the sides gives no error here,
// Unconfirmed.Confirm refuses it.
//
// The transcript or the context must also name which device is the initiator and which the
// responder, each side filling in its own role from its own identity, or one device always
// initiates for a given key. Otherwise a device that can take both roles can be relayed into
// pairing with itself, and Unconfirmed.Confirm succeeds.
//
// It consumes the exchange.
func (e *Exchange) BindTranscript(transcriptHash [64]byte) (*Unconfirmed, error) {
	h, err := e.lock()
	if err != nil {
		return nil, err
	}
	defer e.state.mu.Unlock()
	uh, code := ffi.PairingExchangeBindTranscript(h, transcriptHash[:])
	e.state.drop() // consumed whatever the result
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newUnconfirmed(uh), nil
}

// Close wipes and frees the exchange. It is safe to call twice, after the exchange was
// consumed and on a nil pointer.
func (e *Exchange) Close() {
	if e != nil {
		e.state.close()
	}
}

// Unconfirmed is one side after the transcript step, with its tag and no keys. Confirm
// consumes it.
type Unconfirmed struct {
	state owned[ffi.PairingUnconfirmedHandle]
}

// String returns "[redacted]": an unconfirmed exchange is never printed.
func (*Unconfirmed) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (*Unconfirmed) GoString() string { return "[redacted]" }

func newUnconfirmed(h ffi.PairingUnconfirmedHandle) *Unconfirmed {
	u := &Unconfirmed{state: owned[ffi.PairingUnconfirmedHandle]{h: h, free: ffi.PairingUnconfirmedFree}}
	u.state.cleanup = runtime.AddCleanup(u, ffi.PairingUnconfirmedFree, h)
	return u
}

func (u *Unconfirmed) lock() (ffi.PairingUnconfirmedHandle, error) {
	if u == nil {
		return ffi.PairingUnconfirmedHandle{}, errInvalid()
	}
	return u.state.lock()
}

// ConfirmationTag returns this side's tag. Send it to the peer. It is safe to send; it is no
// key.
func (u *Unconfirmed) ConfirmationTag() ([32]byte, error) {
	var tag [ConfirmationTagLen]byte
	h, err := u.lock()
	if err != nil {
		return tag, err
	}
	defer u.state.mu.Unlock()
	if code := ffi.PairingUnconfirmedConfirmationTag(h, tag[:]); code != ffi.OK {
		return [ConfirmationTagLen]byte{}, status.Err(code)
	}
	return tag, nil
}

// Confirm checks the peer's tag, in constant time, and returns the confirmed exchange. In a
// first pairing, use no key of it before the comparison code is accepted (see Confirmed).
//
// It consumes the unconfirmed state, also on failure: one guess per exchange. It returns
// lunecrypto.ErrRejected for every cause: a tag of the wrong length or a wrong tag, whether
// the two sides differ in the secret, psk_id, context, transcript hash or message, or the
// tag is this side's own sent back.
func (u *Unconfirmed) Confirm(peerTag []byte) (*Confirmed, error) {
	h, err := u.lock()
	if err != nil {
		return nil, err
	}
	defer u.state.mu.Unlock()
	ch, code := ffi.PairingUnconfirmedConfirm(h, peerTag)
	u.state.drop() // consumed whatever the result
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newConfirmed(ch), nil
}

// Close wipes and frees the unconfirmed exchange. It is safe to call twice, after it was
// consumed and on a nil pointer.
func (u *Unconfirmed) Close() {
	if u != nil {
		u.state.close()
	}
}

// Confirmed is the result of a confirmed exchange: a key for each direction, the comparison
// secret and the saved key. Reading it does not empty it.
//
// No key before the code is accepted. In a first pairing, a responder that reaches this
// state may be talking to someone who saw the QR code. Until the user accepts the comparison
// code, the application uses only the comparison secret, and neither uses nor stores the send,
// receive or saved key. The types cannot enforce this.
type Confirmed struct {
	state owned[ffi.PairingConfirmedHandle]
}

// String returns "[redacted]": a confirmed exchange is never printed.
func (*Confirmed) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (*Confirmed) GoString() string { return "[redacted]" }

func newConfirmed(h ffi.PairingConfirmedHandle) *Confirmed {
	c := &Confirmed{state: owned[ffi.PairingConfirmedHandle]{h: h, free: ffi.PairingConfirmedFree}}
	c.state.cleanup = runtime.AddCleanup(c, ffi.PairingConfirmedFree, h)
	return c
}

// read runs a call that copies one value out of the confirmed handle.
func (c *Confirmed) read(out []byte, call func(ffi.PairingConfirmedHandle, []byte) int32) error {
	if c == nil {
		return errInvalid()
	}
	h, err := c.state.lock()
	if err != nil {
		return err
	}
	defer c.state.mu.Unlock()
	return status.Err(call(h, out))
}

func (c *Confirmed) key(call func(ffi.PairingConfirmedHandle, []byte) int32) (*aead.Key, error) {
	out := make([]byte, 32)
	defer lunecrypto.Wipe(out)
	if err := c.read(out, call); err != nil {
		return nil, err
	}
	return aead.KeyFromBytes(out)
}

// SendKey returns the XChaCha20-Poly1305 key for what this side sends, the peer's receive
// key. Use it with package aead. Not before the comparison code is accepted in a first
// pairing.
func (c *Confirmed) SendKey() (*aead.Key, error) {
	return c.key(ffi.PairingConfirmedSendKey)
}

// ReceiveKey returns the XChaCha20-Poly1305 key for what this side receives, the peer's send
// key. Use it with package aead. Not before the comparison code is accepted in a first
// pairing.
func (c *Confirmed) ReceiveKey() (*aead.Key, error) {
	return c.key(ffi.PairingConfirmedReceiveKey)
}

// ComparisonSecret returns the input for the application's comparison code, the same on both
// sides. Show only a code made from it, a long one.
func (c *Confirmed) ComparisonSecret() (*ComparisonSecret, error) {
	s := new(ComparisonSecret)
	if err := c.read(s.b[:], ffi.PairingConfirmedComparisonSecret); err != nil {
		return nil, err
	}
	return s, nil
}

// SavedKey returns the pre-shared key of a later reconnect, the same on both sides. Store it
// protected, and in a first pairing only after the comparison code is accepted.
func (c *Confirmed) SavedKey() (*SavedKey, error) {
	s := new(SavedKey)
	if err := c.read(s.b[:], ffi.PairingConfirmedSavedKey); err != nil {
		return nil, err
	}
	return s, nil
}

// Close wipes and frees the confirmed exchange. It is safe to call twice and on a nil
// pointer; every other method returns lunecrypto.ErrInvalidParameter afterwards.
func (c *Confirmed) Close() {
	if c != nil {
		c.state.close()
	}
}
