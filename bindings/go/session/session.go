// Package session is end-to-end encrypted conversations between two parties: PQXDH (Signal's
// post-quantum key agreement, Revision 3) to start one from a published prekey bundle, then
// the Double Ratchet (Olm, vodozemac 0.11.2) for forward secrecy and healing after a key
// compromise. Suite 0x0004 of docs/guide/formats.md; there is no algorithm menu.
//
// # The flow
//
// Bob (the responder, who may be offline) makes an Account once (GenerateAccount), publishes
// bundles (Account.Bundles, Account.LastResortBundle) to a server and shows his identity
// fingerprint out of band. Alice (the initiator) fetches one bundle, parses it (ParseBundle),
// compares the bundle's identity fingerprint with the one she got out of band, and only then
// builds a TrustedIdentity (TrustedIdentityFromVerified) and starts the session (Initiate).
// Bob accepts the first message (Account.Accept), which gives him his Session, Alice's
// identity key and the first plaintext. From then on both sides use Session.Encrypt and
// Session.Decrypt, in any order the network delivers.
//
// # Persistence
//
// Account.Export and Session.Export give encrypted envelopes under a 32-byte key you hold
// (an aead.Key); ImportAccount and ImportSession restore them. Replace the stored copy
// atomically after every Accept (before acting on the plaintext), Encrypt and Decrypt:
// restoring an older copy of a session repeats message keys, and restoring an older copy of
// an account lets a one-time key be spent twice. Never keep two live copies of one session.
//
// # Handles and concurrency
//
// An Account and a Session each own memory in the C library. Close frees it at once and
// wipes the keys in it; if you forget, a finalizer-style cleanup frees it after the value
// becomes unreachable, so close promptly. A call on a closed value returns
// lunecrypto.ErrInvalidParameter and never crashes. Every method takes the value's own
// mutex, so goroutines may share one Account or Session; calls on one value are then
// serialized. Distinct values are independent.
//
// # What this does not give you
//
// The composition of PQXDH and the Double Ratchet here is lunecrypto's own and has not been
// audited. Authentication is Ed25519 and X25519, not post-quantum: a quantum adversary who
// breaks them can impersonate a party, but cannot read past conversations (docs/guide/security.md).
// NIST deprecated Ed25519 on 2026-12-30 and disallows new signatures with it after 2027; ML-DSA is
// the replacement, which session identities do not offer (docs/guide/security.md, "Moving
// sessions and groups off Ed25519").
// A bundle proves only who holds the key inside it: compare the fingerprint over a channel the
// server does not control. vodozemac draws its later ratchet keys from the operating system's
// generator itself, so a session's later messages cannot be made deterministic. Do not use
// message bytes as identifiers: they are not canonical.
//
// Plaintexts are secret: wipe them (lunecrypto.Wipe) when done. The Go runtime may copy
// memory, so wiping is best effort.
package session

import (
	"runtime"
	"sync"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Lengths of the session objects, from the C header.
const (
	// IdentityKeyLen is the length of an IdentityKey: 0x03, an Ed25519 key, an X25519 key.
	IdentityKeyLen = ffi.SessionIdentityKeyLen
	// FingerprintLen is the length of an identity fingerprint.
	FingerprintLen = ffi.SessionFingerprintLen
	// IDLen is the length of a session id.
	IDLen = ffi.SessionIDLen
	// BundleLen is the length of one one-time bundle.
	BundleLen = ffi.SessionBundleLen
	// LastResortBundleLen is the length of the last-resort bundle.
	LastResortBundleLen = ffi.SessionLastResortBundleLen
	// MaxBundles is the most bundles one Bundles call makes.
	MaxBundles = ffi.SessionMaxBundles
)

var errInvalid = func() error { return status.Err(ffi.ErrorInvalidParameter) }

// ---------------------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------------------

// IdentityKey is a party's public identity: an Ed25519 signing key and an X25519 key (65
// bytes, the first one 0x03). It is public data.
type IdentityKey struct {
	b [ffi.SessionIdentityKeyLen]byte
}

// IdentityKeyFromBytes returns the IdentityKey with the given encoding. It returns
// lunecrypto.ErrRejected when b is not exactly 65 bytes starting with 0x03. b is copied.
func IdentityKeyFromBytes(b []byte) (IdentityKey, error) {
	var k IdentityKey
	if len(b) != len(k.b) {
		return IdentityKey{}, status.Err(ffi.ErrorRejected)
	}
	copy(k.b[:], b)
	// The library is the one place that knows what a well-formed identity key is.
	var fp [ffi.SessionFingerprintLen]byte
	if code := ffi.SessionIdentityFingerprint(k.b[:], fp[:]); code != ffi.OK {
		return IdentityKey{}, status.Err(code)
	}
	return k, nil
}

// Bytes returns a copy of the encoding. It is public data.
func (k IdentityKey) Bytes() []byte {
	out := make([]byte, len(k.b))
	copy(out, k.b[:])
	return out
}

// IdentityFingerprint returns the fingerprint of key: 32 bytes, SHA-256 over a label and the
// key. It covers the keys only, so a re-signed bundle keeps it. Show it to the peer, or have
// them show theirs, over a channel the server does not control.
//
// It returns lunecrypto.ErrRejected for a key that is not well formed (the zero value).
func IdentityFingerprint(key IdentityKey) ([FingerprintLen]byte, error) {
	var fp [FingerprintLen]byte
	if code := ffi.SessionIdentityFingerprint(key.b[:], fp[:]); code != ffi.OK {
		return [FingerprintLen]byte{}, status.Err(code)
	}
	return fp, nil
}

// TrustedIdentity is an identity key the caller has verified out of band. The type says
// "verified by you": build one only after comparing IdentityFingerprint with the peer's over
// a channel the server does not control. Initiate refuses a bundle whose identity key is
// not this one.
type TrustedIdentity struct {
	key IdentityKey
}

// TrustedIdentityFromVerified marks key as verified by the caller. Nothing is checked here.
func TrustedIdentityFromVerified(key IdentityKey) TrustedIdentity {
	return TrustedIdentity{key: key}
}

// IdentityKey returns the verified key.
func (t TrustedIdentity) IdentityKey() IdentityKey { return t.key }

// Bundle is a peer's prekey bundle that has been parsed and whose three signatures have
// been verified (suite 0x0004: 1909 bytes with a one-time key, 1872 without).
type Bundle struct {
	raw      []byte
	identity IdentityKey
}

// ParseBundle parses and verifies bundle bytes received from a server. It returns
// lunecrypto.ErrRejected for any malformed bundle or bad signature; the error never says
// which. bundle is copied.
//
// Parsing proves only that the bundle is well formed and signed by the identity key inside
// it: compare IdentityKey's fingerprint with the peer's out of band before trusting it.
func ParseBundle(bundle []byte) (*Bundle, error) {
	var id [ffi.SessionIdentityKeyLen]byte
	if code := ffi.SessionBundleIdentityKey(bundle, id[:]); code != ffi.OK {
		return nil, status.Err(code)
	}
	return &Bundle{raw: append([]byte(nil), bundle...), identity: IdentityKey{b: id}}, nil
}

// IdentityKey returns the identity key inside the bundle (not yet trusted).
func (b *Bundle) IdentityKey() IdentityKey { return b.identity }

// MessageSessionID returns the id of the session an initial message belongs to, for routing
// it to an existing Session; it equals Session.ID on both sides. It returns
// lunecrypto.ErrRejected for anything but a well-formed initial message; a normal message
// carries no session id.
func MessageSessionID(message []byte) ([IDLen]byte, error) {
	var id [IDLen]byte
	if code := ffi.SessionMessageSessionID(message, id[:]); code != ffi.OK {
		return [IDLen]byte{}, status.Err(code)
	}
	return id, nil
}

// storeKey copies an AEAD key into a buffer the caller must wipe; a nil key gives nil, which
// the library refuses as an invalid parameter.
func storeKey(k *aead.Key) []byte {
	if k == nil {
		return nil
	}
	return k.Bytes()
}

// ---------------------------------------------------------------------------------------
// Account
// ---------------------------------------------------------------------------------------

// Account is a party's long-term state: its identity, signed prekeys, one-time prekeys and
// replay sets. Bob accepts sessions with it; Alice initiates with its identity.
//
// It holds private keys in C memory; Close wipes and frees them. A copy of its export is a
// copy of the identity. Do not copy the value; persist it with Export and restore it with
// ImportAccount.
type Account struct {
	mu      sync.Mutex
	h       ffi.AccountHandle
	cleanup runtime.Cleanup
}

// String returns "[redacted]": an account is never printed.
func (*Account) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (*Account) GoString() string { return "[redacted]" }

func newAccount(h ffi.AccountHandle) *Account {
	a := &Account{h: h}
	a.cleanup = runtime.AddCleanup(a, ffi.SessionAccountFree, h)
	return a
}

// GenerateAccount creates an account (an Ed25519 + X25519 identity, one signed prekey and
// one last-resort PQ prekey) from the operating system's generator. Close it when done.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func GenerateAccount() (*Account, error) {
	h, code := ffi.SessionAccountGenerate()
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newAccount(h), nil
}

// ImportAccount restores an account from an envelope made by Account.Export under the same
// key. It returns lunecrypto.ErrRejected for a wrong key, a modified or truncated envelope
// and anything that is not an account envelope; the error never says which.
func ImportAccount(key *aead.Key, envelope []byte) (*Account, error) {
	kb := storeKey(key)
	defer lunecrypto.Wipe(kb)
	h, code := ffi.SessionAccountImport(kb, envelope)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newAccount(h), nil
}

// Close wipes and frees the account's memory. It is safe to call twice and on a nil
// pointer; every other method returns lunecrypto.ErrInvalidParameter afterwards.
func (a *Account) Close() {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.h.Nil() {
		return
	}
	a.cleanup.Stop()
	ffi.SessionAccountFree(a.h)
	a.h = ffi.AccountHandle{}
}

// open locks the account and returns its handle, or an invalid-parameter error when the
// account is nil or closed. The caller unlocks.
func (a *Account) open() (ffi.AccountHandle, error) {
	if a == nil {
		return ffi.AccountHandle{}, errInvalid()
	}
	a.mu.Lock()
	if a.h.Nil() {
		a.mu.Unlock()
		return ffi.AccountHandle{}, errInvalid()
	}
	return a.h, nil
}

// IdentityKey returns the account's identity key. Publish it, or its fingerprint, for peers
// to verify out of band.
func (a *Account) IdentityKey() (IdentityKey, error) {
	h, err := a.open()
	if err != nil {
		return IdentityKey{}, err
	}
	defer a.mu.Unlock()
	var k IdentityKey
	if code := ffi.SessionAccountIdentityKey(h, k.b[:]); code != ffi.OK {
		return IdentityKey{}, status.Err(code)
	}
	return k, nil
}

// Bundles makes n one-time prekey bundles (1 to MaxBundles), each BundleLen bytes. Each
// carries the current signed prekey, a fresh one-time key and a fresh one-time PQ prekey;
// publish them and hand each out once. Export the account afterwards, or the published
// bundles cannot be accepted after a restart.
//
// It returns lunecrypto.ErrInvalidParameter for n outside 1..MaxBundles or when the account
// would hold more than 2048 one-time keys of a kind, and lunecrypto.ErrRng if the randomness
// source fails.
func (a *Account) Bundles(n int) ([][]byte, error) {
	h, err := a.open()
	if err != nil {
		return nil, err
	}
	defer a.mu.Unlock()
	joined, code := ffi.SessionAccountBundles(h, n)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	out := make([][]byte, n)
	for i := range out {
		out[i] = joined[i*BundleLen : (i+1)*BundleLen : (i+1)*BundleLen]
	}
	return out, nil
}

// LastResortBundle returns the last-resort bundle (LastResortBundleLen bytes): the current
// signed prekey and the last-resort PQ prekey, no one-time key. Serve it when no one-time
// bundle is left; messages to it are replay-checked.
func (a *Account) LastResortBundle() ([]byte, error) {
	h, err := a.open()
	if err != nil {
		return nil, err
	}
	defer a.mu.Unlock()
	out, code := ffi.SessionAccountLastResortBundle(h)
	return out, status.Err(code)
}

// RotateSignedPrekeys makes a new signed prekey and a new last-resort PQ prekey. The previous
// ones are kept (up to four generations) so messages to bundles already handed out still
// arrive; publish fresh bundles afterwards. When the oldest generation is dropped, the
// unused one-time keys of the bundles made under it go with it (those bundles can no longer
// start a session), which frees room for new bundles.
//
// It returns lunecrypto.ErrRng if the randomness source fails; the account is unchanged.
func (a *Account) RotateSignedPrekeys() error {
	h, err := a.open()
	if err != nil {
		return err
	}
	defer a.mu.Unlock()
	return status.Err(ffi.SessionAccountRotateSignedPrekeys(h))
}

// ForgetPreviousSignedPrekeys deletes every signed prekey generation but the current one
// (forward secrecy for the old ones), and the unused one-time keys of the bundles made under
// them. Messages to bundles of the old generations are refused from then on; one-time bundles
// made under the current generation stay usable.
func (a *Account) ForgetPreviousSignedPrekeys() error {
	h, err := a.open()
	if err != nil {
		return err
	}
	defer a.mu.Unlock()
	return status.Err(ffi.SessionAccountForgetPreviousSignedPrekeys(h))
}

// NeedsRotation reports whether a replay set of the current signed prekey is full:
// last-resort messages are then refused until RotateSignedPrekeys runs.
func (a *Account) NeedsRotation() (bool, error) {
	h, err := a.open()
	if err != nil {
		return false, err
	}
	defer a.mu.Unlock()
	v, code := ffi.SessionAccountNeedsRotation(h)
	return v, status.Err(code)
}

// Accepted is the result of Account.Accept.
type Accepted struct {
	// Session is the new session. Close it when done.
	Session *Session
	// Peer is the identity key of the sender. It is signed by itself, so it proves nothing
	// until you compare its fingerprint with the one you expect: check it before acting on
	// Plaintext.
	Peer IdentityKey
	// Plaintext is the first message's content (secret: wipe it with lunecrypto.Wipe).
	Plaintext []byte
}

// Accept accepts an initial message sent to one of this account's bundles. Check Peer
// against the identity you expect before acting on the plaintext.
//
// Accept is all-or-nothing: on any failure the account is unchanged. On success the one-time
// keys the message used are deleted (or, for a last-resort message, its ephemeral key is
// recorded), so the same message is refused next time: replace the stored account export
// atomically (Export) before acting on the plaintext.
//
// It returns lunecrypto.ErrRejected if the message is malformed, not for this account,
// altered, a replay or otherwise refused; the error never says which.
func (a *Account) Accept(message []byte) (*Accepted, error) {
	h, err := a.open()
	if err != nil {
		return nil, err
	}
	defer a.mu.Unlock()
	sh, peer, plaintext, code := ffi.SessionAccountAccept(h, message)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	var id IdentityKey
	copy(id.b[:], peer)
	return &Accepted{Session: newSession(sh), Peer: id, Plaintext: plaintext}, nil
}

// Export returns the account as an account envelope v1 encrypted under key. Store it
// somewhere durable and replace the old copy atomically.
//
// It returns lunecrypto.ErrInvalidParameter for a nil key and lunecrypto.ErrRng if the
// randomness source fails.
func (a *Account) Export(key *aead.Key) ([]byte, error) {
	h, err := a.open()
	if err != nil {
		return nil, err
	}
	defer a.mu.Unlock()
	kb := storeKey(key)
	defer lunecrypto.Wipe(kb)
	out, code := ffi.SessionAccountExport(h, kb)
	return out, status.Err(code)
}

// ---------------------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------------------

// Session is one Double Ratchet conversation. It holds message keys in C memory; Close wipes
// and frees them. Persist it with Export; never keep two live copies of one session.
type Session struct {
	mu      sync.Mutex
	h       ffi.SessionHandle
	cleanup runtime.Cleanup
}

// String returns "[redacted]": a session is never printed.
func (*Session) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (*Session) GoString() string { return "[redacted]" }

func newSession(h ffi.SessionHandle) *Session {
	s := &Session{h: h}
	s.cleanup = runtime.AddCleanup(s, ffi.SessionFree, h)
	return s
}

// Initiate starts a session with the owner of bundle and returns it with the first message,
// which carries plaintext. Send that message to the peer; until the first reply is decrypted,
// every message of this session is a full initial message, so a lost or late first message
// does not break the session.
//
// trusted must be the identity key you verified out of band. It returns
// lunecrypto.ErrRejected if the bundle's identity key is not trusted's, or the bundle or the
// handshake is otherwise refused (a low-order key, for example); the error never says which.
// A nil account or bundle is lunecrypto.ErrInvalidParameter.
func Initiate(account *Account, bundle *Bundle, trusted TrustedIdentity, plaintext []byte) (*Session, []byte, error) {
	if bundle == nil {
		return nil, nil, errInvalid()
	}
	h, err := account.open()
	if err != nil {
		return nil, nil, err
	}
	defer account.mu.Unlock()
	sh, message, code := ffi.SessionInitiate(h, bundle.raw, trusted.key.b[:], plaintext)
	if code != ffi.OK {
		return nil, nil, status.Err(code)
	}
	return newSession(sh), message, nil
}

// ImportSession restores a session from an envelope made by Session.Export under the same
// key. It returns lunecrypto.ErrRejected for a wrong key, a modified or truncated envelope
// and anything that is not a session envelope; the error never says which.
func ImportSession(key *aead.Key, envelope []byte) (*Session, error) {
	kb := storeKey(key)
	defer lunecrypto.Wipe(kb)
	h, code := ffi.SessionImport(kb, envelope)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newSession(h), nil
}

// Close wipes and frees the session's memory. It is safe to call twice and on a nil pointer;
// every other method returns lunecrypto.ErrInvalidParameter afterwards.
func (s *Session) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.h.Nil() {
		return
	}
	s.cleanup.Stop()
	ffi.SessionFree(s.h)
	s.h = ffi.SessionHandle{}
}

func (s *Session) open() (ffi.SessionHandle, error) {
	if s == nil {
		return ffi.SessionHandle{}, errInvalid()
	}
	s.mu.Lock()
	if s.h.Nil() {
		s.mu.Unlock()
		return ffi.SessionHandle{}, errInvalid()
	}
	return s.h, nil
}

// Encrypt encrypts plaintext for the peer and returns the message (at most 1871 bytes
// longer than the plaintext). Until the session has decrypted its first message, the
// message is a full initial message (a session started by Initiate); afterwards it is a
// normal ratchet message. Persist the session (Export) before sending.
//
// It returns lunecrypto.ErrRng if the randomness source fails.
func (s *Session) Encrypt(plaintext []byte) ([]byte, error) {
	h, err := s.open()
	if err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	out, code := ffi.SessionEncrypt(h, plaintext)
	return out, status.Err(code)
}

// Decrypt decrypts a message from the peer and returns the plaintext (secret: wipe it with
// lunecrypto.Wipe when done). Messages may arrive in any order and a gap is tolerated up to a
// bound. Persist the session (Export) afterwards.
//
// It returns lunecrypto.ErrRejected for any message that is malformed, altered, a repeat, too
// old or not for this session; the error never says which. A failed decrypt is not meant to
// change the session, but do not rely on an export taken after one being equal to one taken
// before.
//
// Message bytes are not canonical: never use them as an identifier or a deduplication key.
func (s *Session) Decrypt(message []byte) ([]byte, error) {
	h, err := s.open()
	if err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	out, code := ffi.SessionDecrypt(h, message)
	return out, status.Err(code)
}

// ID returns the session id: equal on both sides, and equal to MessageSessionID of the
// initial messages. Use it to route an incoming initial message to its session.
func (s *Session) ID() ([IDLen]byte, error) {
	h, err := s.open()
	if err != nil {
		return [IDLen]byte{}, err
	}
	defer s.mu.Unlock()
	var id [IDLen]byte
	if code := ffi.SessionID(h, id[:]); code != ffi.OK {
		return [IDLen]byte{}, status.Err(code)
	}
	return id, nil
}

// PeerIdentity returns the peer's identity key, as it was trusted (initiator) or as the
// initial message carried it (responder).
func (s *Session) PeerIdentity() (IdentityKey, error) {
	h, err := s.open()
	if err != nil {
		return IdentityKey{}, err
	}
	defer s.mu.Unlock()
	var k IdentityKey
	if code := ffi.SessionPeerIdentity(h, k.b[:]); code != ffi.OK {
		return IdentityKey{}, status.Err(code)
	}
	return k, nil
}

// Export returns the session as a session envelope v1 encrypted under key. Store it
// somewhere durable and replace the old copy atomically.
//
// It returns lunecrypto.ErrInvalidParameter for a nil key and lunecrypto.ErrRng if the
// randomness source fails.
func (s *Session) Export(key *aead.Key) ([]byte, error) {
	h, err := s.open()
	if err != nil {
		return nil, err
	}
	defer s.mu.Unlock()
	kb := storeKey(key)
	defer lunecrypto.Wipe(kb)
	out, code := ffi.SessionExport(h, kb)
	return out, status.Err(code)
}
