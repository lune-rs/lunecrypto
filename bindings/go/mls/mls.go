// Package mls is end-to-end encrypted groups for three or more parties (or two who come and go,
// or one person with several devices): MLS, RFC 9420, over openmls, with lunecrypto's own
// primitives under it. The default suite is 0x0003
// (MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519); 0x0001, RFC 9420's mandatory suite,
// is supported to join or create groups that need it. Key packages, Welcomes, commits and
// application messages are RFC 9420 `MLSMessage` bytes any MLS implementation can read. MLS
// here is X25519 and Ed25519 and is not post-quantum. NIST deprecated Ed25519 on 2026-12-30 and
// disallows new signatures with it after 2027; ML-DSA is the replacement, which MLS here does not
// offer (docs/guide/security.md, "Moving sessions and groups off Ed25519").
//
// # The flow
//
// Each member makes a Client once (GenerateClient), shows its fingerprint (Client.Fingerprint)
// out of band, and publishes key packages (Client.KeyPackages) to a delivery service. One
// member creates the group (CreateGroup), parses another member's key package (ParseKeyPackage),
// compares its fingerprint with the one it learned out of band and only then builds a
// TrustedKeyPackage (VerifyKeyPackage), and adds it (Group.Add). The commit goes to the group
// and the Welcome to the new member; once the delivery service has accepted the commit the
// committer calls Group.ConfirmCommit. The new member processes the Welcome (Client.Join),
// inspects who is in the group (PendingJoin.Inviter, PendingJoin.Members) and accepts it with
// the inviter's fingerprint (PendingJoin.Accept). From then on every member uses Group.Encrypt
// and Group.Process. A commit from another member is staged by Process; a commit that adds a
// member or changes a key is merged (Group.MergeStaged) only with that member's fingerprint.
//
// # Trust
//
// MLS authenticates keys, not people. Every trust decision takes a fingerprint you learned out
// of band, and the library compares it in constant time: there is no way to add a member, join
// a group or merge a key change without one. The joiner verifies only the inviter; every other
// member is on the inviter's word. PendingJoin.Members and Group.Members list the fingerprints
// of the others: compare them with your directory before PendingJoin.Accept to check the whole
// roster.
//
// # Persistence and crash recovery
//
// Client.Export and Group.Export give encrypted envelopes under a 32-byte key you hold (an
// aead.Key); ImportClient and ImportGroup restore them. Replace the stored copy atomically
// after every call that changes state, before acting on its output: restoring an older copy
// repeats message keys and brings back spent key packages. After Group.Add, Group.Remove and
// Group.SelfUpdate, export the group before sending the commit. On reload,
// Group.HasPendingCommit says the commit is unresolved: ask the delivery service whether it
// was accepted for the epoch, then Group.ConfirmCommit, or Group.DiscardCommit and process the
// winning commit. An incoming commit that is staged is not stored: Group.Export refuses until
// it is merged or discarded, and the previous export plus processing the same message again
// is the recovery. The delivery service must order commits.
//
// # Handles and concurrency
//
// A Client, a PendingJoin and a Group each own memory in the C library. Close frees it at once
// and wipes the keys in it; if you forget, a finalizer-style cleanup frees it after the value
// becomes unreachable, so close promptly. A call on a closed value returns
// lunecrypto.ErrInvalidParameter and never crashes. Every method takes the value's own mutex,
// so goroutines may share one value; calls on one value are then serialized. Distinct values
// are independent.
//
// # What this does not give you
//
// The glue over openmls is unaudited, and the provider under it is lunecrypto's own. A removed
// member keeps what it already had. Plaintexts are secret: wipe them (lunecrypto.Wipe) when
// done. The Go runtime may copy memory, so wiping is best effort. MLS bytes are not canonical
// and depend on the clock and on scheduling: never compare them byte for byte.
package mls

import (
	"crypto/subtle"
	"runtime"
	"sync"

	lunecrypto "lunecrypto/go"
	"lunecrypto/go/aead"
	"lunecrypto/go/internal/ffi"
	"lunecrypto/go/internal/status"
)

// Lengths from the C header.
const (
	// FingerprintLen is the length of a member fingerprint.
	FingerprintLen = ffi.MlsFingerprintLen
	// SignatureKeyLen is the length of a member's Ed25519 signature key.
	SignatureKeyLen = ffi.MlsSignatureKeyLen
)

var errInvalid = func() error { return status.Err(ffi.ErrorInvalidParameter) }

// Suite is an MLS cipher suite: its RFC 9420 code point.
type Suite uint16

const (
	// SuiteChaCha20Poly1305 is suite 0x0003, MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519:
	// the default.
	SuiteChaCha20Poly1305 Suite = ffi.MlsSuiteChaCha20Poly1305
	// SuiteAES128GCM is suite 0x0001, MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519: RFC 9420's
	// mandatory suite, only to join or create a group that others require in it.
	SuiteAES128GCM Suite = ffi.MlsSuiteAES128GCM
)

// ProcessedKind says what Group.Process found in a message.
type ProcessedKind uint8

const (
	// ProcessedApplication is an application message: Processed.Plaintext holds it.
	ProcessedApplication ProcessedKind = 1
	// ProcessedProposal is a proposal of another member, kept for a later commit.
	ProcessedProposal ProcessedKind = 2
	// ProcessedCommit is a commit, staged until Group.MergeStaged or Group.DiscardStaged:
	// Processed.Commit describes it.
	ProcessedCommit ProcessedKind = 3
)

// ---------------------------------------------------------------------------------------
// Plain values
// ---------------------------------------------------------------------------------------

// Member is a group member, or a would-be member: leaf index, application identity (the Basic
// credential's bytes), Ed25519 signature key and member fingerprint. Public data.
type Member struct {
	// LeafIndex is the member's leaf in the group (what Group.Remove takes).
	LeafIndex uint32
	// Identity is the application identity the member's credential carries.
	Identity []byte
	// SignatureKey is the member's Ed25519 key.
	SignatureKey [SignatureKeyLen]byte
	// Fingerprint is the member fingerprint: compare it with one learned out of band.
	Fingerprint [FingerprintLen]byte
}

// KeyPackageInfo is a parsed and validated key package: who it claims to be and in which suite.
// It is not trusted: compare Fingerprint with one learned out of band, which is what
// VerifyKeyPackage and Group.Add do. Public data.
type KeyPackageInfo struct {
	// Identity is the application identity in the key package's Basic credential.
	Identity []byte
	// SignatureKey is the key package's Ed25519 key.
	SignatureKey [SignatureKeyLen]byte
	// Fingerprint is the member fingerprint of Identity and SignatureKey.
	Fingerprint [FingerprintLen]byte
	// Suite is the key package's suite.
	Suite Suite

	raw []byte
}

// TrustedKeyPackage is a key package whose member fingerprint equals one the caller learned
// out of band. The only constructor is VerifyKeyPackage; Group.Add compares the fingerprint
// again inside the library, so a value cannot name a different key package than the one it was
// verified for.
type TrustedKeyPackage struct {
	raw         []byte
	fingerprint [FingerprintLen]byte
}

// Fingerprint returns the verified fingerprint.
func (t TrustedKeyPackage) Fingerprint() [FingerprintLen]byte { return t.fingerprint }

// Outgoing is what an add, remove or self-update produces: the commit for every current member
// and, when the commit adds members, the Welcome for the new ones. The commit is pending until
// Group.ConfirmCommit or Group.DiscardCommit. Export the group before sending either.
type Outgoing struct {
	// Commit is the commit, an RFC 9420 MLSMessage.
	Commit []byte
	// Welcome is the Welcome for the added members; nil when the commit adds nobody.
	Welcome []byte
}

// CommitView describes a staged incoming commit. Inspect it, then Group.MergeStaged (with the
// fingerprints of every member it adds or changes, learned out of band) or
// Group.DiscardStaged.
type CommitView struct {
	// Sender is the committer.
	Sender Member
	// Added are the members the commit adds, at the leaves they will take.
	Added []Member
	// Changed are the members whose credential or signature key the commit changes, with the
	// new values (the committer's own path update included).
	Changed []Member
	// Removed are the members the commit removes.
	Removed []Member
	// RemovesSelf says the commit removes this member; after the merge the group is inactive.
	RemovesSelf bool
}

// Processed is what Group.Process found in a message.
type Processed struct {
	// Kind says which of the fields below is set.
	Kind ProcessedKind
	// Sender is the member who sent the message.
	Sender Member
	// Plaintext is the application message's content (secret: wipe it with lunecrypto.Wipe).
	Plaintext []byte
	// Commit describes the staged commit.
	Commit *CommitView
}

// MemberFingerprint returns the member fingerprint of an identity and an Ed25519 public key:
// 32 bytes, SHA-256 over a label, the identity and the key. Show it to the other members, or
// publish it in a directory they trust, so they can pass it to VerifyKeyPackage,
// PendingJoin.Accept or Group.MergeStaged.
//
// It returns lunecrypto.ErrInvalidParameter for an identity longer than 4 GiB.
func MemberFingerprint(identity []byte, signatureKey [SignatureKeyLen]byte) ([FingerprintLen]byte, error) {
	fp, code := ffi.MlsMemberFingerprint(identity, signatureKey[:])
	if code != ffi.OK {
		return [FingerprintLen]byte{}, status.Err(code)
	}
	var out [FingerprintLen]byte
	copy(out[:], fp)
	return out, nil
}

// ParseKeyPackage parses and validates a key package received from a delivery service (an RFC
// 9420 MLSMessage of at most 1 MiB: wire format, self-signature, leaf signature, lifetime
// against the clock, version, supported suite, Basic credential with an Ed25519 key). It
// returns lunecrypto.ErrRejected for any failure; the error never says which. keyPackage is
// copied.
//
// The result is not yet trusted: compare Fingerprint with one learned out of band
// (VerifyKeyPackage).
func ParseKeyPackage(keyPackage []byte) (*KeyPackageInfo, error) {
	info, code := ffi.MlsParseKeyPackage(keyPackage)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	identity, code := ffi.MlsKeyPackageIdentity(keyPackage)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return &KeyPackageInfo{
		Identity:     identity,
		SignatureKey: info.SignatureKey,
		Fingerprint:  info.Fingerprint,
		Suite:        Suite(info.Suite),
		raw:          append([]byte(nil), keyPackage...),
	}, nil
}

// VerifyKeyPackage returns the key package of info as trusted when its member fingerprint
// equals expected, a fingerprint you learned out of band (never one copied from info or from
// the delivery service). The comparison is constant time. It returns lunecrypto.ErrRejected
// when the fingerprints differ and lunecrypto.ErrInvalidParameter for a nil or hand-made info.
func VerifyKeyPackage(info *KeyPackageInfo, expected [FingerprintLen]byte) (TrustedKeyPackage, error) {
	if info == nil || len(info.raw) == 0 {
		return TrustedKeyPackage{}, errInvalid()
	}
	if subtle.ConstantTimeCompare(info.Fingerprint[:], expected[:]) != 1 {
		return TrustedKeyPackage{}, status.Err(ffi.ErrorRejected)
	}
	return TrustedKeyPackage{raw: append([]byte(nil), info.raw...), fingerprint: expected}, nil
}

// storeKey copies an AEAD key into a buffer the caller must wipe; a nil key gives nil, which
// the library refuses as an invalid parameter.
func storeKey(k *aead.Key) []byte {
	if k == nil {
		return nil
	}
	return k.Bytes()
}

func toMember(m ffi.MlsMember, identity []byte) Member {
	return Member{LeafIndex: m.LeafIndex, Identity: identity, SignatureKey: m.SignatureKey, Fingerprint: m.Fingerprint}
}

// ---------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------

// Client is one member's identity: an Ed25519 signing key, a Basic credential and the unused
// key packages it has published. It holds private keys in C memory; Close wipes and frees them.
// A copy of its export is a copy of the identity. Do not copy the value; persist it with Export
// and restore it with ImportClient.
type Client struct {
	mu      sync.Mutex
	h       ffi.ClientHandle
	cleanup runtime.Cleanup
}

// String returns "[redacted]": a client is never printed.
func (*Client) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (*Client) GoString() string { return "[redacted]" }

func newClient(h ffi.ClientHandle) *Client {
	c := &Client{h: h}
	c.cleanup = runtime.AddCleanup(c, ffi.MlsClientFree, h)
	return c
}

// GenerateClient creates a client for an application identity (1 to 1024 bytes) with a fresh
// Ed25519 signing key from the operating system's generator. Close it when done.
//
// It returns lunecrypto.ErrInvalidParameter for an empty or longer identity and
// lunecrypto.ErrRng if the randomness source fails.
func GenerateClient(identity []byte) (*Client, error) {
	h, code := ffi.MlsClientGenerate(identity)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newClient(h), nil
}

// ImportClient restores a client from an envelope made by Client.Export under the same key. It
// returns lunecrypto.ErrRejected for a wrong key, a modified or truncated envelope and anything
// that is not a client envelope; the error never says which.
func ImportClient(key *aead.Key, envelope []byte) (*Client, error) {
	kb := storeKey(key)
	defer lunecrypto.Wipe(kb)
	h, code := ffi.MlsClientImport(kb, envelope)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newClient(h), nil
}

// Close wipes and frees the client's memory. It is safe to call twice and on a nil pointer;
// every other method returns lunecrypto.ErrInvalidParameter afterwards.
func (c *Client) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.h.Nil() {
		return
	}
	c.cleanup.Stop()
	ffi.MlsClientFree(c.h)
	c.h = ffi.ClientHandle{}
}

// open locks the client and returns its handle, or an invalid-parameter error when the client
// is nil or closed. The caller unlocks.
func (c *Client) open() (ffi.ClientHandle, error) {
	if c == nil {
		return ffi.ClientHandle{}, errInvalid()
	}
	c.mu.Lock()
	if c.h.Nil() {
		c.mu.Unlock()
		return ffi.ClientHandle{}, errInvalid()
	}
	return c.h, nil
}

// Identity returns the client's application identity.
func (c *Client) Identity() ([]byte, error) {
	h, err := c.open()
	if err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	out, code := ffi.MlsClientIdentity(h)
	return out, status.Err(code)
}

// Fingerprint returns the client's member fingerprint: what the other members compare before
// adding it or accepting a Welcome it sent. Share it out of band.
func (c *Client) Fingerprint() ([FingerprintLen]byte, error) {
	h, err := c.open()
	if err != nil {
		return [FingerprintLen]byte{}, err
	}
	defer c.mu.Unlock()
	fp, code := ffi.MlsClientFingerprint(h)
	if code != ffi.OK {
		return [FingerprintLen]byte{}, status.Err(code)
	}
	var out [FingerprintLen]byte
	copy(out[:], fp)
	return out, nil
}

// readOutbox reads items 0 to count-1 of a client's outbox. The caller has just seen a success
// status of the call that filled it.
func readClientOutbox(h ffi.ClientHandle) ([][]byte, error) {
	n, code := ffi.MlsClientOutputCount(h)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	items := make([][]byte, n)
	for i := range items {
		item, code := ffi.MlsClientOutput(h, i)
		if code != ffi.OK {
			return nil, status.Err(code)
		}
		items[i] = item
	}
	return items, nil
}

// KeyPackages makes n (at least 1) one-time key packages in the default suite, as RFC 9420
// MLSMessage bytes to publish. Each stays in the client until a Welcome uses it or
// ForgetKeyPackagesBefore deletes it; it is valid from one hour before it is made for about 84
// days. Export the client afterwards, or the published key packages cannot be joined after a
// restart.
//
// It returns lunecrypto.ErrInvalidParameter for n below 1 or when the client would hold more
// than 2048 unused key packages, and lunecrypto.ErrRng if the randomness source fails; nothing
// is made then.
func (c *Client) KeyPackages(n int) ([][]byte, error) {
	h, err := c.open()
	if err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	if code := ffi.MlsClientKeyPackages(h, n); code != ffi.OK {
		return nil, status.Err(code)
	}
	return readClientOutbox(h)
}

// KeyPackagesForSuite is KeyPackages in a suite: only to join a group that uses
// SuiteAES128GCM. It returns lunecrypto.ErrInvalidParameter for a suite the library does not
// support.
func (c *Client) KeyPackagesForSuite(suite Suite, n int) ([][]byte, error) {
	h, err := c.open()
	if err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	if code := ffi.MlsClientKeyPackagesForSuite(h, uint16(suite), n); code != ffi.OK {
		return nil, status.Err(code)
	}
	return readClientOutbox(h)
}

// KeyPackageCount returns the number of unused key packages the client holds.
func (c *Client) KeyPackageCount() (int, error) {
	h, err := c.open()
	if err != nil {
		return 0, err
	}
	defer c.mu.Unlock()
	n, code := ffi.MlsClientKeyPackageCount(h)
	return n, status.Err(code)
}

// ForgetKeyPackagesBefore deletes every unused key package whose validity starts before
// notBefore (seconds since the Unix epoch) and returns how many. A key package made at time t is
// valid from t - 3600; the maximum uint64 deletes all. A Welcome that uses a deleted key
// package can no longer be joined. Export the client afterwards.
//
// It returns lunecrypto.ErrRejected when a stored key package does not deserialize (nothing is
// deleted).
func (c *Client) ForgetKeyPackagesBefore(notBefore uint64) (int, error) {
	h, err := c.open()
	if err != nil {
		return 0, err
	}
	defer c.mu.Unlock()
	n, code := ffi.MlsClientForgetKeyPackagesBefore(h, notBefore)
	return n, status.Err(code)
}

// Join processes a Welcome that adds this client through one of its key packages and returns
// the pending join. The client is not changed: inspect the pending join, then
// PendingJoin.Accept with the inviter's fingerprint learned out of band.
//
// A hostile Welcome costs memory and time before it is refused: about 57 MB and 35 ms from
// anyone, about 176 MB and 0.1 to 0.24 s from someone who holds one of this client's key packages
// (measured on a Mac mini; docs/guide/security.md, "Groups hold up to 1000 members").
//
// It returns lunecrypto.ErrRejected if the Welcome is over 2 MiB or its group information is
// over 512 KiB, does not parse, names none of this client's key packages, does not decrypt or
// verify, is in an unsupported suite or carries a member without a Basic credential; the error
// never says which. A larger group made by another implementation cannot be joined.
func (c *Client) Join(welcome []byte) (*PendingJoin, error) {
	h, err := c.open()
	if err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	ph, code := ffi.MlsClientJoin(h, welcome)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newPendingJoin(ph), nil
}

// Export returns the client as an MLS client envelope v1 encrypted under key. Store it somewhere
// durable and replace the old copy atomically after every KeyPackages and every
// PendingJoin.Accept.
//
// It returns lunecrypto.ErrInvalidParameter for a nil key and lunecrypto.ErrRng if the
// randomness source fails.
func (c *Client) Export(key *aead.Key) ([]byte, error) {
	h, err := c.open()
	if err != nil {
		return nil, err
	}
	defer c.mu.Unlock()
	kb := storeKey(key)
	defer lunecrypto.Wipe(kb)
	out, code := ffi.MlsClientExport(h, kb)
	return out, status.Err(code)
}

// ---------------------------------------------------------------------------------------
// PendingJoin
// ---------------------------------------------------------------------------------------

// PendingJoin is a Welcome a client processed and has not accepted. It holds the group's
// secrets in C memory; Close wipes and frees them.
type PendingJoin struct {
	mu      sync.Mutex
	h       ffi.PendingJoinHandle
	cleanup runtime.Cleanup
}

// String returns "[redacted]": a pending join is never printed.
func (*PendingJoin) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (*PendingJoin) GoString() string { return "[redacted]" }

func newPendingJoin(h ffi.PendingJoinHandle) *PendingJoin {
	p := &PendingJoin{h: h}
	p.cleanup = runtime.AddCleanup(p, ffi.MlsPendingJoinFree, h)
	return p
}

// Close wipes and frees the pending join's memory. It is safe to call twice and on a nil
// pointer; every other method returns lunecrypto.ErrInvalidParameter afterwards.
func (p *PendingJoin) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.h.Nil() {
		return
	}
	p.cleanup.Stop()
	ffi.MlsPendingJoinFree(p.h)
	p.h = ffi.PendingJoinHandle{}
}

func (p *PendingJoin) open() (ffi.PendingJoinHandle, error) {
	if p == nil {
		return ffi.PendingJoinHandle{}, errInvalid()
	}
	p.mu.Lock()
	if p.h.Nil() {
		p.mu.Unlock()
		return ffi.PendingJoinHandle{}, errInvalid()
	}
	return p.h, nil
}

// Inviter returns the member who sent the Welcome (signed its group information). What the
// Welcome says about its sender is its own claim: PendingJoin.Accept compares the fingerprint
// with the one you learned out of band.
func (p *PendingJoin) Inviter() (Member, error) {
	h, err := p.open()
	if err != nil {
		return Member{}, err
	}
	defer p.mu.Unlock()
	m, code := ffi.MlsPendingJoinInviter(h)
	if code != ffi.OK {
		return Member{}, status.Err(code)
	}
	identity, code := ffi.MlsPendingJoinInviterIdentity(h)
	if code != ffi.OK {
		return Member{}, status.Err(code)
	}
	return toMember(m, identity), nil
}

// Members returns every member of the group, the joining client included, as the inviter's
// group information lists them. They are not verified beyond the inviter's signature: to check
// the roster, compare each fingerprint with your directory before Accept.
func (p *PendingJoin) Members() ([]Member, error) {
	h, err := p.open()
	if err != nil {
		return nil, err
	}
	defer p.mu.Unlock()
	n, code := ffi.MlsPendingJoinMemberCount(h)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	out := make([]Member, n)
	for i := range out {
		m, code := ffi.MlsPendingJoinMember(h, i)
		if code != ffi.OK {
			return nil, status.Err(code)
		}
		identity, code := ffi.MlsPendingJoinMemberIdentity(h, i)
		if code != ffi.OK {
			return nil, status.Err(code)
		}
		out[i] = toMember(m, identity)
	}
	return out, nil
}

// Accept joins the group if the inviter's fingerprint equals expectedInviter (learned out of
// band, never from the Welcome; the library compares it in constant time) and returns the new
// group. Only after the group is built is the key package deleted from client: export the
// client and the group before using the group.
//
// On a wrong fingerprint the pending join stays usable; on every failure client is unchanged.
// It returns lunecrypto.ErrRejected for a wrong fingerprint or a group that cannot be built, and
// lunecrypto.ErrInvalidParameter for a closed or nil client or pending join, a client that is
// not the one that processed the Welcome, or a join already accepted.
func (p *PendingJoin) Accept(client *Client, expectedInviter [FingerprintLen]byte) (*Group, error) {
	h, err := p.open()
	if err != nil {
		return nil, err
	}
	defer p.mu.Unlock()
	ch, err := client.open()
	if err != nil {
		return nil, err
	}
	defer client.mu.Unlock()
	gh, code := ffi.MlsPendingJoinAccept(h, ch, expectedInviter[:])
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newGroup(gh), nil
}

// ---------------------------------------------------------------------------------------
// Group
// ---------------------------------------------------------------------------------------

// Group is one member's state of one MLS group: its secrets, a copy of the member's signing key
// and its credential. It holds them in C memory; Close wipes and frees them. Every call that
// changes state either completes or leaves the group as it was. Do not copy the value, and
// never keep two live copies of one member's group: persist it with Export and restore it with
// ImportGroup.
type Group struct {
	mu      sync.Mutex
	h       ffi.GroupHandle
	cleanup runtime.Cleanup
}

// String returns "[redacted]": a group is never printed.
func (*Group) String() string { return "[redacted]" }

// GoString returns "[redacted]".
func (*Group) GoString() string { return "[redacted]" }

func newGroup(h ffi.GroupHandle) *Group {
	g := &Group{h: h}
	g.cleanup = runtime.AddCleanup(g, ffi.MlsGroupFree, h)
	return g
}

// CreateGroup creates a group in the default suite whose only member is client. Export the
// group before acting on it. It returns lunecrypto.ErrRng if the randomness source fails.
func CreateGroup(client *Client) (*Group, error) {
	return createGroup(client, func(h ffi.ClientHandle) (ffi.GroupHandle, int32) { return ffi.MlsGroupCreate(h) })
}

// CreateGroupForSuite is CreateGroup in a suite: only to create a group that others require in
// SuiteAES128GCM. It returns lunecrypto.ErrInvalidParameter for a suite the library does not
// support.
func CreateGroupForSuite(client *Client, suite Suite) (*Group, error) {
	return createGroup(client, func(h ffi.ClientHandle) (ffi.GroupHandle, int32) {
		return ffi.MlsGroupCreateForSuite(h, uint16(suite))
	})
}

func createGroup(client *Client, make func(ffi.ClientHandle) (ffi.GroupHandle, int32)) (*Group, error) {
	ch, err := client.open()
	if err != nil {
		return nil, err
	}
	defer client.mu.Unlock()
	gh, code := make(ch)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newGroup(gh), nil
}

// ImportGroup restores a group from an envelope made by Group.Export under the same key. If
// Group.HasPendingCommit then says true, resolve the commit first: ask the delivery service
// which commit won the epoch, then Group.ConfirmCommit or Group.DiscardCommit. It returns
// lunecrypto.ErrRejected for a wrong key, a modified or truncated envelope, anything that is
// not a group envelope and a state that does not load; the error never says which.
func ImportGroup(key *aead.Key, envelope []byte) (*Group, error) {
	kb := storeKey(key)
	defer lunecrypto.Wipe(kb)
	h, code := ffi.MlsGroupImport(kb, envelope)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	return newGroup(h), nil
}

// Close wipes and frees the group's memory. It is safe to call twice and on a nil pointer; every
// other method returns lunecrypto.ErrInvalidParameter afterwards.
func (g *Group) Close() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.h.Nil() {
		return
	}
	g.cleanup.Stop()
	ffi.MlsGroupFree(g.h)
	g.h = ffi.GroupHandle{}
}

func (g *Group) open() (ffi.GroupHandle, error) {
	if g == nil {
		return ffi.GroupHandle{}, errInvalid()
	}
	g.mu.Lock()
	if g.h.Nil() {
		g.mu.Unlock()
		return ffi.GroupHandle{}, errInvalid()
	}
	return g.h, nil
}

// outgoing reads the outbox after a successful add, remove or self-update: the commit, then
// the Welcome when there is one.
func outgoing(h ffi.GroupHandle) (*Outgoing, error) {
	n, code := ffi.MlsGroupOutputCount(h)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	if n < 1 || n > 2 {
		return nil, errInvalid()
	}
	commit, code := ffi.MlsGroupOutput(h, 0)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	out := &Outgoing{Commit: commit}
	if n == 2 {
		welcome, code := ffi.MlsGroupOutput(h, 1)
		if code != ffi.OK {
			return nil, status.Err(code)
		}
		out.Welcome = welcome
	}
	return out, nil
}

// Add commits adding the members of keyPackages, each verified with VerifyKeyPackage. The
// returned Outgoing holds the commit and the Welcome; the commit is pending. Export the group,
// send the commit to the group and the Welcome to the new members, then ConfirmCommit (the
// delivery service accepted it) or DiscardCommit (another commit won the epoch). The group is
// unchanged on every error.
//
// It returns lunecrypto.ErrRejected when a key package does not parse or validate or its
// fingerprint is not the one verified, and lunecrypto.ErrInvalidParameter for no key package, a
// key package in another suite, expired or already a member's, a commit that is pending or
// staged, an inactive group, if the group's members plus the new ones would be more than
// 1000, or if the group information in the Welcome would be over 512 KiB (1000 members fit
// with identities of up to 356 bytes when one member adds everyone, fewer for longer
// identities). It returns lunecrypto.ErrRng if the randomness source fails. The work grows
// with the number of new members times the size of the group.
func (g *Group) Add(keyPackages []TrustedKeyPackage) (*Outgoing, error) {
	h, err := g.open()
	if err != nil {
		return nil, err
	}
	defer g.mu.Unlock()
	raws := make([][]byte, len(keyPackages))
	fps := make([]byte, 0, len(keyPackages)*FingerprintLen)
	for i, kp := range keyPackages {
		raws[i] = kp.raw
		fps = append(fps, kp.fingerprint[:]...)
	}
	if code := ffi.MlsGroupAdd(h, raws, fps); code != ffi.OK {
		return nil, status.Err(code)
	}
	return outgoing(h)
}

// Remove commits removing the members at the given leaf indices (Member.LeafIndex). The
// returned Outgoing holds the commit, pending as for Add. A member cannot remove itself. The
// group is unchanged on every error.
//
// It returns lunecrypto.ErrInvalidParameter for no index, an index naming this member, a leaf
// twice or no member, a commit that is pending or staged, or an inactive group.
func (g *Group) Remove(leafIndices []uint32) (*Outgoing, error) {
	h, err := g.open()
	if err != nil {
		return nil, err
	}
	defer g.mu.Unlock()
	if code := ffi.MlsGroupRemove(h, leafIndices); code != ffi.OK {
		return nil, status.Err(code)
	}
	return outgoing(h)
}

// SelfUpdate commits a fresh leaf key for this member (post-compromise security). The returned
// Outgoing holds the commit, pending as for Add. The group is unchanged on every error.
func (g *Group) SelfUpdate() (*Outgoing, error) {
	h, err := g.open()
	if err != nil {
		return nil, err
	}
	defer g.mu.Unlock()
	if code := ffi.MlsGroupSelfUpdate(h); code != ffi.OK {
		return nil, status.Err(code)
	}
	return outgoing(h)
}

// HasPendingCommit reports whether this member holds a commit it made and has neither confirmed
// nor discarded. After ImportGroup it says a commit is unresolved: ask the delivery service
// which commit won that epoch, then ConfirmCommit or DiscardCommit.
func (g *Group) HasPendingCommit() (bool, error) {
	h, err := g.open()
	if err != nil {
		return false, err
	}
	defer g.mu.Unlock()
	v, code := ffi.MlsGroupHasPendingCommit(h)
	return v, status.Err(code)
}

// ConfirmCommit applies this member's pending commit: the delivery service accepted it. Export
// the group afterwards. It returns lunecrypto.ErrInvalidParameter when no commit is pending.
func (g *Group) ConfirmCommit() error {
	h, err := g.open()
	if err != nil {
		return err
	}
	defer g.mu.Unlock()
	return status.Err(ffi.MlsGroupConfirmCommit(h))
}

// DiscardCommit drops this member's pending commit: another commit won the epoch, or it was
// never sent. Process the winning commit afterwards, and export the group. It returns
// lunecrypto.ErrInvalidParameter when no commit is pending.
func (g *Group) DiscardCommit() error {
	h, err := g.open()
	if err != nil {
		return err
	}
	defer g.mu.Unlock()
	return status.Err(ffi.MlsGroupDiscardCommit(h))
}

// Encrypt encrypts an application message to the group and returns it (an RFC 9420
// MLSMessage). Each call advances the sender's ratchet: export the group afterwards.
//
// It returns lunecrypto.ErrInvalidParameter for a commit that is pending or staged, an inactive
// group or a plaintext over 15 MiB, and lunecrypto.ErrRng if the randomness source fails; the
// group is unchanged then.
func (g *Group) Encrypt(plaintext []byte) ([]byte, error) {
	h, err := g.open()
	if err != nil {
		return nil, err
	}
	defer g.mu.Unlock()
	if code := ffi.MlsGroupEncrypt(h, plaintext); code != ffi.OK {
		return nil, status.Err(code)
	}
	out, code := ffi.MlsGroupOutput(h, 0)
	return out, status.Err(code)
}

// views reads the member lists of the staged commit.
func stagedList(h ffi.GroupHandle, list uint32) ([]Member, error) {
	n, code := ffi.MlsGroupStagedCount(h, list)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	out := make([]Member, n)
	for i := range out {
		m, code := ffi.MlsGroupStagedMember(h, list, i)
		if code != ffi.OK {
			return nil, status.Err(code)
		}
		identity, code := ffi.MlsGroupStagedMemberIdentity(h, list, i)
		if code != ffi.OK {
			return nil, status.Err(code)
		}
		out[i] = toMember(m, identity)
	}
	return out, nil
}

func stagedView(h ffi.GroupHandle, sender Member) (*CommitView, error) {
	view := &CommitView{Sender: sender}
	var err error
	if view.Added, err = stagedList(h, ffi.MlsStagedAdded); err != nil {
		return nil, err
	}
	if view.Changed, err = stagedList(h, ffi.MlsStagedChanged); err != nil {
		return nil, err
	}
	if view.Removed, err = stagedList(h, ffi.MlsStagedRemoved); err != nil {
		return nil, err
	}
	removes, code := ffi.MlsGroupStagedRemovesSelf(h)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	view.RemovesSelf = removes
	return view, nil
}

// Process processes a message from another member: an application message gives its plaintext
// (ProcessedApplication), a proposal is kept (ProcessedProposal), and a commit is staged, not
// applied (ProcessedCommit): inspect Processed.Commit, then MergeStaged or DiscardStaged.
// Export the group after an application message, before acting on the plaintext.
//
// While a commit is staged, Process returns lunecrypto.ErrInvalidParameter; while this
// member's own commit is pending, an incoming commit is lunecrypto.ErrInvalidParameter and left
// unprocessed (DiscardCommit, then process it). The group is unchanged on every error. Nothing
// is returned after an error: the plaintext of an earlier message is never handed out again.
//
// It returns lunecrypto.ErrRejected if the message is over 16 MiB, does not parse, decrypt or
// verify, is from outside the group, is this member's own message or carries a member without
// a Basic credential; the error never says which.
func (g *Group) Process(message []byte) (*Processed, error) {
	h, err := g.open()
	if err != nil {
		return nil, err
	}
	defer g.mu.Unlock()
	kind, code := ffi.MlsGroupProcess(h, message)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	m, code := ffi.MlsGroupSender(h)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	identity, code := ffi.MlsGroupSenderIdentity(h)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	out := &Processed{Sender: toMember(m, identity)}
	switch kind {
	case ffi.MlsProcessedApplication:
		plaintext, code := ffi.MlsGroupOutput(h, 0)
		if code != ffi.OK {
			return nil, status.Err(code)
		}
		out.Kind, out.Plaintext = ProcessedApplication, plaintext
	case ffi.MlsProcessedProposal:
		out.Kind = ProcessedProposal
	case ffi.MlsProcessedCommit:
		view, err := stagedView(h, out.Sender)
		if err != nil {
			return nil, err
		}
		out.Kind, out.Commit = ProcessedCommit, view
	default:
		return nil, errInvalid()
	}
	return out, nil
}

// MergeStaged applies the staged commit if every member it adds, and every member whose
// credential or signature key it changes (the committer's own path update included), has its
// fingerprint among verified: fingerprints learned out of band, never copied from the
// CommitView. Removals and plain key updates need nothing in the list. Export the group after a
// successful merge.
//
// It returns lunecrypto.ErrRejected if a required fingerprint is missing (the commit stays
// staged, the epoch and the export are unchanged) or the merge fails (the commit is dropped),
// and lunecrypto.ErrInvalidParameter when no commit is staged.
func (g *Group) MergeStaged(verified [][FingerprintLen]byte) error {
	h, err := g.open()
	if err != nil {
		return err
	}
	defer g.mu.Unlock()
	flat := make([]byte, 0, len(verified)*FingerprintLen)
	for i := range verified {
		flat = append(flat, verified[i][:]...)
	}
	return status.Err(ffi.MlsGroupMergeStaged(h, flat))
}

// DiscardStaged drops the staged commit. The epoch does not advance, and the commit cannot be
// processed again: a member that discards a commit the rest of the group merged falls out of
// step with them. Discard only commits the delivery service did not order. It returns
// lunecrypto.ErrInvalidParameter when no commit is staged.
func (g *Group) DiscardStaged() error {
	h, err := g.open()
	if err != nil {
		return err
	}
	defer g.mu.Unlock()
	return status.Err(ffi.MlsGroupDiscardStaged(h))
}

// HasStagedCommit reports whether an incoming commit is staged.
func (g *Group) HasStagedCommit() (bool, error) {
	h, err := g.open()
	if err != nil {
		return false, err
	}
	defer g.mu.Unlock()
	v, code := ffi.MlsGroupHasStagedCommit(h)
	return v, status.Err(code)
}

// Members returns the current members. Their fingerprints are what you compare with your
// directory.
func (g *Group) Members() ([]Member, error) {
	h, err := g.open()
	if err != nil {
		return nil, err
	}
	defer g.mu.Unlock()
	n, code := ffi.MlsGroupMemberCount(h)
	if code != ffi.OK {
		return nil, status.Err(code)
	}
	out := make([]Member, n)
	for i := range out {
		m, code := ffi.MlsGroupMember(h, i)
		if code != ffi.OK {
			return nil, status.Err(code)
		}
		identity, code := ffi.MlsGroupMemberIdentity(h, i)
		if code != ffi.OK {
			return nil, status.Err(code)
		}
		out[i] = toMember(m, identity)
	}
	return out, nil
}

// LeafIndex returns this member's leaf index (what another member passes to Remove).
func (g *Group) LeafIndex() (uint32, error) {
	h, err := g.open()
	if err != nil {
		return 0, err
	}
	defer g.mu.Unlock()
	v, code := ffi.MlsGroupLeafIndex(h)
	return v, status.Err(code)
}

// Epoch returns the current epoch: 0 at creation, plus one per merged commit.
func (g *Group) Epoch() (uint64, error) {
	h, err := g.open()
	if err != nil {
		return 0, err
	}
	defer g.mu.Unlock()
	v, code := ffi.MlsGroupEpoch(h)
	return v, status.Err(code)
}

// GroupID returns the group id: equal for every member; what a delivery service routes by.
func (g *Group) GroupID() ([]byte, error) {
	h, err := g.open()
	if err != nil {
		return nil, err
	}
	defer g.mu.Unlock()
	out, code := ffi.MlsGroupGroupID(h)
	return out, status.Err(code)
}

// EpochAuthenticator returns the epoch authenticator (RFC 9420 section 8.7, 32 bytes): equal
// for every member in the same epoch of the same group, for an out-of-band comparison over a
// channel the delivery service does not control.
func (g *Group) EpochAuthenticator() ([]byte, error) {
	h, err := g.open()
	if err != nil {
		return nil, err
	}
	defer g.mu.Unlock()
	out, code := ffi.MlsGroupEpochAuthenticator(h)
	return out, status.Err(code)
}

// Suite returns the group's suite.
func (g *Group) Suite() (Suite, error) {
	h, err := g.open()
	if err != nil {
		return 0, err
	}
	defer g.mu.Unlock()
	v, code := ffi.MlsGroupSuite(h)
	return Suite(v), status.Err(code)
}

// IsActive reports whether this member is still in the group (false after a merged commit
// removed it).
func (g *Group) IsActive() (bool, error) {
	h, err := g.open()
	if err != nil {
		return false, err
	}
	defer g.mu.Unlock()
	v, code := ffi.MlsGroupIsActive(h)
	return v, status.Err(code)
}

// Export returns the group as an MLS group envelope v1 encrypted under key. It is allowed while
// this member's own commit is pending (the commit is part of the state: after ImportGroup,
// HasPendingCommit says so) and refused while an incoming commit is staged. Replace the stored
// copy atomically after every call that changes the group, before acting on its output.
//
// It returns lunecrypto.ErrInvalidParameter for a nil key or a staged incoming commit and
// lunecrypto.ErrRng if the randomness source fails.
func (g *Group) Export(key *aead.Key) ([]byte, error) {
	h, err := g.open()
	if err != nil {
		return nil, err
	}
	defer g.mu.Unlock()
	kb := storeKey(key)
	defer lunecrypto.Wipe(kb)
	out, code := ffi.MlsGroupExport(h, kb)
	return out, status.Err(code)
}
