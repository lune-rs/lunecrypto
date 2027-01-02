// Package lunecrypto is the root of the Go binding of lunecrypto, a cryptography library
// over established Rust crates (docs/guide/security.md lists the audit status of each): the
// error type shared by every package of the module and Wipe.
// The cryptographic packages live below it, one per module of the Rust facade:
//
//	lunecrypto/go/aead      authenticated encryption (aead/xchacha20poly1305, aead/aes256gcm)
//	lunecrypto/go/hash      hashing (hash/sha256, hash/sha512, hash/sha3256, hash/blake3)
//	lunecrypto/go/mac       message authentication (mac/hmacsha256, mac/hmacsha512, mac/legacyhmacsha1)
//	lunecrypto/go/kdf       key derivation (kdf/hkdfsha256)
//	lunecrypto/go/password  password hashing (password/argon2id)
//	lunecrypto/go/sign      signatures (sign/mldsa44, sign/mldsa65, sign/mldsa87, sign/ed25519,
//	                        and sign/ecdsap256 (ES256) for compatibility only)
//	lunecrypto/go/kem       key encapsulation (kem/xwing, kem/mlkem768, kem/mlkem1024)
//	lunecrypto/go/kex       key exchange (kex/x25519)
//	lunecrypto/go/sealed    sealed boxes (encrypt to a public key)
//	lunecrypto/go/session   end-to-end sessions (PQXDH, then the Double Ratchet)
//
// The module is a thin layer over the C ABI of the static library (cgo lives in the
// internal/ffi package only): it never makes a cryptographic decision, draws randomness only
// from the operating system's generator and never lets a caller choose a nonce. It needs cgo
// and the static library built by `scripts/check-bindings.sh build` (docs/guide/bindings.md).
//
// # Secrets in Go
//
// Keys and shared secrets are values of key types with Bytes and Wipe methods, and plaintexts
// and derived keys are []byte. The Go runtime copies memory and the garbage collector does
// not erase what it frees, so wiping is best effort: Wipe and lunecrypto.Wipe zero the memory
// you hand them and nothing a copy left behind. Wipe secrets as soon as you are done with
// them, never print or log them (key types print "[redacted]"), and compare secrets with
// crypto/subtle.ConstantTimeCompare.
package lunecrypto

import "lunecrypto/go/internal/ffi"

// Wipe overwrites b with zeros in a way the compiler does not remove. Use it on plaintexts,
// derived keys and the copies returned by the Bytes methods once they are no longer needed.
// It is best effort: it cannot reach copies the Go runtime made earlier.
func Wipe(b []byte) {
	ffi.Wipe(b)
}
