// Hand-written surface test: the Go names checked against docs/api-index.toml.

package lunecrypto_test

import (
	"lunecrypto/go/aead"
	"lunecrypto/go/aead/aes256gcm"
	"lunecrypto/go/aead/xchacha20poly1305"
	"lunecrypto/go/hash"
	"lunecrypto/go/hash/blake3"
	"lunecrypto/go/hash/sha256"
	"lunecrypto/go/hash/sha3256"
	"lunecrypto/go/hash/sha512"
	"lunecrypto/go/kdf"
	"lunecrypto/go/kdf/hkdfsha256"
	"lunecrypto/go/kem"
	"lunecrypto/go/kem/mlkem1024"
	"lunecrypto/go/kem/mlkem768"
	"lunecrypto/go/kem/xwing"
	"lunecrypto/go/kex"
	"lunecrypto/go/kex/x25519"
	"lunecrypto/go/mac"
	"lunecrypto/go/mac/hmacsha256"
	"lunecrypto/go/mac/hmacsha512"
	"lunecrypto/go/mac/legacyhmacsha1"
	"lunecrypto/go/mls"
	"lunecrypto/go/pairing"
	"lunecrypto/go/password"
	"lunecrypto/go/password/argon2id"
	"lunecrypto/go/sealed"
	"lunecrypto/go/session"
	"lunecrypto/go/sign"
	"lunecrypto/go/sign/ecdsap256"
	"lunecrypto/go/sign/ed25519"
	"lunecrypto/go/sign/mldsa44"
	"lunecrypto/go/sign/mldsa65"
	"lunecrypto/go/sign/mldsa87"
)

// surface maps every path of the C4 index (minus D59's exclusions) to its Go counterpart
// under D61's names. It is a compile-time reference table: a missing or renamed Go
// identifier stops the test package from compiling. Functions that D61 turns into methods
// (public_key, verifying_key, encapsulation_key) are method expressions.
var surface = map[string]any{
	"aead::Key":                             (*aead.Key)(nil),
	"aead::generate_key":                    aead.GenerateKey,
	"aead::seal":                            aead.Seal,
	"aead::open":                            aead.Open,
	"aead::xchacha20poly1305::Key":          (*xchacha20poly1305.Key)(nil),
	"aead::xchacha20poly1305::generate_key": xchacha20poly1305.GenerateKey,
	"aead::xchacha20poly1305::seal":         xchacha20poly1305.Seal,
	"aead::xchacha20poly1305::open":         xchacha20poly1305.Open,
	"aead::aes256gcm::Key":                  (*aes256gcm.Key)(nil),
	"aead::aes256gcm::generate_key":         aes256gcm.GenerateKey,
	"aead::aes256gcm::seal":                 aes256gcm.Seal,
	"aead::aes256gcm::open":                 aes256gcm.Open,
	"hash::digest":                          hash.Digest,
	"hash::sha256::digest":                  sha256.Digest,
	"hash::sha512::digest":                  sha512.Digest,
	"hash::sha3_256::digest":                sha3256.Digest,
	"hash::blake3::digest":                  blake3.Digest,
	"password::hash":                        password.Hash,
	"password::verify":                      password.Verify,
	"password::argon2id::hash":              argon2id.Hash,
	"password::argon2id::verify":            argon2id.Verify,
	"mac::Key":                              (*mac.Key)(nil),
	"mac::Tag":                              (*mac.Tag)(nil),
	"mac::generate_key":                     mac.GenerateKey,
	"mac::compute":                          mac.Compute,
	"mac::verify":                           mac.Verify,
	"mac::hmac_sha256::Key":                 (*hmacsha256.Key)(nil),
	"mac::hmac_sha256::Tag":                 (*hmacsha256.Tag)(nil),
	"mac::hmac_sha256::generate_key":        hmacsha256.GenerateKey,
	"mac::hmac_sha256::compute":             hmacsha256.Compute,
	"mac::hmac_sha256::verify":              hmacsha256.Verify,
	"mac::hmac_sha512::Key":                 (*hmacsha512.Key)(nil),
	"mac::hmac_sha512::Tag":                 (*hmacsha512.Tag)(nil),
	"mac::hmac_sha512::generate_key":        hmacsha512.GenerateKey,
	"mac::hmac_sha512::compute":             hmacsha512.Compute,
	"mac::hmac_sha512::verify":              hmacsha512.Verify,
	"mac::legacy_hmac_sha1::Key":            (*legacyhmacsha1.Key)(nil),
	"mac::legacy_hmac_sha1::Tag":            (*legacyhmacsha1.Tag)(nil),
	"mac::legacy_hmac_sha1::generate_key":   legacyhmacsha1.GenerateKey,
	"mac::legacy_hmac_sha1::compute":        legacyhmacsha1.Compute,
	"mac::legacy_hmac_sha1::verify":         legacyhmacsha1.Verify,
	"kdf::derive":                           kdf.Derive,
	"sealed::SecretKey":                     (*sealed.SecretKey)(nil),
	"sealed::PublicKey":                     (*sealed.PublicKey)(nil),
	"sealed::generate_key":                  sealed.GenerateKey,
	"sealed::public_key":                    (*sealed.SecretKey).PublicKey,
	"sealed::seal":                          sealed.Seal,
	"sealed::open":                          sealed.Open,
	"kex::SecretKey":                        (*kex.SecretKey)(nil),
	"kex::PublicKey":                        (*kex.PublicKey)(nil),
	"kex::SharedKey":                        (*kex.SharedKey)(nil),
	"kex::generate_key":                     kex.GenerateKey,
	"kex::public_key":                       (*kex.SecretKey).PublicKey,
	"kex::initiate":                         kex.Initiate,
	"kex::respond":                          kex.Respond,
	"pairing::OneTimeSecret":                (*pairing.OneTimeSecret)(nil),
	"pairing::SavedKey":                     (*pairing.SavedKey)(nil),
	"pairing::ComparisonSecret":             (*pairing.ComparisonSecret)(nil),
	"pairing::PublicKey":                    (*pairing.PublicKey)(nil),
	"pairing::Responder":                    (*pairing.Responder)(nil),
	"pairing::Exchange":                     (*pairing.Exchange)(nil),
	"pairing::Unconfirmed":                  (*pairing.Unconfirmed)(nil),
	"pairing::Confirmed":                    (*pairing.Confirmed)(nil),
	"pairing::generate_one_time_secret":     pairing.GenerateOneTimeSecret,
	"pairing::initiate":                     pairing.Initiate,
	"pairing::initiate_reconnect":           pairing.InitiateReconnect,
	"kem::DecapsulationKey":                 (*kem.DecapsulationKey)(nil),
	"kem::EncapsulationKey":                 (*kem.EncapsulationKey)(nil),
	"kem::SharedSecret":                     (*kem.SharedSecret)(nil),
	"kem::generate_key":                     kem.GenerateKey,
	"kem::encapsulation_key":                (*kem.DecapsulationKey).EncapsulationKey,
	"kem::encapsulate":                      kem.Encapsulate,
	"kem::decapsulate":                      kem.Decapsulate,
	"kem::xwing::DecapsulationKey":          (*xwing.DecapsulationKey)(nil),
	"kem::xwing::EncapsulationKey":          (*xwing.EncapsulationKey)(nil),
	"kem::xwing::SharedSecret":              (*xwing.SharedSecret)(nil),
	"kem::xwing::generate_key":              xwing.GenerateKey,
	"kem::xwing::encapsulation_key":         (*xwing.DecapsulationKey).EncapsulationKey,
	"kem::xwing::encapsulate":               xwing.Encapsulate,
	"kem::xwing::decapsulate":               xwing.Decapsulate,
	"kem::mlkem768::DecapsulationKey":       (*mlkem768.DecapsulationKey)(nil),
	"kem::mlkem768::EncapsulationKey":       (*mlkem768.EncapsulationKey)(nil),
	"kem::mlkem768::SharedSecret":           (*mlkem768.SharedSecret)(nil),
	"kem::mlkem768::generate_key":           mlkem768.GenerateKey,
	"kem::mlkem768::encapsulation_key":      (*mlkem768.DecapsulationKey).EncapsulationKey,
	"kem::mlkem768::encapsulate":            mlkem768.Encapsulate,
	"kem::mlkem768::decapsulate":            mlkem768.Decapsulate,
	"kem::mlkem1024::DecapsulationKey":      (*mlkem1024.DecapsulationKey)(nil),
	"kem::mlkem1024::EncapsulationKey":      (*mlkem1024.EncapsulationKey)(nil),
	"kem::mlkem1024::SharedSecret":          (*mlkem1024.SharedSecret)(nil),
	"kem::mlkem1024::generate_key":          mlkem1024.GenerateKey,
	"kem::mlkem1024::encapsulation_key":     (*mlkem1024.DecapsulationKey).EncapsulationKey,
	"kem::mlkem1024::encapsulate":           mlkem1024.Encapsulate,
	"kem::mlkem1024::decapsulate":           mlkem1024.Decapsulate,
	"sign::SigningKey":                      (*sign.SigningKey)(nil),
	"sign::VerifyingKey":                    (*sign.VerifyingKey)(nil),
	"sign::generate_key":                    sign.GenerateKey,
	"sign::verifying_key":                   (*sign.SigningKey).VerifyingKey,
	"sign::sign":                            sign.Sign,
	"sign::verify":                          sign.Verify,
	"sign::mldsa65::SigningKey":             (*mldsa65.SigningKey)(nil),
	"sign::mldsa65::VerifyingKey":           (*mldsa65.VerifyingKey)(nil),
	"sign::mldsa65::generate_key":           mldsa65.GenerateKey,
	"sign::mldsa65::verifying_key":          (*mldsa65.SigningKey).VerifyingKey,
	"sign::mldsa65::sign":                   mldsa65.Sign,
	"sign::mldsa65::verify":                 mldsa65.Verify,
	"sign::mldsa44::SigningKey":             (*mldsa44.SigningKey)(nil),
	"sign::mldsa44::VerifyingKey":           (*mldsa44.VerifyingKey)(nil),
	"sign::mldsa44::generate_key":           mldsa44.GenerateKey,
	"sign::mldsa44::verifying_key":          (*mldsa44.SigningKey).VerifyingKey,
	"sign::mldsa44::sign":                   mldsa44.Sign,
	"sign::mldsa44::verify":                 mldsa44.Verify,
	"sign::mldsa87::SigningKey":             (*mldsa87.SigningKey)(nil),
	"sign::mldsa87::VerifyingKey":           (*mldsa87.VerifyingKey)(nil),
	"sign::mldsa87::generate_key":           mldsa87.GenerateKey,
	"sign::mldsa87::verifying_key":          (*mldsa87.SigningKey).VerifyingKey,
	"sign::mldsa87::sign":                   mldsa87.Sign,
	"sign::mldsa87::verify":                 mldsa87.Verify,
	"sign::ecdsa_p256::SigningKey":          (*ecdsap256.SigningKey)(nil),
	"sign::ecdsa_p256::VerifyingKey":        (*ecdsap256.VerifyingKey)(nil),
	"sign::ecdsa_p256::MAX_SIGNATURE_LEN":   ecdsap256.MaxSignatureLen,
	"sign::ecdsa_p256::generate_key":        ecdsap256.GenerateKey,
	"sign::ecdsa_p256::verifying_key":       (*ecdsap256.SigningKey).VerifyingKey,
	"sign::ecdsa_p256::sign":                ecdsap256.Sign,
	"sign::ecdsa_p256::verify":              ecdsap256.Verify,
	"sign::ed25519::SigningKey":             (*ed25519.SigningKey)(nil),
	"sign::ed25519::VerifyingKey":           (*ed25519.VerifyingKey)(nil),
	"sign::ed25519::generate_key":           ed25519.GenerateKey,
	"sign::ed25519::verifying_key":          (*ed25519.SigningKey).VerifyingKey,
	"sign::ed25519::sign":                   ed25519.Sign,
	"sign::ed25519::verify":                 ed25519.Verify,
	"kex::x25519::SecretKey":                (*x25519.SecretKey)(nil),
	"kex::x25519::PublicKey":                (*x25519.PublicKey)(nil),
	"kex::x25519::generate_key":             x25519.GenerateKey,
	"kex::x25519::public_key":               (*x25519.SecretKey).PublicKey,
	"kex::x25519::diffie_hellman":           x25519.DiffieHellman,
	"kdf::hkdf_sha256::Prk":                 (*hkdfsha256.Prk)(nil),
	"kdf::hkdf_sha256::extract":             hkdfsha256.Extract,
	"kdf::hkdf_sha256::expand":              hkdfsha256.Expand,
	"kdf::hkdf_sha256::derive":              hkdfsha256.Derive,
	"session::Account":                      (*session.Account)(nil),
	"session::Bundle":                       (*session.Bundle)(nil),
	"session::IdentityKey":                  (*session.IdentityKey)(nil),
	"session::TrustedIdentity":              (*session.TrustedIdentity)(nil),
	"session::Session":                      (*session.Session)(nil),
	"session::Accepted":                     (*session.Accepted)(nil),
	"session::identity_fingerprint":         session.IdentityFingerprint,
	"session::message_session_id":           session.MessageSessionID,
	"mls::Client":                           (*mls.Client)(nil),
	"mls::Group":                            (*mls.Group)(nil),
	"mls::PendingJoin":                      (*mls.PendingJoin)(nil),
	"mls::KeyPackageInfo":                   (*mls.KeyPackageInfo)(nil),
	"mls::TrustedKeyPackage":                (*mls.TrustedKeyPackage)(nil),
	"mls::Member":                           (*mls.Member)(nil),
	"mls::Outgoing":                         (*mls.Outgoing)(nil),
	"mls::Suite":                            (*mls.Suite)(nil),
	"mls::Processed":                        (*mls.Processed)(nil),
	"mls::CommitView":                       (*mls.CommitView)(nil),
	"mls::member_fingerprint":               mls.MemberFingerprint,
	"mls::parse_key_package":                mls.ParseKeyPackage,
}
