//! Compile-time proof of the auto traits of the public facade types (D108).
//!
//! The freeze check (`cargo xtask api --check`) compares signatures and cannot see `Send` and
//! `Sync`, which a change to a private field could silently remove. Every public type of the
//! facade that is `Send` and `Sync` today is asserted so here; the list was derived by trying
//! each type (a failing assertion does not compile), and no type is asserted *not* to have
//! them, so a type may gain either trait later. Removing one is a build error.

fn send<T: Send>() {}
fn sync<T: Sync>() {}

macro_rules! assert_send_sync {
    ($($t:ty),+ $(,)?) => {
        const _: fn() = || {
            $(send::<$t>(); sync::<$t>();)+
        };
    };
}

assert_send_sync! {
        lunecrypto::Error,
        lunecrypto::Secret<32>,
        lunecrypto::SecretVec,
        lunecrypto::rng::OsRng,
        lunecrypto::aead::aes256gcm::Key,
        lunecrypto::aead::xchacha20poly1305::Key,
        lunecrypto::kdf::hkdf_sha256::Prk,
        lunecrypto::kem::mlkem768::DecapsulationKey,
        lunecrypto::kem::mlkem768::EncapsulationKey,
        lunecrypto::kem::mlkem1024::DecapsulationKey,
        lunecrypto::kem::mlkem1024::EncapsulationKey,
        lunecrypto::kem::xwing::DecapsulationKey,
        lunecrypto::kem::xwing::EncapsulationKey,
        lunecrypto::kex::x25519::PublicKey,
        lunecrypto::kex::x25519::SecretKey,
        lunecrypto::mac::hmac_sha256::Key,
        lunecrypto::mac::hmac_sha256::Tag,
        lunecrypto::mac::hmac_sha512::Key,
        lunecrypto::mac::hmac_sha512::Tag,
        lunecrypto::mac::legacy_hmac_sha1::Key,
        lunecrypto::mac::legacy_hmac_sha1::Tag,
        lunecrypto::pairing::Responder,
        lunecrypto::pairing::Exchange,
        lunecrypto::pairing::Unconfirmed,
        lunecrypto::pairing::Confirmed,
        lunecrypto::pairing::OneTimeSecret,
        lunecrypto::pairing::SavedKey,
        lunecrypto::pairing::ComparisonSecret,
        lunecrypto::sign::ecdsa_p256::SigningKey,
        lunecrypto::sign::ecdsa_p256::VerifyingKey,
        lunecrypto::sign::ed25519::SigningKey,
        lunecrypto::sign::ed25519::VerifyingKey,
        lunecrypto::sign::mldsa44::SigningKey,
        lunecrypto::sign::mldsa44::VerifyingKey,
        lunecrypto::sign::mldsa65::SigningKey,
        lunecrypto::sign::mldsa65::VerifyingKey,
        lunecrypto::sign::mldsa87::SigningKey,
        lunecrypto::sign::mldsa87::VerifyingKey,
}

#[cfg(feature = "session")]
assert_send_sync! {
        lunecrypto::session::Accepted,
        lunecrypto::session::Account,
        lunecrypto::session::Bundle,
        lunecrypto::session::Session,
        lunecrypto::session::IdentityKey,
        lunecrypto::session::TrustedIdentity,
}

#[cfg(feature = "mls")]
assert_send_sync! {
        lunecrypto::mls::Client,
        lunecrypto::mls::Group,
        lunecrypto::mls::PendingJoin,
        lunecrypto::mls::CommitView,
        lunecrypto::mls::KeyPackageInfo,
        lunecrypto::mls::Member,
        lunecrypto::mls::Outgoing,
        lunecrypto::mls::Processed,
        lunecrypto::mls::Suite,
        lunecrypto::mls::TrustedKeyPackage,
}
