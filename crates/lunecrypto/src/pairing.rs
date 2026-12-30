//! Pairing: two devices that share a 48-byte random secret agree on keys through ML-KEM-1024,
//! confirm each other, and keep a key for reconnecting.
//!
//! The responder makes a [`Responder`] and gives its public key to the initiator. Both know
//! a [`OneTimeSecret`] (for example, from a QR code) and agree on a `psk_id` and a `context`.
//! Then:
//!
//! 1. The initiator calls [`initiate`] and sends the message (1572 bytes).
//! 2. The responder calls [`Responder::respond`] with it. Each side now holds an
//!    [`Exchange`], which has no keys.
//! 3. Each side hashes the transcript and calls [`Exchange::bind_transcript`], then sends
//!    the [`Unconfirmed::confirmation_tag`] to the other.
//! 4. Each side calls [`Unconfirmed::confirm`] with the peer's tag and gets [`Confirmed`]:
//!    a key for each direction, a secret for the application's comparison code, and a
//!    [`SavedKey`] for a later [`initiate_reconnect`].
//!
//! The exchange is HPKE (RFC 9180) PSK mode with ML-KEM-1024, HKDF-SHA384 and six standard
//! secret exports, so no key schedule of lunecrypto's own is involved; the bytes are in
//! `docs/guide/formats.md`, "Pairing message v1". The protocol around it (the QR code, what the
//! transcript holds, expiry, approval, counters) is the application's.
//!
//! # Security
//!
//! - **The composition is unaudited.** lunecrypto defines the message header, the `info`
//!   string, the export labels and the confirmation tags on top of HPKE and HMAC; nobody
//!   outside this project has reviewed it (`docs/guide/security.md`). ML-KEM in HPKE is still
//!   an Internet-Draft.
//! - **The one-time secret must be random and used for one pairing.**
//! - **The transcript must cover** the public key, the message, both sides' nonces and
//!   `psk_id`. What it leaves out, an attacker can change.
//! - **Name the two roles.** The transcript or the `context` must also name which device is the
//!   initiator and which the responder, each side filling in its own role from its own
//!   identity, or one device always initiates for a given key. Otherwise a device that can take
//!   both roles can be relayed into pairing with itself, and [`Unconfirmed::confirm`] succeeds.
//! - **Trust the peer only after [`Unconfirmed::confirm`].** Before it, a wrong secret or a
//!   modified message is not an error.
//! - **A short comparison code can be ground** by an attacker who knows the one-time secret,
//!   so the application needs a long code or a commitment to nonces.
//! - **A saved key may be used for many reconnects.** The application either keeps one and
//!   ignores the new ones, or rotates to the new one after each reconnect. Both ways use fresh
//!   ML-KEM keys each time (a new [`Responder`] per reconnect), so a saved key stolen later
//!   does not open recorded earlier connections. Keeping one is simple and the two sides
//!   cannot get out of step, but a stolen key lets the thief pose as either device until the
//!   devices pair again. Rotating makes an old copy useless once both sides have moved on, but
//!   if a connection drops at the end one side may hold the new key and the other the old one,
//!   so the application must keep the old key until a reconnect with the new one is confirmed.
//!   [`OneTimeSecret`] stays limited to one pairing.
//! - **One message per one-time secret.** The responder accepts one message per one-time
//!   secret, and does so before it reveals its nonce. The library enforces one message per
//!   [`Responder`]; not making a second one for the same secret, and the order of the nonce,
//!   are the application's job.
//! - **No key before the code is accepted.** In a first pairing, a responder that reaches
//!   [`Confirmed`] may be talking to someone who saw the QR code. Until the user accepts the
//!   comparison code, use only the comparison secret, and neither use nor store the send,
//!   receive or saved key.
//!
//! # When to use
//!
//! To pair two devices, one of which can show the other a secret: a phone that scans a code on
//! a computer, or the reverse; and to reconnect those two later.
//!
//! # When not to use
//!
//! Not without a shared secret: use [`kex`](crate::kex), which authenticates nobody. Not with a
//! password or a short code as the secret: the secret is 48 random bytes, and nothing here
//! slows a guesser. Not for a conversation with forward secrecy (feature `session`) or a
//! group (feature `mls`).
//!
//! # Examples
//!
//! ```
//! use lunecrypto::{aead, hash, pairing};
//!
//! # fn main() -> Result<(), lunecrypto::Error> {
//! // The responder shows its public key and a one-time secret; the initiator reads both.
//! let secret = pairing::generate_one_time_secret()?;
//! let responder = pairing::Responder::generate()?;
//! let public = responder.public_key();
//!
//! let (message, initiator) = pairing::initiate(&public, &secret, b"desktop-1", b"app v1")?;
//! let responder = responder.respond(&message, &secret, b"desktop-1", b"app v1")?;
//!
//! // A real application hashes the public key, the message, both nonces and `psk_id`, and
//! // names the initiator and the responder (here, or in the context).
//! let transcript = hash::sha512::digest(&message);
//! let initiator = initiator.bind_transcript(&transcript)?;
//! let responder = responder.bind_transcript(&transcript)?;
//!
//! // Each side sends its tag to the other.
//! let initiator_tag = initiator.confirmation_tag();
//! let responder_tag = responder.confirmation_tag();
//! let initiator = initiator.confirm(&responder_tag)?;
//! let responder = responder.confirm(&initiator_tag)?;
//!
//! // Both compare a code made from the comparison secret before they use any key.
//! assert_eq!(initiator.comparison_secret(), responder.comparison_secret());
//! let sealed = aead::seal(initiator.send_key(), b"hello", b"")?;
//! let opened = aead::open(responder.receive_key(), &sealed, b"")?;
//! assert_eq!(opened.expose_secret(), b"hello");
//! # Ok(())
//! # }
//! ```

use alloc::vec::Vec;
use core::fmt;

use lunecrypto_backend_rustcrypto as backend;
use lunecrypto_core::pairing as core_pairing;

use crate::Error;
use crate::aead::Key;
use crate::kem::mlkem1024;
use crate::rng::{OsRng, Rng};

/// The backend's suites behind the core pairing exchange.
struct Suite;

impl core_pairing::PairingSuite for Suite {
    type Hpke = backend::MlKem1024HkdfSha384Aes256GcmPsk;
    type HmacSha256 = backend::HmacSha256;
}

/// The secret of a first pairing: 48 random bytes both devices learn over a channel an
/// attacker cannot read, such as a QR code one shows and the other scans.
///
/// # Security
///
/// Key material, zeroized on drop, `Debug` redacted, no `Clone`. Make it with
/// [`generate_one_time_secret`] and use it for one pairing only. The responder accepts one
/// message per one-time secret, and does so before it reveals its nonce; a [`Responder`]
/// reads one message, and not making a second one for the same secret is the application's
/// job.
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::OneTimeSecret;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = OneTimeSecret::try_from_slice(&[7u8; 48])?;
/// assert_eq!(secret.expose_secret().len(), 48);
/// # Ok(())
/// # }
/// ```
pub type OneTimeSecret = core_pairing::PairingOneTimeSecret;

/// The 48-byte key both sides keep after a confirmed exchange, the pre-shared key of a later
/// reconnect.
///
/// # Security
///
/// Key material, zeroized on drop, `Debug` redacted, no `Clone`. Store it somewhere protected.
///
/// It may be used for many reconnects: the application either keeps one and ignores the new
/// ones, or rotates to the new one after each reconnect. Both ways use fresh ML-KEM keys each
/// time (a new [`Responder`] per reconnect), so a saved key stolen later does not open recorded
/// earlier connections. Keeping one is simple and the two sides cannot get out of step, but a
/// stolen key lets the thief pose as either device until the devices pair again. Rotating makes
/// an old copy useless once both sides have moved on, but if a connection drops at the end one
/// side may hold the new key and the other the old one, so the application must keep the old
/// key until a reconnect with the new one is confirmed. [`OneTimeSecret`] stays limited to one
/// pairing.
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::SavedKey;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let saved = SavedKey::try_from_slice(&[7u8; 48])?; // read from protected storage
/// assert_eq!(saved.expose_secret().len(), 48);
/// # Ok(())
/// # }
/// ```
pub type SavedKey = core_pairing::PairingSavedKey;

/// The 32-byte input for the application's comparison code: both sides derive the same one.
///
/// # Security
///
/// Secret, zeroized on drop, `Debug` redacted. Show only a code made from it. A short code can
/// be ground by an attacker who knows the one-time secret, so use a long code or a commitment
/// to nonces.
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::ComparisonSecret;
///
/// fn code(secret: &ComparisonSecret) -> String {
///     // The format is the application's; this one shows 80 bits of the secret as five
///     // groups of four hex digits.
///     let groups: Vec<String> = secret.expose_secret()[..10]
///         .chunks_exact(2)
///         .map(|pair| format!("{:02x}{:02x}", pair[0], pair[1]))
///         .collect();
///     groups.join(" ")
/// }
/// ```
pub type ComparisonSecret = core_pairing::PairingComparisonSecret;

/// The responder's public key: an ML-KEM-1024 encapsulation key (1568 bytes).
///
/// # Security
///
/// Public data, safe to share. Nothing here says who holds the secret key: the channel that
/// carries it and the confirmation step authenticate the exchange.
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::{PublicKey, Responder};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let public = Responder::generate()?.public_key();
/// assert_eq!(PublicKey::try_from_slice(public.as_bytes())?, public);
/// # Ok(())
/// # }
/// ```
pub type PublicKey = mlkem1024::EncapsulationKey;

/// Generates a fresh one-time secret from the operating system's randomness.
///
/// # Errors
///
/// [`Error::Rng`] if the operating system's randomness source failed.
///
/// # Security
///
/// Returns a secret. Give it to the peer over a channel an attacker cannot read, and use it
/// for one pairing only.
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = pairing::generate_one_time_secret()?;
/// assert_eq!(secret.expose_secret().len(), 48);
/// # Ok(())
/// # }
/// ```
pub fn generate_one_time_secret() -> Result<OneTimeSecret, Error> {
    generate_one_time_secret_with_rng(&mut OsRng)
}

/// [`generate_one_time_secret`] with an injected randomness source (for tests).
///
/// # Errors
///
/// [`Error::Rng`] if `rng` failed, whatever error it returned.
///
/// # Security
///
/// The secret is only as good as `rng`: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing;
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = pairing::generate_one_time_secret_with_rng(&mut OsRng)?;
/// assert_eq!(secret.expose_secret().len(), 48);
/// # Ok(())
/// # }
/// ```
pub fn generate_one_time_secret_with_rng(rng: &mut dyn Rng) -> Result<OneTimeSecret, Error> {
    OneTimeSecret::generate(rng)
}

/// The responder of one exchange: an ML-KEM-1024 key pair whose public key the initiator
/// encapsulates to. Both [`respond`](Self::respond) and
/// [`respond_reconnect`](Self::respond_reconnect) consume it, so one value reads one message.
///
/// # Security
///
/// Holds a secret key, zeroized on drop; `Debug` is redacted. Make a new one for every
/// pairing and every reconnect.
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::Responder;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let responder = Responder::generate()?;
/// assert_eq!(responder.public_key().as_bytes().len(), 1568);
/// # Ok(())
/// # }
/// ```
pub struct Responder(core_pairing::Responder<Suite>);

impl Responder {
    /// A responder with a fresh key pair from the operating system's randomness.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if the randomness source failed.
    ///
    /// # Security
    ///
    /// The secret key stays inside the value and cannot be exported.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::pairing::Responder;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let responder = Responder::generate()?;
    /// let public = responder.public_key();
    /// assert_eq!(public.as_bytes().len(), 1568);
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate() -> Result<Self, Error> {
        Self::generate_with_rng(&mut OsRng)
    }

    /// [`generate`](Self::generate) with an injected randomness source (for tests).
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed, whatever error it returned.
    ///
    /// # Security
    ///
    /// The key is only as good as `rng`: use [`OsRng`] outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::pairing::Responder;
    /// use lunecrypto::rng::OsRng;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let responder = Responder::generate_with_rng(&mut OsRng)?;
    /// assert_eq!(responder.public_key().as_bytes().len(), 1568);
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate_with_rng(rng: &mut dyn Rng) -> Result<Self, Error> {
        core_pairing::Responder::generate(rng).map(Self)
    }

    /// A responder with a key the caller holds, for an application that must survive a
    /// restart between showing the public key and reading the message.
    ///
    /// # Security
    ///
    /// Takes key material. Use the key for one pairing only, and never also for the raw
    /// [`kem`](crate::kem).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::kem::mlkem1024;
    /// use lunecrypto::pairing::Responder;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let key = mlkem1024::generate_key()?;
    /// let public = mlkem1024::encapsulation_key(&key);
    /// assert_eq!(Responder::from_key(key).public_key(), public);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn from_key(key: mlkem1024::DecapsulationKey) -> Self {
        Self(core_pairing::Responder::from_key(key))
    }

    /// The public key to give the initiator.
    ///
    /// # Security
    ///
    /// Public data.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::pairing::Responder;
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let responder = Responder::generate()?;
    /// assert_eq!(responder.public_key(), responder.public_key());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }

    /// Reads the initiator's first-pairing message. A wrong `secret`, `psk_id` or `context`,
    /// or a modified message of the right shape, gives no error here: it fails at
    /// [`Unconfirmed::confirm`].
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `psk_id` is not 1 to 255 bytes or `context` is over
    ///   65,000 bytes.
    /// - [`Error::Rejected`] if `message` is not a first-pairing message of 1572 bytes.
    ///
    /// # Security
    ///
    /// `message` comes from outside and may be hostile. Success proves nothing about the
    /// sender. The value is consumed even on failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::pairing::{self, Responder};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let secret = pairing::generate_one_time_secret()?;
    /// let responder = Responder::generate()?;
    /// let (message, _) = pairing::initiate(&responder.public_key(), &secret, b"id", b"")?;
    /// let exchange = responder.respond(&message, &secret, b"id", b"")?;
    /// # let _ = exchange;
    /// let other = Responder::generate()?.respond(&message[1..], &secret, b"id", b"");
    /// assert_eq!(other.map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn respond(
        self,
        message: &[u8],
        secret: &OneTimeSecret,
        psk_id: &[u8],
        context: &[u8],
    ) -> Result<Exchange, Error> {
        self.0
            .respond(message, secret, psk_id, context)
            .map(Exchange)
    }

    /// Reads the initiator's reconnect message, with the saved key of an earlier exchange.
    /// The saved key is borrowed, never changed.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `psk_id` is not 1 to 255 bytes or `context` is over
    ///   65,000 bytes.
    /// - [`Error::Rejected`] if `message` is not a reconnect message of 1572 bytes.
    ///
    /// # Security
    ///
    /// `message` comes from outside and may be hostile. Success proves nothing about the
    /// sender. The value is consumed even on failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::pairing::{self, Responder, SavedKey};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let saved = SavedKey::try_from_slice(&[7u8; 48])?; // from an earlier pairing
    /// let responder = Responder::generate()?;
    /// let (message, _) =
    ///     pairing::initiate_reconnect(&responder.public_key(), &saved, b"id", b"")?;
    /// let exchange = responder.respond_reconnect(&message, &saved, b"id", b"")?;
    /// # let _ = exchange;
    /// # Ok(())
    /// # }
    /// ```
    pub fn respond_reconnect(
        self,
        message: &[u8],
        saved: &SavedKey,
        psk_id: &[u8],
        context: &[u8],
    ) -> Result<Exchange, Error> {
        self.0
            .respond_reconnect(message, saved, psk_id, context)
            .map(Exchange)
    }
}

impl fmt::Debug for Responder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Starts a first pairing with the responder that owns `peer`. Returns the message for the
/// responder (1572 bytes) and this side's [`Exchange`].
///
/// # Errors
///
/// - [`Error::InvalidParameter`] if `psk_id` is not 1 to 255 bytes or `context` is over 65,000
///   bytes.
/// - [`Error::Rejected`] if `peer` is not a valid ML-KEM-1024 key.
/// - [`Error::Rng`] if the randomness source failed.
///
/// # Security
///
/// Takes a public key from outside and the one-time secret. Nothing is authenticated until
/// [`Unconfirmed::confirm`].
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::{self, Responder};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = pairing::generate_one_time_secret()?;
/// let public = Responder::generate()?.public_key();
/// let (message, _exchange) = pairing::initiate(&public, &secret, b"desktop-1", b"app v1")?;
/// assert_eq!(message.len(), 1572);
/// # Ok(())
/// # }
/// ```
pub fn initiate(
    peer: &PublicKey,
    secret: &OneTimeSecret,
    psk_id: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, Exchange), Error> {
    initiate_with_rng(&mut OsRng, peer, secret, psk_id, context)
}

/// [`initiate`] with an injected randomness source (for tests).
///
/// # Errors
///
/// The same as [`initiate`]; [`Error::Rng`] if `rng` failed.
///
/// # Security
///
/// The exchange is only as good as `rng`: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::{self, Responder};
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = pairing::generate_one_time_secret()?;
/// let public = Responder::generate()?.public_key();
/// let (message, _) = pairing::initiate_with_rng(&mut OsRng, &public, &secret, b"id", b"")?;
/// assert_eq!(message.len(), 1572);
/// # Ok(())
/// # }
/// ```
pub fn initiate_with_rng(
    rng: &mut dyn Rng,
    peer: &PublicKey,
    secret: &OneTimeSecret,
    psk_id: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, Exchange), Error> {
    core_pairing::initiate(rng, peer, secret, psk_id, context)
        .map(|(message, exchange)| (message, Exchange(exchange)))
}

/// Starts a reconnect with the saved key of an earlier exchange. The responder makes a new
/// [`Responder`] and calls [`Responder::respond_reconnect`]. The saved key is borrowed, never
/// changed; the confirmed exchange has a new one, which the application may use or ignore.
///
/// # Errors
///
/// The same as [`initiate`].
///
/// # Security
///
/// A stolen saved key lets the thief pose as either device until the devices pair again (see
/// [`SavedKey`]).
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::{self, Responder, SavedKey};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let saved = SavedKey::try_from_slice(&[7u8; 48])?; // from an earlier pairing
/// let public = Responder::generate()?.public_key();
/// let (message, _exchange) = pairing::initiate_reconnect(&public, &saved, b"id", b"")?;
/// assert_eq!(message.len(), 1572);
/// # Ok(())
/// # }
/// ```
pub fn initiate_reconnect(
    peer: &PublicKey,
    saved: &SavedKey,
    psk_id: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, Exchange), Error> {
    initiate_reconnect_with_rng(&mut OsRng, peer, saved, psk_id, context)
}

/// [`initiate_reconnect`] with an injected randomness source (for tests).
///
/// # Errors
///
/// The same as [`initiate`]; [`Error::Rng`] if `rng` failed.
///
/// # Security
///
/// The exchange is only as good as `rng`: use [`OsRng`] outside tests.
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::{self, Responder, SavedKey};
/// use lunecrypto::rng::OsRng;
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let saved = SavedKey::try_from_slice(&[7u8; 48])?;
/// let public = Responder::generate()?.public_key();
/// let (message, _) =
///     pairing::initiate_reconnect_with_rng(&mut OsRng, &public, &saved, b"id", b"")?;
/// assert_eq!(message.len(), 1572);
/// # Ok(())
/// # }
/// ```
pub fn initiate_reconnect_with_rng(
    rng: &mut dyn Rng,
    peer: &PublicKey,
    saved: &SavedKey,
    psk_id: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, Exchange), Error> {
    core_pairing::initiate_reconnect(rng, peer, saved, psk_id, context)
        .map(|(message, exchange)| (message, Exchange(exchange)))
}

/// One side after the message, with no keys yet: give it the transcript hash with
/// [`bind_transcript`](Self::bind_transcript).
///
/// # Security
///
/// Holds secrets, wiped on drop as far as the HPKE crate does; `Debug` is redacted. It has no
/// key accessor:
///
/// ```compile_fail,E0599
/// fn too_early(exchange: lunecrypto::pairing::Exchange) {
///     let _ = exchange.send_key();
/// }
/// ```
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::{self, Responder};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = pairing::generate_one_time_secret()?;
/// let public = Responder::generate()?.public_key();
/// let (_, exchange) = pairing::initiate(&public, &secret, b"id", b"")?;
/// let unconfirmed = exchange.bind_transcript(&[0u8; 64])?;
/// assert_eq!(unconfirmed.confirmation_tag().len(), 32);
/// # Ok(())
/// # }
/// ```
pub struct Exchange(core_pairing::Exchange<Suite>);

impl Exchange {
    /// Binds the hash of the application's transcript: derives the keys and this side's
    /// confirmation tag. Use a 64-byte hash such as
    /// [`hash::sha512`](crate::hash::sha512).
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the backend refuses an export or a MAC key; neither happens with
    /// the lunecrypto backend.
    ///
    /// # Security
    ///
    /// The transcript must cover the public key, the message, both sides' nonces and `psk_id`.
    /// A hash that differs between the sides gives no error here;
    /// [`Unconfirmed::confirm`] refuses it.
    ///
    /// The transcript or the `context` must also name which device is the initiator and which
    /// the responder, each side filling in its own role from its own identity, or one device
    /// always initiates for a given key. Otherwise a device that can take both roles can be
    /// relayed into pairing with itself, and [`Unconfirmed::confirm`] succeeds.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::{hash, pairing};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let secret = pairing::generate_one_time_secret()?;
    /// let public = pairing::Responder::generate()?.public_key();
    /// let (message, exchange) = pairing::initiate(&public, &secret, b"id", b"")?;
    /// let unconfirmed = exchange.bind_transcript(&hash::sha512::digest(&message))?;
    /// # let _ = unconfirmed;
    /// # Ok(())
    /// # }
    /// ```
    pub fn bind_transcript(self, transcript_hash: &[u8; 64]) -> Result<Unconfirmed, Error> {
        self.0.bind_transcript(transcript_hash).map(Unconfirmed)
    }
}

impl fmt::Debug for Exchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// One side after the transcript step: it has its confirmation tag, and no keys until it
/// accepts the peer's.
///
/// # Security
///
/// Holds secrets, zeroized on drop; `Debug` is redacted. It has no key accessor:
///
/// ```compile_fail,E0599
/// fn too_early(unconfirmed: lunecrypto::pairing::Unconfirmed) {
///     let _ = unconfirmed.send_key();
/// }
/// ```
///
/// and one exchange accepts one tag:
///
/// ```compile_fail,E0382
/// fn twice(unconfirmed: lunecrypto::pairing::Unconfirmed, tag: &[u8]) {
///     let _ = unconfirmed.confirm(tag);
///     let _ = unconfirmed.confirm(tag);
/// }
/// ```
///
/// # Examples
///
/// ```
/// use lunecrypto::pairing::{self, Responder};
///
/// # fn main() -> Result<(), lunecrypto::Error> {
/// let secret = pairing::generate_one_time_secret()?;
/// let public = Responder::generate()?.public_key();
/// let (_, exchange) = pairing::initiate(&public, &secret, b"id", b"")?;
/// let unconfirmed = exchange.bind_transcript(&[0u8; 64])?;
/// // Its own tag is not the peer's.
/// let own = unconfirmed.confirmation_tag();
/// assert_eq!(unconfirmed.confirm(&own).map(|_| ()), Err(lunecrypto::Error::Rejected));
/// # Ok(())
/// # }
/// ```
pub struct Unconfirmed(core_pairing::Unconfirmed<Suite>);

impl Unconfirmed {
    /// This side's 32-byte tag: send it to the peer.
    ///
    /// # Security
    ///
    /// Sending it is safe; it is no key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::pairing::{self, Responder};
    ///
    /// # fn main() -> Result<(), lunecrypto::Error> {
    /// let secret = pairing::generate_one_time_secret()?;
    /// let public = Responder::generate()?.public_key();
    /// let (_, exchange) = pairing::initiate(&public, &secret, b"id", b"")?;
    /// let tag: [u8; 32] = exchange.bind_transcript(&[0u8; 64])?.confirmation_tag();
    /// # let _ = tag;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn confirmation_tag(&self) -> [u8; 32] {
        self.0.confirmation_tag()
    }

    /// Checks the peer's tag, in constant time, and gives the keys.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every cause: a tag of the wrong length or a wrong tag, whether
    /// the two sides differ in the secret, `psk_id`, context, transcript hash or message, or
    /// the tag is this side's own sent back.
    ///
    /// # Security
    ///
    /// The value is consumed even on failure: one guess per exchange. In a first pairing, use
    /// no key of the result before the comparison code is accepted (see [`Confirmed`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::Error;
    /// use lunecrypto::pairing::{self, Responder};
    ///
    /// # fn main() -> Result<(), Error> {
    /// let secret = pairing::generate_one_time_secret()?;
    /// let public = Responder::generate()?.public_key();
    /// let (_, exchange) = pairing::initiate(&public, &secret, b"id", b"")?;
    /// let unconfirmed = exchange.bind_transcript(&[0u8; 64])?;
    /// assert_eq!(unconfirmed.confirm(&[0u8; 32]).map(|_| ()), Err(Error::Rejected));
    /// # Ok(())
    /// # }
    /// ```
    pub fn confirm(self, peer_tag: &[u8]) -> Result<Confirmed, Error> {
        self.0.confirm(peer_tag).map(Confirmed)
    }
}

impl fmt::Debug for Unconfirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The result of a confirmed exchange: a key for each direction, the comparison secret and
/// the saved key.
///
/// # Security
///
/// Holds secrets, zeroized on drop; `Debug` is redacted.
///
/// **No key before the code is accepted.** In a first pairing, a responder that reaches
/// `Confirmed` may be talking to someone who saw the QR code. Until the user accepts the
/// comparison code, use only the [`comparison_secret`](Self::comparison_secret), and neither
/// use nor store the send, receive or saved key. The types cannot enforce this.
///
/// # Examples
///
/// ```
/// use lunecrypto::aead;
/// use lunecrypto::pairing::Confirmed;
///
/// fn reply(confirmed: &Confirmed, message: &[u8]) -> Result<Vec<u8>, lunecrypto::Error> {
///     aead::seal(confirmed.send_key(), message, b"")
/// }
/// ```
pub struct Confirmed(core_pairing::Confirmed);

impl Confirmed {
    /// The XChaCha20-Poly1305 key for what this side sends, the peer's
    /// [`receive_key`](Self::receive_key). Use it with [`aead::seal`](crate::aead::seal).
    ///
    /// # Security
    ///
    /// Key material. Not before the comparison code is accepted in a first pairing.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead::Key;
    /// use lunecrypto::pairing::Confirmed;
    ///
    /// fn key(confirmed: &Confirmed) -> &Key {
    ///     confirmed.send_key()
    /// }
    /// ```
    #[must_use]
    pub const fn send_key(&self) -> &Key {
        self.0.send_key()
    }

    /// The XChaCha20-Poly1305 key for what this side receives, the peer's
    /// [`send_key`](Self::send_key). Use it with [`aead::open`](crate::aead::open).
    ///
    /// # Security
    ///
    /// Key material. Not before the comparison code is accepted in a first pairing.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::aead::Key;
    /// use lunecrypto::pairing::Confirmed;
    ///
    /// fn key(confirmed: &Confirmed) -> &Key {
    ///     confirmed.receive_key()
    /// }
    /// ```
    #[must_use]
    pub const fn receive_key(&self) -> &Key {
        self.0.receive_key()
    }

    /// The input for the application's comparison code, the same on both sides.
    ///
    /// # Security
    ///
    /// A secret: show only a code made from it, a long one.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::pairing::{ComparisonSecret, Confirmed};
    ///
    /// fn secret(confirmed: &Confirmed) -> &ComparisonSecret {
    ///     confirmed.comparison_secret()
    /// }
    /// ```
    #[must_use]
    pub const fn comparison_secret(&self) -> &ComparisonSecret {
        self.0.comparison_secret()
    }

    /// The pre-shared key of a later reconnect, the same on both sides.
    ///
    /// # Security
    ///
    /// Key material. Store it protected, and only after the comparison code is accepted in a
    /// first pairing.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto::pairing::{Confirmed, SavedKey};
    ///
    /// fn saved(confirmed: &Confirmed) -> &SavedKey {
    ///     confirmed.saved_key()
    /// }
    /// ```
    #[must_use]
    pub const fn saved_key(&self) -> &SavedKey {
        self.0.saved_key()
    }
}

impl fmt::Debug for Confirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    //! The exchange over the real backend.

    use alloc::format;
    use alloc::string::String;
    use alloc::vec;

    use lunecrypto_core::hpke_psk::{PskExporter as _, PskHpkeSuite as _};
    use lunecrypto_testkit::rng::FailingRng;

    use super::*;
    use crate::{Secret, mac};

    type TestResult = Result<(), Error>;

    /// One side's inputs, so that a test can change one of them on one side only.
    #[derive(Clone)]
    struct Side {
        secret: [u8; 48],
        psk_id: Vec<u8>,
        context: Vec<u8>,
        hash: [u8; 64],
    }

    fn side() -> Side {
        Side {
            secret: [3; 48],
            psk_id: b"desktop-1".to_vec(),
            context: b"test v1".to_vec(),
            hash: [7; 64],
        }
    }

    /// Everything observable of one side after confirmation: send, receive, comparison,
    /// saved, its own tag and the peer's.
    struct Outcome {
        confirmed: Confirmed,
        own_tag: [u8; 32],
        peer_tag: [u8; 32],
    }

    impl Outcome {
        fn values(&self) -> [&[u8]; 6] {
            [
                self.confirmed.send_key().expose_secret(),
                self.confirmed.receive_key().expose_secret(),
                self.confirmed.comparison_secret().expose_secret(),
                self.confirmed.saved_key().expose_secret(),
                &self.own_tag,
                &self.peer_tag,
            ]
        }
    }

    /// Transcript step and confirmation, both ways. Both sides must give the same verdict.
    fn finish(
        initiator: Exchange,
        initiator_hash: &[u8; 64],
        responder: Exchange,
        responder_hash: &[u8; 64],
    ) -> Result<(Outcome, Outcome), Error> {
        let initiator = initiator.bind_transcript(initiator_hash)?;
        let responder = responder.bind_transcript(responder_hash)?;
        let initiator_tag = initiator.confirmation_tag();
        let responder_tag = responder.confirmation_tag();
        let a = initiator.confirm(&responder_tag);
        let b = responder.confirm(&initiator_tag);
        assert_eq!(a.is_ok(), b.is_ok(), "one side accepted and the other not");
        Ok((
            Outcome {
                confirmed: a?,
                own_tag: initiator_tag,
                peer_tag: responder_tag,
            },
            Outcome {
                confirmed: b?,
                own_tag: responder_tag,
                peer_tag: initiator_tag,
            },
        ))
    }

    fn first(i: &Side, r: &Side) -> Result<(Outcome, Outcome), Error> {
        let responder = Responder::generate()?;
        let (message, initiator) = initiate(
            &responder.public_key(),
            &OneTimeSecret::from_bytes(i.secret),
            &i.psk_id,
            &i.context,
        )?;
        let responder = responder.respond(
            &message,
            &OneTimeSecret::from_bytes(r.secret),
            &r.psk_id,
            &r.context,
        )?;
        finish(initiator, &i.hash, responder, &r.hash)
    }

    fn reconnect(
        initiator_saved: &SavedKey,
        responder_saved: &SavedKey,
    ) -> Result<(Outcome, Outcome), Error> {
        let responder = Responder::generate()?;
        let (message, initiator) = initiate_reconnect(
            &responder.public_key(),
            initiator_saved,
            b"desktop-1",
            b"test v1",
        )?;
        let responder =
            responder.respond_reconnect(&message, responder_saved, b"desktop-1", b"test v1")?;
        finish(initiator, &[9; 64], responder, &[9; 64])
    }

    /// The properties of one confirmed exchange.
    fn check_pair(initiator: &Outcome, responder: &Outcome) {
        let (a, b) = (&initiator.confirmed, &responder.confirmed);
        assert_eq!(a.send_key(), b.receive_key());
        assert_eq!(a.receive_key(), b.send_key());
        assert_eq!(a.comparison_secret(), b.comparison_secret());
        assert_eq!(a.saved_key(), b.saved_key());
        let values = initiator.values();
        for (index, value) in values.iter().enumerate() {
            for other in values.iter().skip(index + 1) {
                assert_ne!(value.get(..32), other.get(..32), "two values are equal");
            }
        }
    }

    #[test]
    fn pairing_first_and_reconnect_round_trip() -> TestResult {
        let (initiator, responder) = first(&side(), &side())?;
        check_pair(&initiator, &responder);
        // Each side's own saved key is the pre-shared key of a reconnect.
        let (again, peer) = reconnect(
            initiator.confirmed.saved_key(),
            responder.confirmed.saved_key(),
        )?;
        check_pair(&again, &peer);
        // Rotation: the new saved key works for the next reconnect.
        let (third, other) = reconnect(again.confirmed.saved_key(), peer.confirmed.saved_key())?;
        check_pair(&third, &other);
        assert_ne!(third.confirmed.saved_key(), again.confirmed.saved_key());
        Ok(())
    }

    #[test]
    fn pairing_one_saved_key_serves_three_reconnects() -> TestResult {
        let saved = SavedKey::from_bytes([5; 48]);
        let runs = [
            reconnect(&saved, &saved)?,
            reconnect(&saved, &saved)?,
            reconnect(&saved, &saved)?,
        ];
        for (a, b) in &runs {
            check_pair(a, b);
        }
        for (index, (a, _)) in runs.iter().enumerate() {
            for (b, _) in runs.iter().skip(index + 1) {
                for (x, y) in a.values().iter().zip(b.values()) {
                    assert_ne!(*x, y, "two reconnects gave the same value");
                }
            }
        }
        // The key is borrowed: unchanged.
        assert_eq!(saved, SavedKey::from_bytes([5; 48]));
        Ok(())
    }

    /// Changes one input of one side.
    type Change = fn(&mut Side);

    #[test]
    fn pairing_every_changed_input_fails_at_confirm() {
        let flip = |bytes: &mut [u8], index: usize| {
            if let Some(byte) = bytes.get_mut(index) {
                *byte ^= 1;
            }
        };
        let changes: [(&str, Change); 4] = [
            ("secret", |s| s.secret[47] ^= 1),
            ("psk_id", |s| s.psk_id.push(0)),
            ("context", |s| s.context.push(0)),
            ("transcript hash", |s| s.hash[63] ^= 1),
        ];
        for (name, change) in changes {
            let mut other = side();
            change(&mut other);
            for (initiator, responder) in [(&other, &side()), (&side(), &other)] {
                assert_eq!(
                    first(initiator, responder).map(|_| ()),
                    Err(Error::Rejected),
                    "{name} changed on one side"
                );
            }
            // Changed on both sides it agrees again: the change itself is valid input.
            assert!(first(&other, &other).is_ok(), "{name}");
        }
        // One bit of `psk_id` and one of `context`, not only an appended byte.
        for index in 0..4 {
            let mut id = side();
            flip(&mut id.psk_id, index);
            let mut context = side();
            flip(&mut context.context, index);
            for changed in [id, context] {
                assert_eq!(
                    first(&changed, &side()).map(|_| ()),
                    Err(Error::Rejected),
                    "byte {index}"
                );
            }
        }
    }

    #[test]
    fn pairing_a_changed_message_or_tag_fails() -> TestResult {
        let secret = OneTimeSecret::from_bytes([3; 48]);
        for index in [0usize, 1, 2, 3, 4, 800, 1571] {
            for bit in 0..8 {
                let responder = Responder::generate()?;
                let (mut message, initiator) =
                    initiate(&responder.public_key(), &secret, b"id", b"c")?;
                if let Some(byte) = message.get_mut(index) {
                    *byte ^= 1 << bit;
                }
                let answered = responder.respond(&message, &secret, b"id", b"c");
                if index < 4 {
                    // The header: refused when the message is read.
                    assert_eq!(answered.map(|_| ()), Err(Error::Rejected), "byte {index}");
                } else {
                    // `enc`: implicit rejection, so no error until `confirm`.
                    let result = finish(initiator, &[7; 64], answered?, &[7; 64]);
                    assert_eq!(result.map(|_| ()), Err(Error::Rejected), "byte {index}");
                }
            }
        }
        // A changed tag, and a tag of another length.
        for (index, bit) in [(0usize, 0u8), (31, 7)] {
            let responder = Responder::generate()?;
            let (message, initiator) = initiate(&responder.public_key(), &secret, b"id", b"c")?;
            let responder = responder.respond(&message, &secret, b"id", b"c")?;
            let initiator = initiator.bind_transcript(&[7; 64])?;
            let responder = responder.bind_transcript(&[7; 64])?;
            let mut tag = responder.confirmation_tag();
            if let Some(byte) = tag.get_mut(index) {
                *byte ^= 1 << bit;
            }
            assert_eq!(initiator.confirm(&tag).map(|_| ()), Err(Error::Rejected));
        }
        for len in [0usize, 16, 31, 33, 64] {
            let responder = Responder::generate()?;
            let (message, initiator) = initiate(&responder.public_key(), &secret, b"id", b"c")?;
            let responder = responder.respond(&message, &secret, b"id", b"c")?;
            let initiator = initiator.bind_transcript(&[7; 64])?;
            let real = responder.bind_transcript(&[7; 64])?.confirmation_tag();
            let mut tag = real.to_vec();
            tag.resize(len, 0);
            assert_eq!(
                initiator.confirm(&tag).map(|_| ()),
                Err(Error::Rejected),
                "{len}"
            );
        }
        // A message of another length.
        let responder = Responder::generate()?;
        let (message, _) = initiate(&responder.public_key(), &secret, b"id", b"c")?;
        assert_eq!(message.len(), 1572);
        for wrong in [
            &[],
            message.get(..4).unwrap_or_default(),
            message.get(..1571).unwrap_or_default(),
            &[message.as_slice(), &[0]].concat(),
        ] {
            let answered = Responder::generate()?.respond(wrong, &secret, b"id", b"c");
            assert_eq!(answered.map(|_| ()), Err(Error::Rejected));
        }
        Ok(())
    }

    #[test]
    fn pairing_own_tag_reflected_is_rejected() -> TestResult {
        let secret = OneTimeSecret::from_bytes([3; 48]);
        let responder = Responder::generate()?;
        let (message, initiator) = initiate(&responder.public_key(), &secret, b"id", b"c")?;
        let responder = responder.respond(&message, &secret, b"id", b"c")?;
        for exchange in [initiator, responder] {
            let unconfirmed = exchange.bind_transcript(&[7; 64])?;
            let own = unconfirmed.confirmation_tag();
            assert_eq!(unconfirmed.confirm(&own).map(|_| ()), Err(Error::Rejected));
        }
        Ok(())
    }

    /// One device takes both roles: an attacker relays its own dial back to its own listener,
    /// so both sides see the same public key and message and hold the same saved key.
    ///
    /// The first half documents a known property, not a wish: a transcript that names no roles
    /// confirms. The second half is the application's duty: each side writes the initiator and
    /// the responder from its own point of view, and the two transcripts differ.
    #[test]
    fn pairing_a_device_relayed_to_itself_needs_the_roles_in_the_transcript() {
        const OWN: &[u8] = b"device A";
        const PEER: &[u8] = b"device B";
        let saved = SavedKey::from_bytes([5; 48]);

        // `roles` is (initiator, responder), as the dialing and the listening side see them.
        let relayed = |dialer_roles: &[&[u8]], listener_roles: &[&[u8]]| {
            let responder = Responder::generate()?;
            let public = responder.public_key();
            let (message, initiator) = initiate_reconnect(&public, &saved, b"id", b"c")?;
            let responder = responder.respond_reconnect(&message, &saved, b"id", b"c")?;
            let hash = |roles: &[&[u8]]| {
                let mut bytes = public.as_bytes().to_vec();
                bytes.extend_from_slice(&message);
                for name in roles {
                    bytes.extend_from_slice(&(name.len() as u64).to_be_bytes());
                    bytes.extend_from_slice(name);
                }
                crate::hash::sha512::digest(&bytes)
            };
            finish(
                initiator,
                &hash(dialer_roles),
                responder,
                &hash(listener_roles),
            )
            .map(|_| ())
        };

        assert_eq!(relayed(&[], &[]), Ok(()));
        // Dialing, A is the initiator and expects B; listening, A is the responder and takes
        // the caller for B.
        assert_eq!(relayed(&[OWN, PEER], &[PEER, OWN]), Err(Error::Rejected));
    }

    #[test]
    fn pairing_first_and_reconnect_do_not_mix() -> TestResult {
        let secret = OneTimeSecret::from_bytes([4; 48]);
        let saved = SavedKey::from_bytes([4; 48]);
        // A first-pairing message read as a reconnect: refused by the header. With the kind
        // byte patched it is read and fails at `confirm`, because the kind is in `info`.
        for patch in [false, true] {
            let responder = Responder::generate()?;
            let (mut message, initiator) = initiate(&responder.public_key(), &secret, b"id", b"c")?;
            if patch && let Some(kind) = message.get_mut(3) {
                *kind = 0x02;
            }
            let answered = responder.respond_reconnect(&message, &saved, b"id", b"c");
            if patch {
                let result = finish(initiator, &[7; 64], answered?, &[7; 64]);
                assert_eq!(result.map(|_| ()), Err(Error::Rejected));
            } else {
                assert_eq!(answered.map(|_| ()), Err(Error::Rejected));
            }
        }
        // And a reconnect message read as a first pairing.
        for patch in [false, true] {
            let responder = Responder::generate()?;
            let (mut message, initiator) =
                initiate_reconnect(&responder.public_key(), &saved, b"id", b"c")?;
            if patch && let Some(kind) = message.get_mut(3) {
                *kind = 0x01;
            }
            let answered = responder.respond(&message, &secret, b"id", b"c");
            if patch {
                let result = finish(initiator, &[7; 64], answered?, &[7; 64]);
                assert_eq!(result.map(|_| ()), Err(Error::Rejected));
            } else {
                assert_eq!(answered.map(|_| ()), Err(Error::Rejected));
            }
        }
        Ok(())
    }

    /// The six export labels as literals, against HPKE itself: a swap of roles on both
    /// sides, or a renamed label, passes every round trip and fails here.
    #[test]
    fn pairing_labels_are_these_six_strings() -> TestResult {
        const LABELS: [(&str, usize); 6] = [
            ("initiator key", 32),
            ("responder key", 32),
            ("initiator confirmation", 32),
            ("responder confirmation", 32),
            ("comparison secret", 32),
            ("saved key", 48),
        ];
        for (index, (label, _)) in LABELS.iter().enumerate() {
            assert!(
                LABELS
                    .iter()
                    .skip(index + 1)
                    .all(|(other, _)| other != label)
            );
        }
        let seed = [6u8; 64];
        let secret = [3u8; 48];
        let hash = [7u8; 64];
        let key = mlkem1024::DecapsulationKey::from_bytes(seed);
        let responder = Responder::from_key(mlkem1024::DecapsulationKey::from_bytes(seed));
        let (message, initiator) = initiate(
            &responder.public_key(),
            &OneTimeSecret::from_bytes(secret),
            b"desktop-1",
            b"test v1",
        )?;
        // HPKE alone, with the literal `info`, over the same message.
        let exporter = backend::MlKem1024HkdfSha384Aes256GcmPsk::setup_psk_receiver(
            &key,
            message.get(4..).unwrap_or_default(),
            b"lunecrypto pairing v1\x01\x00\x06\x01test v1",
            &Secret::from_bytes(secret),
            b"desktop-1",
        )?;
        let export = |label: &str, len: usize| -> Result<Vec<u8>, Error> {
            let context = [
                b"lunecrypto pairing v1 ".as_slice(),
                label.as_bytes(),
                &hash,
            ]
            .concat();
            let mut out = vec![0u8; len];
            exporter.export(&context, &mut out)?;
            Ok(out)
        };
        let [ik, rk, ic, rc, comparison, saved] = LABELS;
        let tag = |label: &str| -> Result<[u8; 32], Error> {
            let key = mac::hmac_sha256::Key::try_from_slice(&export(label, 32)?)?;
            Ok(*mac::compute(&key, &hash)?.as_bytes())
        };
        let initiator = initiator.bind_transcript(&hash)?;
        assert_eq!(initiator.confirmation_tag(), tag(ic.0)?);
        let confirmed = initiator.confirm(&tag(rc.0)?)?;
        assert_eq!(
            confirmed.send_key().expose_secret().as_slice(),
            export(ik.0, ik.1)?
        );
        assert_eq!(
            confirmed.receive_key().expose_secret().as_slice(),
            export(rk.0, rk.1)?
        );
        assert_eq!(
            confirmed.comparison_secret().expose_secret().as_slice(),
            export(comparison.0, comparison.1)?
        );
        assert_eq!(
            confirmed.saved_key().expose_secret().as_slice(),
            export(saved.0, saved.1)?
        );
        // The responder's direction is the opposite one.
        let responder = responder
            .respond(
                &message,
                &OneTimeSecret::from_bytes(secret),
                b"desktop-1",
                b"test v1",
            )?
            .bind_transcript(&hash)?;
        assert_eq!(responder.confirmation_tag(), tag(rc.0)?);
        let confirmed = responder.confirm(&tag(ic.0)?)?;
        assert_eq!(
            confirmed.send_key().expose_secret().as_slice(),
            export(rk.0, rk.1)?
        );
        assert_eq!(
            confirmed.receive_key().expose_secret().as_slice(),
            export(ik.0, ik.1)?
        );
        Ok(())
    }

    #[test]
    fn pairing_bounds_of_psk_id_and_context() -> TestResult {
        let secret = OneTimeSecret::from_bytes([1; 48]);
        let saved = SavedKey::from_bytes([1; 48]);
        let public = Responder::generate()?.public_key();
        let bytes = vec![b'x'; 65_001];
        let slice = |len: usize| bytes.get(..len).unwrap_or_default();
        for (psk_id, context, ok) in [
            (0, 0, false),
            (1, 0, true),
            (255, 0, true),
            (256, 0, false),
            (1, 65_000, true),
            (255, 65_000, true),
            (1, 65_001, false),
        ] {
            let (psk_id, context) = (slice(psk_id), slice(context));
            let sent = initiate(&public, &secret, psk_id, context);
            let again = initiate_reconnect(&public, &saved, psk_id, context);
            if ok {
                let (message, _) = sent?;
                assert!(again.is_ok());
                let responder = Responder::generate()?;
                assert!(
                    responder
                        .respond(&message, &secret, psk_id, context)
                        .is_ok()
                );
            } else {
                assert_eq!(sent.map(|_| ()), Err(Error::InvalidParameter));
                assert_eq!(again.map(|_| ()), Err(Error::InvalidParameter));
                let responder = Responder::generate()?;
                let answered = responder.respond(b"", &secret, psk_id, context);
                assert_eq!(answered.map(|_| ()), Err(Error::InvalidParameter));
                let responder = Responder::generate()?;
                let answered = responder.respond_reconnect(b"", &saved, psk_id, context);
                assert_eq!(answered.map(|_| ()), Err(Error::InvalidParameter));
            }
        }
        Ok(())
    }

    #[test]
    fn pairing_a_failing_rng_is_error_rng() -> TestResult {
        let public = Responder::generate()?.public_key();
        let secret = OneTimeSecret::from_bytes([1; 48]);
        let saved = SavedKey::from_bytes([1; 48]);
        assert_eq!(
            generate_one_time_secret_with_rng(&mut FailingRng).map(|_| ()),
            Err(Error::Rng)
        );
        assert_eq!(
            Responder::generate_with_rng(&mut FailingRng).map(|_| ()),
            Err(Error::Rng)
        );
        assert_eq!(
            initiate_with_rng(&mut FailingRng, &public, &secret, b"id", b"").map(|_| ()),
            Err(Error::Rng)
        );
        assert_eq!(
            initiate_reconnect_with_rng(&mut FailingRng, &public, &saved, b"id", b"").map(|_| ()),
            Err(Error::Rng)
        );
        Ok(())
    }

    #[test]
    fn pairing_debug_never_shows_a_secret() -> TestResult {
        // 48 bytes and a 64-byte seed that start with the sentinel.
        const SENTINEL: &[u8] = b"LUNE-SENTINEL-7f3a";
        fn filled<const N: usize>() -> [u8; N] {
            let mut out = [0u8; N];
            for (slot, byte) in out.iter_mut().zip(SENTINEL.iter().cycle()) {
                *slot = *byte;
            }
            out
        }
        let secret = OneTimeSecret::from_bytes(filled());
        let saved = SavedKey::from_bytes(filled());
        let responder = Responder::from_key(mlkem1024::DecapsulationKey::from_bytes(filled()));
        let mut debugs: Vec<String> = vec![
            format!("{secret:?}"),
            format!("{saved:#?}"),
            format!("{:?}", ComparisonSecret::from_bytes(filled())),
            format!("{responder:?}"),
        ];
        let (message, initiator) = initiate(&responder.public_key(), &secret, SENTINEL, SENTINEL)?;
        let responder = responder.respond(&message, &secret, SENTINEL, SENTINEL)?;
        debugs.push(format!("{initiator:#?}"));
        debugs.push(format!("{responder:?}"));
        let initiator = initiator.bind_transcript(&[7; 64])?;
        let responder = responder.bind_transcript(&[7; 64])?;
        let tag = responder.confirmation_tag();
        debugs.push(format!("{initiator:#?}"));
        let confirmed = initiator.confirm(&tag)?;
        debugs.push(format!("{confirmed:#?}"));
        for debug in debugs {
            assert!(debug.contains("[redacted]"), "{debug}");
            assert!(!debug.contains("LUNE-SENTINEL"), "{debug}");
            assert!(!debug.contains("76, 85, 78, 69"), "{debug}");
            assert!(!debug.contains("4c554e45"), "{debug}");
        }
        Ok(())
    }

    /// Compiles only if `$t` implements none of the listed traits.
    macro_rules! assert_not_impl {
        ($t:ty: $($tr:path),+) => {{
            trait Probe<A> {
                fn probe() {}
            }
            impl<T: ?Sized> Probe<()> for T {}
            $({
                struct Marker;
                impl<T: ?Sized + $tr> Probe<Marker> for T {}
            })+
            <$t as Probe<_>>::probe();
        }};
    }

    #[test]
    fn pairing_states_are_not_clone_copy_or_eq() {
        assert_not_impl!(Responder: Clone, Copy, PartialEq);
        assert_not_impl!(Exchange: Clone, Copy, PartialEq);
        assert_not_impl!(Unconfirmed: Clone, Copy, PartialEq);
        assert_not_impl!(Confirmed: Clone, Copy, PartialEq);
        assert_not_impl!(OneTimeSecret: Clone, Copy);
        assert_not_impl!(SavedKey: Clone, Copy);
    }
}
