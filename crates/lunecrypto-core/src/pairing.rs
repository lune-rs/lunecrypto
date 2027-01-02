//! The pairing exchange: HPKE PSK mode with ML-KEM-1024, a transcript step, and key
//! confirmation.
//!
//! Every format decision of the pairing exchange lives here (the byte-level text is
//! `docs/guide/formats.md`, "Pairing message v1"), generic over a [`PairingSuite`] that a
//! backend supplies. The key agreement and the key schedule are RFC 9180 HPKE's own: this
//! module splits the context into keys with six standard `Export` calls, and adds a four
//! byte message header, the `info` string and two HMAC confirmation tags.
//!
//! The types force the order: a [`Responder`] or [`initiate`], then an [`Exchange`], an
//! [`Unconfirmed`] and a [`Confirmed`]. Only the last one has keys.
//!
//! # When to use
//!
//! In a core-only crate that takes an injected [`PairingSuite`].
//!
//! # When not to use
//!
//! Applications do not use this module: `lunecrypto::pairing` has the same steps with the
//! backend already picked, and its `# Security` section says what the application must do.
//!
//! # Security
//!
//! The composition is unaudited (`docs/guide/security.md`). Everything `lunecrypto::pairing`
//! says under `# Security` applies here too.
//!
//! The transcript or the `context` must also name which device is the initiator and which the
//! responder, each side filling in its own role from its own identity, or one device always
//! initiates for a given key. Otherwise a device that can take both roles can be relayed into
//! pairing with itself, and [`Unconfirmed::confirm`] succeeds.
//!
//! # Examples
//!
//! ```
//! use lunecrypto_core::Error;
//! use lunecrypto_core::pairing::{Exchange, PairingSuite, Unconfirmed};
//!
//! // The step after the message, over any suite.
//! fn bind<S: PairingSuite>(
//!     exchange: Exchange<S>,
//!     transcript_hash: &[u8; 64],
//! ) -> Result<Unconfirmed<S>, Error> {
//!     exchange.bind_transcript(transcript_hash)
//! }
//! ```

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use crate::aead::XChaCha20Poly1305Key;
use crate::hpke_psk::{PskExporter, PskHpkeSuite};
use crate::kem::{MlKem1024DecapsulationKey, MlKem1024EncapsulationKey};
use crate::mac::{HmacSha256Key, Mac};
use crate::secret::fixed_key;
use crate::wire::{FORMAT_V1, SuiteId};
use crate::{Error, Rng, Secret};

/// The start of the HPKE `info` string, and, followed by a space, of every export context.
const LABEL_PREFIX: &[u8] = b"lunecrypto pairing v1";
const INITIATOR_KEY: &[u8] = b"initiator key";
const RESPONDER_KEY: &[u8] = b"responder key";
const INITIATOR_CONFIRMATION: &[u8] = b"initiator confirmation";
const RESPONDER_CONFIRMATION: &[u8] = b"responder confirmation";
const COMPARISON_SECRET: &[u8] = b"comparison secret";
const SAVED_KEY: &[u8] = b"saved key";

const MAX_PSK_ID_LEN: usize = 255;
const MAX_CONTEXT_LEN: usize = 65_000;

/// The message's kind byte: what the pre-shared key is.
#[derive(Clone, Copy)]
enum Kind {
    /// A first pairing: the pre-shared key is a one-time secret.
    First,
    /// A reconnect: the pre-shared key is the saved key of an earlier exchange.
    Reconnect,
}

impl Kind {
    const fn byte(self) -> u8 {
        match self {
            Self::First => 0x01,
            Self::Reconnect => 0x02,
        }
    }
}

/// Which side of the exchange this is: it decides which keys are send and receive.
#[derive(Clone, Copy)]
enum Role {
    Initiator,
    Responder,
}

/// `version || suite (big-endian) || kind`.
fn header(kind: Kind) -> [u8; 4] {
    let [high, low] = SuiteId::PAIRING_MLKEM1024_HKDFSHA384_V1.to_be_bytes();
    [FORMAT_V1, high, low, kind.byte()]
}

/// The HPKE `info`: the prefix, the message header and the caller's context.
fn info(kind: Kind, context: &[u8]) -> Vec<u8> {
    [LABEL_PREFIX, &header(kind), context].concat()
}

/// The length checks, made before any other work.
fn check_inputs(psk_id: &[u8], context: &[u8]) -> Result<(), Error> {
    if psk_id.is_empty() || psk_id.len() > MAX_PSK_ID_LEN || context.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidParameter);
    }
    Ok(())
}

/// The suites of the pairing exchange, implemented by a backend or a facade (SPI).
///
/// The message names HPKE with ML-KEM-1024, HKDF-SHA384 and AES-256-GCM, and HMAC-SHA-256
/// tags: an implementation must supply exactly those, or its peer cannot read it.
///
/// # Security
///
/// An implementation chooses the code that holds the keys. Use a correct one over crates you
/// have checked: the lunecrypto backend runs `hpke` and `ml-kem` here, and neither has an
/// independent audit (see `docs/guide/security.md`).
///
/// # Examples
///
/// ```
/// use lunecrypto_core::hpke_psk::PskHpkeSuite;
/// use lunecrypto_core::pairing::PairingSuite;
///
/// // The message is the four byte header and the KEM ciphertext.
/// fn message_len<S: PairingSuite>() -> usize {
///     4 + <S::Hpke as PskHpkeSuite>::ENC_LEN
/// }
/// ```
pub trait PairingSuite {
    /// HPKE PSK mode with ML-KEM-1024, HKDF-SHA384 and AES-256-GCM.
    type Hpke: PskHpkeSuite<
            DecapsulationKey = MlKem1024DecapsulationKey,
            EncapsulationKey = MlKem1024EncapsulationKey,
        >;
    /// HMAC-SHA-256, for the two confirmation tags.
    type HmacSha256: Mac<Key = HmacSha256Key>;
}

fixed_key! {
    /// The secret of a first pairing: 48 random bytes that both devices learn over a
    /// channel an attacker cannot read, such as a QR code one shows and the other scans.
    ///
    /// Use it for one pairing only. The responder accepts one message per one-time secret,
    /// and does so before it reveals its nonce; a [`Responder`] enforces one message, and
    /// not making a second one for the same secret is the application's job.
    PairingOneTimeSecret, 48, "lunecrypto::pairing::OneTimeSecret"
}

fixed_key! {
    /// The 48-byte key both sides keep after a confirmed exchange, the pre-shared key of a
    /// later reconnect.
    ///
    /// It may be used for many reconnects: the application either keeps one and ignores the
    /// new ones, or rotates to the new one after each reconnect. Both ways use fresh ML-KEM
    /// keys each time (a new [`Responder`] per reconnect), so a saved key stolen later does
    /// not open recorded earlier connections. Keeping one is simple and the two sides cannot
    /// get out of step, but a stolen key lets the thief pose as either device until the
    /// devices pair again. Rotating makes an old copy useless once both sides have moved on,
    /// but if a connection drops at the end one side may hold the new key and the other the
    /// old one, so the application must keep the old key until a reconnect with the new one
    /// is confirmed.
    PairingSavedKey, 48, "lunecrypto::pairing::SavedKey"
}

fixed_key! {
    /// The 32-byte input for the application's comparison code: both sides derive the same
    /// one, and the user compares what the application makes of it.
    ///
    /// The format of the code belongs to the application. A short code can be ground by an
    /// attacker who knows the one-time secret, so use a long code or a commitment to nonces.
    PairingComparisonSecret, 32, "lunecrypto::pairing::ComparisonSecret"
}

/// The responder of one exchange: an ML-KEM-1024 key pair whose public key the initiator
/// encapsulates to.
///
/// [`respond`](Self::respond) consumes it, so one value answers one message.
///
/// # Security
///
/// Holds a secret key, zeroized on drop; `Debug` is redacted. The key is for one pairing
/// and never also for the raw KEM.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::pairing::{PairingSuite, Responder};
///
/// fn bytes_to_show<S: PairingSuite>(responder: &Responder<S>) -> usize {
///     responder.public_key().as_bytes().len()
/// }
/// ```
pub struct Responder<S> {
    // Every state keeps its secrets on the heap (boxed, or a `SecretVec`): a move of a
    // state, as the consuming calls make, then copies a pointer and leaves no secret
    // behind, and the drop wipes the one copy.
    key: Box<MlKem1024DecapsulationKey>,
    suite: PhantomData<fn() -> S>,
}

impl<S: PairingSuite> Responder<S> {
    /// A responder with a fresh key pair drawn from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] if `rng` failed.
    ///
    /// # Security
    ///
    /// The key is only as good as `rng`: use the backend's `OsRng` outside tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::pairing::{PairingSuite, Responder};
    /// use lunecrypto_core::{Error, Rng};
    ///
    /// fn start<S: PairingSuite>(rng: &mut dyn Rng) -> Result<Responder<S>, Error> {
    ///     Responder::generate(rng)
    /// }
    /// ```
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, Error> {
        MlKem1024DecapsulationKey::generate(rng).map(Self::from_key)
    }

    /// A responder with a key the caller holds, for an application that must survive a
    /// restart between showing the public key and reading the message.
    ///
    /// # Security
    ///
    /// Takes key material. Use a key for one pairing only, and never also for the raw KEM.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kem::MlKem1024DecapsulationKey;
    /// use lunecrypto_core::pairing::{PairingSuite, Responder};
    ///
    /// fn restore<S: PairingSuite>(key: MlKem1024DecapsulationKey) -> Responder<S> {
    ///     Responder::from_key(key)
    /// }
    /// ```
    #[must_use]
    pub fn from_key(key: MlKem1024DecapsulationKey) -> Self {
        Self {
            key: Box::new(key),
            suite: PhantomData,
        }
    }

    /// The public key to give the initiator.
    ///
    /// # Security
    ///
    /// Public data. Nothing in it says who holds the secret key: the application's channel
    /// and the confirmation step authenticate the exchange.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::kem::MlKem1024EncapsulationKey;
    /// use lunecrypto_core::pairing::{PairingSuite, Responder};
    ///
    /// fn public<S: PairingSuite>(responder: &Responder<S>) -> MlKem1024EncapsulationKey {
    ///     responder.public_key()
    /// }
    /// ```
    #[must_use]
    pub fn public_key(&self) -> MlKem1024EncapsulationKey {
        <S::Hpke as PskHpkeSuite>::encapsulation_key(&self.key)
    }

    /// Reads the initiator's first-pairing message. A wrong `secret`, `psk_id`, `context` or
    /// a modified message of the right shape gives no error here: it fails at
    /// [`Unconfirmed::confirm`].
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `psk_id` is not 1 to 255 bytes or `context` is over
    ///   65,000 bytes.
    /// - [`Error::Rejected`] if `message` is not a first-pairing message of the right length.
    ///
    /// # Security
    ///
    /// Takes key material; `message` comes from outside and may be hostile. Success proves
    /// nothing about the sender. The value is consumed even on failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::pairing::{Exchange, PairingOneTimeSecret, PairingSuite, Responder};
    ///
    /// fn read<S: PairingSuite>(
    ///     responder: Responder<S>,
    ///     message: &[u8],
    ///     secret: &PairingOneTimeSecret,
    /// ) -> Result<Exchange<S>, Error> {
    ///     responder.respond(message, secret, b"psk id", b"context")
    /// }
    /// ```
    pub fn respond(
        self,
        message: &[u8],
        secret: &PairingOneTimeSecret,
        psk_id: &[u8],
        context: &[u8],
    ) -> Result<Exchange<S>, Error> {
        self.answer(Kind::First, message, &secret.0, psk_id, context)
    }

    /// Reads the initiator's reconnect message, with the saved key of an earlier exchange
    /// as the pre-shared key. The saved key is borrowed, never changed.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidParameter`] if `psk_id` is not 1 to 255 bytes or `context` is over
    ///   65,000 bytes.
    /// - [`Error::Rejected`] if `message` is not a reconnect message of the right length.
    ///
    /// # Security
    ///
    /// Takes key material; `message` comes from outside and may be hostile. Success proves
    /// nothing about the sender. The value is consumed even on failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::pairing::{Exchange, PairingSavedKey, PairingSuite, Responder};
    ///
    /// fn read<S: PairingSuite>(
    ///     responder: Responder<S>,
    ///     message: &[u8],
    ///     saved: &PairingSavedKey,
    /// ) -> Result<Exchange<S>, Error> {
    ///     responder.respond_reconnect(message, saved, b"psk id", b"context")
    /// }
    /// ```
    pub fn respond_reconnect(
        self,
        message: &[u8],
        saved: &PairingSavedKey,
        psk_id: &[u8],
        context: &[u8],
    ) -> Result<Exchange<S>, Error> {
        self.answer(Kind::Reconnect, message, &saved.0, psk_id, context)
    }

    fn answer(
        self,
        kind: Kind,
        message: &[u8],
        psk: &Secret<48>,
        psk_id: &[u8],
        context: &[u8],
    ) -> Result<Exchange<S>, Error> {
        check_inputs(psk_id, context)?;
        let enc = message
            .strip_prefix(&header(kind))
            .filter(|enc| enc.len() == <S::Hpke as PskHpkeSuite>::ENC_LEN)
            .ok_or(Error::Rejected)?;
        let exporter = <S::Hpke as PskHpkeSuite>::setup_psk_receiver(
            &self.key,
            enc,
            &info(kind, context),
            psk,
            psk_id,
        )?;
        Ok(Exchange {
            role: Role::Responder,
            exporter: Box::new(exporter),
        })
    }
}

impl<S> fmt::Debug for Responder<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Responder([redacted])")
    }
}

/// Starts a first pairing with the responder that owns `peer`, drawing the encapsulation
/// randomness from `rng`. Returns the message for the responder and this side's
/// [`Exchange`].
///
/// # Errors
///
/// - [`Error::InvalidParameter`] if `psk_id` is not 1 to 255 bytes or `context` is over
///   65,000 bytes.
/// - [`Error::Rejected`] if `peer` is not a valid ML-KEM-1024 key.
/// - [`Error::Rng`] if `rng` failed.
///
/// # Security
///
/// Takes a public key from outside and the one-time secret. `rng` must be the backend's
/// `OsRng` outside tests. Nothing is authenticated until [`Unconfirmed::confirm`].
///
/// # Examples
///
/// ```
/// use lunecrypto_core::kem::MlKem1024EncapsulationKey;
/// use lunecrypto_core::pairing::{PairingOneTimeSecret, PairingSuite, initiate};
/// use lunecrypto_core::{Error, Rng};
///
/// fn message<S: PairingSuite>(
///     rng: &mut dyn Rng,
///     peer: &MlKem1024EncapsulationKey,
///     secret: &PairingOneTimeSecret,
/// ) -> Result<Vec<u8>, Error> {
///     let (message, _exchange) = initiate::<S>(rng, peer, secret, b"psk id", b"context")?;
///     Ok(message)
/// }
/// ```
pub fn initiate<S: PairingSuite>(
    rng: &mut dyn Rng,
    peer: &MlKem1024EncapsulationKey,
    secret: &PairingOneTimeSecret,
    psk_id: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, Exchange<S>), Error> {
    start(rng, Kind::First, peer, &secret.0, psk_id, context)
}

/// [`initiate`] for a reconnect: the pre-shared key is the saved key of an earlier exchange,
/// which is borrowed and never changed.
///
/// # Errors
///
/// The same as [`initiate`].
///
/// # Security
///
/// The same as [`initiate`]. A stolen saved key lets the thief pose as either device until
/// the devices pair again.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::kem::MlKem1024EncapsulationKey;
/// use lunecrypto_core::pairing::{PairingSavedKey, PairingSuite, initiate_reconnect};
/// use lunecrypto_core::{Error, Rng};
///
/// fn message<S: PairingSuite>(
///     rng: &mut dyn Rng,
///     peer: &MlKem1024EncapsulationKey,
///     saved: &PairingSavedKey,
/// ) -> Result<Vec<u8>, Error> {
///     let (message, _exchange) = initiate_reconnect::<S>(rng, peer, saved, b"id", b"context")?;
///     Ok(message)
/// }
/// ```
pub fn initiate_reconnect<S: PairingSuite>(
    rng: &mut dyn Rng,
    peer: &MlKem1024EncapsulationKey,
    saved: &PairingSavedKey,
    psk_id: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, Exchange<S>), Error> {
    start(rng, Kind::Reconnect, peer, &saved.0, psk_id, context)
}

fn start<S: PairingSuite>(
    rng: &mut dyn Rng,
    kind: Kind,
    peer: &MlKem1024EncapsulationKey,
    psk: &Secret<48>,
    psk_id: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, Exchange<S>), Error> {
    check_inputs(psk_id, context)?;
    let (enc, exporter) =
        <S::Hpke as PskHpkeSuite>::setup_psk_sender(peer, &info(kind, context), psk, psk_id, rng)?;
    let message = [header(kind).as_slice(), &enc].concat();
    let exchange = Exchange {
        role: Role::Initiator,
        exporter: Box::new(exporter),
    };
    Ok((message, exchange))
}

/// One side after the message: it holds the HPKE context and has no keys yet.
///
/// Give it the hash of the transcript with [`bind_transcript`](Self::bind_transcript).
///
/// # Security
///
/// Holds secrets, wiped on drop as far as the backend does; `Debug` is redacted. It has no
/// key accessor: nothing is usable before the transcript step and the confirmation.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::Error;
/// use lunecrypto_core::pairing::{Exchange, PairingSuite};
///
/// fn tag<S: PairingSuite>(exchange: Exchange<S>) -> Result<[u8; 32], Error> {
///     Ok(exchange.bind_transcript(&[0u8; 64])?.confirmation_tag())
/// }
/// ```
pub struct Exchange<S: PairingSuite> {
    role: Role,
    exporter: Box<<S::Hpke as PskHpkeSuite>::Exporter>,
}

impl<S: PairingSuite> Exchange<S> {
    /// Binds the application's transcript hash: derives the keys and this side's
    /// confirmation tag. The HPKE context is dropped here.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] if the backend refuses an export or a MAC key. Neither happens
    /// with the lunecrypto backend.
    ///
    /// # Security
    ///
    /// The transcript must cover the public key, the message, both sides' nonces and
    /// `psk_id`: what it leaves out, an attacker can change. A hash that differs between the
    /// sides gives no error here; [`Unconfirmed::confirm`] refuses it.
    ///
    /// The transcript or the `context` must also name which device is the initiator and which
    /// the responder, each side filling in its own role from its own identity, or one device
    /// always initiates for a given key. Otherwise a device that can take both roles can be
    /// relayed into pairing with itself, and [`Unconfirmed::confirm`] succeeds.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::pairing::{Exchange, PairingSuite, Unconfirmed};
    ///
    /// fn bind<S: PairingSuite>(
    ///     exchange: Exchange<S>,
    ///     transcript_hash: &[u8; 64],
    /// ) -> Result<Unconfirmed<S>, Error> {
    ///     exchange.bind_transcript(transcript_hash)
    /// }
    /// ```
    pub fn bind_transcript(self, transcript_hash: &[u8; 64]) -> Result<Unconfirmed<S>, Error> {
        let (send, receive, mine, theirs) = match self.role {
            Role::Initiator => (
                INITIATOR_KEY,
                RESPONDER_KEY,
                INITIATOR_CONFIRMATION,
                RESPONDER_CONFIRMATION,
            ),
            Role::Responder => (
                RESPONDER_KEY,
                INITIATOR_KEY,
                RESPONDER_CONFIRMATION,
                INITIATOR_CONFIRMATION,
            ),
        };
        let keys = Confirmed {
            secrets: Box::new(ConfirmedSecrets {
                send: self.aead_key(send, transcript_hash)?,
                receive: self.aead_key(receive, transcript_hash)?,
                comparison: PairingComparisonSecret(
                    self.export(COMPARISON_SECRET, transcript_hash)?,
                ),
                saved: PairingSavedKey(self.export(SAVED_KEY, transcript_hash)?),
            }),
        };
        let own_key = self.mac_key(mine, transcript_hash)?;
        let own_tag = <S::HmacSha256 as Mac>::compute(&own_key, transcript_hash)?;
        Ok(Unconfirmed {
            own_tag: <[u8; 32]>::try_from(own_tag.as_ref()).map_err(|_| Error::Rejected)?,
            peer_key: self.mac_key(theirs, transcript_hash)?,
            transcript_hash: *transcript_hash,
            keys,
            suite: PhantomData,
        })
    }

    /// `Export("lunecrypto pairing v1 " || label || transcript_hash, N)`.
    fn export<const N: usize>(
        &self,
        label: &[u8],
        transcript_hash: &[u8; 64],
    ) -> Result<Secret<N>, Error> {
        let context = [LABEL_PREFIX, b" ", label, transcript_hash].concat();
        let mut out = Secret::from_bytes([0u8; N]);
        self.exporter.export(&context, out.expose_secret_mut())?;
        Ok(out)
    }

    fn aead_key(
        &self,
        label: &[u8],
        transcript_hash: &[u8; 64],
    ) -> Result<XChaCha20Poly1305Key, Error> {
        let bytes: Secret<32> = self.export(label, transcript_hash)?;
        XChaCha20Poly1305Key::try_from_slice(bytes.expose_secret())
    }

    fn mac_key(&self, label: &[u8], transcript_hash: &[u8; 64]) -> Result<HmacSha256Key, Error> {
        let bytes: Secret<32> = self.export(label, transcript_hash)?;
        HmacSha256Key::try_from_slice(bytes.expose_secret())
    }
}

impl<S: PairingSuite> fmt::Debug for Exchange<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Exchange([redacted])")
    }
}

/// One side after the transcript step: it has its confirmation tag and nothing else until it
/// accepts the peer's.
///
/// # Security
///
/// Holds secrets, zeroized on drop; `Debug` is redacted. It has no key accessor: the keys
/// come out of [`confirm`](Self::confirm) only.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::Error;
/// use lunecrypto_core::pairing::{Confirmed, PairingSuite, Unconfirmed};
///
/// fn finish<S: PairingSuite>(
///     unconfirmed: Unconfirmed<S>,
///     peer_tag: &[u8],
/// ) -> Result<Confirmed, Error> {
///     unconfirmed.confirm(peer_tag)
/// }
/// ```
pub struct Unconfirmed<S> {
    own_tag: [u8; 32],
    peer_key: HmacSha256Key,
    transcript_hash: [u8; 64],
    keys: Confirmed,
    suite: PhantomData<fn() -> S>,
}

impl<S: PairingSuite> Unconfirmed<S> {
    /// This side's tag: send it to the peer.
    ///
    /// # Security
    ///
    /// Shows that this side holds the same keys as whoever checks it. Sending it is safe;
    /// it is no key.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::pairing::{PairingSuite, Unconfirmed};
    ///
    /// fn to_send<S: PairingSuite>(unconfirmed: &Unconfirmed<S>) -> [u8; 32] {
    ///     unconfirmed.confirmation_tag()
    /// }
    /// ```
    #[must_use]
    pub fn confirmation_tag(&self) -> [u8; 32] {
        self.own_tag
    }

    /// Checks the peer's tag, in constant time, and gives the keys.
    ///
    /// # Errors
    ///
    /// [`Error::Rejected`] for every cause: a tag of the wrong length or a wrong tag,
    /// whether the two sides differ in the secret, `psk_id`, context, transcript hash or
    /// message, or the tag is this side's own sent back.
    ///
    /// # Security
    ///
    /// The value is consumed even on failure: one guess per exchange.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::Error;
    /// use lunecrypto_core::pairing::{Confirmed, PairingSuite, Unconfirmed};
    ///
    /// fn finish<S: PairingSuite>(
    ///     unconfirmed: Unconfirmed<S>,
    ///     peer_tag: &[u8],
    /// ) -> Result<Confirmed, Error> {
    ///     unconfirmed.confirm(peer_tag)
    /// }
    /// ```
    pub fn confirm(self, peer_tag: &[u8]) -> Result<Confirmed, Error> {
        <S::HmacSha256 as Mac>::verify(&self.peer_key, &self.transcript_hash, peer_tag)?;
        Ok(self.keys)
    }
}

impl<S> fmt::Debug for Unconfirmed<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Unconfirmed([redacted])")
    }
}

/// The result of a confirmed exchange: two direction keys, the comparison secret and the
/// saved key.
///
/// # Security
///
/// Holds secrets, zeroized on drop; `Debug` is redacted. **In a first pairing, use no key
/// before the user accepted the comparison code:** a responder that reaches `Confirmed` may
/// be talking to someone who saw the QR code. Until then the application uses only the
/// comparison secret, and neither uses nor stores the send, receive or saved key. The types
/// cannot enforce this.
///
/// # Examples
///
/// ```
/// use lunecrypto_core::pairing::Confirmed;
///
/// fn code_input(confirmed: &Confirmed) -> &[u8; 32] {
///     confirmed.comparison_secret().expose_secret()
/// }
/// ```
pub struct Confirmed {
    // Boxed so that `confirm` hands the keys over without moving a secret.
    secrets: Box<ConfirmedSecrets>,
}

struct ConfirmedSecrets {
    send: XChaCha20Poly1305Key,
    receive: XChaCha20Poly1305Key,
    comparison: PairingComparisonSecret,
    saved: PairingSavedKey,
}

impl Confirmed {
    /// The key for what this side sends: the peer's [`receive_key`](Self::receive_key).
    ///
    /// # Security
    ///
    /// Key material. Not before the comparison code is accepted in a first pairing.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::aead::XChaCha20Poly1305Key;
    /// use lunecrypto_core::pairing::Confirmed;
    ///
    /// fn key(confirmed: &Confirmed) -> &XChaCha20Poly1305Key {
    ///     confirmed.send_key()
    /// }
    /// ```
    #[must_use]
    pub const fn send_key(&self) -> &XChaCha20Poly1305Key {
        &self.secrets.send
    }

    /// The key for what this side receives: the peer's [`send_key`](Self::send_key).
    ///
    /// # Security
    ///
    /// Key material. Not before the comparison code is accepted in a first pairing.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::aead::XChaCha20Poly1305Key;
    /// use lunecrypto_core::pairing::Confirmed;
    ///
    /// fn key(confirmed: &Confirmed) -> &XChaCha20Poly1305Key {
    ///     confirmed.receive_key()
    /// }
    /// ```
    #[must_use]
    pub const fn receive_key(&self) -> &XChaCha20Poly1305Key {
        &self.secrets.receive
    }

    /// The input for the application's comparison code, the same on both sides.
    ///
    /// # Security
    ///
    /// A secret: show only a code derived from it, a long one.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::pairing::{Confirmed, PairingComparisonSecret};
    ///
    /// fn secret(confirmed: &Confirmed) -> &PairingComparisonSecret {
    ///     confirmed.comparison_secret()
    /// }
    /// ```
    #[must_use]
    pub const fn comparison_secret(&self) -> &PairingComparisonSecret {
        &self.secrets.comparison
    }

    /// The pre-shared key of a later reconnect, the same on both sides.
    ///
    /// # Security
    ///
    /// Key material to store somewhere protected, and only after the comparison code is
    /// accepted in a first pairing.
    ///
    /// # Examples
    ///
    /// ```
    /// use lunecrypto_core::pairing::{Confirmed, PairingSavedKey};
    ///
    /// fn saved(confirmed: &Confirmed) -> &PairingSavedKey {
    ///     confirmed.saved_key()
    /// }
    /// ```
    #[must_use]
    pub const fn saved_key(&self) -> &PairingSavedKey {
        &self.secrets.saved
    }
}

impl fmt::Debug for Confirmed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Confirmed([redacted])")
    }
}

#[cfg(test)]
mod tests {
    //! The order of checks, over a fake suite, and the header and `info` bytes. The exchange
    //! over the real backend is tested in `lunecrypto::pairing`.

    use alloc::vec;
    use core::cell::Cell;

    use super::*;
    use crate::PublicKeyBytes;

    /// A fake exporter: it fills its output from the context, so both sides of a fake
    /// exchange agree. It keeps nothing of what it is handed.
    struct FakeExporter;

    impl PskExporter for FakeExporter {
        fn export(&self, context: &[u8], out: &mut [u8]) -> Result<(), Error> {
            let mixed = context.iter().fold(0u8, |a, b| a.wrapping_mul(31) ^ b);
            out.fill(mixed);
            Ok(())
        }
    }

    /// A suite that fails the test if it is called: every length check comes first.
    struct Untouched;

    impl PskHpkeSuite for Untouched {
        type DecapsulationKey = MlKem1024DecapsulationKey; // gitleaks:allow (a type name, not a key)
        type EncapsulationKey = MlKem1024EncapsulationKey; // gitleaks:allow (a type name, not a key)
        type Exporter = FakeExporter;
        const ENC_LEN: usize = 1568;

        fn encapsulation_key(_: &Self::DecapsulationKey) -> Self::EncapsulationKey {
            MlKem1024EncapsulationKey::from_bytes([0; 1568])
        }
        fn setup_psk_sender(
            _: &Self::EncapsulationKey,
            _: &[u8],
            _: &Secret<48>,
            _: &[u8],
            _: &mut dyn Rng,
        ) -> Result<(Vec<u8>, Self::Exporter), Error> {
            Err(Error::Rng)
        }
        fn setup_psk_receiver(
            _: &Self::DecapsulationKey,
            _: &[u8],
            _: &[u8],
            _: &Secret<48>,
            _: &[u8],
        ) -> Result<Self::Exporter, Error> {
            Err(Error::Rng)
        }
    }

    struct FakeMac;

    impl Mac for FakeMac {
        type Key = HmacSha256Key;
        type Tag = [u8; 32];
        fn compute(_: &Self::Key, _: &[u8]) -> Result<Self::Tag, Error> {
            Ok([0; 32])
        }
        fn verify(_: &Self::Key, _: &[u8], _: &[u8]) -> Result<(), Error> {
            Err(Error::Rejected)
        }
    }

    struct Fake;

    impl PairingSuite for Fake {
        type Hpke = Untouched;
        type HmacSha256 = FakeMac;
    }

    struct Zeros {
        draws: Cell<usize>,
    }

    impl Rng for Zeros {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            self.draws.set(self.draws.get() + 1);
            dest.fill(0);
            Ok(())
        }
    }

    fn rng() -> Zeros {
        Zeros {
            draws: Cell::new(0),
        }
    }

    #[test]
    fn pairing_bytes_of_header_and_info() {
        assert_eq!(header(Kind::First), [0x01, 0x00, 0x06, 0x01]);
        assert_eq!(header(Kind::Reconnect), [0x01, 0x00, 0x06, 0x02]);
        assert_eq!(
            info(Kind::Reconnect, b"ctx"),
            b"lunecrypto pairing v1\x01\x00\x06\x02ctx".to_vec()
        );
    }

    #[test]
    fn pairing_lengths_are_checked_before_the_suite() {
        let peer = MlKem1024EncapsulationKey::from_bytes([0; 1568]);
        assert_eq!(PublicKeyBytes::as_bytes(&peer).len(), 1568);
        let secret = PairingOneTimeSecret::from_bytes([1; 48]);
        let long_context = vec![0u8; MAX_CONTEXT_LEN + 1];
        let long_id = vec![b'i'; MAX_PSK_ID_LEN + 1];
        for (psk_id, context) in [
            (&b""[..], &b""[..]),
            (long_id.as_slice(), &b""[..]),
            (&b"id"[..], long_context.as_slice()),
        ] {
            let sent = initiate::<Fake>(&mut rng(), &peer, &secret, psk_id, context);
            assert_eq!(sent.map(|_| ()), Err(Error::InvalidParameter));
            // A message of the wrong shape as well: the parameters are checked first.
            let responder =
                Responder::<Fake>::from_key(MlKem1024DecapsulationKey::from_bytes([2; 64]));
            assert_eq!(
                responder.respond(b"", &secret, psk_id, context).map(|_| ()),
                Err(Error::InvalidParameter)
            );
        }
        // At the limits the call reaches the suite, which the fake answers with `Rng`.
        let sent = initiate::<Fake>(
            &mut rng(),
            &peer,
            &secret,
            long_id.get(..MAX_PSK_ID_LEN).unwrap_or_default(),
            long_context.get(..MAX_CONTEXT_LEN).unwrap_or_default(),
        );
        assert_eq!(sent.map(|_| ()), Err(Error::Rng));
    }

    #[test]
    fn pairing_messages_of_another_shape_are_rejected_before_the_suite() {
        let secret = PairingOneTimeSecret::from_bytes([1; 48]);
        let good = [header(Kind::First).as_slice(), &[0u8; 1568]].concat();
        let mut bad = vec![
            good.get(..1571).unwrap_or_default().to_vec(),
            [good.as_slice(), &[0]].concat(),
            good.get(..4).unwrap_or_default().to_vec(),
            Vec::new(),
        ];
        for index in 0..4 {
            let mut changed = good.clone();
            if let Some(byte) = changed.get_mut(index) {
                *byte ^= 1;
            }
            bad.push(changed);
        }
        let responder =
            || Responder::<Fake>::from_key(MlKem1024DecapsulationKey::from_bytes([2; 64]));
        for message in &bad {
            assert_eq!(
                responder()
                    .respond(message, &secret, b"id", b"")
                    .map(|_| ()),
                Err(Error::Rejected),
                "{} bytes",
                message.len()
            );
        }
        // The good one reaches the suite.
        assert_eq!(
            responder().respond(&good, &secret, b"id", b"").map(|_| ()),
            Err(Error::Rng)
        );
    }
}
