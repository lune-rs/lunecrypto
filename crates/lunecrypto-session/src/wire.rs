//! The session wire formats of suite `0x0004` (D68–D71): pure structure, no cryptography.
//!
//! Every session object starts with the 4-byte header `0x01 ‖ 0x0004 (BE) ‖ kind`. The
//! layouts are fixed-field: each parser accepts exactly one layout and returns the single
//! [`Error::Rejected`] for anything else (a wrong version, suite, kind or type byte, an
//! `opk_flag` outside {0, 1}, a truncation, a trailing byte, a short initial box, an empty
//! normal body). Nothing here allocates in proportion to a count read from the input: no
//! layout has one.
//!
//! The views borrow the input, so a parse copies nothing; `encode_*` writes the same bytes
//! back (`encode(parse(x)) == x` for every valid `x`). Signatures, the box and the Olm body
//! are carried opaque: checking them is the handshake's job, never the parser's.

use lunecrypto_core::Error;
use lunecrypto_core::aead::{AeadKey, XChaCha20Poly1305Key};
use lunecrypto_core::aead_box;
use lunecrypto_core::wire::{FORMAT_V1, SuiteId};

/// Length of the object header: version, suite (2 bytes BE), kind.
pub(crate) const HEADER_LEN: usize = 4;

/// Kind byte of a prekey bundle.
pub(crate) const KIND_BUNDLE: u8 = 0x01;
/// Kind byte of an initial message (PQXDH header and box).
pub(crate) const KIND_INITIAL: u8 = 0x02;
/// Kind byte of a normal message (an Olm message after the handshake).
pub(crate) const KIND_NORMAL: u8 = 0x03;
/// Kind byte of a session envelope (step 4).
pub(crate) const KIND_SESSION_ENVELOPE: u8 = 0x04;
/// Kind byte of an account envelope (step 4).
pub(crate) const KIND_ACCOUNT_ENVELOPE: u8 = 0x05;

/// Type byte of `EncodeEC` for an X25519 public key.
pub(crate) const EC_TYPE: u8 = 0x01;
/// Type byte of `EncodeKEM` for an ML-KEM-1024 encapsulation key.
pub(crate) const KEM_TYPE: u8 = 0x02;
/// Type byte of an `IdentityKey` (Ed25519 key, then X25519 key).
pub(crate) const IDENTITY_TYPE: u8 = 0x03;

/// An X25519 public key.
pub(crate) const X25519_LEN: usize = 32;
/// An Ed25519 public key.
pub(crate) const ED25519_LEN: usize = 32;
/// An Ed25519 signature.
pub(crate) const SIGNATURE_LEN: usize = 64;
/// An ML-KEM-1024 encapsulation key.
pub(crate) const KEM_KEY_LEN: usize = 1568;
/// An ML-KEM-1024 ciphertext (carried raw, without a type byte, D71).
pub(crate) const KEM_CT_LEN: usize = 1568;
/// A key id (u32 BE).
pub(crate) const KEY_ID_LEN: usize = 4;

/// `EncodeEC(X25519)`: type byte and key.
pub(crate) const ENCODED_EC_LEN: usize = 1 + X25519_LEN;
/// `EncodeKEM(ML-KEM-1024)`: type byte and key.
pub(crate) const ENCODED_KEM_LEN: usize = 1 + KEM_KEY_LEN;
/// `IdentityKey`: type byte, Ed25519 key, X25519 key (65 bytes).
pub(crate) const IDENTITY_KEY_LEN: usize = 1 + ED25519_LEN + X25519_LEN;
/// `SignedIdentity`: `IdentityKey` and its Ed25519 self-signature (129 bytes).
pub(crate) const SIGNED_IDENTITY_LEN: usize = IDENTITY_KEY_LEN + SIGNATURE_LEN;

/// A bundle without a one-time prekey: everything up to and including `opk_flag`.
pub(crate) const BUNDLE_LEN_NO_OPK: usize = HEADER_LEN
    + SIGNED_IDENTITY_LEN
    + KEY_ID_LEN
    + ENCODED_EC_LEN
    + SIGNATURE_LEN
    + KEY_ID_LEN
    + ENCODED_KEM_LEN
    + SIGNATURE_LEN
    + 1;
/// A bundle with a one-time prekey (`opk_id ‖ EncodeEC(OPK)` appended).
pub(crate) const BUNDLE_LEN_WITH_OPK: usize = BUNDLE_LEN_NO_OPK + KEY_ID_LEN + ENCODED_EC_LEN;

/// The part of an initial message before the box, without a one-time prekey id.
pub(crate) const INITIAL_PREFIX_LEN_NO_OPK: usize =
    HEADER_LEN + SIGNED_IDENTITY_LEN + ENCODED_EC_LEN + KEM_CT_LEN + KEY_ID_LEN + KEY_ID_LEN + 1;
/// The part of an initial message before the box, with a one-time prekey id.
pub(crate) const INITIAL_PREFIX_LEN_WITH_OPK: usize = INITIAL_PREFIX_LEN_NO_OPK + KEY_ID_LEN;

/// The `aead_box` v1 header of the initial box (XChaCha20-Poly1305).
pub(crate) const INITIAL_BOX_HEADER: [u8; aead_box::HEADER_LEN] =
    aead_box::header::<XChaCha20Poly1305Key>();
/// The shortest initial box accepted: box overhead plus one byte of inner message (an Olm
/// message is never empty, so an empty or shorter box is `Rejected`).
pub(crate) const INITIAL_BOX_MIN_LEN: usize = aead_box::HEADER_LEN
    + <XChaCha20Poly1305Key as AeadKey>::NONCE_LEN
    + <XChaCha20Poly1305Key as AeadKey>::TAG_LEN
    + 1;

const OPK_ABSENT: u8 = 0x00;
const OPK_PRESENT: u8 = 0x01;

/// The header of a session object of `kind`.
#[must_use]
pub(crate) const fn header(kind: u8) -> [u8; HEADER_LEN] {
    let [hi, lo] = SuiteId::SESSION_PQXDH_V1.to_be_bytes();
    [FORMAT_V1, hi, lo, kind]
}

/// `EncodeEC(key)`: `0x01 ‖ key`.
#[must_use]
pub(crate) fn encode_ec(key: &[u8; X25519_LEN]) -> [u8; ENCODED_EC_LEN] {
    let mut out = [0u8; ENCODED_EC_LEN];
    let (ty, body) = out.split_at_mut(1);
    ty.copy_from_slice(&[EC_TYPE]);
    body.copy_from_slice(key);
    out
}

/// `EncodeKEM(key)`: `0x02 ‖ key`.
#[must_use]
pub(crate) fn encode_kem(key: &[u8; KEM_KEY_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENCODED_KEM_LEN);
    out.push(KEM_TYPE);
    out.extend_from_slice(key);
    out
}

/// `IdentityKey`: `0x03 ‖ ed25519 ‖ x25519`.
#[must_use]
pub(crate) fn encode_identity_key(
    ed25519: &[u8; ED25519_LEN],
    x25519: &[u8; X25519_LEN],
) -> [u8; IDENTITY_KEY_LEN] {
    let mut out = [0u8; IDENTITY_KEY_LEN];
    let (ty, rest) = out.split_at_mut(1);
    let (ed, x) = rest.split_at_mut(ED25519_LEN);
    ty.copy_from_slice(&[IDENTITY_TYPE]);
    ed.copy_from_slice(ed25519);
    x.copy_from_slice(x25519);
    out
}

/// A cursor over untrusted bytes: every read is checked, and any shortfall is `Rejected`.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(Error::Rejected)?;
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Rejected)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let [b] = *self.array::<1>()?;
        Ok(b)
    }

    fn expect_byte(&mut self, want: u8) -> Result<(), Error> {
        if self.byte()? == want {
            Ok(())
        } else {
            Err(Error::Rejected)
        }
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(*self.array::<KEY_ID_LEN>()?))
    }

    fn header(&mut self, kind: u8) -> Result<(), Error> {
        if *self.array::<HEADER_LEN>()? == header(kind) {
            Ok(())
        } else {
            Err(Error::Rejected)
        }
    }

    fn ec(&mut self) -> Result<&'a [u8; X25519_LEN], Error> {
        self.expect_byte(EC_TYPE)?;
        self.array()
    }

    fn kem(&mut self) -> Result<&'a [u8; KEM_KEY_LEN], Error> {
        self.expect_byte(KEM_TYPE)?;
        self.array()
    }

    fn opk_flag(&mut self) -> Result<bool, Error> {
        match self.byte()? {
            OPK_ABSENT => Ok(false),
            OPK_PRESENT => Ok(true),
            _ => Err(Error::Rejected),
        }
    }

    fn consumed_since(&self, start: &'a [u8]) -> Result<&'a [u8], Error> {
        let used = start
            .len()
            .checked_sub(self.rest.len())
            .ok_or(Error::Rejected)?;
        start.get(..used).ok_or(Error::Rejected)
    }

    fn rest(self) -> &'a [u8] {
        self.rest
    }

    fn finish(self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Rejected)
        }
    }
}

/// A signed identity: `IdentityKey(65) ‖ self-signature(64)` (129 bytes). The signature is
/// not checked here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SignedIdentity<'a> {
    /// The Ed25519 signing key.
    pub(crate) ed25519: &'a [u8; ED25519_LEN],
    /// The X25519 identity key.
    pub(crate) x25519: &'a [u8; X25519_LEN],
    /// Ed25519 signature over `"lunecrypto-pqxdh-v1 identity" ‖ IdentityKey`.
    pub(crate) signature: &'a [u8; SIGNATURE_LEN],
}

impl SignedIdentity<'_> {
    /// The `IdentityKey` encoding of these keys.
    #[must_use]
    pub(crate) fn identity_key(&self) -> [u8; IDENTITY_KEY_LEN] {
        encode_identity_key(self.ed25519, self.x25519)
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.identity_key());
        out.extend_from_slice(self.signature);
    }
}

fn read_signed_identity<'a>(r: &mut Reader<'a>) -> Result<SignedIdentity<'a>, Error> {
    r.expect_byte(IDENTITY_TYPE)?;
    Ok(SignedIdentity {
        ed25519: r.array()?,
        x25519: r.array()?,
        signature: r.array()?,
    })
}

/// Parses a standalone `SignedIdentity` (exactly 129 bytes).
pub(crate) fn parse_signed_identity(bytes: &[u8]) -> Result<SignedIdentity<'_>, Error> {
    let mut r = Reader::new(bytes);
    let identity = read_signed_identity(&mut r)?;
    r.finish()?;
    Ok(identity)
}

/// Encodes a `SignedIdentity` (129 bytes).
#[must_use]
pub(crate) fn encode_signed_identity(identity: &SignedIdentity<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNED_IDENTITY_LEN);
    identity.write(&mut out);
    out
}

/// A one-time prekey in a bundle: its id and X25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OneTimeKey<'a> {
    /// The key id.
    pub(crate) id: u32,
    /// The X25519 public key.
    pub(crate) key: &'a [u8; X25519_LEN],
}

/// A prekey bundle (kind `0x01`, D70): exactly 1872 bytes, or 1909 with a one-time prekey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BundleFields<'a> {
    /// Bob's signed identity.
    pub(crate) identity: SignedIdentity<'a>,
    /// The signed prekey id.
    pub(crate) spk_id: u32,
    /// The signed prekey (X25519).
    pub(crate) spk: &'a [u8; X25519_LEN],
    /// Signature over `"lunecrypto-pqxdh-v1 spk" ‖ spk_id ‖ EncodeEC(SPK)`.
    pub(crate) spk_signature: &'a [u8; SIGNATURE_LEN],
    /// The PQ prekey id.
    pub(crate) pq_id: u32,
    /// The PQ prekey (ML-KEM-1024 encapsulation key).
    pub(crate) pqpk: &'a [u8; KEM_KEY_LEN],
    /// Signature over `"lunecrypto-pqxdh-v1 pqpk" ‖ pq_id ‖ EncodeKEM(PQPK)`.
    pub(crate) pqpk_signature: &'a [u8; SIGNATURE_LEN],
    /// The one-time prekey, absent in a last-resort bundle.
    pub(crate) opk: Option<OneTimeKey<'a>>,
}

/// Parses a prekey bundle.
pub(crate) fn parse_bundle(bytes: &[u8]) -> Result<BundleFields<'_>, Error> {
    if bytes.len() != BUNDLE_LEN_NO_OPK && bytes.len() != BUNDLE_LEN_WITH_OPK {
        return Err(Error::Rejected);
    }
    let mut r = Reader::new(bytes);
    r.header(KIND_BUNDLE)?;
    let identity = read_signed_identity(&mut r)?;
    let spk_id = r.u32()?;
    let spk = r.ec()?;
    let spk_signature = r.array()?;
    let pq_id = r.u32()?;
    let pqpk = r.kem()?;
    let pqpk_signature = r.array()?;
    let opk = if r.opk_flag()? {
        Some(OneTimeKey {
            id: r.u32()?,
            key: r.ec()?,
        })
    } else {
        None
    };
    r.finish()?;
    Ok(BundleFields {
        identity,
        spk_id,
        spk,
        spk_signature,
        pq_id,
        pqpk,
        pqpk_signature,
        opk,
    })
}

/// Encodes a prekey bundle.
#[must_use]
pub(crate) fn encode_bundle(bundle: &BundleFields<'_>) -> Vec<u8> {
    let len = if bundle.opk.is_some() {
        BUNDLE_LEN_WITH_OPK
    } else {
        BUNDLE_LEN_NO_OPK
    };
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&header(KIND_BUNDLE));
    bundle.identity.write(&mut out);
    out.extend_from_slice(&bundle.spk_id.to_be_bytes());
    out.extend_from_slice(&encode_ec(bundle.spk));
    out.extend_from_slice(bundle.spk_signature);
    out.extend_from_slice(&bundle.pq_id.to_be_bytes());
    out.extend_from_slice(&encode_kem(bundle.pqpk));
    out.extend_from_slice(bundle.pqpk_signature);
    match bundle.opk {
        Some(opk) => {
            out.push(OPK_PRESENT);
            out.extend_from_slice(&opk.id.to_be_bytes());
            out.extend_from_slice(&encode_ec(opk.key));
        }
        None => out.push(OPK_ABSENT),
    }
    out
}

/// The PQXDH header of an initial message: everything before the box (D71).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InitialHeader<'a> {
    /// Alice's signed identity.
    pub(crate) sender: SignedIdentity<'a>,
    /// Alice's ephemeral key `EK_A` (X25519).
    pub(crate) ephemeral: &'a [u8; X25519_LEN],
    /// The ML-KEM-1024 ciphertext `CT`.
    pub(crate) ciphertext: &'a [u8; KEM_CT_LEN],
    /// The id of Bob's signed prekey used.
    pub(crate) spk_id: u32,
    /// The id of Bob's PQ prekey used.
    pub(crate) pq_id: u32,
    /// The id of Bob's one-time prekey used, if any.
    pub(crate) opk_id: Option<u32>,
}

impl InitialHeader<'_> {
    /// The header bytes: the part of the message before the box, which is also the tail of
    /// the box's aad and the input of the session id.
    #[must_use]
    pub(crate) fn encode(&self) -> Vec<u8> {
        let len = if self.opk_id.is_some() {
            INITIAL_PREFIX_LEN_WITH_OPK
        } else {
            INITIAL_PREFIX_LEN_NO_OPK
        };
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&header(KIND_INITIAL));
        self.sender.write(&mut out);
        out.extend_from_slice(&encode_ec(self.ephemeral));
        out.extend_from_slice(self.ciphertext);
        out.extend_from_slice(&self.spk_id.to_be_bytes());
        out.extend_from_slice(&self.pq_id.to_be_bytes());
        match self.opk_id {
            Some(id) => {
                out.push(OPK_PRESENT);
                out.extend_from_slice(&id.to_be_bytes());
            }
            None => out.push(OPK_ABSENT),
        }
        out
    }
}

/// A parsed initial message (kind `0x02`): the header, the exact input bytes it came from,
/// and the box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InitialFields<'a> {
    /// The PQXDH header.
    pub(crate) header: InitialHeader<'a>,
    /// The input bytes before the box (equal to `header.encode()`).
    pub(crate) before_box: &'a [u8],
    /// The `aead_box` v1 over the inner Olm message (at least [`INITIAL_BOX_MIN_LEN`] bytes,
    /// starting with the XChaCha20-Poly1305 box header).
    pub(crate) boxed: &'a [u8],
}

/// Reads an initial message's header (everything before the box).
fn read_initial_header<'a>(r: &mut Reader<'a>) -> Result<InitialHeader<'a>, Error> {
    r.header(KIND_INITIAL)?;
    let sender = read_signed_identity(r)?;
    let ephemeral = r.ec()?;
    let ciphertext = r.array()?;
    let spk_id = r.u32()?;
    let pq_id = r.u32()?;
    let opk_id = if r.opk_flag()? { Some(r.u32()?) } else { None };
    Ok(InitialHeader {
        sender,
        ephemeral,
        ciphertext,
        spk_id,
        pq_id,
        opk_id,
    })
}

/// Parses an initial message's header alone: `bytes` must be exactly the header, with
/// nothing after it.
pub(crate) fn parse_initial_header(bytes: &[u8]) -> Result<InitialHeader<'_>, Error> {
    let mut r = Reader::new(bytes);
    let header = read_initial_header(&mut r)?;
    r.finish()?;
    Ok(header)
}

/// Parses an initial message.
pub(crate) fn parse_initial(bytes: &[u8]) -> Result<InitialFields<'_>, Error> {
    let mut r = Reader::new(bytes);
    let header = read_initial_header(&mut r)?;
    let before_box = r.consumed_since(bytes)?;
    let boxed = r.rest();
    if boxed.len() < INITIAL_BOX_MIN_LEN || !boxed.starts_with(&INITIAL_BOX_HEADER) {
        return Err(Error::Rejected);
    }
    Ok(InitialFields {
        header,
        before_box,
        boxed,
    })
}

/// Encodes an initial message: the header bytes, then the box.
#[must_use]
pub(crate) fn encode_initial(header: &InitialHeader<'_>, boxed: &[u8]) -> Vec<u8> {
    let mut out = header.encode();
    out.extend_from_slice(boxed);
    out
}

/// A normal message (kind `0x03`): the header, then the Olm message bytes (never empty).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NormalFields<'a> {
    /// The inner Olm `Message` bytes.
    pub(crate) olm: &'a [u8],
}

/// Parses a normal message.
pub(crate) fn parse_normal(bytes: &[u8]) -> Result<NormalFields<'_>, Error> {
    let mut r = Reader::new(bytes);
    r.header(KIND_NORMAL)?;
    let olm = r.rest();
    if olm.is_empty() {
        return Err(Error::Rejected);
    }
    Ok(NormalFields { olm })
}

/// Encodes a normal message.
#[must_use]
pub(crate) fn encode_normal(normal: &NormalFields<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(normal.olm.len()));
    out.extend_from_slice(&header(KIND_NORMAL));
    out.extend_from_slice(normal.olm);
    out
}

#[cfg(test)]
mod tests;
