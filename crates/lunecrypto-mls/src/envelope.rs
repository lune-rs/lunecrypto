//! MLS state envelopes v1 (D88): a `Client` (kind `0x01`) or a `Group` (kind `0x02`) with
//! the D86 store entries it owns, sealed under the caller's key.
//!
//! ```text
//! envelope = 0x01 ‖ 0x0005 (u16 BE) ‖ kind ‖ aead_box v1(key, aad = those 4 bytes, inner)
//! inner    = inner_version u8 = 1 ‖ storage_version u16 = 1 ‖ signing seed (32)
//!            ‖ identity_len u16 (1..=1024) ‖ identity
//!            ‖ [group only: group_id_len u16 ‖ group_id]
//!            ‖ entry_count u32 ‖ entry*
//! entry    = table u8 ‖ key_len u32 ‖ key ‖ value_len u32 ‖ value
//! ```
//!
//! All integers are big-endian. The form is canonical: entries are strictly increasing by
//! `(table, key)` (bytes compared lexicographically), so `encode(decode(x)) == x`. Parsing
//! fails closed with the single [`Error::Rejected`]: a wrong key or header, a version other
//! than 1, an unknown table, a duplicate or out-of-order entry, a truncation, a trailing
//! byte, or any bound below overrun. The inner plaintext lives only in zeroizing buffers.
//!
//! MLS messages (key packages, Welcomes, commits, application messages) never sit inside an
//! envelope (D89).

use lunecrypto_core::aead::{Aead, AeadKey, XChaCha20Poly1305Key};
use lunecrypto_core::aead_box;
use lunecrypto_core::wire::SuiteId;
use lunecrypto_core::{Error, Rng, Secret};
use zeroize::Zeroizing;

use crate::openmls::storage::{MlsStore, STORAGE_VERSION};

/// The envelope format byte.
pub(crate) const FORMAT_V1: u8 = 0x01;
/// The `inner_version` this code writes and reads.
pub(crate) const INNER_VERSION: u8 = 1;
/// `format ‖ suite ‖ kind`.
pub(crate) const HEADER_LEN: usize = 4;

/// The largest inner layout (D88).
pub(crate) const MAX_INNER_LEN: usize = 32 << 20;
/// The most entries one envelope carries (D88).
pub(crate) const MAX_ENTRIES: usize = 1 << 20;
/// The longest entry key (D88).
pub(crate) const MAX_KEY_LEN: usize = 64 << 10;
/// The longest entry value (D88).
pub(crate) const MAX_VALUE_LEN: usize = 16 << 20;
/// The most key packages one store holds (D88).
pub(crate) const MAX_KEY_PACKAGES: usize = 2048;
/// The longest application identity (D87).
pub(crate) const MAX_IDENTITY_LEN: usize = 1024;
/// The longest group id: what its `u16` length field can say.
pub(crate) const MAX_GROUP_ID_LEN: usize = u16::MAX as usize;
/// `table ‖ key_len ‖ value_len` of one entry.
pub(crate) const ENTRY_OVERHEAD: usize = 1 + 4 + 4;

/// `aead_box` v1 header, nonce and tag around the inner layout.
const BOX_OVERHEAD: usize =
    aead_box::HEADER_LEN + XChaCha20Poly1305Key::NONCE_LEN + XChaCha20Poly1305Key::TAG_LEN;

/// What an envelope holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(crate) enum Kind {
    /// A `Client`: identity, signing key, unused key packages.
    Client = 0x01,
    /// A `Group`: one group's state, its signing key copy and credential.
    Group = 0x02,
}

/// The fixed fields of an envelope besides the store.
#[derive(PartialEq, Eq, Debug)]
pub(crate) struct Fields {
    /// The Ed25519 signing key seed (zeroized on drop).
    pub(crate) signing_seed: Secret<32>,
    /// The application identity of the Basic credential, 1 to 1024 bytes.
    pub(crate) identity: Vec<u8>,
    /// The group id: `Some` for a group envelope, `None` for a client one.
    pub(crate) group_id: Option<Vec<u8>>,
}

/// The 4-byte header, also the box's associated data.
pub(crate) const fn header(kind: Kind) -> [u8; HEADER_LEN] {
    let [hi, lo] = SuiteId::MLS_ENVELOPE_V1.to_be_bytes();
    [FORMAT_V1, hi, lo, kind as u8]
}

/// Encodes and seals `fields` and `store` as an envelope of `kind` under `key`.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `fields` do not fit `kind` or their bounds, if the store
/// holds an entry of another storage version or its lock is poisoned, or if the inner layout
/// would exceed [`MAX_INNER_LEN`]; [`Error::Rng`] if `rng` fails (the box nonce).
pub(crate) fn encode<A: Aead<Key = XChaCha20Poly1305Key>>(
    kind: Kind,
    fields: &Fields,
    store: &MlsStore,
    key: &XChaCha20Poly1305Key,
    rng: &mut dyn Rng,
) -> Result<Vec<u8>, Error> {
    let inner = encode_inner(kind, fields, store)?;
    seal::<A>(kind, &inner, key, rng)
}

/// Opens and parses an envelope of `kind` under `key`.
///
/// # Errors
///
/// [`Error::Rejected`] for every failure (D88's list), never saying which.
pub(crate) fn decode<A: Aead<Key = XChaCha20Poly1305Key>>(
    kind: Kind,
    envelope: &[u8],
    key: &XChaCha20Poly1305Key,
) -> Result<(Fields, MlsStore), Error> {
    let inner = open::<A>(kind, envelope, key)?;
    decode_inner(kind, inner.expose_secret())
}

/// `header ‖ aead_box v1(key, inner, aad = header)`.
pub(crate) fn seal<A: Aead<Key = XChaCha20Poly1305Key>>(
    kind: Kind,
    inner: &[u8],
    key: &XChaCha20Poly1305Key,
    rng: &mut dyn Rng,
) -> Result<Vec<u8>, Error> {
    let header = header(kind);
    let boxed = aead_box::seal::<A>(rng, key, inner, &header)?;
    let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(boxed.len()));
    out.extend_from_slice(&header);
    out.extend_from_slice(&boxed);
    Ok(out)
}

/// The inner layout of an envelope of `kind`; refused before decryption when it could not
/// hold an inner layout within bounds.
pub(crate) fn open<A: Aead<Key = XChaCha20Poly1305Key>>(
    kind: Kind,
    envelope: &[u8],
    key: &XChaCha20Poly1305Key,
) -> Result<lunecrypto_core::SecretVec, Error> {
    if envelope.len() > HEADER_LEN + BOX_OVERHEAD + MAX_INNER_LEN {
        return Err(Error::Rejected);
    }
    let (got, boxed) = envelope
        .split_at_checked(HEADER_LEN)
        .ok_or(Error::Rejected)?;
    let header = header(kind);
    if got != header {
        return Err(Error::Rejected);
    }
    aead_box::open::<A>(key, boxed, &header).map_err(|_| Error::Rejected)
}

/// The length of the fixed part of the inner layout before the entries.
fn fixed_len(fields: &Fields) -> usize {
    let group = fields
        .group_id
        .as_ref()
        .map_or(0, |id| 2usize.saturating_add(id.len()));
    (1 + 2 + 32 + 2 + 4) + fields.identity.len() + group
}

/// Encodes the inner layout into a zeroizing buffer of exactly its length.
pub(crate) fn encode_inner(
    kind: Kind,
    fields: &Fields,
    store: &MlsStore,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let identity_ok = (1..=MAX_IDENTITY_LEN).contains(&fields.identity.len());
    let group_ok = match (kind, &fields.group_id) {
        (Kind::Client, None) => true,
        (Kind::Group, Some(id)) => id.len() <= MAX_GROUP_ID_LEN,
        _ => false,
    };
    if !identity_ok || !group_ok {
        return Err(Error::InvalidParameter);
    }
    let entries = store.snapshot().map_err(|_| Error::InvalidParameter)?;
    let len = fixed_len(fields)
        .checked_add(entries.encoded_len())
        .filter(|len| *len <= MAX_INNER_LEN)
        .ok_or(Error::InvalidParameter)?;
    let count = u32::try_from(entries.len()).map_err(|_| Error::InvalidParameter)?;
    let mut out = Writer(Zeroizing::new(Vec::with_capacity(len)));
    out.put(&[INNER_VERSION]);
    out.put(&STORAGE_VERSION.to_be_bytes());
    out.put(fields.signing_seed.expose_secret());
    out.u16(fields.identity.len())?;
    out.put(&fields.identity);
    if let Some(group_id) = &fields.group_id {
        out.u16(group_id.len())?;
        out.put(group_id);
    }
    out.put(&count.to_be_bytes());
    for (table, key, value) in entries.iter() {
        out.put(&[table]);
        out.u32(key.len())?;
        out.put(key);
        out.u32(value.len())?;
        out.put(value);
    }
    // The buffer was sized exactly: no reallocation left a copy behind.
    if out.0.len() == len {
        Ok(out.0)
    } else {
        Err(Error::InvalidParameter)
    }
}

/// Parses an inner layout of `kind`; every failure is [`Error::Rejected`].
pub(crate) fn decode_inner(kind: Kind, inner: &[u8]) -> Result<(Fields, MlsStore), Error> {
    if inner.len() > MAX_INNER_LEN {
        return Err(Error::Rejected);
    }
    let mut r = Reader { rest: inner };
    if r.u8()? != INNER_VERSION || r.u16()? != usize::from(STORAGE_VERSION) {
        return Err(Error::Rejected);
    }
    let signing_seed = Secret::from_bytes(*r.array::<32>()?);
    let identity_len = r.u16()?;
    if !(1..=MAX_IDENTITY_LEN).contains(&identity_len) {
        return Err(Error::Rejected);
    }
    let identity = r.take(identity_len)?.to_vec();
    let group_id = match kind {
        Kind::Client => None,
        Kind::Group => {
            let len = r.u16()?;
            Some(r.take(len)?.to_vec())
        }
    };
    let count = usize::try_from(r.u32()?).map_err(|_| Error::Rejected)?;
    if count > MAX_ENTRIES {
        return Err(Error::Rejected);
    }
    let mut store = MlsStore::default();
    let mut previous: Option<(u8, &[u8])> = None;
    for _ in 0..count {
        let table = r.u8()?;
        let key_len = r.len(MAX_KEY_LEN)?;
        let key = r.take(key_len)?;
        let value_len = r.len(MAX_VALUE_LEN)?;
        let value = r.take(value_len)?;
        if previous.is_some_and(|p| (table, key) <= p) {
            return Err(Error::Rejected);
        }
        previous = Some((table, key));
        store
            .insert_raw(table, key, value)
            .map_err(|_| Error::Rejected)?;
    }
    if !r.rest.is_empty() {
        return Err(Error::Rejected);
    }
    Ok((
        Fields {
            signing_seed,
            identity,
            group_id,
        },
        store,
    ))
}

/// A writer into a zeroizing buffer sized before it is filled.
struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    fn put(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn u16(&mut self, value: usize) -> Result<(), Error> {
        let value = u16::try_from(value).map_err(|_| Error::InvalidParameter)?;
        self.put(&value.to_be_bytes());
        Ok(())
    }

    fn u32(&mut self, value: usize) -> Result<(), Error> {
        let value = u32::try_from(value).map_err(|_| Error::InvalidParameter)?;
        self.put(&value.to_be_bytes());
        Ok(())
    }
}

/// A cursor over the opened inner layout; every shortfall is `Rejected`.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(Error::Rejected)?;
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        let (head, tail) = self.rest.split_first_chunk::<N>().ok_or(Error::Rejected)?;
        self.rest = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        let [b] = *self.array::<1>()?;
        Ok(b)
    }

    fn u16(&mut self) -> Result<usize, Error> {
        Ok(usize::from(u16::from_be_bytes(*self.array::<2>()?)))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(*self.array::<4>()?))
    }

    /// A `u32` length, refused above `max` before anything is read for it.
    fn len(&mut self, max: usize) -> Result<usize, Error> {
        let n = usize::try_from(self.u32()?).map_err(|_| Error::Rejected)?;
        if n > max { Err(Error::Rejected) } else { Ok(n) }
    }
}
