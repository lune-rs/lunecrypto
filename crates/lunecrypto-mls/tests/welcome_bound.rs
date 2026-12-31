//! The two bounds on a Welcome (D142), seen from a joiner that is handed a hostile one. A
//! ratchet tree that is almost all blank nodes (one byte each on the wire) costs a few
//! hundred times its size in memory once it is decoded, and a joiner decodes it before it
//! can check who sent it: the group information is bounded. A list of new members with empty
//! entries costs about 25 times its size, and is decoded before anything else: the whole
//! Welcome is bounded.
//!
//! The Welcome is built here by hand from lunecrypto's own primitives. The primitives the
//! client runs on record the two calls that matter: the HPKE open that yields the joiner
//! secret, and the AEAD open that yields the group information. Without the first there is
//! no second, and without the second openmls has no tree to decode.

use std::cell::RefCell;

use lunecrypto_backend_rustcrypto::{
    ChaCha20Poly1305, DhKemX25519HkdfSha256ChaCha20Poly1305, HkdfSha256, OsRng, RustCryptoMls,
    Sha256, XChaCha20Poly1305,
};
use lunecrypto_core::aead::{Aead, ChaCha20Poly1305Key, XChaCha20Poly1305Key};
use lunecrypto_core::hash::Hash;
use lunecrypto_core::hpke_suite::{DeriveKeyPair, HpkeSuite, MAX_MLS_INFO_LEN};
use lunecrypto_core::kdf::{Hkdf, HkdfSha256Prk};
use lunecrypto_core::kex::{X25519PublicKey, X25519SecretKey};
use lunecrypto_core::{Error, MlsPrimitives, Rng, Secret, SecretVec};
use lunecrypto_mls::Client;

type TestResult = Result<(), String>;

fn e<T: core::fmt::Debug>(what: &'static str) -> impl FnOnce(T) -> String {
    move |x| format!("{what}: {x:?}")
}

// ---- The recording primitives --------------------------------------------------------------

/// What the client asked of its primitives on this thread.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Call {
    /// An HPKE open with an `info` of this length, and how it failed (`None`: it opened).
    HpkeOpen(usize, Option<Error>),
    /// A ChaCha20-Poly1305 open of this many bytes, and whether it opened.
    AeadOpen(usize, bool),
}

thread_local! {
    static CALLS: RefCell<Vec<Call>> = const { RefCell::new(Vec::new()) };
}

fn record(call: Call) {
    CALLS.with(|calls| calls.borrow_mut().push(call));
}

fn taken() -> Vec<Call> {
    CALLS.with(|calls| std::mem::take(&mut *calls.borrow_mut()))
}

struct Recorded;

impl MlsPrimitives for Recorded {
    type Sha256 = <RustCryptoMls as MlsPrimitives>::Sha256;
    type HmacSha256 = <RustCryptoMls as MlsPrimitives>::HmacSha256;
    type HkdfSha256 = <RustCryptoMls as MlsPrimitives>::HkdfSha256;
    type ChaCha20Poly1305 = RecordedAead;
    type Aes128Gcm = <RustCryptoMls as MlsPrimitives>::Aes128Gcm;
    type HpkeX25519ChaCha20Poly1305 = RecordedHpke;
    type HpkeX25519Aes128Gcm = <RustCryptoMls as MlsPrimitives>::HpkeX25519Aes128Gcm;
    type Ed25519 = <RustCryptoMls as MlsPrimitives>::Ed25519;
}

struct RecordedAead;

impl Aead for RecordedAead {
    type Key = ChaCha20Poly1305Key; // gitleaks:allow (a type name, not a key)

    fn encrypt(key: &Self::Key, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
        ChaCha20Poly1305::encrypt(key, nonce, aad, pt)
    }

    fn decrypt(key: &Self::Key, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<SecretVec, Error> {
        let result = ChaCha20Poly1305::decrypt(key, nonce, aad, ct);
        record(Call::AeadOpen(ct.len(), result.is_ok()));
        result
    }
}

type Inner = DhKemX25519HkdfSha256ChaCha20Poly1305;

struct RecordedHpke;

impl HpkeSuite for RecordedHpke {
    type DecapsulationKey = X25519SecretKey;
    type EncapsulationKey = X25519PublicKey;

    const ENC_LEN: usize = <Inner as HpkeSuite>::ENC_LEN;

    fn encapsulation_key(sk: &X25519SecretKey) -> X25519PublicKey {
        Inner::encapsulation_key(sk)
    }

    fn seal(
        pk: &X25519PublicKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        Inner::seal(pk, info, aad, plaintext, rng)
    }

    fn open(
        sk: &X25519SecretKey,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretVec, Error> {
        let result = Inner::open(sk, enc, info, aad, ciphertext);
        record(Call::HpkeOpen(info.len(), result.as_ref().err().copied()));
        result
    }

    fn export_sender(
        pk: &X25519PublicKey,
        info: &[u8],
        context: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<(Vec<u8>, Secret<32>), Error> {
        Inner::export_sender(pk, info, context, rng)
    }

    fn export_receiver(
        sk: &X25519SecretKey,
        enc: &[u8],
        info: &[u8],
        context: &[u8],
    ) -> Result<Secret<32>, Error> {
        Inner::export_receiver(sk, enc, info, context)
    }
}

impl DeriveKeyPair for RecordedHpke {
    fn derive_key_pair(ikm: &[u8]) -> Result<X25519SecretKey, Error> {
        Inner::derive_key_pair(ikm)
    }
}

// ---- Building a Welcome --------------------------------------------------------------------

/// `bytes` with its MLS variable-length integer in front (RFC 9420 §2.1.2).
fn put(out: &mut Vec<u8>, bytes: &[u8]) -> TestResult {
    let n = u32::try_from(bytes.len()).map_err(e("length"))?;
    if n < 64 {
        out.extend_from_slice(&n.to_be_bytes()[3..]);
    } else if n < 16_384 {
        out.extend_from_slice(&(n | 0x4000).to_be_bytes()[2..]);
    } else {
        out.extend_from_slice(&(n | 0x8000_0000).to_be_bytes());
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// `ExpandWithLabel(secret, label, "", len)` (RFC 9420 §8).
fn expand(secret: &[u8], label: &str, len: u16) -> Result<Vec<u8>, String> {
    let mut info = len.to_be_bytes().to_vec();
    put(&mut info, format!("MLS 1.0 {label}").as_bytes())?;
    put(&mut info, b"")?;
    let prk = HkdfSha256Prk::try_from_slice(secret).map_err(e("prk"))?;
    let out = HkdfSha256::expand(&prk, &info, usize::from(len)).map_err(e("expand"))?;
    Ok(out.expose_secret().to_vec())
}

/// A `GroupInfo` whose ratchet tree is `blanks` blank nodes and one real leaf, the last node.
/// Its tree hash and its signature are wrong: a joiner must reject it, but only after it has
/// built the tree.
fn group_info(leaf: &[u8], blanks: usize, group_id: &[u8]) -> Result<Vec<u8>, String> {
    let mut nodes = vec![0u8; blanks];
    nodes.extend_from_slice(&[1, 1]);
    nodes.extend_from_slice(leaf);
    let mut tree = Vec::new();
    put(&mut tree, &nodes)?;
    let mut extensions = vec![0, 2];
    put(&mut extensions, &tree)?;

    let mut out = vec![0, 1, 0, 3];
    put(&mut out, group_id)?;
    out.extend_from_slice(&1u64.to_be_bytes());
    put(&mut out, &[0x11; 32])?; // tree hash
    put(&mut out, &[0x22; 32])?; // confirmed transcript hash
    out.push(0); // no group context extensions
    put(&mut out, &extensions)?;
    put(&mut out, &[0x33; 32])?; // confirmation tag
    let signer = u32::try_from(blanks / 2).map_err(e("signer"))?;
    out.extend_from_slice(&signer.to_be_bytes());
    put(&mut out, &[0; 64])?; // signature
    Ok(out)
}

/// A `GroupInfo` of exactly `len` bytes. The number of blank nodes is even, so that the tree
/// has an odd number of nodes; an odd byte goes into the group id.
fn group_info_of(leaf: &[u8], len: usize) -> Result<Vec<u8>, String> {
    let guess = 100_000usize;
    let base = group_info(leaf, guess, b"grp1")?.len();
    let spare = len.checked_sub(base).ok_or("too short a group info")?;
    let id: &[u8] = if spare % 2 == 0 { b"grp1" } else { b"grp12" };
    let out = group_info(leaf, guess + spare - spare % 2, id)?;
    if out.len() != len {
        return Err(format!("group info of {} bytes, not {len}", out.len()));
    }
    Ok(out)
}

/// The victim's key package (`MLSMessage` bytes) taken apart: its reference, its init key and
/// its leaf node, which serves as the one real leaf of the forged tree.
fn open_up(message: &[u8]) -> Result<([u8; 32], X25519PublicKey, Vec<u8>), String> {
    // MLSMessage header (4), then KeyPackage: version (2), suite (2), init_key<V> (1 + 32),
    // leaf node, no extensions (1), signature<V> (2 + 64).
    let key_package = message.get(4..).ok_or("short")?;
    let init = X25519PublicKey::try_from_slice(key_package.get(5..37).ok_or("short")?)
        .map_err(e("init key"))?;
    let leaf_end = key_package.len().checked_sub(67).ok_or("short")?;
    if key_package.get(leaf_end..leaf_end + 3) != Some(&[0, 0x40, 0x40]) {
        return Err("unexpected key package layout".into());
    }
    let leaf = key_package.get(37..leaf_end).ok_or("short")?.to_vec();
    let mut input = Vec::new();
    put(&mut input, b"MLS 1.0 KeyPackage Reference")?;
    put(&mut input, key_package)?;
    Ok((Sha256::digest(&input), init, leaf))
}

/// `group_info` encrypted as a Welcome carries it, under keys from `joiner_secret` (RFC 9420
/// §12.4.3.1, no PSK).
fn encrypt_group_info(joiner_secret: &[u8; 32], group_info: &[u8]) -> Result<Vec<u8>, String> {
    let intermediate = HkdfSha256::extract(joiner_secret, &[0u8; 32]);
    let welcome_secret = expand(intermediate.expose_secret(), "welcome", 32)?;
    let key = ChaCha20Poly1305Key::try_from_slice(&expand(&welcome_secret, "key", 32)?)
        .map_err(e("key"))?;
    let nonce = expand(&welcome_secret, "nonce", 12)?;
    ChaCha20Poly1305::encrypt(&key, &nonce, b"", group_info).map_err(e("encrypt"))
}

/// Entries for a Welcome's list of new members, `len` bytes in all, that name nobody: three
/// empty byte strings each (3 bytes on the wire, 72 in memory), and as many bytes more in
/// the first one as `len` needs.
fn empty_entries(len: usize) -> Result<Vec<u8>, String> {
    let extra = u8::try_from(len % 3).map_err(e("extra"))?;
    let mut out = vec![0; len];
    *out.get_mut(2).ok_or("too short a padding")? = extra;
    Ok(out)
}

/// A Welcome addressed to the key package `reference` whose group secrets are sealed over
/// `sealed_info_of`, carrying `encrypted_group_info`. The entries `before` come first.
fn welcome(
    before: &[u8],
    reference: &[u8; 32],
    init: &X25519PublicKey,
    joiner_secret: &[u8; 32],
    sealed_info_of: &[u8],
    encrypted_group_info: &[u8],
) -> Result<Vec<u8>, String> {
    let mut group_secrets = Vec::new();
    put(&mut group_secrets, joiner_secret)?;
    group_secrets.extend_from_slice(&[0, 0]); // no path secret, no PSKs
    let mut info = Vec::new();
    put(&mut info, b"MLS 1.0 Welcome")?;
    put(&mut info, sealed_info_of)?;
    let (enc, ct) = Inner::seal(init, &info, b"", &group_secrets, &mut OsRng).map_err(e("seal"))?;
    let mut secrets = before.to_vec();
    put(&mut secrets, reference)?;
    put(&mut secrets, &enc)?;
    put(&mut secrets, &ct)?;
    let mut out = vec![0, 1, 0, 3, 0, 3];
    put(&mut out, &secrets)?;
    put(&mut out, encrypted_group_info)?;
    Ok(out)
}

// ---- The tests -----------------------------------------------------------------------------

type Victim = Client<Recorded, XChaCha20Poly1305>;

/// A client with one key package, as `MLSMessage` bytes.
fn victim() -> Result<(Victim, Vec<u8>), String> {
    let mut victim = Victim::generate_with_rng(&mut OsRng, b"victim").map_err(e("victim"))?;
    let message = victim
        .key_packages_with_rng(&mut OsRng, 1)
        .map_err(e("key package"))?
        .remove(0);
    Ok((victim, message))
}

/// Joins with `welcome`, which must be `Rejected`; returns what the primitives were asked.
fn rejected(victim: &Victim, welcome: &[u8], what: &str) -> Result<Vec<Call>, String> {
    taken();
    match victim.join_with_rng(&mut OsRng, welcome).err() {
        Some(Error::Rejected) => Ok(taken()),
        other => Err(format!("{what}: {other:?}")),
    }
}

/// The length cap of a Welcome (D142). The list of new members is decoded before anything in
/// a Welcome can be checked, and padding it costs a joiner memory; only the length limits it.
#[test]
fn a_padded_welcome_is_read_at_the_length_cap_and_not_past_it() -> TestResult {
    const CAP: usize = 2 << 20;
    let (victim, message) = victim()?;
    let (reference, init, leaf) = open_up(&message)?;
    let joiner_secret = [7u8; 32];
    let encrypted = encrypt_group_info(&joiner_secret, &group_info(&leaf, 100, b"grp1")?)?;
    // The victim's own entry comes last, after the padding.
    let of = |padding: usize| {
        let before = empty_entries(padding)?;
        welcome(
            &before,
            &reference,
            &init,
            &joiner_secret,
            &encrypted,
            &encrypted,
        )
    };
    let guess = 1 << 20;
    let at_cap = guess + CAP - of(guess)?.len();
    let info_len = encrypted.len() + 18; // the label and the two lengths

    for (len, want) in [
        (
            CAP,
            vec![
                Call::HpkeOpen(info_len, None),
                Call::AeadOpen(encrypted.len(), true),
            ],
        ),
        (CAP + 1, vec![]),
    ] {
        let padded = of(at_cap + len - CAP)?;
        if padded.len() != len {
            return Err(format!("a Welcome of {} bytes, not {len}", padded.len()));
        }
        let calls = rejected(&victim, &padded, "a padded welcome")?;
        if calls != want {
            return Err(format!("{len} bytes: {calls:?}"));
        }
    }
    if victim.key_package_count() != 1 {
        return Err("a refused welcome used up the key package".into());
    }
    Ok(())
}

#[test]
fn a_blank_tree_welcome_is_refused_at_the_provider_past_the_bound() -> TestResult {
    let (victim, message) = victim()?;
    let (reference, init, leaf) = open_up(&message)?;

    // The HPKE info is the label "MLS 1.0 Welcome" and the encrypted group information, 20
    // bytes more than the latter; the AEAD adds 16 bytes to the group information.
    let joiner_secret = [7u8; 32];
    let group_info = group_info_of(&leaf, MAX_MLS_INFO_LEN - 36)?;
    let encrypted = encrypt_group_info(&joiner_secret, &group_info)?;
    let at_bound = welcome(
        b"",
        &reference,
        &init,
        &joiner_secret,
        &encrypted,
        &encrypted,
    )?;
    let mut longer = encrypted.clone();
    longer.push(0);
    // The info of the longer one cannot be sealed; its length is refused before anything
    // else, so what the secrets were sealed over does not matter.
    let past_bound = welcome(b"", &reference, &init, &joiner_secret, &encrypted, &longer)?;

    let export_key = XChaCha20Poly1305Key::from_bytes([0x5A; 32]);
    let before = victim.key_package_count();

    // At the bound: the joiner secret and the group information open, so openmls gets the
    // tree, builds it and rejects it.
    let calls = rejected(&victim, &at_bound, "at the bound")?;
    let want = [
        Call::HpkeOpen(MAX_MLS_INFO_LEN, None),
        Call::AeadOpen(encrypted.len(), true),
    ];
    if calls != want {
        return Err(format!("at the bound: {calls:?}"));
    }

    // One byte more: refused for its length at the HPKE open, so nothing is decrypted and
    // openmls never sees a tree.
    let calls = rejected(&victim, &past_bound, "past the bound")?;
    if calls
        != [Call::HpkeOpen(
            MAX_MLS_INFO_LEN + 1,
            Some(Error::InvalidParameter),
        )]
    {
        return Err(format!("past the bound: {calls:?}"));
    }

    // The key package is not used up, and the client still exports.
    if victim.key_package_count() != before {
        return Err("a refused welcome used up the key package".into());
    }
    victim
        .export_with_rng(&mut OsRng, &export_key)
        .map_err(e("export"))?;
    Ok(())
}
