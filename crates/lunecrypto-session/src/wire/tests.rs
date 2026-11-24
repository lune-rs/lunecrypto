//! Session wire formats (step 2, D68–D71): exact layouts, fail-closed parsing, round trips,
//! seeded mutation and parser-differential tests.
//!
//! The parsers are crate-private (the public API is the account and session), so these are
//! unit tests of the `wire` module.

use crate::wire;

use lunecrypto_core::Error;
use wire::{BundleFields, InitialFields, InitialHeader, NormalFields, OneTimeKey, SignedIdentity};

/// A seeded generator for test data and mutations (SplitMix64; no new dependency).
struct Seeded(u64);

impl Seeded {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn byte(&mut self) -> u8 {
        self.next_u64().to_le_bytes().first().copied().unwrap_or(0)
    }

    fn nonzero_byte(&mut self) -> u8 {
        loop {
            let b = self.byte();
            if b != 0 {
                return b;
            }
        }
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(n).unwrap_or(1)).unwrap_or(0)
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for b in &mut out {
            *b = self.byte();
        }
        out
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// Owned key material the borrowed views point into.
struct Material {
    ed: [u8; 32],
    x: [u8; 32],
    id_sig: [u8; 64],
    spk: [u8; 32],
    spk_sig: [u8; 64],
    pqpk: [u8; 1568],
    pq_sig: [u8; 64],
    opk: [u8; 32],
    ek: [u8; 32],
    ct: [u8; 1568],
    olm: Vec<u8>,
    boxed: Vec<u8>,
}

impl Material {
    fn new(seed: u64) -> Self {
        let mut g = Seeded(seed);
        let mut boxed = wire::INITIAL_BOX_HEADER.to_vec();
        boxed.extend(g.bytes(24 + 16 + 37));
        Self {
            ed: g.array(),
            x: g.array(),
            id_sig: g.array(),
            spk: g.array(),
            spk_sig: g.array(),
            pqpk: g.array(),
            pq_sig: g.array(),
            opk: g.array(),
            ek: g.array(),
            ct: g.array(),
            olm: g.bytes(53),
            boxed,
        }
    }

    fn identity(&self) -> SignedIdentity<'_> {
        SignedIdentity {
            ed25519: &self.ed,
            x25519: &self.x,
            signature: &self.id_sig,
        }
    }

    fn bundle(&self, with_opk: bool) -> BundleFields<'_> {
        BundleFields {
            identity: self.identity(),
            spk_id: 0x0102_0304,
            spk: &self.spk,
            spk_signature: &self.spk_sig,
            pq_id: 0xfedc_ba98,
            pqpk: &self.pqpk,
            pqpk_signature: &self.pq_sig,
            opk: with_opk.then_some(OneTimeKey {
                id: 0x1122_3344,
                key: &self.opk,
            }),
        }
    }

    fn initial_header(&self, with_opk: bool) -> InitialHeader<'_> {
        InitialHeader {
            sender: self.identity(),
            ephemeral: &self.ek,
            ciphertext: &self.ct,
            spk_id: 0x0102_0304,
            pq_id: 0xfedc_ba98,
            opk_id: with_opk.then_some(0x1122_3344),
        }
    }

    fn initial(&self, with_opk: bool) -> Vec<u8> {
        wire::encode_initial(&self.initial_header(with_opk), &self.boxed)
    }

    fn normal(&self) -> Vec<u8> {
        wire::encode_normal(&NormalFields { olm: &self.olm })
    }
}

/// One object kind under test: its parser, re-encoded.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Identity,
    Bundle,
    Initial,
    Normal,
}

const ALL_KINDS: [Kind; 4] = [Kind::Identity, Kind::Bundle, Kind::Initial, Kind::Normal];

/// Parses `bytes` as `kind`, returning the re-encoding on success.
fn reparse(kind: Kind, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    match kind {
        Kind::Identity => {
            wire::parse_signed_identity(bytes).map(|v| wire::encode_signed_identity(&v))
        }
        Kind::Bundle => wire::parse_bundle(bytes).map(|v| wire::encode_bundle(&v)),
        Kind::Initial => wire::parse_initial(bytes).map(|v: InitialFields<'_>| {
            assert_eq!(v.header.encode(), v.before_box, "before_box is the header");
            wire::encode_initial(&v.header, v.boxed)
        }),
        Kind::Normal => wire::parse_normal(bytes).map(|v| wire::encode_normal(&v)),
    }
}

/// The mutation property: a result is `Rejected` or a value that re-encodes to the input.
fn assert_rejected_or_exact(kind: Kind, bytes: &[u8]) {
    match reparse(kind, bytes) {
        Err(e) => assert_eq!(e, Error::Rejected, "{kind:?}: only Rejected"),
        Ok(again) => assert_eq!(again, bytes, "{kind:?}: accepted bytes re-encode exactly"),
    }
}

fn assert_rejected(kind: Kind, bytes: &[u8], what: &str) {
    assert_eq!(
        reparse(kind, bytes),
        Err(Error::Rejected),
        "{kind:?}: {what}"
    );
}

/// Every valid object of each kind, from two seeds.
fn valid_objects() -> Vec<(Kind, Vec<u8>)> {
    let mut out = Vec::new();
    for seed in [1, 0xdead_beef] {
        let m = Material::new(seed);
        out.push((Kind::Identity, wire::encode_signed_identity(&m.identity())));
        out.push((Kind::Bundle, wire::encode_bundle(&m.bundle(false))));
        out.push((Kind::Bundle, wire::encode_bundle(&m.bundle(true))));
        out.push((Kind::Initial, m.initial(false)));
        out.push((Kind::Initial, m.initial(true)));
        out.push((Kind::Normal, m.normal()));
    }
    out
}

/// Byte offsets of every type byte (`EncodeEC`, `EncodeKEM`, `IdentityKey`) in an object.
fn type_byte_offsets(kind: Kind, bytes: &[u8]) -> Vec<(usize, u8)> {
    let h = wire::HEADER_LEN;
    match kind {
        Kind::Identity => vec![(0, wire::IDENTITY_TYPE)],
        Kind::Bundle => {
            let spk = h + wire::SIGNED_IDENTITY_LEN + wire::KEY_ID_LEN;
            let pq = spk + wire::ENCODED_EC_LEN + wire::SIGNATURE_LEN + wire::KEY_ID_LEN;
            let mut v = vec![
                (h, wire::IDENTITY_TYPE),
                (spk, wire::EC_TYPE),
                (pq, wire::KEM_TYPE),
            ];
            if bytes.len() == wire::BUNDLE_LEN_WITH_OPK {
                v.push((wire::BUNDLE_LEN_NO_OPK + wire::KEY_ID_LEN, wire::EC_TYPE));
            }
            v
        }
        Kind::Initial => vec![
            (h, wire::IDENTITY_TYPE),
            (h + wire::SIGNED_IDENTITY_LEN, wire::EC_TYPE),
        ],
        Kind::Normal => Vec::new(),
    }
}

/// Offset of `opk_flag`, for kinds that have one.
fn opk_flag_offset(kind: Kind) -> Option<usize> {
    match kind {
        Kind::Bundle => Some(wire::BUNDLE_LEN_NO_OPK - 1),
        Kind::Initial => Some(wire::INITIAL_PREFIX_LEN_NO_OPK - 1),
        Kind::Identity | Kind::Normal => None,
    }
}

/// Where the opaque, variable-length tail starts (the box or the Olm body), and the
/// shortest tail the parser accepts. Truncating or extending inside it is caught by the
/// box tag (`aead_box::open`) or the Olm MAC, not by the parser.
fn opaque_tail(kind: Kind, bytes: &[u8]) -> Option<(usize, usize)> {
    match kind {
        Kind::Initial => {
            let start = if bytes.len() >= wire::INITIAL_PREFIX_LEN_WITH_OPK
                && bytes.get(wire::INITIAL_PREFIX_LEN_NO_OPK - 1) == Some(&1)
            {
                wire::INITIAL_PREFIX_LEN_WITH_OPK
            } else {
                wire::INITIAL_PREFIX_LEN_NO_OPK
            };
            Some((start, wire::INITIAL_BOX_MIN_LEN))
        }
        Kind::Normal => Some((wire::HEADER_LEN, 1)),
        Kind::Identity | Kind::Bundle => None,
    }
}

fn with_byte(bytes: &[u8], at: usize, value: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(b) = out.get_mut(at) {
        *b = value;
    }
    out
}

#[test]
fn layout_lengths_match_d68_to_d71() {
    assert_eq!(wire::HEADER_LEN, 4);
    assert_eq!(wire::header(wire::KIND_BUNDLE), [0x01, 0x00, 0x04, 0x01]);
    assert_eq!(wire::header(wire::KIND_INITIAL), [0x01, 0x00, 0x04, 0x02]);
    assert_eq!(wire::header(wire::KIND_NORMAL), [0x01, 0x00, 0x04, 0x03]);
    assert_eq!(
        wire::header(wire::KIND_SESSION_ENVELOPE),
        [0x01, 0x00, 0x04, 0x04]
    );
    assert_eq!(
        wire::header(wire::KIND_ACCOUNT_ENVELOPE),
        [0x01, 0x00, 0x04, 0x05]
    );
    assert_eq!(wire::ENCODED_EC_LEN, 33);
    assert_eq!(wire::ENCODED_KEM_LEN, 1569);
    assert_eq!(wire::IDENTITY_KEY_LEN, 65);
    assert_eq!(wire::SIGNED_IDENTITY_LEN, 129);
    assert_eq!(wire::BUNDLE_LEN_NO_OPK, 1872);
    assert_eq!(wire::BUNDLE_LEN_WITH_OPK, 1909);
    assert_eq!(
        wire::INITIAL_PREFIX_LEN_NO_OPK,
        4 + 129 + 33 + 1568 + 4 + 4 + 1
    );
    assert_eq!(
        wire::INITIAL_PREFIX_LEN_WITH_OPK,
        wire::INITIAL_PREFIX_LEN_NO_OPK + 4
    );
    assert_eq!(wire::INITIAL_BOX_HEADER, [0x01, 0x00, 0x01]);
    assert_eq!(wire::INITIAL_BOX_MIN_LEN, 3 + 24 + 16 + 1);

    let m = Material::new(7);
    assert_eq!(wire::encode_ec(&m.spk).first(), Some(&0x01));
    assert_eq!(wire::encode_kem(&m.pqpk).len(), 1569);
    assert_eq!(wire::encode_kem(&m.pqpk).first(), Some(&0x02));
    let ik = wire::encode_identity_key(&m.ed, &m.x);
    assert_eq!(ik.first(), Some(&0x03));
    assert_eq!(ik.get(1..33), Some(&m.ed[..]));
    assert_eq!(ik.get(33..), Some(&m.x[..]));
    assert_eq!(m.identity().identity_key(), ik);
    assert_eq!(wire::encode_bundle(&m.bundle(false)).len(), 1872);
    assert_eq!(wire::encode_bundle(&m.bundle(true)).len(), 1909);
    assert_eq!(
        m.initial_header(false).encode().len(),
        wire::INITIAL_PREFIX_LEN_NO_OPK
    );
    assert_eq!(
        m.initial_header(true).encode().len(),
        wire::INITIAL_PREFIX_LEN_WITH_OPK
    );
}

#[test]
fn bundle_field_order_is_the_d70_layout() -> Result<(), Error> {
    let m = Material::new(3);
    let bytes = wire::encode_bundle(&m.bundle(true));
    let mut expected = vec![0x01, 0x00, 0x04, 0x01, 0x03];
    expected.extend_from_slice(&m.ed);
    expected.extend_from_slice(&m.x);
    expected.extend_from_slice(&m.id_sig);
    expected.extend_from_slice(&[1, 2, 3, 4, 0x01]);
    expected.extend_from_slice(&m.spk);
    expected.extend_from_slice(&m.spk_sig);
    expected.extend_from_slice(&[0xfe, 0xdc, 0xba, 0x98, 0x02]);
    expected.extend_from_slice(&m.pqpk);
    expected.extend_from_slice(&m.pq_sig);
    expected.extend_from_slice(&[0x01, 0x11, 0x22, 0x33, 0x44, 0x01]);
    expected.extend_from_slice(&m.opk);
    assert_eq!(bytes, expected);
    assert_eq!(wire::parse_bundle(&bytes)?, m.bundle(true));
    Ok(())
}

#[test]
fn initial_field_order_is_the_d71_layout() -> Result<(), Error> {
    let m = Material::new(4);
    let bytes = m.initial(true);
    let mut expected = vec![0x01, 0x00, 0x04, 0x02, 0x03];
    expected.extend_from_slice(&m.ed);
    expected.extend_from_slice(&m.x);
    expected.extend_from_slice(&m.id_sig);
    expected.push(0x01);
    expected.extend_from_slice(&m.ek);
    expected.extend_from_slice(&m.ct);
    expected.extend_from_slice(&[
        1, 2, 3, 4, 0xfe, 0xdc, 0xba, 0x98, 0x01, 0x11, 0x22, 0x33, 0x44,
    ]);
    let prefix_len = expected.len();
    expected.extend_from_slice(&m.boxed);
    assert_eq!(bytes, expected);
    let parsed = wire::parse_initial(&bytes)?;
    assert_eq!(parsed.header, m.initial_header(true));
    assert_eq!(
        parsed.before_box,
        expected.get(..prefix_len).unwrap_or_default()
    );
    assert_eq!(parsed.boxed, &m.boxed[..]);

    let normal = m.normal();
    let mut expected = vec![0x01, 0x00, 0x04, 0x03];
    expected.extend_from_slice(&m.olm);
    assert_eq!(normal, expected);
    assert_eq!(wire::parse_normal(&normal)?.olm, &m.olm[..]);
    Ok(())
}

#[test]
fn encode_of_parse_is_the_identity_on_valid_objects() {
    for (kind, bytes) in valid_objects() {
        assert_eq!(reparse(kind, &bytes), Ok(bytes.clone()), "{kind:?}");
    }
    let m = Material::new(9);
    for with_opk in [false, true] {
        let b = wire::encode_bundle(&m.bundle(with_opk));
        assert_eq!(wire::parse_bundle(&b), Ok(m.bundle(with_opk)));
        let i = m.initial(with_opk);
        assert_eq!(
            wire::parse_initial(&i).map(|f| f.header),
            Ok(m.initial_header(with_opk))
        );
    }
}

#[test]
fn every_truncation_is_rejected() {
    for (kind, bytes) in valid_objects() {
        let tail = opaque_tail(kind, &bytes);
        for len in 0..bytes.len() {
            let cut = bytes.get(..len).unwrap_or_default();
            match tail {
                // A cut inside the opaque tail that leaves at least its minimum is still a
                // structurally valid object; the tag or MAC catches it.
                Some((start, min)) if len >= start + min => {
                    assert_eq!(reparse(kind, cut), Ok(cut.to_vec()), "{kind:?} len {len}");
                }
                _ => assert_rejected(kind, cut, &format!("truncated to {len}")),
            }
        }
    }
}

#[test]
fn a_trailing_byte_is_rejected_on_fixed_length_objects() {
    for (kind, bytes) in valid_objects() {
        for extra in [0x00, 0x01, 0xff] {
            let mut longer = bytes.clone();
            longer.push(extra);
            if opaque_tail(kind, &bytes).is_some() {
                // The box and the Olm body run to the end of the input (no length field,
                // D71): a trailing byte is part of them and fails the tag or MAC.
                assert_rejected_or_exact(kind, &longer);
            } else {
                assert_rejected(kind, &longer, "trailing byte");
            }
        }
    }
}

#[test]
fn a_wrong_version_suite_or_kind_is_rejected() {
    for (kind, bytes) in valid_objects() {
        if matches!(kind, Kind::Identity) {
            continue;
        }
        for at in 0..wire::HEADER_LEN {
            let good = bytes.get(at).copied().unwrap_or_default();
            for value in 0..=u8::MAX {
                if value != good {
                    assert_rejected(
                        kind,
                        &with_byte(&bytes, at, value),
                        &format!("header byte {at} = {value:#04x}"),
                    );
                }
            }
        }
    }
}

#[test]
fn correct_length_with_a_wrong_type_byte_is_rejected() {
    for (kind, bytes) in valid_objects() {
        let offsets = type_byte_offsets(kind, &bytes);
        assert!(!offsets.is_empty() || matches!(kind, Kind::Normal));
        for (at, good) in offsets {
            assert_eq!(
                bytes.get(at),
                Some(&good),
                "{kind:?}: offset {at} is a type byte"
            );
            for value in 0..=u8::MAX {
                if value != good {
                    let bad = with_byte(&bytes, at, value);
                    assert_eq!(bad.len(), bytes.len());
                    assert_rejected(kind, &bad, &format!("type byte at {at} = {value:#04x}"));
                }
            }
        }
    }
}

#[test]
fn an_opk_flag_outside_zero_and_one_is_rejected() {
    for (kind, bytes) in valid_objects() {
        let Some(at) = opk_flag_offset(kind) else {
            continue;
        };
        let good = bytes.get(at).copied().unwrap_or_default();
        assert!(good <= 1);
        for value in 2..=u8::MAX {
            assert_rejected(
                kind,
                &with_byte(&bytes, at, value),
                &format!("opk_flag = {value:#04x}"),
            );
        }
        // Flipping 0 <-> 1 changes the layout: a bundle is then too long or too short.
        let flipped = with_byte(&bytes, at, 1 - good);
        match kind {
            Kind::Bundle => assert_rejected(kind, &flipped, "opk_flag flipped"),
            _ => assert_rejected_or_exact(kind, &flipped),
        }
    }
}

#[test]
fn an_empty_or_short_initial_box_is_rejected() {
    let m = Material::new(11);
    for with_opk in [false, true] {
        let header = m.initial_header(with_opk);
        assert_eq!(
            wire::parse_initial(&header.encode()).map(|_| ()),
            Err(Error::Rejected),
            "no box"
        );
        for len in 0..wire::INITIAL_BOX_MIN_LEN {
            let short = m.boxed.get(..len).unwrap_or_default();
            let bytes = wire::encode_initial(&header, short);
            assert_eq!(
                wire::parse_initial(&bytes).map(|_| ()),
                Err(Error::Rejected),
                "box len {len}"
            );
        }
        let min = m.boxed.get(..wire::INITIAL_BOX_MIN_LEN).unwrap_or_default();
        assert!(wire::parse_initial(&wire::encode_initial(&header, min)).is_ok());
        // A box under another header (here AES-256-GCM's suite) is not this suite's box.
        let mut other = m.boxed.clone();
        if let Some(b) = other.get_mut(2) {
            *b = 0x02;
        }
        assert_eq!(
            wire::parse_initial(&wire::encode_initial(&header, &other)).map(|_| ()),
            Err(Error::Rejected)
        );
    }
}

#[test]
fn the_header_parser_takes_exactly_a_header() {
    let m = Material::new(12);
    for with_opk in [false, true] {
        let header = m.initial_header(with_opk);
        let bytes = header.encode();
        assert_eq!(wire::parse_initial_header(&bytes), Ok(header));
        let full = wire::encode_initial(&header, &m.boxed);
        assert_eq!(wire::parse_initial(&full).map(|f| f.header), Ok(header));
        for cut in [0, 1, bytes.len() - 1] {
            assert_eq!(
                wire::parse_initial_header(bytes.get(..cut).unwrap_or_default()),
                Err(Error::Rejected),
                "cut at {cut}"
            );
        }
        assert_eq!(
            wire::parse_initial_header(&full),
            Err(Error::Rejected),
            "trailing box"
        );
    }
}

#[test]
fn a_normal_message_with_an_empty_body_is_rejected() {
    assert_eq!(
        wire::parse_normal(&wire::header(wire::KIND_NORMAL)).map(|_| ()),
        Err(Error::Rejected)
    );
    assert_eq!(
        wire::parse_normal(&[0x01, 0x00, 0x04, 0x03, 0x00]).map(|f| f.olm.to_vec()),
        Ok(vec![0x00])
    );
}

#[test]
fn the_object_kinds_cannot_be_confused() {
    for (kind, bytes) in valid_objects() {
        for other in ALL_KINDS {
            if std::mem::discriminant(&other) != std::mem::discriminant(&kind) {
                assert_rejected(other, &bytes, &format!("{kind:?} bytes"));
            }
        }
        // Relabelled with another kind byte, the bytes are still not a valid object of
        // that kind unless they happen to re-encode exactly (the mutation property).
        if !matches!(kind, Kind::Identity) {
            for (relabel, as_kind) in [
                (wire::KIND_BUNDLE, Kind::Bundle),
                (wire::KIND_INITIAL, Kind::Initial),
                (wire::KIND_NORMAL, Kind::Normal),
            ] {
                assert_rejected_or_exact(as_kind, &with_byte(&bytes, 3, relabel));
            }
        }
    }
    // Specifically: a bundle relabelled as an initial message, or the reverse, is Rejected
    // (the fields after the identity carry type bytes in different places).
    let m = Material::new(12);
    for with_opk in [false, true] {
        let b = with_byte(
            &wire::encode_bundle(&m.bundle(with_opk)),
            3,
            wire::KIND_INITIAL,
        );
        assert_rejected(Kind::Initial, &b, "bundle relabelled as initial");
        let i = with_byte(&m.initial(with_opk), 3, wire::KIND_BUNDLE);
        assert_rejected(Kind::Bundle, &i, "initial relabelled as bundle");
    }
}

#[test]
fn seeded_mutations_are_rejected_or_re_encode_exactly() {
    let mut g = Seeded(0x5eed_0002);
    for (kind, bytes) in valid_objects() {
        // Every byte, three random non-zero flips each.
        for at in 0..bytes.len() {
            for _ in 0..3 {
                let flip = g.nonzero_byte();
                let value = bytes.get(at).copied().unwrap_or_default() ^ flip;
                assert_rejected_or_exact(kind, &with_byte(&bytes, at, value));
            }
        }
        // Random multi-byte edits, cuts, insertions and extensions.
        for _ in 0..400 {
            let mut m = bytes.clone();
            match g.below(4) {
                0 => {
                    for _ in 0..=g.below(8) {
                        let at = g.below(m.len());
                        if let Some(b) = m.get_mut(at) {
                            *b ^= g.nonzero_byte();
                        }
                    }
                }
                1 => m.truncate(g.below(m.len())),
                2 => {
                    let at = g.below(m.len() + 1);
                    m.insert(at, g.byte());
                }
                _ => {
                    let at = g.below(m.len());
                    m.remove(at);
                }
            }
            assert_rejected_or_exact(kind, &m);
        }
    }
}
