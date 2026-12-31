//! ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204) over the `ml-dsa` crate. The only module that
//! names it.
//!
//! The signing key is the 32-byte seed `ξ` (D40): the vendor key is rebuilt from it for every
//! call and dropped (the vendor zeroizes it on drop). Signing is the hedged variant of
//! FIPS 204 (D45): the 32 bytes of randomness come from a generator seeded through the Rng
//! bridge, one fresh generator per call. The context string is checked before anything else:
//! more than 255 bytes is `InvalidParameter` when signing and `Rejected` when verifying.
//! Verification checks every length, decodes the key and the signature, and verifies with the
//! context; any failure is `Rejected`.

use alloc::vec::Vec;

use lunecrypto_core::sign::{
    MlDsa44SigningKey, MlDsa44VerifyingKey, MlDsa65SigningKey, MlDsa65VerifyingKey,
    MlDsa87SigningKey, MlDsa87VerifyingKey, SignatureScheme,
};
use lunecrypto_core::{Error, Rng};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsaParams, Seed, Signature, VerifyingKey};
use zeroize::Zeroize as _;

use crate::rng::bridge::seeded;

/// The longest context string FIPS 204 allows, in bytes.
const MAX_CONTEXT_LEN: usize = 255;

/// ML-DSA-44 (FIPS 204): 32-byte seed, 1312-byte verifying key, 2420-byte signature.
///
/// Implements the core [`SignatureScheme`] SPI; same behaviour as [`MlDsa65`].
///
/// # Security
///
/// Takes key material. The `ml-dsa` crate has not been independently audited (see
/// `docs/guide/security.md`).
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::MlDsa44;
/// use lunecrypto_core::Error;
/// use lunecrypto_core::sign::{MlDsa44SigningKey, SignatureScheme};
///
/// # fn main() -> Result<(), Error> {
/// let key = MlDsa44SigningKey::generate(&mut OsRng)?;
/// let verifying_key = MlDsa44::verifying_key(&key);
/// let signature = MlDsa44::sign(&key, b"hello", b"", &mut OsRng)?;
/// assert_eq!(signature.len(), 2420);
/// assert_eq!(MlDsa44::verify(&verifying_key, b"hello", b"", &signature), Ok(()));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct MlDsa44;

/// ML-DSA-65 (FIPS 204): 32-byte seed, 1952-byte verifying key, 3309-byte signature.
///
/// Implements the core [`SignatureScheme`] SPI. Signing is hedged (D45): it draws 32 bytes
/// from the `Rng` through the bridge, so a failing `Rng` is `Error::Rng`. A context longer
/// than 255 bytes is `InvalidParameter` when signing and `Rejected` when verifying.
///
/// # Security
///
/// Takes key material. The `ml-dsa` crate has not been independently audited (see
/// `docs/guide/security.md`).
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::MlDsa65;
/// use lunecrypto_core::Error;
/// use lunecrypto_core::sign::{MlDsa65SigningKey, SignatureScheme};
///
/// # fn main() -> Result<(), Error> {
/// let key = MlDsa65SigningKey::generate(&mut OsRng)?;
/// let verifying_key = MlDsa65::verifying_key(&key);
/// let signature = MlDsa65::sign(&key, b"hello", b"ctx", &mut OsRng)?;
/// assert_eq!(signature.len(), 3309);
/// assert_eq!(MlDsa65::verify(&verifying_key, b"hello", b"ctx", &signature), Ok(()));
/// assert_eq!(MlDsa65::verify(&verifying_key, b"hello", b"", &signature), Err(Error::Rejected));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct MlDsa65;

/// ML-DSA-87 (FIPS 204): 32-byte seed, 2592-byte verifying key, 4627-byte signature.
///
/// Implements the core [`SignatureScheme`] SPI; same behaviour as [`MlDsa65`].
///
/// # Security
///
/// Takes key material. The `ml-dsa` crate has not been independently audited (see
/// `docs/guide/security.md`).
///
/// # Examples
///
/// ```
/// use lunecrypto::rng::OsRng;
/// use lunecrypto_backend_rustcrypto::MlDsa87;
/// use lunecrypto_core::Error;
/// use lunecrypto_core::sign::{MlDsa87SigningKey, SignatureScheme};
///
/// # fn main() -> Result<(), Error> {
/// let key = MlDsa87SigningKey::generate(&mut OsRng)?;
/// let verifying_key = MlDsa87::verifying_key(&key);
/// let signature = MlDsa87::sign(&key, b"hello", b"", &mut OsRng)?;
/// assert_eq!(signature.len(), 4627);
/// assert_eq!(MlDsa87::verify(&verifying_key, b"hello", b"", &signature), Ok(()));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct MlDsa87;

/// Rebuilds the vendor signing key from the seed. The vendor seed value is the one copy
/// made here (the vendor takes it by reference), and it is wiped before returning.
fn vendor_key<P: MlDsaParams>(seed: &[u8; 32]) -> ExpandedSigningKey<P> {
    let mut vendor_seed = Seed::from(*seed);
    let key = ExpandedSigningKey::<P>::from_seed(&vendor_seed);
    vendor_seed.zeroize();
    key
}

/// Hedged signing: context check, then the bridge draw, then the vendor.
fn sign_with<P: MlDsaParams>(
    seed: &[u8; 32],
    msg: &[u8],
    ctx: &[u8],
    rng: &mut dyn Rng,
) -> Result<Vec<u8>, Error> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::InvalidParameter);
    }
    let mut generator = seeded(rng)?;
    let key = vendor_key::<P>(seed);
    // The only vendor failure on a key this library holds is rejection-sampling exhaustion,
    // which is unreachable in practice; it is `Rejected`, never a fabricated signature.
    let signature = key
        .sign_randomized(msg, ctx, &mut generator)
        .map_err(|_| Error::Rejected)?;
    Ok(signature.encode().to_vec())
}

/// Verification with the context string; every failure is `Rejected`.
fn verify_with<P: MlDsaParams>(
    key: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    let encoded = EncodedVerifyingKey::<P>::try_from(key).map_err(|_| Error::Rejected)?;
    let vendor = VerifyingKey::<P>::decode(&encoded);
    let signature = Signature::<P>::try_from(sig).map_err(|_| Error::Rejected)?;
    if vendor.verify_with_context(msg, ctx, &signature) {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}

impl SignatureScheme for MlDsa44 {
    type SigningKey = MlDsa44SigningKey; // gitleaks:allow (a type name, not a key)
    type VerifyingKey = MlDsa44VerifyingKey; // gitleaks:allow (a type name, not a key)

    fn verifying_key(key: &Self::SigningKey) -> Self::VerifyingKey {
        let vendor = vendor_key::<ml_dsa::MlDsa44>(key.expose_secret());
        MlDsa44VerifyingKey::from_bytes(vendor.verifying_key().encode().0)
    }

    fn sign(
        key: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        sign_with::<ml_dsa::MlDsa44>(key.expose_secret(), msg, ctx, rng)
    }

    fn verify(key: &Self::VerifyingKey, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        verify_with::<ml_dsa::MlDsa44>(key.as_bytes(), msg, ctx, sig)
    }
}

impl SignatureScheme for MlDsa65 {
    type SigningKey = MlDsa65SigningKey; // gitleaks:allow (a type name, not a key)
    type VerifyingKey = MlDsa65VerifyingKey; // gitleaks:allow (a type name, not a key)

    fn verifying_key(key: &Self::SigningKey) -> Self::VerifyingKey {
        let vendor = vendor_key::<ml_dsa::MlDsa65>(key.expose_secret());
        MlDsa65VerifyingKey::from_bytes(vendor.verifying_key().encode().0)
    }

    fn sign(
        key: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        sign_with::<ml_dsa::MlDsa65>(key.expose_secret(), msg, ctx, rng)
    }

    fn verify(key: &Self::VerifyingKey, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        verify_with::<ml_dsa::MlDsa65>(key.as_bytes(), msg, ctx, sig)
    }
}

impl SignatureScheme for MlDsa87 {
    type SigningKey = MlDsa87SigningKey; // gitleaks:allow (a type name, not a key)
    type VerifyingKey = MlDsa87VerifyingKey; // gitleaks:allow (a type name, not a key)

    fn verifying_key(key: &Self::SigningKey) -> Self::VerifyingKey {
        let vendor = vendor_key::<ml_dsa::MlDsa87>(key.expose_secret());
        MlDsa87VerifyingKey::from_bytes(vendor.verifying_key().encode().0)
    }

    fn sign(
        key: &Self::SigningKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        sign_with::<ml_dsa::MlDsa87>(key.expose_secret(), msg, ctx, rng)
    }

    fn verify(key: &Self::VerifyingKey, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        verify_with::<ml_dsa::MlDsa87>(key.as_bytes(), msg, ctx, sig)
    }
}

/// Vendor-level checks for the vector cases the SPI cannot express: the file's `rnd`, a
/// precomputed `mu`, the internal interfaces, and the expanded (FIPS 204) private key. The
/// deprecated and internal vendor entry points (`from_expanded`, `to_expanded`,
/// `sign_internal`, `verify_internal`, `sign_mu_*`, `verify_mu`) are used here and nowhere
/// else. The expanded-key loader is only given keys the file calls well formed, because the
/// vendor does not validate them. Each parameter set runs every case of every file it appears
/// in and asserts the file's own counts (taken with an independent Python script).
#[cfg(test)]
#[allow(
    deprecated,
    reason = "the expanded signing key exists only in vendor test vectors"
)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use core::convert::Infallible;
    use core::mem::size_of;

    use lunecrypto_core::Error;
    use lunecrypto_core::sign::SignatureKey;
    use lunecrypto_testkit::acvp::{self, MlDsaInterface};
    use lunecrypto_testkit::vectors;
    use lunecrypto_testkit::wycheproof::{self, MlDsaCase};
    use ml_dsa::common::rand_core::{TryCryptoRng, TryRng};
    use ml_dsa::{EncodedSignature, ExpandedSigningKeyBytes};

    use super::*;

    type TestResult = Result<(), String>;

    /// Hands out one fixed 32-byte value, as the file's `rnd`. It is the vendor's hedged
    /// signing input, not an entropy source.
    struct FixedRnd {
        rnd: [u8; 32],
    }

    impl FixedRnd {
        fn new(rnd: &[u8]) -> Result<Self, String> {
            <[u8; 32]>::try_from(rnd)
                .map(|rnd| Self { rnd })
                .map_err(|_| format!("rnd of {} bytes", rnd.len()))
        }
    }

    impl TryRng for FixedRnd {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(0)
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            Ok(0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            // The vendor asks for exactly 32 bytes; a different request would leave `dst`
            // partly zero and the signature comparison would fail loudly.
            for (out, byte) in dst.iter_mut().zip(self.rnd) {
                *out = byte;
            }
            Ok(())
        }
    }

    impl TryCryptoRng for FixedRnd {}

    /// Signs one Wycheproof case with the vendor and compares with the file's signature, by
    /// message (with its context) and by `mu`, whichever the case carries.
    fn check_case<P: MlDsaParams>(key: &ExpandedSigningKey<P>, case: &MlDsaCase) -> TestResult {
        let rnd = case.rnd.clone().unwrap_or_else(|| vec![0u8; 32]);
        let hedged = rnd.iter().any(|byte| *byte != 0);
        if let Some(msg) = &case.msg {
            let signature = if hedged {
                key.sign_randomized(msg, &case.ctx, &mut FixedRnd::new(&rnd)?)
            } else {
                key.sign_deterministic(msg, &case.ctx)
            }
            .map_err(|_| format!("{}: the vendor refused to sign", case.label))?;
            if signature.encode().as_slice() != case.sig {
                return Err(format!("{}: the signature differs", case.label));
            }
        }
        if let Some(mu) = &case.mu {
            let mu = mu.as_slice().try_into().map_err(|_| "mu is not 64 bytes")?;
            let signature = if hedged {
                key.sign_mu_randomized(&mu, &mut FixedRnd::new(&rnd)?)
                    .map_err(|_| format!("{}: the vendor refused to sign mu", case.label))?
            } else {
                key.sign_mu_deterministic(&mu)
            };
            if signature.encode().as_slice() != case.sig {
                return Err(format!("{}: the signature over mu differs", case.label));
            }
        }
        Ok(())
    }

    /// Hands a signing case to the vendor and checks it ends as the file says.
    fn check_group<P: MlDsaParams>(
        key: &ExpandedSigningKey<P>,
        group: &wycheproof::MlDsaGroup,
    ) -> Result<(usize, usize), String> {
        let (mut signed, mut refused) = (0, 0);
        for case in &group.cases {
            if case.valid {
                check_case(key, case)?;
                signed += 1;
            } else if case.has("InvalidContext") {
                let msg = case.msg.as_deref().ok_or("no msg")?;
                if key.sign_deterministic(msg, &case.ctx).is_ok() {
                    return Err(format!("{}: an over-long context was signed", case.label));
                }
                refused += 1;
            } else {
                return Err(format!("{}: no rule for this case", case.label));
            }
        }
        Ok((signed, refused))
    }

    macro_rules! vendor_vectors {
        (
            $module:ident, $params:ident, $set:literal, $file:literal, $dk:ident, $adapter:ident,
            seed_valid = $seed_valid:literal, noseed_valid = $noseed_valid:literal,
            noseed_groups = $noseed_groups:literal
        ) => {
            mod $module {
                use super::*;

                type Params = ml_dsa::$params;

                #[test]
                fn core_lengths_equal_the_vendor_sizes() {
                    assert_eq!($dk::SEED_LEN, size_of::<Seed>());
                    assert_eq!(
                        $dk::VERIFYING_KEY_LEN,
                        size_of::<EncodedVerifyingKey<Params>>()
                    );
                    assert_eq!($dk::SIGNATURE_LEN, size_of::<EncodedSignature<Params>>());
                }

                #[test]
                fn wycheproof_sign_seed() -> TestResult {
                    let json =
                        vectors::read(concat!("wycheproof/", $file, "_sign_seed_test.json"))?;
                    let groups = wycheproof::mldsa_sign_seed_groups(&json, $set)?;
                    let (mut signed, mut refused, mut bad_seed) = (0, 0, 0);
                    for group in &groups {
                        let Ok(seed) = Seed::try_from(group.key.as_slice()) else {
                            bad_seed += group.cases.len();
                            continue;
                        };
                        let key = ExpandedSigningKey::<Params>::from_seed(&seed);
                        if let Some(public) = &group.public_key {
                            if key.verifying_key().encode().as_slice() != public.as_slice() {
                                return Err("the verifying key differs from publicKey".into());
                            }
                        }
                        let (s, r) = check_group(&key, group)?;
                        signed += s;
                        refused += r;
                    }
                    assert_eq!((signed, refused, bad_seed), ($seed_valid, 1, 3));
                    Ok(())
                }

                #[test]
                fn wycheproof_sign_noseed_expanded_keys() -> TestResult {
                    let json =
                        vectors::read(concat!("wycheproof/", $file, "_sign_noseed_test.json"))?;
                    let groups = wycheproof::mldsa_sign_noseed_groups(&json, $set)?;
                    assert_eq!(groups.len(), 23);
                    let (mut signed, mut refused, mut bad_length, mut skipped) = (0, 0, 0, 0);
                    for group in &groups {
                        let Ok(bytes) =
                            ExpandedSigningKeyBytes::<Params>::try_from(group.key.as_slice())
                        else {
                            bad_length += 1;
                            continue;
                        };
                        // The vendor does not validate an expanded key and may panic on a
                        // malformed one: the file's `InvalidPrivateKey` groups are not loaded.
                        // lunecrypto cannot load any expanded key (the SPI test refuses them).
                        if group.cases.iter().any(|case| case.has("InvalidPrivateKey")) {
                            skipped += group.cases.len();
                            continue;
                        }
                        let key = ExpandedSigningKey::<Params>::from_expanded(&bytes);
                        let (s, r) = check_group(&key, group)?;
                        signed += s;
                        refused += r;
                    }
                    assert_eq!(
                        (signed, refused, bad_length, skipped),
                        ($noseed_valid, 1, 2, $noseed_groups)
                    );
                    Ok(())
                }

                #[test]
                fn acvp_keygen_expanded_keys() -> TestResult {
                    let json = vectors::read("acvp/ML-DSA-keyGen-FIPS204/internalProjection.json")?;
                    let (cases, scope) = acvp::mldsa_keygen_cases(&json, $set)?;
                    assert_eq!((scope.in_set, cases.len()), (25, 25));
                    for (index, case) in cases.iter().enumerate() {
                        let seed = Seed::try_from(case.seed.as_slice())
                            .map_err(|_| format!("case {index}: seed"))?;
                        let key = ExpandedSigningKey::<Params>::from_seed(&seed);
                        if key.verifying_key().encode().as_slice() != case.pk.as_slice()
                            || key.to_expanded().as_slice() != case.sk.as_slice()
                        {
                            return Err(format!("case {index}: pk or the expanded sk differs"));
                        }
                    }
                    Ok(())
                }

                #[test]
                fn acvp_siggen() -> TestResult {
                    let json = vectors::read("acvp/ML-DSA-sigGen-FIPS204/internalProjection.json")?;
                    let parsed = acvp::mldsa_siggen_cases(&json, $set)?;
                    assert_eq!(parsed.cases.len(), 90);
                    let (mut external, mut internal, mut external_mu) = (0, 0, 0);
                    for (index, case) in parsed.cases.iter().enumerate() {
                        let sk = ExpandedSigningKeyBytes::<Params>::try_from(case.sk.as_slice())
                            .map_err(|_| format!("case {index}: sk of {} bytes", case.sk.len()))?;
                        let key = ExpandedSigningKey::<Params>::from_expanded(&sk);
                        if key.verifying_key().encode().as_slice() != case.pk.as_slice() {
                            return Err(format!("case {index}: pk differs from the key's"));
                        }
                        let vk = VerifyingKey::<Params>::decode(
                            &case.pk.as_slice().try_into().map_err(|_| "pk length")?,
                        );
                        let rnd = case.rnd.clone().unwrap_or_else(|| vec![0u8; 32]);
                        let (signature, verified) = match (case.interface, &case.message, &case.mu)
                        {
                            (MlDsaInterface::External, Some(msg), _) => {
                                external += 1;
                                let signature = if case.deterministic {
                                    key.sign_deterministic(msg, &case.context)
                                } else {
                                    key.sign_randomized(
                                        msg,
                                        &case.context,
                                        &mut FixedRnd::new(&rnd)?,
                                    )
                                }
                                .map_err(|_| format!("case {index}: sign"))?;
                                let ok = vk.verify_with_context(msg, &case.context, &signature);
                                (signature, ok)
                            }
                            (MlDsaInterface::Internal, Some(msg), _) => {
                                internal += 1;
                                let rnd = rnd.as_slice().try_into().map_err(|_| "rnd length")?;
                                let signature = key.sign_internal(&[msg.as_slice()], &rnd);
                                let ok = vk.verify_internal(msg, &signature);
                                (signature, ok)
                            }
                            (MlDsaInterface::ExternalMu, _, Some(mu)) => {
                                external_mu += 1;
                                let mu = mu.as_slice().try_into().map_err(|_| "mu length")?;
                                let signature = if case.deterministic {
                                    key.sign_mu_deterministic(&mu)
                                } else {
                                    key.sign_mu_randomized(&mu, &mut FixedRnd::new(&rnd)?)
                                        .map_err(|_| format!("case {index}: sign mu"))?
                                };
                                let ok = vk.verify_mu(&mu, &signature);
                                (signature, ok)
                            }
                            _ => return Err(format!("case {index}: no rule for it")),
                        };
                        if signature.encode().as_slice() != case.signature.as_slice() {
                            return Err(format!("case {index}: the signature differs"));
                        }
                        if !verified {
                            return Err(format!(
                                "case {index}: the vendor refused its own signature"
                            ));
                        }
                    }
                    assert_eq!((external, internal, external_mu), (30, 30, 30));
                    Ok(())
                }

                #[test]
                fn acvp_sigver_internal_interfaces() -> TestResult {
                    let json = vectors::read("acvp/ML-DSA-sigVer-FIPS204/internalProjection.json")?;
                    let parsed = acvp::mldsa_sigver_cases(&json, $set)?;
                    let (mut internal, mut mu, mut passed) = (0, 0, 0);
                    for (index, case) in parsed.cases.iter().enumerate() {
                        if case.interface == MlDsaInterface::External {
                            continue;
                        }
                        let vk = VerifyingKey::<Params>::decode(
                            &case.pk.as_slice().try_into().map_err(|_| "pk length")?,
                        );
                        let signature =
                            Signature::<Params>::try_from(case.signature.as_slice()).ok();
                        let accepted = match (case.interface, &case.message, &case.mu) {
                            (MlDsaInterface::Internal, Some(msg), _) => {
                                internal += 1;
                                signature.is_some_and(|sig| vk.verify_internal(msg, &sig))
                            }
                            (MlDsaInterface::ExternalMu, _, Some(value)) => {
                                mu += 1;
                                let value = value.as_slice().try_into().map_err(|_| "mu length")?;
                                signature.is_some_and(|sig| vk.verify_mu(&value, &sig))
                            }
                            _ => return Err(format!("case {index}: no rule for it")),
                        };
                        if accepted != case.test_passed {
                            return Err(format!(
                                "case {index}: testPassed {}, the vendor said {accepted}",
                                case.test_passed
                            ));
                        }
                        passed += usize::from(accepted);
                    }
                    assert_eq!((internal, mu, passed), (15, 15, 6));
                    Ok(())
                }
            }
        };
    }

    vendor_vectors!(
        mldsa44,
        MlDsa44,
        "ML-DSA-44",
        "mldsa_44",
        MlDsa44SigningKey,
        MlDsa44,
        seed_valid = 82,
        noseed_valid = 68,
        noseed_groups = 2
    );
    vendor_vectors!(
        mldsa65,
        MlDsa65,
        "ML-DSA-65",
        "mldsa_65",
        MlDsa65SigningKey,
        MlDsa65,
        seed_valid = 101,
        noseed_valid = 73,
        noseed_groups = 2
    );
    vendor_vectors!(
        mldsa87,
        MlDsa87,
        "ML-DSA-87",
        "mldsa_87",
        MlDsa87SigningKey,
        MlDsa87,
        seed_valid = 92,
        noseed_valid = 64,
        noseed_groups = 2
    );

    /// Counts the bytes it hands out, and can fail.
    struct Counter {
        drawn: usize,
        fail_with: Option<Error>,
    }

    impl Rng for Counter {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            if let Some(error) = self.fail_with {
                return Err(error);
            }
            for byte in dest {
                *byte = 0x5a;
                self.drawn += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn the_context_is_checked_before_anything_is_drawn() {
        let key = MlDsa65SigningKey::from_bytes([3u8; 32]);
        let mut rng = Counter {
            drawn: 0,
            fail_with: None,
        };
        // 255 bytes is the longest context; 256 is `InvalidParameter`, before any draw, even
        // with an `Rng` that would fail.
        assert!(MlDsa65::sign(&key, b"m", &[1u8; 255], &mut rng).is_ok());
        assert_eq!(rng.drawn, 32);
        let mut rng = Counter {
            drawn: 0,
            fail_with: Some(Error::Rng),
        };
        assert_eq!(
            MlDsa65::sign(&key, b"m", &[1u8; 256], &mut rng),
            Err(Error::InvalidParameter)
        );
        assert_eq!(rng.drawn, 0);
        // Verifying with a 256-byte context is `Rejected`.
        let vk = MlDsa65::verifying_key(&key);
        let signature = MlDsa65::sign(
            &key,
            b"m",
            &[1u8; 255],
            &mut Counter {
                drawn: 0,
                fail_with: None,
            },
        )
        .unwrap_or_default();
        assert_eq!(MlDsa65::verify(&vk, b"m", &[1u8; 255], &signature), Ok(()));
        assert_eq!(
            MlDsa65::verify(&vk, b"m", &[1u8; 256], &signature),
            Err(Error::Rejected)
        );
    }

    #[test]
    fn any_rng_failure_is_error_rng_and_the_same_stream_gives_the_same_signature() {
        let key = MlDsa87SigningKey::from_bytes([4u8; 32]);
        for error in [Error::Rejected, Error::InvalidParameter, Error::Rng] {
            let mut rng = Counter {
                drawn: 0,
                fail_with: Some(error),
            };
            assert_eq!(MlDsa87::sign(&key, b"m", b"", &mut rng), Err(Error::Rng));
        }
        let sign = || {
            MlDsa87::sign(
                &key,
                b"m",
                b"",
                &mut Counter {
                    drawn: 0,
                    fail_with: None,
                },
            )
        };
        assert!(sign().is_ok());
        assert_eq!(sign(), sign());
    }
}
