//! D98: deterministic mutations of every input kind the API parses from a peer or from
//! storage (key package, Welcome, commit, application message, client and group
//! envelopes). Each input gets every truncation plus single-byte replacements up to at
//! least 10,000 mutants; every call must return `Ok` or `Err`, never panic (a panic fails
//! the test). Counts are asserted so the run cannot pass vacuously.

use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
use lunecrypto_core::aead::XChaCha20Poly1305Key;
use lunecrypto_mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};

type C = Client<RustCryptoMls, XChaCha20Poly1305>;
type G = Group<RustCryptoMls, XChaCha20Poly1305>;
type TestResult = Result<(), String>;

/// Mutants per input kind, at least.
const PER_KIND: usize = 10_000;

fn e<T: core::fmt::Debug>(what: &'static str) -> impl FnOnce(T) -> String {
    move |x| format!("{what}: {x:?}")
}

/// A deterministic xorshift64* stream.
struct Mutator(u64);

impl Mutator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap_or(1)).unwrap_or(0)
    }
}

/// Every truncation of `input`, then single-byte replacements (never the same byte) until
/// there are `PER_KIND` mutants.
fn mutants(input: &[u8], seed: u64) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = (0..input.len())
        .filter_map(|n| input.get(..n).map(<[u8]>::to_vec))
        .collect();
    let mut m = Mutator(seed);
    while out.len() < PER_KIND {
        let mut mutant = input.to_vec();
        let at = m.below(mutant.len());
        let delta = u8::try_from(1 + m.below(255)).unwrap_or(1);
        if let Some(byte) = mutant.get_mut(at) {
            *byte = byte.wrapping_add(delta);
        }
        out.push(mutant);
    }
    out
}

/// Runs `f` on every mutant; returns (ok, err) and checks they add up.
fn run(name: &str, input: &[u8], seed: u64, mut f: impl FnMut(&[u8]) -> bool) -> TestResult {
    let all = mutants(input, seed);
    let (mut ok, mut err) = (0usize, 0usize);
    for mutant in &all {
        if f(mutant) {
            ok += 1;
        } else {
            err += 1;
        }
    }
    println!(
        "{name}: {} mutants of {} bytes: {ok} ok, {err} err",
        all.len(),
        input.len()
    );
    if ok + err != all.len() || all.len() < PER_KIND || err == 0 {
        return Err(format!("{name}: counts do not add up"));
    }
    Ok(())
}

fn trusted(who: &mut C) -> Result<(Vec<u8>, TrustedKeyPackage), String> {
    let fp = who.fingerprint().map_err(e("fp"))?;
    let bytes = who
        .key_packages_with_rng(&mut OsRng, 1)
        .map_err(e("kp"))?
        .remove(0);
    let info = parse_key_package::<RustCryptoMls>(&bytes).map_err(e("parse"))?;
    Ok((
        bytes,
        TrustedKeyPackage::verify(info, &fp).map_err(e("verify"))?,
    ))
}

#[test]
fn the_d98_mutation_set_never_panics() -> TestResult {
    let key = XChaCha20Poly1305Key::from_bytes([3; 32]);
    let alice = C::generate_with_rng(&mut OsRng, b"alice").map_err(e("alice"))?;
    let mut bob = C::generate_with_rng(&mut OsRng, b"bob").map_err(e("bob"))?;
    let mut a = G::create_with_rng(&mut OsRng, &alice).map_err(e("create"))?;
    let (kp_bytes, kp) = trusted(&mut bob)?;
    let add = a.add_with_rng(&mut OsRng, &[kp]).map_err(e("add"))?;
    a.confirm_commit().map_err(e("confirm"))?;
    let welcome = add.welcome().ok_or("no welcome")?.to_vec();

    // Key packages.
    run("key package", &kp_bytes, 1, |m| {
        parse_key_package::<RustCryptoMls>(m).is_ok()
    })?;

    // Welcomes: a fresh key package for bob so the real Welcome is joinable.
    run("welcome", &welcome, 2, |m| {
        bob.join_with_rng(&mut OsRng, m).is_ok()
    })?;
    let mut pending = bob.join_with_rng(&mut OsRng, &welcome).map_err(e("join"))?;
    let mut b = pending
        .accept(&mut bob, &alice.fingerprint().map_err(e("fp"))?)
        .map_err(e("accept"))?;

    // Commits and application messages, processed by bob.
    let update = a.self_update_with_rng(&mut OsRng).map_err(e("update"))?;
    a.confirm_commit().map_err(e("confirm"))?;
    let mut process = |m: &[u8]| match b.process(m) {
        Ok(Processed::Commit(_)) => b.discard_staged().is_ok(),
        Ok(_) => true,
        Err(_) => false,
    };
    run("commit", update.commit(), 3, &mut process)?;
    let message = a
        .encrypt_with_rng(&mut OsRng, b"mutate me")
        .map_err(e("encrypt"))?;
    run("application message", &message, 4, &mut process)?;

    // Envelopes.
    let client_envelope = bob.export_with_rng(&mut OsRng, &key).map_err(e("export"))?;
    run("client envelope", &client_envelope, 5, |m| {
        C::import(&key, m).is_ok()
    })?;
    let group_envelope = a.export_with_rng(&mut OsRng, &key).map_err(e("export"))?;
    run("group envelope", &group_envelope, 6, |m| {
        G::import(&key, m).is_ok()
    })?;
    Ok(())
}
