//! Client, Group and the trust gates through the public API (M6 step 5): D87–D91, the
//! commit lifecycle and crash recovery (D88 rev 1), the D89 caps, the group size limit
//! (D142). Round trips assert behaviour only (plaintexts, epochs, member sets,
//! authenticators), never message bytes (D95).
//!
//! Gates that need openmls to forge an input (a commit that changes a signature key or a
//! credential, a PublicMessage commit, an external commit, a member proposal) and the signer
//! vectors are unit tests in `src/openmls/group.rs`, the only module that may name openmls.

use lunecrypto_backend_rustcrypto::{OsRng, RustCryptoMls, XChaCha20Poly1305};
use lunecrypto_core::aead::XChaCha20Poly1305Key;
use lunecrypto_core::{Error, SecretVec};
use lunecrypto_mls::{
    Client, CommitView, Group, Member, Outgoing, Processed, Suite, TrustedKeyPackage,
    member_fingerprint, parse_key_package,
};
use lunecrypto_testkit::rng::{FailingRng, FixedRng};

type C = Client<RustCryptoMls, XChaCha20Poly1305>;
type G = Group<RustCryptoMls, XChaCha20Poly1305>;
type TestResult = Result<(), String>;

const SUITES: [Suite; 2] = [
    Suite::X25519ChaCha20Poly1305Sha256Ed25519,
    Suite::X25519Aes128GcmSha256Ed25519,
];

fn e<T: core::fmt::Debug>(what: &'static str) -> impl FnOnce(T) -> String {
    move |x| format!("{what}: {x:?}")
}

fn key() -> XChaCha20Poly1305Key {
    XChaCha20Poly1305Key::from_bytes([0x5A; 32])
}

fn client(identity: &[u8]) -> Result<C, String> {
    C::generate_with_rng(&mut OsRng, identity).map_err(e("generate"))
}

/// One key package of `who` in `suite`, trusted with `who`'s fingerprint.
fn trusted(who: &mut C, suite: Suite) -> Result<TrustedKeyPackage, String> {
    let expected = who.fingerprint().map_err(e("fingerprint"))?;
    let bytes = who
        .key_packages_for_suite_with_rng(&mut OsRng, suite, 1)
        .map_err(e("key packages"))?
        .remove(0);
    let info = parse_key_package::<RustCryptoMls>(&bytes).map_err(e("parse"))?;
    TrustedKeyPackage::verify(info, &expected).map_err(e("verify"))
}

fn welcome(out: &Outgoing) -> Result<&[u8], String> {
    out.welcome().ok_or_else(|| "no welcome".to_string())
}

/// `joiner` joins from `welcome`, trusting `inviter`.
fn join(joiner: &mut C, welcome: &[u8], inviter: &C) -> Result<G, String> {
    let mut pending = joiner
        .join_with_rng(&mut OsRng, welcome)
        .map_err(e("join"))?;
    pending
        .accept(joiner, &inviter.fingerprint().map_err(e("fingerprint"))?)
        .map_err(e("accept"))
}

/// Processes `message` as a commit and merges it with `verified`.
fn take_commit(group: &mut G, message: &[u8], verified: &[[u8; 32]]) -> Result<CommitView, String> {
    let Processed::Commit(view) = group.process(message).map_err(e("process commit"))? else {
        return Err("not a commit".into());
    };
    group.merge_staged(verified).map_err(e("merge"))?;
    Ok(view)
}

fn plaintext_of(processed: Processed) -> Result<(Member, SecretVec), String> {
    match processed {
        Processed::Application { sender, plaintext } => Ok((sender, plaintext)),
        other => Err(format!("not an application message: {other:?}")),
    }
}

struct Three {
    alice: C,
    bob: C,
    carol: C,
    a: G,
    b: G,
    c: G,
}

/// Alice creates a group in `suite` and adds Bob and Carol in one commit; both join.
fn three(suite: Suite) -> Result<Three, String> {
    let alice = client(b"alice")?;
    let mut bob = client(b"bob")?;
    let mut carol = client(b"carol")?;
    let mut a = G::create_for_suite_with_rng(&mut OsRng, &alice, suite).map_err(e("create"))?;
    let kps = [trusted(&mut bob, suite)?, trusted(&mut carol, suite)?];
    let out = a.add_with_rng(&mut OsRng, &kps).map_err(e("add"))?;
    a.confirm_commit().map_err(e("confirm"))?;
    let b = join(&mut bob, welcome(&out)?, &alice)?;
    let c = join(&mut carol, welcome(&out)?, &alice)?;
    Ok(Three {
        alice,
        bob,
        carol,
        a,
        b,
        c,
    })
}

fn same_epoch(groups: &[&G]) -> TestResult {
    let first = groups.first().ok_or("no group")?;
    for g in groups {
        if g.epoch() != first.epoch() || g.epoch_authenticator() != first.epoch_authenticator() {
            return Err(format!("epochs differ: {} vs {}", g.epoch(), first.epoch()));
        }
    }
    Ok(())
}

fn fingerprints(members: &[Member]) -> Vec<[u8; 32]> {
    let mut out: Vec<_> = members.iter().map(Member::fingerprint).collect();
    out.sort_unstable();
    out
}

/// `from` encrypts `text`; each of `to` decrypts it and sees `from` as the sender.
fn say(from: &mut G, to: &mut [&mut G], text: &[u8]) -> TestResult {
    let message = from
        .encrypt_with_rng(&mut OsRng, text)
        .map_err(e("encrypt"))?;
    for group in to.iter_mut() {
        let (sender, plaintext) = plaintext_of(group.process(&message).map_err(e("decrypt"))?)?;
        if plaintext.expose_secret() != text || sender.leaf_index() != from.leaf_index() {
            return Err("wrong plaintext or sender".into());
        }
    }
    Ok(())
}

/// The export of a client under a fixed nonce Rng: equal bytes iff equal state.
fn snapshot(client: &C) -> Result<Vec<u8>, String> {
    client
        .export_with_rng(&mut FixedRng::new([9; 32]), &key())
        .map_err(e("export"))
}

fn reimport_group(group: &G) -> Result<G, String> {
    let envelope = group
        .export_with_rng(&mut OsRng, &key())
        .map_err(e("export"))?;
    G::import(&key(), &envelope).map_err(e("import"))
}

// ---- Round trip --------------------------------------------------------------------------

#[test]
fn three_members_every_kind_with_export_and_import_mid_conversation() -> TestResult {
    for suite in SUITES {
        let Three {
            alice,
            mut bob,
            carol,
            mut a,
            mut b,
            mut c,
        } = three(suite)?;
        if a.suite() != suite || b.suite() != suite {
            return Err("wrong suite".into());
        }
        same_epoch(&[&a, &b, &c])?;
        let roster = fingerprints(&a.members().map_err(e("members"))?);
        let expected = {
            let mut v = vec![
                alice.fingerprint().map_err(e("fp"))?,
                bob.fingerprint().map_err(e("fp"))?,
                carol.fingerprint().map_err(e("fp"))?,
            ];
            v.sort_unstable();
            v
        };
        if roster != expected || fingerprints(&b.members().map_err(e("m"))?) != expected {
            return Err("member sets differ".into());
        }

        // Application messages every way.
        say(&mut a, &mut [&mut b, &mut c], b"from alice")?;
        say(&mut b, &mut [&mut a, &mut c], b"from bob")?;
        say(&mut c, &mut [&mut a, &mut b], b"from carol")?;

        // Export and import every member mid-conversation, then carry on.
        a = reimport_group(&a)?;
        b = reimport_group(&b)?;
        c = reimport_group(&c)?;
        say(&mut b, &mut [&mut a, &mut c], b"after import")?;

        // Self-update by Bob: a plain key update needs no fingerprint (D91).
        let out = b.self_update_with_rng(&mut OsRng).map_err(e("update"))?;
        if out.welcome().is_some() {
            return Err("a self-update has no welcome".into());
        }
        b.confirm_commit().map_err(e("confirm"))?;
        let view = take_commit(&mut a, out.commit(), &[])?;
        if !view.changed().is_empty() || view.sender().leaf_index() != b.leaf_index() {
            return Err("a plain update changes no credential".into());
        }
        take_commit(&mut c, out.commit(), &[])?;
        same_epoch(&[&a, &b, &c])?;
        say(&mut c, &mut [&mut a, &mut b], b"after update")?;

        // A fourth member, added by Carol: the others must verify Dave.
        let mut dave = client(b"dave")?;
        let dave_fp = dave.fingerprint().map_err(e("fp"))?;
        let out = c
            .add_with_rng(&mut OsRng, &[trusted(&mut dave, suite)?])
            .map_err(e("add dave"))?;
        c.confirm_commit().map_err(e("confirm"))?;
        let view = take_commit(&mut a, out.commit(), &[dave_fp])?;
        let [added] = view.added() else {
            return Err("one added member expected".into());
        };
        if added.fingerprint() != dave_fp {
            return Err("dave not in the view".into());
        }
        take_commit(&mut b, out.commit(), &[dave_fp])?;
        let mut d = join(&mut dave, welcome(&out)?, &carol)?;
        let dave_leaf = d.leaf_index();
        if added.leaf_index() != dave_leaf {
            return Err("the view's leaf index differs from the joined leaf".into());
        }
        same_epoch(&[&a, &b, &c, &d])?;
        say(&mut d, &mut [&mut a, &mut b, &mut c], b"hi from dave")?;

        // Bob removes Dave.
        let out = b
            .remove_with_rng(&mut OsRng, &[dave_leaf])
            .map_err(e("remove"))?;
        b.confirm_commit().map_err(e("confirm"))?;
        let view = take_commit(&mut a, out.commit(), &[])?;
        let [removed] = view.removed() else {
            return Err("one removed member expected".into());
        };
        if removed.fingerprint() != dave_fp {
            return Err("dave not removed in the view".into());
        }
        take_commit(&mut c, out.commit(), &[])?;
        same_epoch(&[&a, &b, &c])?;
        let view = take_commit(&mut d, out.commit(), &[])?;
        if !view.removes_self() || d.is_active() {
            return Err("dave's group is still active".into());
        }
        say(&mut a, &mut [&mut b, &mut c], b"without dave")?;
        if a.members().map_err(e("m"))?.len() != 3 {
            return Err("three members expected".into());
        }
        // The client's key packages were used up by the joins.
        if bob.key_package_count() != 0 {
            return Err("bob's key package was not consumed".into());
        }
        let _ = bob.key_packages_with_rng(&mut OsRng, 1).map_err(e("kp"))?;
    }
    Ok(())
}

#[test]
fn the_plaintext_is_a_secret_vec() -> TestResult {
    fn is_secret_vec(_: &SecretVec) {}
    let Three { mut a, mut b, .. } = three(Suite::default())?;
    let message = a.encrypt_with_rng(&mut OsRng, b"x").map_err(e("encrypt"))?;
    let (_, plaintext) = plaintext_of(b.process(&message).map_err(e("process"))?)?;
    is_secret_vec(&plaintext);
    if format!("{plaintext:?}").contains('x') {
        return Err("the plaintext printed".into());
    }
    Ok(())
}

// ---- D91 gates ---------------------------------------------------------------------------

#[test]
fn a_key_package_with_another_fingerprint_is_refused() -> TestResult {
    let mut bob = client(b"bob")?;
    let mallory = client(b"mallory")?;
    let bytes = bob
        .key_packages_with_rng(&mut OsRng, 1)
        .map_err(e("kp"))?
        .remove(0);
    let info = parse_key_package::<RustCryptoMls>(&bytes).map_err(e("parse"))?;
    if info.identity() != b"bob" || info.suite() != Suite::default() {
        return Err("info fields".into());
    }
    let fp = member_fingerprint::<RustCryptoMls>(b"bob", info.signature_key()).map_err(e("fp"))?;
    if fp != info.fingerprint() || fp != bob.fingerprint().map_err(e("fp"))? {
        return Err("fingerprints disagree".into());
    }
    let wrong = mallory.fingerprint().map_err(e("fp"))?;
    match TrustedKeyPackage::verify(info, &wrong) {
        Err(Error::Rejected) => Ok(()),
        other => Err(format!("verify with the wrong fingerprint: {other:?}")),
    }
}

#[test]
fn a_merge_without_every_added_fingerprint_is_refused_and_stays_staged() -> TestResult {
    let Three {
        mut a,
        mut b,
        mut c,
        carol,
        ..
    } = three(Suite::default())?;
    let mut dave = client(b"dave")?;
    let mut erin = client(b"erin")?;
    let (dave_fp, erin_fp) = (
        dave.fingerprint().map_err(e("fp"))?,
        erin.fingerprint().map_err(e("fp"))?,
    );
    let kps = [
        trusted(&mut dave, Suite::default())?,
        trusted(&mut erin, Suite::default())?,
    ];
    let out = c.add_with_rng(&mut OsRng, &kps).map_err(e("add"))?;
    c.confirm_commit().map_err(e("confirm"))?;
    let epoch = a.epoch();
    let Processed::Commit(view) = a.process(out.commit()).map_err(e("process"))? else {
        return Err("not a commit".into());
    };
    if fingerprints(view.added()) != {
        let mut v = vec![dave_fp, erin_fp];
        v.sort_unstable();
        v
    } {
        return Err("added view".into());
    }
    for verified in [
        vec![],
        vec![dave_fp],
        vec![erin_fp],
        vec![carol.fingerprint().map_err(e("fp"))?],
    ] {
        if a.merge_staged(&verified) != Err(Error::Rejected) {
            return Err(format!(
                "merge with {} fingerprints was not refused",
                verified.len()
            ));
        }
        if a.epoch() != epoch || !a.has_staged_commit() {
            return Err("a refused merge changed the group".into());
        }
    }
    // Still staged: process and export are refused until merged or discarded.
    if a.process(out.commit()).err() != Some(Error::InvalidParameter) {
        return Err("process while staged".into());
    }
    if a.export_with_rng(&mut OsRng, &key()).err() != Some(Error::InvalidParameter) {
        return Err("export while staged".into());
    }
    a.merge_staged(&[erin_fp, dave_fp]).map_err(e("merge"))?;
    take_commit(&mut b, out.commit(), &[dave_fp, erin_fp])?;
    same_epoch(&[&a, &b, &c])?;
    Ok(())
}

#[test]
fn discarding_a_staged_commit_keeps_the_epoch() -> TestResult {
    let Three { mut a, mut b, .. } = three(Suite::default())?;
    let out = b.self_update_with_rng(&mut OsRng).map_err(e("update"))?;
    let epoch = a.epoch();
    let Processed::Commit(_) = a.process(out.commit()).map_err(e("process"))? else {
        return Err("not a commit".into());
    };
    a.discard_staged().map_err(e("discard"))?;
    if a.epoch() != epoch || a.has_staged_commit() {
        return Err("discard changed the epoch".into());
    }
    if a.discard_staged().err() != Some(Error::InvalidParameter) {
        return Err("second discard".into());
    }
    Ok(())
}

#[test]
fn accept_with_the_wrong_inviter_is_refused_and_leaves_the_client_unchanged() -> TestResult {
    let alice = client(b"alice")?;
    let mallory = client(b"mallory")?;
    let mut bob = client(b"bob")?;
    let mut a = G::create_with_rng(&mut OsRng, &alice).map_err(e("create"))?;
    let out = a
        .add_with_rng(&mut OsRng, &[trusted(&mut bob, Suite::default())?])
        .map_err(e("add"))?;
    a.confirm_commit().map_err(e("confirm"))?;
    let before = snapshot(&bob)?;
    let mut pending = bob
        .join_with_rng(&mut OsRng, welcome(&out)?)
        .map_err(e("join"))?;
    if pending.inviter().fingerprint() != alice.fingerprint().map_err(e("fp"))?
        || pending.members().len() != 2
    {
        return Err("pending join view".into());
    }
    if snapshot(&bob)? != before {
        return Err("join_with_rng changed the client".into());
    }
    let wrong = mallory.fingerprint().map_err(e("fp"))?;
    if pending.accept(&mut bob, &wrong).err() != Some(Error::Rejected) {
        return Err("accept with the wrong inviter".into());
    }
    if snapshot(&bob)? != before || bob.key_package_count() != 1 {
        return Err("a refused accept changed the client".into());
    }
    // Another client cannot accept bob's pending join.
    let mut other = client(b"other")?;
    if pending
        .accept(&mut other, &alice.fingerprint().map_err(e("fp"))?)
        .err()
        != Some(Error::InvalidParameter)
    {
        return Err("accept by another client".into());
    }
    // The pending join is still usable with the right fingerprint.
    let b = pending
        .accept(&mut bob, &alice.fingerprint().map_err(e("fp"))?)
        .map_err(e("accept"))?;
    same_epoch(&[&a, &b])?;
    if bob.key_package_count() != 0 || snapshot(&bob)? == before {
        return Err("the key package was not consumed".into());
    }
    if pending
        .accept(&mut bob, &alice.fingerprint().map_err(e("fp"))?)
        .err()
        != Some(Error::InvalidParameter)
    {
        return Err("second accept".into());
    }
    Ok(())
}

#[test]
fn a_failed_join_leaves_the_client_unchanged() -> TestResult {
    let alice = client(b"alice")?;
    let mut bob = client(b"bob")?;
    let mut carol = client(b"carol")?;
    let mut a = G::create_with_rng(&mut OsRng, &alice).map_err(e("create"))?;
    let out = a
        .add_with_rng(&mut OsRng, &[trusted(&mut carol, Suite::default())?])
        .map_err(e("add"))?;
    let _ = bob.key_packages_with_rng(&mut OsRng, 2).map_err(e("kp"))?;
    let before = snapshot(&bob)?;
    // A Welcome for someone else's key package.
    if bob.join_with_rng(&mut OsRng, welcome(&out)?).err() != Some(Error::Rejected) {
        return Err("a welcome for another key package".into());
    }
    // A corrupt Welcome for one of bob's key packages.
    a.discard_commit().map_err(e("discard"))?;
    let out = a
        .add_with_rng(&mut OsRng, &[trusted(&mut bob, Suite::default())?])
        .map_err(e("add"))?;
    let before = {
        let _ = before;
        snapshot(&bob)?
    };
    let mut corrupt = welcome(&out)?.to_vec();
    let last = corrupt.len() - 1;
    if let Some(byte) = corrupt.get_mut(last) {
        *byte ^= 1;
    }
    for bad in [
        corrupt.as_slice(),
        welcome(&out)?.get(..40).ok_or("short")?,
        b"".as_slice(),
        out.commit(),
    ] {
        if bob.join_with_rng(&mut OsRng, bad).err() != Some(Error::Rejected) {
            return Err("a corrupt welcome".into());
        }
        if snapshot(&bob)? != before {
            return Err("a failed join changed the client".into());
        }
    }
    Ok(())
}

// ---- Lifecycle ---------------------------------------------------------------------------

#[test]
fn a_pending_commit_blocks_sending_but_not_export() -> TestResult {
    let Three {
        mut a,
        mut bob,
        mut b,
        ..
    } = three(Suite::default())?;
    let out = a.self_update_with_rng(&mut OsRng).map_err(e("update"))?;
    if !a.has_pending_commit() {
        return Err("no pending commit".into());
    }
    let kp = trusted(&mut bob, Suite::default())?;
    let checks: [(&str, Result<(), Error>); 4] = [
        ("encrypt", a.encrypt_with_rng(&mut OsRng, b"x").map(|_| ())),
        ("add", a.add_with_rng(&mut OsRng, &[kp]).map(|_| ())),
        (
            "remove",
            a.remove_with_rng(&mut OsRng, &[b.leaf_index()]).map(|_| ()),
        ),
        (
            "self_update",
            a.self_update_with_rng(&mut OsRng).map(|_| ()),
        ),
    ];
    for (name, result) in checks {
        if result != Err(Error::InvalidParameter) {
            return Err(format!("{name} while pending: {result:?}"));
        }
    }
    a.export_with_rng(&mut OsRng, &key())
        .map_err(e("export while pending"))?;
    // Application messages from others still process while ours is pending.
    let message = b
        .encrypt_with_rng(&mut OsRng, b"hello")
        .map_err(e("encrypt"))?;
    plaintext_of(a.process(&message).map_err(e("process"))?)?;
    a.confirm_commit().map_err(e("confirm"))?;
    take_commit(&mut b, out.commit(), &[])?;
    same_epoch(&[&a, &b])?;
    if a.confirm_commit().err() != Some(Error::InvalidParameter)
        || a.discard_commit().err() != Some(Error::InvalidParameter)
    {
        return Err("confirm or discard without a pending commit".into());
    }
    Ok(())
}

#[test]
fn a_staged_commit_blocks_sending_too() -> TestResult {
    let Three { mut a, mut b, .. } = three(Suite::default())?;
    let out = b.self_update_with_rng(&mut OsRng).map_err(e("update"))?;
    let Processed::Commit(_) = a.process(out.commit()).map_err(e("process"))? else {
        return Err("not a commit".into());
    };
    if a.encrypt_with_rng(&mut OsRng, b"x").err() != Some(Error::InvalidParameter)
        || a.self_update_with_rng(&mut OsRng).err() != Some(Error::InvalidParameter)
    {
        return Err("sending while staged".into());
    }
    Ok(())
}

#[test]
fn the_losing_pending_commit_is_discarded_and_the_winner_processes() -> TestResult {
    let Three {
        mut a,
        mut b,
        mut c,
        ..
    } = three(Suite::default())?;
    let mine = a.self_update_with_rng(&mut OsRng).map_err(e("a update"))?;
    let theirs = b.self_update_with_rng(&mut OsRng).map_err(e("b update"))?;
    // The delivery service orders bob's commit first.
    b.confirm_commit().map_err(e("confirm"))?;
    take_commit(&mut c, theirs.commit(), &[])?;
    let epoch = a.epoch();
    if a.process(theirs.commit()).err() != Some(Error::InvalidParameter) || a.epoch() != epoch {
        return Err("a competing commit while ours is pending".into());
    }
    a.discard_commit().map_err(e("discard"))?;
    take_commit(&mut a, theirs.commit(), &[])?;
    same_epoch(&[&a, &b, &c])?;
    // The losing commit is now from an old epoch for everyone.
    if b.process(mine.commit()).is_ok() {
        return Err("the losing commit processed".into());
    }
    say(&mut a, &mut [&mut b, &mut c], b"agreed")?;
    Ok(())
}

// ---- Crash recovery (D88 rev 1) ----------------------------------------------------------

#[test]
fn an_imported_pending_commit_is_confirmed_like_the_others_processed_it() -> TestResult {
    let Three {
        mut a,
        mut b,
        mut c,
        ..
    } = three(Suite::default())?;
    let out = a.self_update_with_rng(&mut OsRng).map_err(e("update"))?;
    let envelope = a.export_with_rng(&mut OsRng, &key()).map_err(e("export"))?;
    drop(a); // the crash
    let mut a = G::import(&key(), &envelope).map_err(e("import"))?;
    if !a.has_pending_commit() {
        return Err("the pending commit was not in the export".into());
    }
    take_commit(&mut b, out.commit(), &[])?;
    take_commit(&mut c, out.commit(), &[])?;
    a.confirm_commit().map_err(e("confirm"))?;
    same_epoch(&[&a, &b, &c])?;
    say(&mut a, &mut [&mut b, &mut c], b"recovered")?;
    Ok(())
}

#[test]
fn an_imported_pending_commit_is_discarded_for_a_competing_one() -> TestResult {
    let Three {
        mut a,
        mut b,
        mut c,
        ..
    } = three(Suite::default())?;
    let _lost = a.self_update_with_rng(&mut OsRng).map_err(e("update"))?;
    let envelope = a.export_with_rng(&mut OsRng, &key()).map_err(e("export"))?;
    drop(a);
    let mut a = G::import(&key(), &envelope).map_err(e("import"))?;
    let winner = c.self_update_with_rng(&mut OsRng).map_err(e("c update"))?;
    c.confirm_commit().map_err(e("confirm"))?;
    take_commit(&mut b, winner.commit(), &[])?;
    if !a.has_pending_commit() {
        return Err("no pending commit after import".into());
    }
    a.discard_commit().map_err(e("discard"))?;
    take_commit(&mut a, winner.commit(), &[])?;
    same_epoch(&[&a, &b, &c])?;
    say(&mut b, &mut [&mut a, &mut c], b"continued")?;
    Ok(())
}

#[test]
fn an_import_of_the_pre_process_export_reprocesses_the_same_commit() -> TestResult {
    let Three {
        mut a,
        mut b,
        mut c,
        ..
    } = three(Suite::default())?;
    let envelope = a.export_with_rng(&mut OsRng, &key()).map_err(e("export"))?;
    let out = b.self_update_with_rng(&mut OsRng).map_err(e("update"))?;
    b.confirm_commit().map_err(e("confirm"))?;
    // Staged, then the crash before the merge.
    let Processed::Commit(_) = a.process(out.commit()).map_err(e("process"))? else {
        return Err("not a commit".into());
    };
    drop(a);
    let mut a = G::import(&key(), &envelope).map_err(e("import"))?;
    take_commit(&mut a, out.commit(), &[])?;
    take_commit(&mut c, out.commit(), &[])?;
    same_epoch(&[&a, &b, &c])?;
    say(&mut b, &mut [&mut a, &mut c], b"after replay")?;
    Ok(())
}

// ---- Behaviour ---------------------------------------------------------------------------

#[test]
fn a_removed_member_cannot_read_the_next_epoch() -> TestResult {
    let Three {
        mut a,
        mut b,
        mut c,
        ..
    } = three(Suite::default())?;
    let out = a
        .remove_with_rng(&mut OsRng, &[c.leaf_index()])
        .map_err(e("remove"))?;
    a.confirm_commit().map_err(e("confirm"))?;
    take_commit(&mut b, out.commit(), &[])?;
    let message = a
        .encrypt_with_rng(&mut OsRng, b"secret")
        .map_err(e("encrypt"))?;
    // Carol has not processed her removal: the new epoch is unreadable.
    if c.process(&message).err() != Some(Error::Rejected) {
        return Err("carol read the next epoch".into());
    }
    let view = take_commit(&mut c, out.commit(), &[])?;
    if !view.removes_self() || c.is_active() {
        return Err("carol is still active".into());
    }
    // An inactive group refuses to send or process, and still exports.
    if c.process(&message).err() != Some(Error::InvalidParameter)
        || c.encrypt_with_rng(&mut OsRng, b"x").err() != Some(Error::InvalidParameter)
        || c.self_update_with_rng(&mut OsRng).err() != Some(Error::InvalidParameter)
    {
        return Err("an inactive group".into());
    }
    let c = reimport_group(&c)?;
    if c.is_active() {
        return Err("inactive after import".into());
    }
    plaintext_of(b.process(&message).map_err(e("bob"))?)?;
    Ok(())
}

#[test]
fn own_and_non_private_messages_are_rejected() -> TestResult {
    let Three { mut a, mut bob, .. } = three(Suite::default())?;
    let own = a
        .encrypt_with_rng(&mut OsRng, b"echo")
        .map_err(e("encrypt"))?;
    if a.process(&own).err() != Some(Error::Rejected) {
        return Err("own message".into());
    }
    let kp = bob
        .key_packages_with_rng(&mut OsRng, 1)
        .map_err(e("kp"))?
        .remove(0);
    if a.process(&kp).err() != Some(Error::Rejected) {
        return Err("a key package as a message".into());
    }
    Ok(())
}

#[test]
fn oversize_inputs_are_rejected() -> TestResult {
    let Three { mut a, bob, .. } = three(Suite::default())?;
    let big = vec![0u8; (16 << 20) + 1];
    if parse_key_package::<RustCryptoMls>(big.get(..=(1 << 20)).ok_or("short")?).err()
        != Some(Error::Rejected)
        || bob.join_with_rng(&mut OsRng, &big).err() != Some(Error::Rejected)
        || a.process(&big).err() != Some(Error::Rejected)
    {
        return Err("an oversize input".into());
    }
    let too_long = vec![0u8; (15 << 20) + 1];
    if a.encrypt_with_rng(&mut OsRng, &too_long).err() != Some(Error::InvalidParameter) {
        return Err("an oversize plaintext".into());
    }
    Ok(())
}

#[test]
fn identities_and_removals_are_checked() -> TestResult {
    if C::generate_with_rng(&mut OsRng, b"").err() != Some(Error::InvalidParameter)
        || C::generate_with_rng(&mut OsRng, &[1u8; 1025]).err() != Some(Error::InvalidParameter)
    {
        return Err("identity bounds".into());
    }
    client(&[1u8; 1024])?;
    let Three { mut a, b, .. } = three(Suite::default())?;
    for bad in [
        vec![],
        vec![a.leaf_index()],
        vec![b.leaf_index(), b.leaf_index()],
        vec![99],
    ] {
        if a.remove_with_rng(&mut OsRng, &bad).err() != Some(Error::InvalidParameter) {
            return Err(format!("remove {bad:?}"));
        }
    }
    if a.add_with_rng(&mut OsRng, &[]).err() != Some(Error::InvalidParameter) {
        return Err("empty add".into());
    }
    Ok(())
}

#[test]
fn a_key_package_of_another_suite_or_member_is_refused() -> TestResult {
    let Three { mut a, mut bob, .. } = three(Suite::default())?;
    let other_suite = trusted(&mut bob, Suite::X25519Aes128GcmSha256Ed25519)?;
    if a.add_with_rng(&mut OsRng, &[other_suite]).err() != Some(Error::InvalidParameter) {
        return Err("a key package of another suite".into());
    }
    // Bob is a member already: his signature key is in the tree.
    let again = trusted(&mut bob, Suite::default())?;
    if a.add_with_rng(&mut OsRng, &[again]).err() != Some(Error::InvalidParameter) {
        return Err("a member's own key package".into());
    }
    if a.has_pending_commit() {
        return Err("a refused add left a commit".into());
    }
    Ok(())
}

#[test]
fn a_failing_rng_is_an_error_and_changes_nothing() -> TestResult {
    let Three { mut a, mut b, .. } = three(Suite::default())?;
    let epoch = a.epoch();
    if a.self_update_with_rng(&mut FailingRng).err() != Some(Error::Rng)
        || a.encrypt_with_rng(&mut FailingRng, b"x").err() != Some(Error::Rng)
        || a.export_with_rng(&mut FailingRng, &key()).err() != Some(Error::Rng)
        || C::generate_with_rng(&mut FailingRng, b"x").err() != Some(Error::Rng)
    {
        return Err("a failing rng".into());
    }
    if a.has_pending_commit() || a.epoch() != epoch {
        return Err("a failed draw changed the group".into());
    }
    say(&mut a, &mut [&mut b], b"still fine")?;
    Ok(())
}

// ---- Key-package lifecycle ---------------------------------------------------------------

/// Q42: `forget_key_packages_before(t)` deletes the key packages whose lifetime starts before
/// `t` (Unix seconds). openmls back-dates the start of a lifetime by one hour, so a package
/// made just now starts at `now - 3600`: a cut-off two hours ago keeps it and a cut-off of now
/// deletes it, each by a margin of an hour, with no clock injected. A comparison on the end of
/// the lifetime, one that ignores the lifetime, or one with the direction swapped fails one of
/// the two. If a later openmls changes the back-dating, this test fails: that is the signal to
/// change the documentation that states it.
#[test]
fn forgetting_cuts_at_the_start_of_the_lifetime() -> TestResult {
    let mut bob = client(b"bob")?;
    let n = 5;
    let _ = bob
        .key_packages_with_rng(&mut OsRng, n)
        .map_err(e("key packages"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(e("clock"))?
        .as_secs();
    // Two hours ago is before every lifetime's start: nothing goes.
    if bob
        .forget_key_packages_before(now - 7200)
        .map_err(e("forget"))?
        != 0
        || bob.key_package_count() != n
    {
        return Err("a cut-off before every lifetime forgot something".into());
    }
    // A cut-off of now is after every start (the packages were made a moment ago and start an
    // hour before that): everything goes, and a second call finds nothing.
    if bob.forget_key_packages_before(now).map_err(e("forget"))? != n
        || bob.key_package_count() != 0
    {
        return Err("a cut-off after every lifetime did not forget them all".into());
    }
    if bob
        .forget_key_packages_before(u64::MAX)
        .map_err(e("forget"))?
        != 0
    {
        return Err("a second forget found key packages".into());
    }
    // Packages made after the forget are unaffected by the old cut-off and counted again.
    let _ = bob
        .key_packages_with_rng(&mut OsRng, 2)
        .map_err(e("again"))?;
    if bob
        .forget_key_packages_before(now - 7200)
        .map_err(e("forget"))?
        != 0
        || bob.key_package_count() != 2
    {
        return Err("new key packages were forgotten by an old cut-off".into());
    }
    Ok(())
}

#[test]
fn the_key_package_cap_refuses_and_forgetting_recovers() -> TestResult {
    let mut bob = client(b"bob")?;
    let _ = bob
        .key_packages_with_rng(&mut OsRng, 2000)
        .map_err(e("fill"))?;
    if bob.key_packages_with_rng(&mut OsRng, 49).err() != Some(Error::InvalidParameter)
        || bob.key_package_count() != 2000
    {
        return Err("over the cap".into());
    }
    let _ = bob
        .key_packages_with_rng(&mut OsRng, 48)
        .map_err(e("to the cap"))?;
    if bob.key_package_count() != 2048
        || bob.key_packages_with_rng(&mut OsRng, 1).err() != Some(Error::InvalidParameter)
    {
        return Err("at the cap".into());
    }
    // Nothing starts its lifetime before the epoch: nothing is forgotten.
    if bob.forget_key_packages_before(0).map_err(e("forget"))? != 0 {
        return Err("forgot too much".into());
    }
    if bob
        .forget_key_packages_before(u64::MAX)
        .map_err(e("forget"))?
        != 2048
        || bob.key_package_count() != 0
    {
        return Err("forget all".into());
    }
    let kp = bob
        .key_packages_with_rng(&mut OsRng, 1)
        .map_err(e("again"))?;
    if kp.len() != 1 || bob.key_package_count() != 1 {
        return Err("generate again".into());
    }
    Ok(())
}

// ---- Group size limit (D142) -------------------------------------------------------------

/// The most members `add` makes.
const LARGEST: usize = 1000;

/// An identity of exactly `len` bytes (10 or more), distinct for each `n`.
fn identity(n: usize, len: usize) -> Vec<u8> {
    let mut out = format!("m{n:09}").into_bytes();
    out.resize(len, b'x');
    out
}

/// `group` exported and imported again: same epoch, same pending state, `members` members.
fn exported(group: &G, members: usize, what: &str) -> Result<G, String> {
    let back = reimport_group(group).map_err(|x| format!("{what}: {x}"))?;
    let now = back.members().map_err(e("members"))?.len();
    if back.epoch() != group.epoch()
        || back.has_pending_commit() != group.has_pending_commit()
        || now != members
    {
        return Err(format!(
            "{what}: the imported group differs ({now} members)"
        ));
    }
    Ok(back)
}

/// The bytes a Welcome for `new` members spends on each of them. They all take the same.
fn entry_len(welcome: &[u8], new: usize) -> Result<usize, String> {
    // version ‖ wire_format ‖ cipher_suite ‖ secrets<V> ‖ encrypted_group_info<V>
    let (secrets, _) = varint(welcome.get(6..).ok_or("short")?)?;
    if secrets % new != 0 {
        return Err(format!("{secrets} bytes for {new} members"));
    }
    Ok(secrets / new)
}

/// Alice adds `LARGEST - 1` members in one commit. The group exports and imports with the
/// commit pending, after it, and on the joiner's side; one more member is refused and the
/// group carries on. `add` counts members, so this covers the receiver's state too.
fn the_largest_group(identity_len: usize) -> TestResult {
    let alice = client(&identity(0, identity_len))?;
    let mut a = G::create_with_rng(&mut OsRng, &alice).map_err(e("create"))?;
    let mut kps = Vec::with_capacity(LARGEST);
    let mut joiner = None;
    for i in 1..LARGEST {
        let mut party = client(&identity(i, identity_len))?;
        kps.push(trusted(&mut party, Suite::default())?);
        if i == 1 {
            joiner = Some(party);
        }
    }
    let out = a
        .add_with_rng(&mut OsRng, &kps)
        .map_err(e("add the largest"))?;

    // With the commit pending: the imported copy confirms it and has every member.
    let mut pending = exported(&a, 1, "pending")?;
    pending
        .confirm_commit()
        .map_err(e("confirm the imported"))?;
    exported(&pending, LARGEST, "confirmed from the import")?;

    a.confirm_commit().map_err(e("confirm"))?;
    let mut a = exported(&a, LARGEST, "confirmed")?;
    let mut joiner = joiner.ok_or("no joiner")?;
    let invitation = welcome(&out)?;
    let entry = entry_len(invitation, LARGEST - 1)?;
    println!(
        "a Welcome for {} members with identities of {identity_len} bytes: {} bytes, {entry} \
         for each",
        LARGEST - 1,
        invitation.len()
    );
    // `join` reads a Welcome of up to 2 MiB; `src/openmls/group.rs` counts 256 bytes for
    // each new member when it proves at compile time that `add` cannot make a longer one.
    if invitation.len() > (2 << 20) / 2 || entry > 256 {
        return Err("the largest Welcome is not far below the length cap".into());
    }
    let from_welcome = join(&mut joiner, invitation, &alice)?;
    let mut b = exported(&from_welcome, LARGEST, "joined")?;
    say(&mut a, &mut [&mut b], b"from alice")?;
    say(&mut b, &mut [&mut a], b"from the joiner")?;

    let mut extra = client(&identity(LARGEST, identity_len))?;
    let epoch = a.epoch();
    match a.add_with_rng(&mut OsRng, &[trusted(&mut extra, Suite::default())?]) {
        Err(Error::InvalidParameter) => {}
        other => return Err(format!("one more member: {other:?}")),
    }
    if a.has_pending_commit() || a.epoch() != epoch {
        return Err("the refused add changed the group".into());
    }
    say(&mut a, &mut [&mut b], b"still usable")?;
    say(&mut b, &mut [&mut a], b"and back")?;

    // The limit counts the members there are plus the new ones: 1 + 1000 is refused too.
    kps.push(trusted(&mut extra, Suite::default())?);
    let mut fresh = G::create_with_rng(&mut OsRng, &alice).map_err(e("create"))?;
    match fresh.add_with_rng(&mut OsRng, &kps) {
        Err(Error::InvalidParameter) => {}
        other => return Err(format!("1001 in one add: {other:?}")),
    }
    if fresh.has_pending_commit() || fresh.epoch() != 0 {
        return Err("the refused add changed the new group".into());
    }
    Ok(())
}

#[test]
fn a_group_of_1000_works_and_one_more_member_is_refused() -> TestResult {
    the_largest_group(10)
}

/// The longest identity with which 1000 members fit under the group information bound
/// (`MAX_MLS_INFO_LEN`) when one member adds everyone at once; the public docs give this
/// number.
const LONGEST_AT_LARGEST: usize = 356;

#[test]
fn a_group_of_1000_with_identities_near_the_bound_exports_and_imports() -> TestResult {
    the_largest_group(LONGEST_AT_LARGEST)
}

/// With identities of 1024 bytes the group information, not the member count, is what
/// limits a group: 439 members fit and 440 do not.
#[test]
fn with_identities_of_1024_bytes_the_group_information_limits_the_group() -> TestResult {
    const LEN: usize = 1024;
    const FITS: usize = 439;
    let alice = client(&identity(0, LEN))?;
    let mut a = G::create_with_rng(&mut OsRng, &alice).map_err(e("create"))?;
    let mut kps = Vec::with_capacity(LARGEST);
    let mut joiner = None;
    for i in 1..LARGEST {
        let mut party = client(&identity(i, LEN))?;
        kps.push(trusted(&mut party, Suite::default())?);
        if i == 1 {
            joiner = Some(party);
        }
    }
    // 1000 members, and one more than fits: refused, the group unchanged and usable.
    for count in [LARGEST - 1, FITS] {
        let extra = kps.get(..count).ok_or("too few packages")?;
        match a.add_with_rng(&mut OsRng, extra) {
            Err(Error::InvalidParameter) => {}
            other => return Err(format!("{} members: {other:?}", count + 1)),
        }
        if a.has_pending_commit() || a.epoch() != 0 {
            return Err("the refused add changed the group".into());
        }
        exported(&a, 1, "after a refused add")?;
        a.encrypt_with_rng(&mut OsRng, b"still usable")
            .map_err(e("encrypt"))?;
    }

    let out = a
        .add_with_rng(&mut OsRng, kps.get(..FITS - 1).ok_or("too few packages")?)
        .map_err(e("add the largest that fits"))?;
    exported(&a, 1, "pending")?;
    a.confirm_commit().map_err(e("confirm"))?;
    let mut a = exported(&a, FITS, "confirmed")?;
    let mut joiner = joiner.ok_or("no joiner")?;
    let mut b = join(&mut joiner, welcome(&out)?, &alice)?;
    exported(&b, FITS, "joined")?;
    say(&mut a, &mut [&mut b], b"from alice")?;
    say(&mut b, &mut [&mut a], b"from the joiner")
}

/// An MLS variable-length integer at the start of `bytes` (RFC 9420 §2.1.2): its value and
/// its own length.
fn varint(bytes: &[u8]) -> Result<(usize, usize), String> {
    let first = *bytes.first().ok_or("empty")?;
    let len = 1usize << (first >> 6);
    let mut value = usize::from(first & 0x3f);
    for byte in bytes.get(1..len).ok_or("short varint")? {
        value = (value << 8) | usize::from(*byte);
    }
    Ok((value, len))
}

/// A Welcome with a forged, long `encrypted_group_info` (over 65535 bytes, the sealed box
/// bound) is `Rejected` (never a panic) and the client is unchanged. The `info` bound itself
/// (512 KiB) is checked at the provider seam in `src/openmls/group.rs` and, from the
/// joiner's side, in `tests/welcome_bound.rs`.
#[test]
fn a_welcome_with_a_forged_long_group_info_is_rejected() -> TestResult {
    let alice = client(b"alice")?;
    let mut bob = client(b"bob")?;
    let mut a = G::create_with_rng(&mut OsRng, &alice).map_err(e("create"))?;
    let out = a
        .add_with_rng(&mut OsRng, &[trusted(&mut bob, Suite::default())?])
        .map_err(e("add"))?;
    let real = welcome(&out)?;
    // version ‖ wire_format ‖ cipher_suite ‖ secrets<V> ‖ encrypted_group_info<V>
    let secrets_at = 6;
    let (secrets_len, prefix) = varint(real.get(secrets_at..).ok_or("short")?)?;
    let info_at = secrets_at + prefix + secrets_len;
    let (info_len, info_prefix) = varint(real.get(info_at..).ok_or("short")?)?;
    if info_at + info_prefix + info_len != real.len() {
        return Err("the welcome layout is not as expected".into());
    }
    let big = 70_000usize;
    let mut forged = real.get(..info_at).ok_or("short")?.to_vec();
    forged.extend_from_slice(&(u32::try_from(big).map_err(e("len"))? | 0x8000_0000).to_be_bytes());
    forged.extend(std::iter::repeat_n(0xA5u8, big));
    let before = snapshot(&bob)?;
    if bob.join_with_rng(&mut OsRng, &forged).err() != Some(Error::Rejected) {
        return Err("a forged welcome".into());
    }
    if snapshot(&bob)? != before {
        return Err("the client changed".into());
    }
    // The splice itself is sound: the real Welcome still joins.
    join(&mut bob, real, &alice)?;
    Ok(())
}
