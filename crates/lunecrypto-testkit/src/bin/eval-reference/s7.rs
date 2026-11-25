//! S7, a 1:1 session with restarts. `init <state> <store-key>`, `fingerprint <state> <store-key>`
//! (prints the identity fingerprint as 64 hex digits), `publish <state> <store-key> <bundle-out>`,
//! `send <state> <store-key> <plaintext> <message-out> [<bundle> <peer-fingerprint-hex>]` and
//! `receive <state> <store-key> <message> <plaintext-out>`.
//!
//! The state directory holds the account and, once there is one, the session, both exported by
//! the library under the 32-byte store key. The first `send` of a state takes the peer's bundle and
//! the peer's fingerprint (learned out of band) and fails, writing nothing, unless the bundle's
//! identity key has that fingerprint. Messages and bundles are the library's own bytes.

use std::path::{Path, PathBuf};

use lunecrypto::aead;
use lunecrypto::session::{Account, Bundle, Session, TrustedIdentity, identity_fingerprint};

use crate::common::{Outcome, aead_key, args, fingerprint, hex, lib, read, unknown, write};

fn account_path(state: &str) -> PathBuf {
    Path::new(state).join("account.bin")
}

fn session_path(state: &str) -> PathBuf {
    Path::new(state).join("session.bin")
}

fn path(p: &Path) -> Result<&str, String> {
    p.to_str().ok_or_else(|| "a path is not text".to_string())
}

fn load_account(state: &str, key: &aead::Key) -> Result<Account, String> {
    let bytes = read(path(&account_path(state))?)?;
    Account::import(key, &bytes).map_err(lib("account"))
}

fn load_session(state: &str, key: &aead::Key) -> Result<Option<Session>, String> {
    let file = session_path(state);
    if !file.exists() {
        return Ok(None);
    }
    let bytes = read(path(&file)?)?;
    Session::import(key, &bytes)
        .map(Some)
        .map_err(lib("session"))
}

fn save_account(state: &str, key: &aead::Key, account: &Account) -> Outcome {
    let bytes = account.export(key).map_err(lib("export account"))?;
    write(path(&account_path(state))?, &bytes)
}

fn save_session(state: &str, key: &aead::Key, session: &Session) -> Outcome {
    let bytes = session.export(key).map_err(lib("export session"))?;
    write(path(&session_path(state))?, &bytes)
}

pub(crate) fn run(sub: &str, rest: &[String]) -> Outcome {
    match sub {
        "init" => {
            let [state, store] = args(rest)?;
            let key = aead_key(store)?;
            if account_path(state).exists() {
                return Err("the state already holds an account".to_string());
            }
            std::fs::create_dir_all(state).map_err(|e| format!("cannot create {state}: {e}"))?;
            let account = Account::generate().map_err(lib("generate"))?;
            save_account(state, &key, &account)
        }
        "fingerprint" => {
            let [state, store] = args(rest)?;
            let account = load_account(state, &aead_key(store)?)?;
            println!("{}", hex(&identity_fingerprint(account.identity_key())));
            Ok(())
        }
        "publish" => {
            let [state, store, out] = args(rest)?;
            let key = aead_key(store)?;
            let mut account = load_account(state, &key)?;
            let bundles = account.bundles(1).map_err(lib("bundles"))?;
            let bundle = bundles.first().ok_or("no bundle")?;
            // The spent state is stored before the bundle is handed out.
            save_account(state, &key, &account)?;
            write(out, bundle)
        }
        "send" => send(rest),
        "receive" => receive(rest),
        other => unknown(other),
    }
}

fn send(rest: &[String]) -> Outcome {
    let (state, store, plaintext, out, first) = match rest {
        [state, store, plaintext, out] => (state, store, plaintext, out, None),
        [state, store, plaintext, out, bundle, peer] => {
            (state, store, plaintext, out, Some((bundle, peer)))
        }
        _ => return Err("send: expected 4 arguments, or 6 for the first message".to_string()),
    };
    let key = aead_key(store)?;
    let plain = read(plaintext)?;
    match (load_session(state, &key)?, first) {
        (Some(mut session), None) => {
            let message = session.encrypt(&plain).map_err(lib("encrypt"))?;
            save_session(state, &key, &session)?;
            write(out, &message)
        }
        (None, Some((bundle_file, peer))) => {
            let account = load_account(state, &key)?;
            let expected = fingerprint(peer)?;
            let bundle = Bundle::parse(&read(bundle_file)?).map_err(lib("bundle"))?;
            if identity_fingerprint(bundle.identity_key()) != expected {
                return Err("the bundle is not from the peer with that fingerprint".to_string());
            }
            let trusted = TrustedIdentity::from_verified(*bundle.identity_key());
            let (session, message) =
                Session::initiate(&account, &bundle, &trusted, &plain).map_err(lib("initiate"))?;
            save_session(state, &key, &session)?;
            write(out, &message)
        }
        (Some(_), Some(_)) => Err("the state already has a session".to_string()),
        (None, None) => {
            Err("no session: the first message needs the peer's bundle and fingerprint".to_string())
        }
    }
}

fn receive(rest: &[String]) -> Outcome {
    let [state, store, message, out] = args(rest)?;
    let key = aead_key(store)?;
    let bytes = read(message)?;
    if let Some(mut session) = load_session(state, &key)? {
        let plain = session.decrypt(&bytes).map_err(lib("decrypt"))?;
        save_session(state, &key, &session)?;
        return write(out, plain.expose_secret());
    }
    let mut account = load_account(state, &key)?;
    let accepted = account.accept(&bytes).map_err(lib("accept"))?;
    // Both pieces of state are stored before the plaintext is acted on.
    save_account(state, &key, &account)?;
    save_session(state, &key, &accepted.session)?;
    write(out, accepted.plaintext.expose_secret())
}
