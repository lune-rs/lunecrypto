//! S8, a group of three with restarts. Subcommands (all take `<state> <store-key>` first):
//! `init <identity>`, `fingerprint` (prints the member fingerprint as 64 hex digits),
//! `keypackage <out>`, `create`, `add <welcome-out> <fingerprint> <key-package> [...]`,
//! `join <welcome> <inviter-identity> <directory>`, `send <plaintext> <message-out>` and
//! `receive <message> <plaintext-out>`.
//!
//! `add` verifies every key package against the fingerprint given with it and fails, writing
//! nothing, on a mismatch; the commit is confirmed at once (everyone it concerns is new), so only
//! the Welcome is written. The directory is a text file with one `<identity> <fingerprint-hex>`
//! line per member. `join` fails, writing nothing and changing nothing, unless the inviter and
//! every member of the roster are in the directory with the fingerprints given there.

use std::path::{Path, PathBuf};

use lunecrypto::aead;
use lunecrypto::mls::{Client, Group, Processed, TrustedKeyPackage, parse_key_package};

use crate::common::{Outcome, aead_key, args, fingerprint, hex, lib, read, unknown, write};

fn client_path(state: &str) -> PathBuf {
    Path::new(state).join("client.bin")
}

fn group_path(state: &str) -> PathBuf {
    Path::new(state).join("group.bin")
}

fn text(p: &Path) -> Result<&str, String> {
    p.to_str().ok_or_else(|| "a path is not text".to_string())
}

fn load_client(state: &str, key: &aead::Key) -> Result<Client, String> {
    Client::import(key, &read(text(&client_path(state))?)?).map_err(lib("client"))
}

fn save_client(state: &str, key: &aead::Key, client: &Client) -> Outcome {
    write(
        text(&client_path(state))?,
        &client.export(key).map_err(lib("export client"))?,
    )
}

fn load_group(state: &str, key: &aead::Key) -> Result<Group, String> {
    Group::import(key, &read(text(&group_path(state))?)?).map_err(lib("group"))
}

fn save_group(state: &str, key: &aead::Key, group: &Group) -> Outcome {
    write(
        text(&group_path(state))?,
        &group.export(key).map_err(lib("export group"))?,
    )
}

/// One line of a directory: an identity and the fingerprint expected for it.
type Entry = (Vec<u8>, [u8; 32]);

/// The `<identity> <fingerprint>` lines of a directory file.
fn directory(path: &str) -> Result<Vec<Entry>, String> {
    let text = String::from_utf8(read(path)?).map_err(|_| "directory: not text")?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (identity, fp) = line
            .split_once(' ')
            .ok_or("directory: a line is `<identity> <fingerprint>`")?;
        out.push((identity.as_bytes().to_vec(), fingerprint(fp)?));
    }
    Ok(out)
}

fn expected(directory: &[Entry], identity: &[u8]) -> Result<[u8; 32], String> {
    directory
        .iter()
        .find(|(name, _)| name == identity)
        .map(|(_, fp)| *fp)
        .ok_or_else(|| "a member is not in the directory".to_string())
}

pub(crate) fn run(sub: &str, rest: &[String]) -> Outcome {
    let Some((state, rest)) = rest.split_first() else {
        return Err("no state directory".to_string());
    };
    let Some((store, rest)) = rest.split_first() else {
        return Err("no store key file".to_string());
    };
    let key = aead_key(store)?;
    match sub {
        "init" => {
            let [identity] = args(rest)?;
            if client_path(state).exists() {
                return Err("the state already holds a client".to_string());
            }
            std::fs::create_dir_all(state).map_err(|e| format!("cannot create {state}: {e}"))?;
            let client = Client::generate(identity.as_bytes()).map_err(lib("generate"))?;
            save_client(state, &key, &client)
        }
        "fingerprint" => {
            args::<0>(rest)?;
            let fp = load_client(state, &key)?
                .fingerprint()
                .map_err(lib("fingerprint"))?;
            println!("{}", hex(&fp));
            Ok(())
        }
        "keypackage" => {
            let [out] = args(rest)?;
            let mut client = load_client(state, &key)?;
            let packages = client.key_packages(1).map_err(lib("key package"))?;
            let package = packages.first().ok_or("no key package")?;
            save_client(state, &key, &client)?;
            write(out, package)
        }
        "create" => {
            args::<0>(rest)?;
            let client = load_client(state, &key)?;
            let group = Group::create(&client).map_err(lib("create"))?;
            save_group(state, &key, &group)
        }
        "add" => add(state, &key, rest),
        "join" => join(state, &key, rest),
        "send" => {
            let [plaintext, out] = args(rest)?;
            let mut group = load_group(state, &key)?;
            let message = group.encrypt(&read(plaintext)?).map_err(lib("encrypt"))?;
            save_group(state, &key, &group)?;
            write(out, &message)
        }
        "receive" => {
            let [message, out] = args(rest)?;
            let mut group = load_group(state, &key)?;
            let Processed::Application { plaintext, .. } =
                group.process(&read(message)?).map_err(lib("process"))?
            else {
                return Err("not an application message".to_string());
            };
            save_group(state, &key, &group)?;
            write(out, plaintext.expose_secret())
        }
        other => unknown(other),
    }
}

fn add(state: &str, key: &aead::Key, rest: &[String]) -> Outcome {
    let Some((welcome_out, pairs)) = rest.split_first() else {
        return Err("add: no output file".to_string());
    };
    if pairs.is_empty() || pairs.len() % 2 != 0 {
        return Err("add: expected pairs of fingerprint and key package file".to_string());
    }
    let mut trusted = Vec::new();
    for pair in pairs.chunks(2) {
        let [fp, package] = pair else {
            return Err("add: an odd argument".to_string());
        };
        let info = parse_key_package(&read(package)?).map_err(lib("key package"))?;
        trusted.push(TrustedKeyPackage::verify(info, &fingerprint(fp)?).map_err(lib("verify"))?);
    }
    let mut group = load_group(state, key)?;
    let out = group.add(&trusted).map_err(lib("add"))?;
    group.confirm_commit().map_err(lib("confirm"))?;
    let welcome = out.welcome().ok_or("no welcome")?;
    save_group(state, key, &group)?;
    write(welcome_out, welcome)
}

fn join(state: &str, key: &aead::Key, rest: &[String]) -> Outcome {
    let [welcome, inviter, directory_file] = args(rest)?;
    let directory = directory(directory_file)?;
    let mut client = load_client(state, key)?;
    let mut pending = client.join(&read(welcome)?).map_err(lib("join"))?;
    for member in pending.members() {
        if expected(&directory, member.identity())? != member.fingerprint() {
            return Err("a member of the group is not who the directory says".to_string());
        }
    }
    let inviter_fp = expected(&directory, inviter.as_bytes())?;
    let group = pending
        .accept(&mut client, &inviter_fp)
        .map_err(lib("accept"))?;
    // The client (its key package is spent) and the group are stored together or not at all.
    save_client(state, key, &client)?;
    save_group(state, key, &group)
}
