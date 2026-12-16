//! Reading KeePass databases (`.kdbx`, KDBX 3 and 4) directly.
//!
//! The database is decrypted in memory with the password and/or key file the
//! user supplies; nothing is written anywhere. Mapping:
//!
//! | KeePass            | pass-sworm                                          |
//! |--------------------|-----------------------------------------------------|
//! | Title, UserName    | name, username                                      |
//! | Password, URL      | password, url                                       |
//! | Notes              | notes                                               |
//! | group path         | one tag, e.g. `Internet/Shopping` (root is omitted) |
//! | entry tags         | tags                                                |
//! | custom fields, OTP | appended to the notes as `key: value` lines         |
//!
//! Entries in the recycle bin, entry history and attachments are not imported.

use anyhow::{Context, Result, bail};
use keepass::db::{GroupId, GroupRef, fields};
use keepass::{Database, DatabaseKey};

use crate::model::Draft;

use super::{Parsed, finish_draft};

/// Credentials for a KeePass database: a password, a key file, or both.
#[derive(Default)]
pub struct KdbxCredentials<'a> {
    pub password: Option<&'a str>,
    pub keyfile: Option<&'a [u8]>,
}

/// Magic that starts every KeePass 2.x file.
const KDBX_SIGNATURE: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];

pub fn parse_kdbx(data: &[u8], credentials: &KdbxCredentials<'_>) -> Result<Parsed> {
    if data.len() < 8 || data[..4] != KDBX_SIGNATURE {
        bail!("not a KeePass 2.x database (.kdbx): bad file signature");
    }
    let mut key = DatabaseKey::new();
    if let Some(password) = credentials.password.filter(|p| !p.is_empty()) {
        key = key.with_password(password);
    }
    if let Some(mut keyfile) = credentials.keyfile {
        key = key
            .with_keyfile(&mut keyfile)
            .context("cannot read the key file")?;
    }
    if key.is_empty() {
        bail!("a KeePass database needs a password, a key file, or both");
    }

    let db = Database::parse(data, key).map_err(|e| {
        // The library's message is precise (wrong key vs corrupt file); keep it.
        anyhow::anyhow!("cannot open the KeePass database: {e}")
    })?;

    let mut parsed = Parsed::default();
    let bin = db.recycle_bin().map(|g| g.id());
    walk(db.root(), &mut Vec::new(), bin, &mut parsed);
    Ok(parsed)
}

fn walk(group: GroupRef<'_>, path: &mut Vec<String>, bin: Option<GroupId>, out: &mut Parsed) {
    for entry in group.entries() {
        let mut draft = draft_from(&entry, path);
        if finish_draft(&mut draft) {
            out.drafts.push(draft);
        } else {
            draft.wipe();
            out.skipped += 1;
        }
    }
    for child in group.groups() {
        if Some(child.id()) == bin {
            continue;
        }
        path.push(tag_safe(&child.name));
        walk(child, path, bin, out);
        path.pop();
    }
}

fn draft_from(entry: &keepass::db::Entry, path: &[String]) -> Draft {
    let get = |key: &str| entry.get(key).unwrap_or_default().trim().to_string();

    let mut tags: Vec<String> = Vec::new();
    if !path.is_empty() {
        tags.push(path.join("/"));
    }
    tags.extend(entry.tags.iter().map(|t| tag_safe(t)));

    // Everything KeePass stores that has no field of its own is kept as text,
    // so nothing (TOTP seeds included) is silently lost.
    let mut notes = get(fields::NOTES);
    let mut extra: Vec<(&String, &str)> = entry
        .fields
        .iter()
        .filter(|(k, _)| !fields::KNOWN_FIELDS.contains(&k.as_str()))
        .map(|(k, v)| (k, v.as_str()))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    extra.sort_by(|a, b| a.0.cmp(b.0));
    for (key, value) in extra {
        if !notes.is_empty() {
            notes.push('\n');
        }
        notes.push_str(&format!("{key}: {value}"));
    }

    Draft {
        name: get(fields::TITLE),
        username: get(fields::USERNAME),
        password: get(fields::PASSWORD),
        url: get(fields::URL),
        notes,
        tags: tags.join(", "),
    }
}

/// Tags are comma-separated in a [`Draft`], so a comma inside a name would split it.
fn tag_safe(name: &str) -> String {
    name.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
#[path = "../tests/transfer_kdbx.rs"]
mod tests;
