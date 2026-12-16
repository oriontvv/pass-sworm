//! Import and export of entries in plain-text formats.
//!
//! Everything here handles **unencrypted** secrets. Callers own the files:
//! this module only converts between text and [`Draft`]s, and wipes what it
//! allocates for them.
//!
//! Supported on import:
//! - CSV with a header row. Columns are matched by name, case-insensitively,
//!   so exports from Chrome, Firefox, LastPass, 1Password, KeePass and
//!   Bitwarden (CSV) work without a per-product parser;
//! - this program's own JSON export;
//! - Bitwarden's unencrypted JSON export.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::model::{Draft, HlcClock, Vault};

pub mod kdbx;
pub use kdbx::{KdbxCredentials, parse_kdbx};

/// Aliases for each logical column, matched against lowercased header cells.
const NAME_COLUMNS: &[&str] = &["name", "title", "account", "account name", "site"];
const USERNAME_COLUMNS: &[&str] = &[
    "username",
    "user name",
    "login_username",
    "login",
    "user",
    "email",
];
const PASSWORD_COLUMNS: &[&str] = &["password", "login_password", "pass"];
const URL_COLUMNS: &[&str] = &["url", "login_uri", "website", "web site", "uri", "address"];
const NOTES_COLUMNS: &[&str] = &["notes", "note", "extra", "comments", "comment"];
const TAGS_COLUMNS: &[&str] = &["tags", "folder", "group", "grouping", "category"];

/// Entries read from a file, plus rows that were recognised but not importable.
#[derive(Debug, Default)]
pub struct Parsed {
    pub drafts: Vec<Draft>,
    /// Rows or items skipped (empty rows, unsupported item kinds).
    pub skipped: usize,
}

impl Parsed {
    /// Wipe every secret held in the parsed drafts.
    pub fn wipe(&mut self) {
        for draft in &mut self.drafts {
            draft.wipe();
        }
    }
}

/// What an import changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ImportReport {
    pub added: usize,
    /// Already present with identical name, username, URL and password.
    pub duplicates: usize,
    pub skipped: usize,
}

impl ImportReport {
    pub fn describe(&self) -> String {
        format!(
            "{} added, {} duplicates ignored, {} skipped",
            self.added, self.duplicates, self.skipped
        )
    }
}

// ----- CSV ------------------------------------------------------------------

pub fn parse_csv(text: &str) -> Result<Parsed> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::Headers)
        .from_reader(text.trim_start_matches('\u{feff}').as_bytes());

    let headers: Vec<String> = reader
        .headers()
        .context("cannot read the CSV header row")?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    let find = |aliases: &[&str]| {
        aliases
            .iter()
            .find_map(|alias| headers.iter().position(|h| h == alias))
    };
    let name = find(NAME_COLUMNS);
    let username = find(USERNAME_COLUMNS);
    let password = find(PASSWORD_COLUMNS);
    let url = find(URL_COLUMNS);
    let notes = find(NOTES_COLUMNS);
    let tags = find(TAGS_COLUMNS);

    if password.is_none() && name.is_none() {
        bail!(
            "no recognisable columns: expected a header row with at least a name or password \
             column (found: {})",
            headers.join(", ")
        );
    }

    let mut parsed = Parsed::default();
    for record in reader.records() {
        let record = record.context("malformed CSV row")?;
        let cell = |index: Option<usize>| {
            index
                .and_then(|i| record.get(i))
                .map(str::trim)
                .unwrap_or_default()
                .to_string()
        };
        let mut draft = Draft {
            name: cell(name),
            username: cell(username),
            password: cell(password),
            url: cell(url),
            notes: cell(notes),
            tags: cell(tags),
        };
        if finish_draft(&mut draft) {
            parsed.drafts.push(draft);
        } else {
            draft.wipe();
            parsed.skipped += 1;
        }
    }
    Ok(parsed)
}

/// Give nameless entries a name and report whether the row holds anything.
fn finish_draft(draft: &mut Draft) -> bool {
    let empty = draft.name.is_empty()
        && draft.username.is_empty()
        && draft.password.is_empty()
        && draft.url.is_empty()
        && draft.notes.is_empty();
    if empty {
        return false;
    }
    if draft.name.is_empty() {
        draft.name = host_of(&draft.url)
            .or_else(|| (!draft.username.is_empty()).then(|| draft.username.clone()))
            .unwrap_or_else(|| "(unnamed)".to_string());
    }
    true
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next()?.trim();
    (!host.is_empty()).then(|| host.to_string())
}

pub fn export_csv(vault: &Vault) -> Result<String> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(["name", "username", "password", "url", "notes", "tags"])?;
    for entry in sorted_visible(vault) {
        writer.write_record([
            entry.name.value.as_str(),
            entry.username.value.as_str(),
            entry.password.value.as_str(),
            entry.url.value.as_deref().unwrap_or(""),
            entry.notes.value.as_deref().unwrap_or(""),
            entry.tags.value.join(", ").as_str(),
        ])?;
    }
    let bytes = writer.into_inner().context("cannot finish the CSV")?;
    String::from_utf8(bytes).context("CSV is not valid UTF-8")
}

// ----- JSON -----------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct JsonExport {
    version: u32,
    entries: Vec<JsonEntry>,
}

#[derive(Serialize, Deserialize, Default)]
struct JsonEntry {
    name: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

pub fn export_json(vault: &Vault) -> Result<String> {
    let entries = sorted_visible(vault)
        .into_iter()
        .map(|e| JsonEntry {
            name: e.name.value.clone(),
            username: e.username.value.clone(),
            password: e.password.value.clone(),
            url: e.url.value.clone(),
            notes: e.notes.value.clone(),
            tags: e.tags.value.clone(),
        })
        .collect();
    serde_json::to_string_pretty(&JsonExport {
        version: 1,
        entries,
    })
    .context("cannot encode the JSON export")
}

/// Detects this program's export or a Bitwarden export from its top-level keys.
pub fn parse_json(text: &str) -> Result<Parsed> {
    let value: serde_json::Value = serde_json::from_str(text).context("not valid JSON")?;
    let object = value.as_object().context("expected a JSON object")?;
    if object.contains_key("items") {
        parse_bitwarden(value)
    } else if object.contains_key("entries") {
        parse_own_json(value)
    } else {
        bail!(
            "unrecognised JSON: expected a pass-sworm export (\"entries\") or a Bitwarden export (\"items\")"
        );
    }
}

fn parse_own_json(value: serde_json::Value) -> Result<Parsed> {
    let export: JsonExport =
        serde_json::from_value(value).context("malformed pass-sworm export")?;
    if export.version != 1 {
        bail!("unsupported export version {}", export.version);
    }
    let mut parsed = Parsed::default();
    for e in export.entries {
        let mut draft = Draft {
            name: e.name,
            username: e.username,
            password: e.password,
            url: e.url.unwrap_or_default(),
            notes: e.notes.unwrap_or_default(),
            tags: e.tags.join(", "),
        };
        if finish_draft(&mut draft) {
            parsed.drafts.push(draft);
        } else {
            draft.wipe();
            parsed.skipped += 1;
        }
    }
    Ok(parsed)
}

#[derive(Deserialize)]
struct BitwardenExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<BitwardenFolder>,
    items: Vec<BitwardenItem>,
}

#[derive(Deserialize)]
struct BitwardenFolder {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct BitwardenItem {
    #[serde(rename = "type")]
    kind: u8,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default, rename = "folderId")]
    folder_id: Option<String>,
    #[serde(default)]
    login: Option<BitwardenLogin>,
}

#[derive(Deserialize, Default)]
struct BitwardenLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    uris: Vec<BitwardenUri>,
}

#[derive(Deserialize)]
struct BitwardenUri {
    #[serde(default)]
    uri: Option<String>,
}

const BITWARDEN_LOGIN: u8 = 1;
const BITWARDEN_NOTE: u8 = 2;

fn parse_bitwarden(value: serde_json::Value) -> Result<Parsed> {
    let export: BitwardenExport =
        serde_json::from_value(value).context("malformed Bitwarden export")?;
    if export.encrypted {
        bail!("this Bitwarden export is encrypted; export it unencrypted (.json) instead");
    }
    let folders: HashMap<&str, &str> = export
        .folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();

    let mut parsed = Parsed::default();
    for item in &export.items {
        // Cards and identities have no meaningful mapping here.
        if item.kind != BITWARDEN_LOGIN && item.kind != BITWARDEN_NOTE {
            parsed.skipped += 1;
            continue;
        }
        let login = item.login.as_ref();
        let mut draft = Draft {
            name: item.name.clone().unwrap_or_default(),
            username: login.and_then(|l| l.username.clone()).unwrap_or_default(),
            password: login.and_then(|l| l.password.clone()).unwrap_or_default(),
            url: login
                .and_then(|l| l.uris.iter().find_map(|u| u.uri.clone()))
                .unwrap_or_default(),
            notes: item.notes.clone().unwrap_or_default(),
            tags: item
                .folder_id
                .as_deref()
                .and_then(|id| folders.get(id))
                .map(|name| name.to_string())
                .unwrap_or_default(),
        };
        if finish_draft(&mut draft) {
            parsed.drafts.push(draft);
        } else {
            draft.wipe();
            parsed.skipped += 1;
        }
    }
    Ok(parsed)
}

// ----- applying -------------------------------------------------------------

/// Add the drafts to the vault, skipping ones that already exist unchanged.
/// Wipes the drafts it consumes.
pub fn import(
    vault: &mut Vault,
    mut parsed: Parsed,
    clock: &mut HlcClock,
    replica: Uuid,
) -> ImportReport {
    // New entries must sort after everything already in the vault.
    for op in &vault.oplog {
        clock.observe(op.hlc);
    }
    let mut seen: HashSet<(String, String, String, String)> = vault
        .visible()
        .map(|e| {
            (
                e.name.value.clone(),
                e.username.value.clone(),
                e.url.value.clone().unwrap_or_default(),
                e.password.value.clone(),
            )
        })
        .collect();

    let mut report = ImportReport {
        skipped: parsed.skipped,
        ..Default::default()
    };
    for draft in &parsed.drafts {
        let key = (
            draft.name.trim().to_string(),
            draft.username.trim().to_string(),
            draft.url.trim().to_string(),
            draft.password.clone(),
        );
        if !seen.insert(key) {
            report.duplicates += 1;
            continue;
        }
        vault.add(draft, clock.tick(), replica);
        report.added += 1;
    }
    for (_, _, _, mut password) in seen {
        password.zeroize();
    }
    parsed.wipe();
    report
}

fn sorted_visible(vault: &Vault) -> Vec<&crate::model::Entry> {
    let mut entries: Vec<_> = vault.visible().collect();
    entries.sort_by_key(|e| e.name.value.to_lowercase());
    entries
}

#[cfg(test)]
#[path = "tests/transfer.rs"]
mod tests;
