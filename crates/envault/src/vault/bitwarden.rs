//! Reads an unencrypted Bitwarden `.json` export and adds its items to a vault, each once.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

use serde::{Deserialize, de::IgnoredAny};
use zeroize::Zeroizing;

use super::{Content, Item, ItemType, check_value, split_name};
use crate::{
    error::{Error, Result},
    ipc::{Reply, Secret},
};

const MAX_EXPORT_BYTES: usize = 6 * 1024 * 1024;
/// The export travels inside a message of at most 8 MiB, with room for the rest of it.
const MAX_SENT_BYTES: usize = 8 * 1024 * 1024 - 64 * 1024;

const HOW_TO_EXPORT: &str =
    "In Bitwarden, choose Export vault with the file format .json, not .json (Encrypted).";

#[derive(Deserialize)]
struct RawExport {
    #[serde(default)]
    encrypted: bool,
    folders: Option<Vec<Folder>>,
    items: Option<Vec<RawItem>>,
}

#[derive(Deserialize)]
struct Folder {
    id: Option<String>,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawItem {
    #[serde(rename = "type")]
    kind: u8,
    name: Option<String>,
    folder_id: Option<String>,
    notes: Option<Secret>,
    reprompt: Option<u8>,
    deleted_date: Option<String>,
    login: Option<Login>,
    ssh_key: Option<SshKey>,
    fields: Option<Vec<Field>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Login {
    uris: Option<Vec<Uri>>,
    username: Option<Secret>,
    password: Option<Secret>,
    totp: Option<Secret>,
    fido2_credentials: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SshKey {
    private_key: Option<Secret>,
    public_key: Option<Secret>,
}

#[derive(Deserialize)]
struct Field {
    name: Option<String>,
    value: Option<Secret>,
}

/// One Bitwarden item as envault keeps it.
#[derive(PartialEq)]
struct Entry {
    /// `[<folder>/]<name>`, without the name of a server vault.
    path: String,
    kind: ItemType,
    title: String,
    sites: Vec<String>,
    reprompt: bool,
    fields: BTreeMap<String, Secret>,
}

impl Entry {
    fn is_record(&self, item: &Item) -> bool {
        item.kind == self.kind && item.title == self.title
    }
}

/// What an export holds.
pub struct Export {
    entries: Vec<Entry>,
    /// The name of an item and why it, or a part of it, stays behind.
    skipped: Vec<(String, String)>,
}

impl Export {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn skipped(&self) -> &[(String, String)] {
        &self.skipped
    }
}

/// Reads an export without keeping more of it than envault stores.
pub fn read(source: impl Read) -> Result<(Secret, Export)> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_EXPORT_BYTES + 1));
    let limit = MAX_EXPORT_BYTES as u64 + 1;
    source.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_EXPORT_BYTES {
        return Err(Error::needs_fix("the export is larger than 6 MiB"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| not_an_export())?;
    let text = Zeroizing::new(text.trim_start_matches('\u{feff}').to_owned());
    let export = parse(&text)?;
    // Each of these takes two bytes in the message.
    let is_escaped = |byte: &u8| matches!(byte, b'"' | b'\\' | b'\n' | b'\r' | b'\t');
    if text.len() + text.bytes().filter(is_escaped).count() > MAX_SENT_BYTES {
        return Err(Error::needs_fix("the export is too large to import"));
    }
    Ok((text, export))
}

fn not_an_export() -> Error {
    Error::needs_fix(format!("this is not a Bitwarden export. {HOW_TO_EXPORT}"))
}

pub(super) fn parse(text: &str) -> Result<Export> {
    // The error of serde can quote a value, so it is dropped.
    let raw: RawExport = serde_json::from_str(text).map_err(|_| not_an_export())?;
    if raw.encrypted {
        return Err(Error::needs_fix(format!(
            "this export is encrypted. {HOW_TO_EXPORT}"
        )));
    }
    let items = raw.items.ok_or_else(not_an_export)?;
    let folders: BTreeMap<_, _> = raw
        .folders
        .into_iter()
        .flatten()
        .filter_map(|folder| {
            let parts = folder.name.split('/').map(slug);
            let path: Vec<_> = parts.filter(|part| !part.is_empty()).collect();
            Some((folder.id?, path.join("/")))
        })
        .collect();
    let mut export = Export {
        entries: Vec::new(),
        skipped: Vec::new(),
    };
    for item in items {
        let title = item.name.clone().unwrap_or_default();
        match entry(item, &folders, &mut export.skipped) {
            Ok(entry) if export.entries.contains(&entry) => export
                .skipped
                .push((title, "the export holds it twice".into())),
            Ok(entry) => export.entries.push(entry),
            Err(reason) => export.skipped.push((title, reason.into())),
        }
    }
    Ok(export)
}

fn entry(
    item: RawItem,
    folders: &BTreeMap<String, String>,
    skipped: &mut Vec<(String, String)>,
) -> std::result::Result<Entry, &'static str> {
    if item.deleted_date.is_some() {
        return Err("it is in the Bitwarden trash");
    }
    let kind = match item.kind {
        1 => ItemType::Login,
        2 => ItemType::Note,
        3 => return Err("envault does not keep cards"),
        4 => return Err("envault does not keep identities"),
        5 => ItemType::SshKey,
        _ => return Err("envault does not know this kind of item"),
    };
    let title = item.name.unwrap_or_default();
    let login = item.login.unwrap_or_default();
    let ssh = item.ssh_key.unwrap_or_default();
    let has_passkey = login.fido2_credentials.is_some_and(|keys| !keys.is_empty());
    let standard = [
        ("USERNAME", login.username),
        ("PASSWORD", login.password),
        ("TOTP", login.totp),
        ("PRIVATE_KEY", ssh.private_key),
        ("PUBLIC_KEY", ssh.public_key),
        ("NOTE", item.notes),
    ];
    let custom = item.fields.into_iter().flatten().map(|field| {
        let name = variable(field.name.as_deref().unwrap_or_default());
        (name, field.value)
    });
    let mut fields: BTreeMap<String, Secret> = BTreeMap::new();
    let standard = standard.map(|(name, value)| (name.to_owned(), value));
    for (name, value) in standard.into_iter().chain(custom) {
        let Some(value) = value.filter(|value| !value.is_empty()) else {
            continue;
        };
        if let Err(error) = check_value(&value) {
            skipped.push((title.clone(), format!("{name}: {}", error.message)));
            continue;
        }
        let mut free = name.clone();
        let mut number = 1;
        while fields.contains_key(&free) {
            number += 1;
            free = format!("{name}_{number}");
        }
        fields.insert(free, value);
    }
    if has_passkey {
        let reason = "its passkey stays in Bitwarden";
        skipped.push((title.clone(), reason.into()));
    }
    if fields.is_empty() {
        return Err("it holds no values");
    }
    let mut sites: Vec<String> = Vec::new();
    for site in login.uris.into_iter().flatten().filter_map(|uri| uri.uri) {
        let is_app = site.starts_with("androidapp:") || site.starts_with("iosapp:");
        if !is_app && !site.is_empty() && !sites.contains(&site) {
            sites.push(site);
        }
    }
    let name = Some(slug(&title)).filter(|name| !name.is_empty());
    let name = name.unwrap_or_else(|| "item".to_owned());
    let folder = item.folder_id.and_then(|id| folders.get(&id));
    let path = match folder.filter(|folder| !folder.is_empty()) {
        Some(folder) => format!("{folder}/{name}"),
        None => name,
    };
    Ok(Entry {
        path,
        kind,
        title,
        sites,
        reprompt: item.reprompt == Some(1),
        fields,
    })
}

/// Drops the marks of Latin letters, so that "Ngân hàng" reads as `ngan-hang`.
fn plain_letter(letter: char) -> char {
    const MARKED: [(char, &str); 8] = [
        ('a', "àáảãạăằắẳẵặâầấẩẫậäåā"),
        ('c', "çćč"),
        ('d', "đď"),
        ('e', "èéẻẽẹêềếểễệëēęě"),
        ('i', "ìíỉĩịîïī"),
        ('n', "ñńň"),
        ('o', "òóỏõọôồốổỗộơờớởỡợöøō"),
        ('u', "ùúủũụưừứửữựûüūů"),
    ];
    let letter = letter.to_lowercase().next().unwrap_or(letter);
    if "ỳýỷỹỵÿ".contains(letter) {
        return 'y';
    }
    let found = MARKED.iter().find(|(_, marked)| marked.contains(letter));
    found.map_or(letter, |(plain, _)| *plain)
}

/// One part of a prefix.
fn slug(text: &str) -> String {
    let allowed = |letter: char| letter.is_ascii_alphanumeric() || "._".contains(letter);
    let letters = text.chars().map(plain_letter);
    let spaced: String = letters
        .map(|letter| if allowed(letter) { letter } else { ' ' })
        .collect();
    spaced.split_whitespace().collect::<Vec<_>>().join("-")
}

/// The last part of a secret name, which can be an environment variable.
fn variable(text: &str) -> String {
    let name = slug(text).replace(['-', '.'], "_").to_ascii_uppercase();
    match name.chars().next() {
        None => "FIELD".to_owned(),
        Some(first) if first.is_ascii_digit() => format!("_{name}"),
        Some(_) => name,
    }
}

impl Content {
    /// Adds what the vault does not hold yet. It changes no secret that is there.
    /// `taken` are the first parts of names that belong to a server vault.
    pub(super) fn add_export(&mut self, export: &Export, taken: &BTreeSet<String>) -> Reply {
        let bases: Vec<_> = export
            .entries
            .iter()
            .map(|entry| match &self.name {
                Some(vault) => format!("{vault}/{}", entry.path),
                None => {
                    let (first, rest) = entry
                        .path
                        .split_once('/')
                        .map_or((entry.path.as_str(), None), |(first, rest)| {
                            (first, Some(rest))
                        });
                    match (taken.contains(first), rest) {
                        (false, _) => entry.path.clone(),
                        (true, None) => format!("{first}-bitwarden"),
                        (true, Some(rest)) => format!("{first}-bitwarden/{rest}"),
                    }
                }
            })
            .collect();
        let mut used: BTreeSet<String> = self.items.keys().cloned().collect();
        used.extend(
            self.secrets
                .keys()
                .map(|name| split_name(name).0.to_owned()),
        );
        let mut claimed = BTreeSet::new();
        let mut matched = vec![None; export.entries.len()];
        // Equal values first, so that a changed item never takes the place of an unchanged one.
        for is_exact in [true, false] {
            for (at, entry) in export.entries.iter().enumerate() {
                if matched[at].is_some() {
                    continue;
                }
                let base = &bases[at];
                let is_same_name = |prefix: &str| {
                    prefix == base
                        || prefix
                            .strip_prefix(base.as_str())
                            .and_then(|rest| rest.strip_prefix('-'))
                            .is_some_and(|number| number.parse::<u32>().is_ok())
                };
                let value = |prefix: &str, field: &str| {
                    let secret = self.secrets.get(&format!("{prefix}/{field}"));
                    secret.map(|secret| &secret.value)
                };
                let found = used.iter().find(|prefix| {
                    let record = self.items.get(*prefix);
                    let is_equal = || {
                        record.is_none_or(|item| entry.is_record(item))
                            && entry
                                .fields
                                .iter()
                                .all(|(field, wanted)| value(prefix, field) == Some(wanted))
                    };
                    let is_like = || {
                        record.is_some_and(|item| entry.is_record(item))
                            && value(prefix, "USERNAME") == entry.fields.get("USERNAME")
                    };
                    is_same_name(prefix)
                        && !claimed.contains(*prefix)
                        && if is_exact { is_equal() } else { is_like() }
                });
                if let Some(prefix) = found {
                    claimed.insert(prefix.clone());
                    matched[at] = Some(is_exact);
                }
            }
        }
        let skipped = export.skipped.clone();
        let mut conflicts = Vec::new();
        let (mut items, mut secrets, mut unchanged) = (0, 0, 0);
        for (at, entry) in export.entries.iter().enumerate() {
            match matched[at] {
                Some(true) => unchanged += 1,
                Some(false) => conflicts.push(entry.title.clone()),
                None => {
                    let mut prefix = bases[at].clone();
                    let mut number = 1;
                    while used.contains(&prefix) {
                        number += 1;
                        prefix = format!("{}-{number}", bases[at]);
                    }
                    used.insert(prefix.clone());
                    let item = Item {
                        kind: entry.kind,
                        title: entry.title.clone(),
                        sites: entry.sites.clone(),
                    };
                    self.items.insert(prefix.clone(), item);
                    for (field, value) in &entry.fields {
                        let name = format!("{prefix}/{field}");
                        let mut secret = self.new_entry(&name, value.clone());
                        secret.reprompt = entry.reprompt;
                        self.secrets.insert(name, secret);
                        secrets += 1;
                    }
                    items += 1;
                }
            }
        }
        Reply::BitwardenImported {
            items,
            secrets,
            unchanged,
            conflicts,
            skipped,
        }
    }
}
