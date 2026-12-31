pub mod bitwarden;
pub(crate) mod sync;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use clap::ValueEnum;
use nix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    broker::{Key, REQUEST_LIFE},
    dotenv,
    error::{Error, Result},
    files,
    ipc::{Login, Need, Reply, Request, Secret, State, SyncState, show_command, to_json},
    mapping::{Entry as Wanted, Mapping},
    popup::Popup,
    seal,
};

const FORMAT: u32 = 2;
pub const DEFAULT_PREFIX: &str = "default";
const MAX_VALUE_BYTES: usize = 1024 * 1024;
const MAX_AUTO_LOCK_MINUTES: u32 = 7 * 24 * 60;
/// The times after which the app can sign out.
pub const GUI_SIGN_OUT_MINUTES: [u32; 3] = [5, 15, 60];
const WRONG_PASSWORD_DELAY: Duration = Duration::from_secs(1);
const GENERATED_LENGTH: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Runs without a question while the vault is unlocked
    Never,
    /// Asks the first time, then remembers the answer until the vault locks
    Once,
    /// Asks on every run
    Always,
    /// No command may use it, and `list` hides it
    Blocked,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Once => "once",
            Self::Always => "always",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// `None` is off.
    pub auto_lock_minutes: Option<u32>,
    #[serde(default)]
    pub approval: Approval,
    /// Minutes without use after which the app forgets the password. `None` waits for the lock.
    #[serde(default = "default_gui_sign_out")]
    pub gui_sign_out_minutes: Option<u32>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: None,
            approval: Approval::default(),
            gui_sign_out_minutes: default_gui_sign_out(),
        }
    }
}

fn default_gui_sign_out() -> Option<u32> {
    Some(15)
}

/// How the User allows a command to use secrets.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Approval {
    #[default]
    Button,
    /// The password of the Linux user, which polkit checks.
    Password,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub enum Setting {
    AutoLock(Option<u32>),
    Approval(Approval),
    GuiSignOut(Option<u32>),
    Popup(Popup),
}

impl Setting {
    pub fn check(self) -> Result<Self> {
        match self {
            Self::AutoLock(Some(minutes)) if !(1..=MAX_AUTO_LOCK_MINUTES).contains(&minutes) => {
                Err(Error::needs_fix(format!(
                    "auto-lock must be `off` or 1 to {MAX_AUTO_LOCK_MINUTES} minutes"
                )))
            }
            Self::GuiSignOut(Some(minutes)) if !GUI_SIGN_OUT_MINUTES.contains(&minutes) => Err(
                Error::needs_fix("gui-sign-out must be 5, 15 or 60 minutes, or `lock`"),
            ),
            valid => Ok(valid),
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    value: Secret,
    mode: Mode,
    #[serde(default)]
    reprompt: bool,
}

impl Entry {
    fn run_mode(&self, name: &str) -> Result<Mode> {
        match self.mode {
            Mode::Blocked => Err(Error::needs_fix(format!(
                "{name} is blocked: no command may use it. The User can change that with \
                 `envault mode {name} always`."
            ))),
            mode => Ok(mode),
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    #[serde(rename = "type")]
    pub kind: ItemType,
    pub title: String,
    pub sites: Vec<String>,
}

/// What the secrets directly under a prefix are together.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ItemType {
    /// USERNAME, PASSWORD and TOTP of a web site; starts blocked
    Login,
    /// PRIVATE_KEY, PUBLIC_KEY and PASSPHRASE
    SshKey,
    /// NOTE; starts blocked
    Note,
}

impl ItemType {
    pub fn name(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::SshKey => "ssh-key",
            Self::Note => "note",
        }
    }

    /// The mode of a secret that is new under such an item.
    pub fn new_mode(self) -> Mode {
        if self.starts_blocked() {
            Mode::Blocked
        } else {
            Mode::Always
        }
    }

    fn starts_blocked(self) -> bool {
        self != Self::SshKey
    }
}

/// The fields of an item that the User gave. The others stay as they are.
#[derive(Clone, Serialize, Deserialize)]
pub struct ItemChange {
    pub kind: Option<ItemType>,
    pub title: Option<String>,
    pub sites: Option<Vec<String>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    format: u32,
    settings: Settings,
    secrets: BTreeMap<String, Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default)]
    items: BTreeMap<String, Item>,
    #[serde(default)]
    server_passwords: BTreeMap<String, Secret>,
}

#[derive(Deserialize)]
struct Header {
    format: u32,
}

impl Content {
    fn unseal(sealed: &[u8], password: &Secret) -> Result<Self> {
        let plain = seal::unseal(sealed, password)?;
        let header: Header = serde_json::from_slice(&plain).map_err(|_| seal::damaged())?;
        if header.format > FORMAT {
            return Err(Error::needs_fix(
                "this vault was made by a newer envault. Update envault to open it.",
            ));
        }
        if !(1..=FORMAT).contains(&header.format) {
            return Err(seal::damaged());
        }
        serde_json::from_slice(&plain).map_err(|_| seal::damaged())
    }

    fn check_local(&self) -> Result<()> {
        if self.name.is_some() {
            return Err(Error::needs_fix(
                "this is a server vault. Use `envault sync` to connect it.",
            ));
        }
        for name in self.server_passwords.keys() {
            sync::check_vault_name(name)?;
            if self
                .secrets
                .keys()
                .chain(self.items.keys())
                .any(|key| key == name || sync::under(name, key))
            {
                return Err(Error::needs_fix(format!(
                    "the local vault and a server vault both use {name}/"
                )));
            }
        }
        Ok(())
    }

    /// The entry of a name that had no value. Logins and notes start blocked.
    fn new_entry(&self, name: &str, value: Secret) -> Entry {
        let item = self.items.get(split_name(name).0);
        Entry {
            value,
            mode: item.map_or(Mode::Always, |item| item.kind.new_mode()),
            reprompt: false,
        }
    }

    /// Creates or changes the record of a prefix. A new login or note blocks the secrets that
    /// the prefix already holds.
    fn save_item(&mut self, prefix: &str, change: &ItemChange) -> Result<Reply> {
        check_prefix(prefix)?;
        if let Some(name) = &self.name
            && !sync::under(name, prefix)
        {
            return Err(Error::needs_fix(format!(
                "an item of this server vault needs a prefix such as {name}/shop"
            )));
        }
        let old = self.items.get(prefix);
        let kind = change.kind.or(old.map(|item| item.kind)).ok_or_else(|| {
            Error::needs_fix(format!(
                "{prefix} is not an item yet. Say what it is with `--type`."
            ))
        })?;
        let item = Item {
            kind,
            title: change
                .title
                .clone()
                .or_else(|| old.map(|item| item.title.clone()))
                .unwrap_or_default(),
            sites: change
                .sites
                .clone()
                .or_else(|| old.map(|item| item.sites.clone()))
                .unwrap_or_default(),
        };
        let was_blocking = old.is_some_and(|item| item.kind.starts_blocked());
        let mut blocked = Vec::new();
        if kind.starts_blocked() && !was_blocking {
            for (name, entry) in &mut self.secrets {
                if split_name(name).0 == prefix && entry.mode != Mode::Blocked {
                    entry.mode = Mode::Blocked;
                    blocked.push(name.clone());
                }
            }
        }
        self.items.insert(prefix.to_owned(), item);
        Ok(Reply::ItemSaved { blocked })
    }

    fn remove_item(&mut self, prefix: &str) -> Result<Reply> {
        self.items
            .remove(prefix)
            .ok_or_else(|| Error::needs_fix(format!("{prefix} is not an item")))?;
        Ok(Reply::Done)
    }

    fn seal(&self, password: &Secret) -> Result<Vec<u8>> {
        seal::seal(&to_json(self)?, password)
    }
}

struct Open {
    password: Secret,
    content: Content,
    /// The vault file as this daemon last read or wrote it.
    on_disk: Vec<u8>,
    last_use: Duration,
    approvals: Approvals,
    servers: BTreeMap<String, sync::View>,
}

impl Open {
    /// The local vault, then the server vaults that are open.
    fn contents(&self) -> impl Iterator<Item = &Content> {
        let servers = self.servers.values();
        let servers = servers.filter_map(|view| view.content.as_ref());
        std::iter::once(&self.content).chain(servers.map(|content| &**content))
    }

    /// The login items with a website on this host and a value to fill.
    fn logins(&self, host: &str) -> Vec<Login> {
        let mut logins = Vec::new();
        for content in self.contents() {
            let on_host = |item: &Item| {
                item.sites
                    .iter()
                    .any(|one| site(one).as_deref() == Some(host))
            };
            let items = content.items.iter();
            for (prefix, item) in
                items.filter(|(_, item)| item.kind == ItemType::Login && on_host(item))
            {
                let field = |field: &str| content.secrets.get(&format!("{prefix}/{field}"));
                let (username, password) = (field("USERNAME"), field("PASSWORD"));
                if username.is_none() && password.is_none() {
                    continue;
                }
                logins.push(Login {
                    prefix: prefix.clone(),
                    title: item.title.clone(),
                    username: username
                        .map(|entry| entry.value.clone())
                        .unwrap_or_default(),
                    reprompt: [username, password]
                        .into_iter()
                        .flatten()
                        .any(|entry| entry.reprompt),
                });
            }
        }
        let full: Vec<Secret> = logins.iter().map(|login| login.username.clone()).collect();
        for login in &mut logins {
            login.username = masked(&login.username, &full);
        }
        logins
    }

    fn secrets(&self) -> impl Iterator<Item = (&String, &Entry)> {
        self.content.secrets.iter().chain(
            self.servers
                .values()
                .filter_map(|view| view.content.as_ref())
                .flat_map(|content| &content.secrets),
        )
    }

    fn entry(&self, name: &str) -> Option<&Entry> {
        let first = name.split_once('/')?.0;
        if self.content.server_passwords.contains_key(first) {
            return self.servers.get(first)?.content.as_ref()?.secrets.get(name);
        }
        self.content.secrets.get(name)
    }

    fn mappings(&self, wanted: &Wanted) -> Vec<Mapping> {
        if let Some(mapping) = wanted.mapping() {
            return vec![mapping.clone()];
        }
        self.secrets()
            .filter(|(name, entry)| entry.mode != Mode::Blocked && wanted.covers(name))
            .map(|(name, _)| Mapping::plain(name))
            .collect()
    }

    fn missing(&self, name: &str) -> Error {
        self.closed_server(name)
            .or_else(|| self.moved_hint(name))
            .unwrap_or_else(|| Error::not_found(name))
    }

    /// Says where a name went, for one that moved between vaults.
    fn moved_hint(&self, name: &str) -> Option<Error> {
        let bare = |name: &str| {
            let (first, rest) = name.split_once('/').unwrap_or(("", name));
            let is_server = self.content.server_passwords.contains_key(first);
            let rest = if is_server { rest } else { name };
            rest.strip_prefix("default/").unwrap_or(rest).to_owned()
        };
        let wanted = bare(name);
        let (found, _) = self.secrets().find(|(other, entry)| {
            entry.mode != Mode::Blocked && *other != name && bare(other) == wanted
        })?;
        Some(Error::needs_fix(format!(
            "{name} is not in the vault. {found} is."
        )))
    }

    fn closed_server(&self, name: &str) -> Option<Error> {
        let name = name.split('/').next()?;
        let view = self.servers.get(name)?;
        view.content
            .is_none()
            .then(|| sync::state_error(name, view.state))
    }

    fn end_approvals(&mut self, is_ended: impl Fn(&str) -> bool) {
        let mut approvals = std::mem::take(&mut self.approvals);
        approvals.end(self, is_ended);
        self.approvals = approvals;
    }

    fn check(&self, password: &Secret) -> Result<()> {
        if same(password, &self.password) {
            return Ok(());
        }
        thread::sleep(WRONG_PASSWORD_DELAY);
        Err(Error::wrong_password(
            "wrong password. Nothing was changed.",
        ))
    }
}

/// Kept with the open vault, so that every way to lock it ends the approvals.
#[derive(Default)]
struct Approvals {
    /// `once` secrets that need no question, each for one variable.
    held: BTreeSet<Mapping>,
    next_runs: Vec<NextRun>,
}

/// An Allow that no client received. It covers one run, and only the secrets that it listed.
struct NextRun {
    key: Key,
    allowed: Vec<Mapping>,
    since: Duration,
}

/// The vault state of the daemon. `open` is `Some` only in the state `unlocked`.
pub struct Vault {
    path: PathBuf,
    open: Option<Open>,
    session: u64,
    reserved: BTreeSet<String>,
}

pub type Outcome = std::result::Result<Reply, Reply>;

impl Vault {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            open: None,
            session: 0,
            reserved: BTreeSet::new(),
        }
    }

    pub fn handle(&mut self, request: Request, attachment: &[u8]) -> (Reply, Vec<u8>) {
        let mut file = Vec::new();
        let outcome = match request {
            Request::Status => self.status(),
            Request::List => self.list(),
            Request::ListAll { password } => self.list_all(password),
            Request::Items { password } => self.items(password),
            Request::SaveItem {
                prefix,
                change,
                password,
            } => self.save_item(&prefix, &change, password),
            Request::RemoveItem { prefix, password } => self.remove_item(&prefix, password),
            Request::Lock => self.lock(),
            Request::Unlock { password } => self.unlock(password),
            Request::Create { password } => self.create_empty(password),
            Request::Set {
                name,
                value,
                password,
                new_password,
            } => self.set(name, Some(value), (None, None), password, new_password),
            Request::Save {
                name,
                value,
                mode,
                reprompt,
                password,
                new_password,
            } => self.set(name, value, (mode, reprompt), password, new_password),
            Request::Import {
                secrets,
                prefix_is_chosen,
                password,
                new_password,
            } => self.import(secrets, prefix_is_chosen, password, new_password),
            Request::Logins { url } => self.logins(&url),
            Request::Fill { prefix, url } => self.fill(&prefix, &url),
            Request::Approvals => self.approvals(),
            Request::Revoke { name } => self.revoke(&name),
            Request::Start { .. }
            | Request::SyncStatus { .. }
            | Request::Connect { .. }
            | Request::Refresh { .. }
            | Request::Pair { .. }
            | Request::Unfinished
            | Request::Server { .. }
            | Request::AddComputer { .. }
            | Request::RemoveComputer { .. }
            | Request::Disconnect { .. }
            | Request::Move { .. }
            | Request::ImportBitwarden { .. }
            | Request::Pending
            | Request::Allow { .. }
            | Request::Deny { .. } => Err(Error::version_mismatch().into()),
            Request::Show { name, password } => self.show(&name, password),
            Request::Remove { name, password } => self.remove(&name, password),
            Request::Password {
                password,
                new_password,
            } => self.change_password(password, new_password),
            Request::Mode {
                names,
                mode,
                password,
            } => self.set_mode(&names, mode, password),
            Request::Config { change, password } => self.config(change, password),
            Request::Backup => self.backup().map(|bytes| {
                file = bytes;
                Reply::Done
            }),
            Request::Restore { password } => self.restore(attachment, &password, false),
            Request::RestoreNew { password } => self.restore(attachment, &password, true),
        };
        (outcome.unwrap_or_else(|reply| reply), file)
    }

    /// Locks once the auto-lock time has passed and returns the time left until then.
    pub fn auto_lock(&mut self) -> Option<Duration> {
        let open = self.open.as_ref()?;
        let limit = Duration::from_secs(60 * u64::from(open.content.settings.auto_lock_minutes?));
        let left = limit.checked_sub(now().saturating_sub(open.last_use));
        if left.is_none_or(|left| left.is_zero()) {
            self.open = None;
            return None;
        }
        left
    }

    fn status(&mut self) -> Outcome {
        self.auto_lock();
        let on_disk = files::read_optional(&self.path)?;
        self.lock_if_changed(on_disk.as_deref());
        Ok(Reply::Status(match (&self.open, on_disk) {
            (Some(open), _) => State::Unlocked {
                gui_sign_out_minutes: open.content.settings.gui_sign_out_minutes,
            },
            (None, Some(_)) => State::Locked,
            (None, None) => State::None,
        }))
    }

    fn list(&mut self) -> Outcome {
        let open = self.existing()?;
        let names: Vec<_> = open
            .secrets()
            .filter(|(_, entry)| entry.mode != Mode::Blocked)
            .map(|(name, entry)| (name.clone(), entry.mode))
            .collect();
        if names.is_empty() && open.secrets().next().is_some() {
            return Ok(Reply::AllBlocked);
        }
        Ok(Reply::Names(names))
    }

    fn list_all(&mut self, password: Option<Secret>) -> Outcome {
        let open = self.authorized(password, Need::Password)?;
        let names = open.secrets();
        Ok(Reply::Names(
            names
                .map(|(name, entry)| (name.clone(), entry.mode))
                .collect(),
        ))
    }

    /// The records are as private as the blocked names, so reading them asks for the password.
    fn items(&mut self, password: Option<Secret>) -> Outcome {
        let open = self.authorized(password, Need::Password)?;
        let (mut items, mut reprompt) = (BTreeMap::new(), BTreeSet::new());
        for content in open.contents() {
            items.extend(content.items.clone());
            let marked = content.secrets.iter().filter(|(_, entry)| entry.reprompt);
            reprompt.extend(marked.map(|(name, _)| name.clone()));
        }
        Ok(Reply::Items { items, reprompt })
    }

    fn logins(&mut self, url: &str) -> Outcome {
        let host = page(url)?;
        Ok(Reply::Logins(self.existing()?.logins(&host)))
    }

    /// Hands out the fields of one login, and only for a page of its websites.
    fn fill(&mut self, prefix: &str, url: &str) -> Outcome {
        let host = page(url)?;
        let open = self.existing()?;
        if !open
            .logins(&host)
            .iter()
            .any(|login| login.prefix == prefix)
        {
            return Err(Error::needs_fix(format!("{prefix} is not a login of {host}")).into());
        }
        let fields = ["USERNAME", "PASSWORD"].into_iter();
        let values = fields.filter_map(|field| {
            let entry = open.entry(&format!("{prefix}/{field}"))?;
            Some((field.to_owned(), entry.value.clone()))
        });
        Ok(Reply::Values(values.collect()))
    }

    fn save_item(
        &mut self,
        prefix: &str,
        change: &ItemChange,
        password: Option<Secret>,
    ) -> Outcome {
        let mut content = self.authorized(password, Need::Password)?.content.clone();
        let reply = content.save_item(prefix, change)?;
        self.change(|stored| *stored = content)?;
        Ok(reply)
    }

    fn remove_item(&mut self, prefix: &str, password: Option<Secret>) -> Outcome {
        let mut content = self.authorized(password, Need::Password)?.content.clone();
        let reply = content.remove_item(prefix)?;
        self.change(|stored| *stored = content)?;
        Ok(reply)
    }

    fn lock(&mut self) -> Outcome {
        self.auto_lock();
        if self.open.take().is_some() {
            return Ok(Reply::Done);
        }
        self.sealed()?;
        Ok(Reply::Unchanged)
    }

    pub fn unlock(&mut self, password: Option<Secret>) -> Outcome {
        self.auto_lock();
        let sealed = self.sealed()?;
        self.lock_if_changed(Some(&sealed));
        if let Some(open) = &mut self.open {
            if let Some(password) = password {
                open.check(&password)?;
                open.last_use = now();
            }
            return Ok(Reply::Unchanged);
        }
        let password = password.ok_or(Reply::Need(Need::Unlock))?;
        let mut content = Content::unseal(&sealed, &password).map_err(|error| Error {
            message: format!("cannot open {}: {}", self.path.display(), error.message),
            ..error
        })?;
        content.check_local()?;
        let sealed = if content.format == 1 {
            content.format = FORMAT;
            self.convert(&sealed, &content, &password)?
        } else {
            sealed
        };
        let servers = self.load_server_views(&content);
        self.session += 1;
        self.open = Some(Open {
            password,
            content,
            on_disk: sealed,
            last_use: now(),
            approvals: Approvals::default(),
            servers,
        });
        Ok(Reply::Done)
    }

    fn set(
        &mut self,
        name: String,
        value: Option<Secret>,
        (mode, reprompt): (Option<Mode>, Option<bool>),
        password: Option<Secret>,
        new_password: Option<Secret>,
    ) -> Outcome {
        check_name(&name)?;
        if let Some(value) = &value {
            check_value(value)?;
        }
        if value.is_none() && mode.is_none() && reprompt.is_none() {
            return Err(Error::needs_fix("a save needs a value or a mode").into());
        }
        let exists = match self.opened() {
            Ok(open) => open.content.secrets.contains_key(&name),
            Err(Reply::Need(Need::NewPassword)) => {
                let value = value.ok_or_else(|| Error::not_found(&name))?;
                return self.create(BTreeMap::from([(name, value)]), mode, new_password);
            }
            Err(reply) => return Err(reply),
        };
        if !exists && value.is_none() {
            return Err(Error::not_found(&name).into());
        }
        if exists {
            let need = if value.is_some() {
                Need::PasswordToReplace
            } else {
                Need::Password
            };
            self.authorized(password, need)?;
        }
        self.change(move |content| {
            let mut entry = match (content.secrets.remove(&name), value) {
                (Some(entry), None) => entry,
                (Some(mut entry), Some(value)) => {
                    entry.value = value;
                    entry
                }
                (None, value) => content.new_entry(&name, value.expect("new secrets need a value")),
            };
            if let Some(mode) = mode {
                entry.mode = mode;
            }
            entry.reprompt = reprompt.unwrap_or(entry.reprompt);
            content.secrets.insert(name, entry);
        })?;
        Ok(if exists { Reply::Replaced } else { Reply::Done })
    }

    fn import(
        &mut self,
        secrets: BTreeMap<String, Secret>,
        prefix_is_chosen: bool,
        password: Option<Secret>,
        new_password: Option<Secret>,
    ) -> Outcome {
        for (name, value) in &secrets {
            check_name(name)?;
            check_value(value)?;
        }
        let added = secrets.len();
        let stored = match self.opened() {
            Ok(open) => &open.content.secrets,
            Err(Reply::Need(Need::NewPassword)) => {
                self.create(secrets, None, new_password)?;
                return Ok(Reply::Imported { added, replaced: 0 });
            }
            Err(reply) => return Err(reply),
        };
        // Equal values are an earlier import of the same file that stopped halfway.
        let is_same = |name: &str, entry: &Entry| secrets.get(name) == Some(&entry.value);
        let taken = secrets.keys().next().and_then(|name| {
            let prefix = &name[..=split_name(name).0.len()];
            stored
                .iter()
                .any(|(name, entry)| name.starts_with(prefix) && !is_same(name, entry))
                .then_some(prefix.trim_end_matches('/'))
        });
        if let Some(prefix) = taken.filter(|_| !prefix_is_chosen) {
            return Err(Error::needs_fix(format!(
                "the vault already holds secrets under {prefix}/, and no envault.toml here names \
                 them. Use `--as {prefix}` if they belong to this folder, or `--as` with another \
                 name."
            ))
            .into());
        }
        let existing = secrets.keys().filter_map(|name| stored.get_key_value(name));
        let (same, different): (Vec<_>, Vec<_>) =
            existing.partition(|(name, entry)| is_same(name, entry));
        let (unchanged, replaced) = (same.len(), different.len());
        if replaced > 0 {
            self.authorized(password, Need::PasswordToReplace)?;
        }
        if unchanged < added {
            self.change(|content| {
                for (name, value) in secrets {
                    match content.secrets.get_mut(&name) {
                        Some(entry) => entry.value = value,
                        None => {
                            let entry = content.new_entry(&name, value);
                            content.secrets.insert(name, entry);
                        }
                    }
                }
            })?;
        }
        Ok(Reply::Imported {
            added: added - unchanged - replaced,
            replaced,
        })
    }

    fn create_empty(&mut self, password: Secret) -> Outcome {
        if self.path.try_exists().map_err(Error::from)? {
            return Err(vault_exists().into());
        }
        self.create(BTreeMap::new(), None, Some(password))
    }

    fn create(
        &mut self,
        secrets: BTreeMap<String, Secret>,
        mode: Option<Mode>,
        password: Option<Secret>,
    ) -> Outcome {
        let password = password.ok_or(Reply::Need(Need::NewPassword))?;
        check_password(&password)?;
        let mut content = Content {
            format: FORMAT,
            settings: Settings::default(),
            name: None,
            items: BTreeMap::new(),
            server_passwords: BTreeMap::new(),
            secrets: BTreeMap::new(),
        };
        for (name, value) in secrets {
            let mut entry = content.new_entry(&name, value);
            entry.mode = mode.unwrap_or(entry.mode);
            content.secrets.insert(name, entry);
        }
        files::clear_backup_date()?;
        self.write(content, password)?;
        Ok(Reply::Done)
    }

    fn show(&mut self, name: &str, password: Option<Secret>) -> Outcome {
        self.require(name)?;
        let open = self.authorized(password, Need::Password)?;
        let entry = open.entry(name);
        Ok(Reply::Value(
            entry.ok_or_else(|| open.missing(name))?.value.clone(),
        ))
    }

    fn remove(&mut self, name: &str, password: Option<Secret>) -> Outcome {
        self.require(name)?;
        self.authorized(password, Need::Password)?;
        self.change(|content| {
            content.secrets.remove(name);
        })?;
        Ok(Reply::Done)
    }

    fn change_password(&mut self, password: Option<Secret>, new: Option<Secret>) -> Outcome {
        let content = self.authorized(password, Need::Password)?.content.clone();
        let new = new.ok_or(Reply::Need(Need::NewPassword))?;
        check_password(&new)?;
        self.write(content, new)?;
        Ok(Reply::Done)
    }

    fn set_mode(&mut self, names: &[String], mode: Mode, password: Option<Secret>) -> Outcome {
        for name in names {
            self.require(name)?;
        }
        self.authorized(password, Need::Password)?;
        self.change(|content| {
            for name in names {
                if let Some(entry) = content.secrets.get_mut(name) {
                    entry.mode = mode;
                }
            }
        })?;
        Ok(Reply::Done)
    }

    fn config(&mut self, change: Option<Setting>, password: Option<Secret>) -> Outcome {
        if let Some(change) = change {
            let change = change.check()?;
            self.authorized(password, Need::Password)?;
            let mut settings = self.existing()?.content.settings;
            match change {
                Setting::AutoLock(minutes) => settings.auto_lock_minutes = minutes,
                Setting::Approval(approval) => settings.approval = approval,
                Setting::GuiSignOut(minutes) => settings.gui_sign_out_minutes = minutes,
                Setting::Popup(popup) => popup.store()?,
            }
            if !matches!(change, Setting::Popup(_)) {
                self.change(|content| content.settings = settings)?;
            }
        }
        Ok(Reply::Settings {
            settings: self.existing()?.content.settings,
            popup: Popup::chosen(),
        })
    }

    pub fn approval(&mut self) -> std::result::Result<Approval, Reply> {
        Ok(self.existing()?.content.settings.approval)
    }

    /// Returns the secrets that need an answer before this run, and uses up an unclaimed Allow.
    pub fn unapproved(&mut self, run: &Key) -> std::result::Result<Vec<Mapping>, Reply> {
        let mappings = self.resolve(&run.entries)?;
        let open = self.existing()?;
        let mut unapproved = Vec::new();
        for mapping in &mappings {
            let name = &mapping.secret;
            let entry = open.entry(name);
            let approved = match entry.ok_or_else(|| open.missing(name))?.run_mode(name)? {
                Mode::Never => true,
                Mode::Once => open.approvals.held.contains(mapping),
                Mode::Always | Mode::Blocked => false,
            };
            if !approved {
                unapproved.push(mapping.clone());
            }
        }
        let next_runs = open.approvals.next_runs();
        let covers = |next: &NextRun| {
            next.key == *run && unapproved.iter().all(|one| next.allowed.contains(one))
        };
        if let Some(at) = next_runs.iter().position(covers) {
            next_runs.remove(at);
            unapproved.clear();
        }
        Ok(unapproved)
    }

    /// Finds the names that `<prefix>/*` stands for now.
    fn resolve(&mut self, wanted: &[Wanted]) -> std::result::Result<Vec<Mapping>, Reply> {
        let open = self.existing()?;
        let mut mappings = Vec::new();
        for entry in wanted {
            let found = open.mappings(entry);
            if found.is_empty() {
                if let Some(error) = open.closed_server(entry.prefix()) {
                    return Err(error.into());
                }
                return Err(Error::needs_fix(format!(
                    "{entry} matches no secret. `envault list` shows the names."
                ))
                .into());
            }
            mappings.extend(found);
        }
        Mapping::check_variables(&mappings)?;
        Ok(mappings)
    }

    pub fn values(&mut self, wanted: &[Wanted]) -> Outcome {
        let mappings = self.resolve(wanted)?;
        let open = self.existing()?;
        let mut values = Vec::with_capacity(mappings.len());
        let mut refused = BTreeSet::new();
        for Mapping { secret, variable } in mappings {
            if let Some((name, _)) = secret.split_once('/')
                && open
                    .servers
                    .get(name)
                    .is_some_and(|view| view.state == SyncState::Refused)
            {
                refused.insert(name.to_owned());
            }
            let entry = open.entry(&secret);
            let entry = entry.ok_or_else(|| open.missing(&secret))?;
            entry.run_mode(&secret)?;
            values.push((variable, entry.value.clone()));
        }
        if refused.is_empty() {
            Ok(Reply::Values(values))
        } else {
            Ok(Reply::StaleValues {
                values,
                refused: refused.into_iter().collect(),
            })
        }
    }

    /// Records an Allow for the `once` secrets among these.
    pub fn approve(&mut self, mappings: &[Mapping]) -> std::result::Result<(), Reply> {
        let open = self.existing()?;
        let once: Vec<_> = mappings
            .iter()
            .filter(|mapping| {
                open.entry(&mapping.secret)
                    .is_some_and(|entry| entry.mode == Mode::Once)
            })
            .cloned()
            .collect();
        open.approvals.held.extend(once);
        Ok(())
    }

    pub fn allow_next_run(
        &mut self,
        key: Key,
        allowed: Vec<Mapping>,
    ) -> std::result::Result<(), Reply> {
        self.existing()?.approvals.next_runs.push(NextRun {
            key,
            allowed,
            since: now(),
        });
        Ok(())
    }

    fn approvals(&mut self) -> Outcome {
        let open = match self.existing() {
            Ok(open) => open,
            Err(Reply::Need(Need::Unlock)) => {
                return Ok(Reply::Approvals {
                    held: Vec::new(),
                    next_runs: Vec::new(),
                });
            }
            Err(reply) => return Err(reply),
        };
        open.approvals.next_runs();
        Ok(Reply::Approvals {
            next_runs: open
                .approvals
                .next_runs
                .iter()
                .map(|NextRun { key, .. }| {
                    let secrets = key.entries.iter().flat_map(|entry| open.mappings(entry));
                    let secrets: Vec<_> = secrets.map(|mapping| mapping.to_string()).collect();
                    let command = show_command(&key.command);
                    let folder = &key.folder_path;
                    format!("{command} in {folder} with {}", secrets.join(", "))
                })
                .collect(),
            held: open.approvals.held.iter().cloned().collect(),
        })
    }

    fn revoke(&mut self, name: &str) -> Outcome {
        let revoked = match self.existing() {
            Ok(open) => {
                let count =
                    |approvals: &mut Approvals| approvals.held.len() + approvals.next_runs().len();
                let before = count(&mut open.approvals);
                open.end_approvals(|secret| secret == name);
                count(&mut open.approvals) < before
            }
            Err(Reply::Need(Need::Unlock)) => false,
            Err(reply) => return Err(reply),
        };
        if !revoked {
            return Err(Error::needs_fix(format!("{name} has no approval in force")).into());
        }
        Ok(Reply::Done)
    }

    fn backup(&mut self) -> std::result::Result<Vec<u8>, Reply> {
        self.auto_lock();
        let sealed = self.sealed()?;
        if self.lock_if_changed(Some(&sealed)) {
            return Err(changed_on_disk().into());
        }
        Ok(sealed)
    }

    fn restore(&mut self, backup: &[u8], password: &Secret, only_if_empty: bool) -> Outcome {
        let content = Content::unseal(backup, password).map_err(|error| Error {
            message: format!("{} Nothing was changed.", sentence(&error.message)),
            ..error
        })?;
        content.check_local()?;
        let kept_old = files::read_optional(&self.path)?.is_some();
        if only_if_empty && kept_old {
            return Err(vault_exists().into());
        }
        self.create_folder()?;
        let recovery = if kept_old {
            Some(
                files::keep_dated_copy(&self.path, "before-restore").map_err(|error| {
                    Error::file(
                        "keep the previous vault as",
                        &files::sibling(&self.path, ".before-restore-<date>.age"),
                        error,
                    )
                })?,
            )
        } else {
            None
        };
        if let Err(error) = files::replace(&self.path, backup) {
            let write_error = Error::file("write", &self.path, error);
            if let Some(copy) = &recovery
                && let Err(cleanup) = files::remove_if_present(copy)
            {
                return Err(Error::general(format!(
                    "{}; cannot remove the unused recovery copy {}: {cleanup}",
                    write_error.message,
                    copy.display()
                ))
                .into());
            }
            return Err(write_error.into());
        }
        self.open = None;
        let warning = files::record_restore().err().map(|_| {
            if files::clear_backup_date().is_ok() {
                "The backup status could not be updated; the old backup marker was cleared.".to_owned()
            } else {
                "The backup status could not be updated; the old backup marker could not be cleared.".to_owned()
            }
        });
        Ok(Reply::Restored {
            secrets: content.secrets.len(),
            kept_old: recovery.is_some(),
            kept_path: recovery,
            warning,
        })
    }

    fn sealed(&self) -> Result<Vec<u8>> {
        files::read_optional(&self.path)?.ok_or_else(Error::no_vault)
    }

    fn lock_if_changed(&mut self, on_disk: Option<&[u8]>) -> bool {
        let changed = self
            .open
            .as_ref()
            .is_some_and(|open| on_disk != Some(open.on_disk.as_slice()));
        if changed {
            self.open = None;
        }
        changed
    }

    fn opened(&mut self) -> std::result::Result<&mut Open, Reply> {
        self.auto_lock();
        let on_disk = files::read_optional(&self.path)?;
        if self.lock_if_changed(on_disk.as_deref()) {
            return Err(changed_on_disk().into());
        }
        match &mut self.open {
            Some(open) => {
                open.last_use = now();
                Ok(open)
            }
            None if on_disk.is_some() => Err(Reply::Need(Need::Unlock)),
            None => Err(Reply::Need(Need::NewPassword)),
        }
    }

    fn require(&mut self, name: &str) -> std::result::Result<(), Reply> {
        let open = self.existing()?;
        if open.entry(name).is_none() {
            return Err(open.missing(name).into());
        }
        Ok(())
    }

    fn existing(&mut self) -> std::result::Result<&mut Open, Reply> {
        self.opened().map_err(|reply| match reply {
            Reply::Need(Need::NewPassword) => Error::no_vault().into(),
            other => other,
        })
    }

    fn authorized(
        &mut self,
        password: Option<Secret>,
        need: Need,
    ) -> std::result::Result<&mut Open, Reply> {
        let open = self.existing()?;
        let password = password.ok_or(Reply::Need(need))?;
        open.check(&password)?;
        Ok(open)
    }

    fn change(&mut self, edit: impl FnOnce(&mut Content)) -> std::result::Result<(), Reply> {
        let open = self.existing()?;
        let password = open.password.clone();
        let mut content = open.content.clone();
        edit(&mut content);
        self.write(content, password)?;
        Ok(())
    }

    fn convert(&self, original: &[u8], content: &Content, password: &Secret) -> Result<Vec<u8>> {
        let sealed = content.seal(password)?;
        let copy = files::keep_dated_copy(&self.path, "before-format-2").map_err(|error| {
            Error::file(
                "keep the format 1 vault as",
                &files::sibling(&self.path, ".before-format-2-<date>.age"),
                error,
            )
        })?;
        if files::read_optional(&copy)?.as_deref() != Some(original) || self.sealed()? != original {
            return Err(changed_on_disk());
        }
        self.replace(&sealed)?;
        Ok(sealed)
    }

    fn replace(&self, sealed: &[u8]) -> Result<()> {
        files::replace(&self.path, sealed).map_err(|error| Error::file("write", &self.path, error))
    }

    fn write(&mut self, content: Content, password: Secret) -> Result<()> {
        let sealed = content.seal(&password)?;
        self.create_folder()?;
        self.replace(&sealed)?;
        let (approvals, servers) = match self.open.take() {
            Some(mut open) => {
                let old = &open.content;
                let mut approvals = std::mem::take(&mut open.approvals);
                approvals.end(&open, |name| {
                    old.secrets.get(name) != content.secrets.get(name)
                });
                (approvals, open.servers)
            }
            None => {
                self.session += 1;
                (Approvals::default(), BTreeMap::new())
            }
        };
        self.open = Some(Open {
            password,
            content,
            on_disk: sealed,
            last_use: now(),
            approvals,
            servers,
        });
        Ok(())
    }

    fn create_folder(&self) -> Result<()> {
        let folder = self.path.parent().unwrap_or(Path::new("/"));
        files::create_private_dir(folder).map_err(|error| Error::file("create", folder, error))
    }
}

impl Approvals {
    fn end(&mut self, open: &Open, is_ended: impl Fn(&str) -> bool) {
        self.held.retain(|mapping| !is_ended(&mapping.secret));
        self.next_runs().retain(|next| {
            let entries = next.key.entries.iter();
            let mut secrets = entries.flat_map(|entry| open.mappings(entry));
            secrets.all(|mapping| !is_ended(&mapping.secret))
        });
    }

    fn next_runs(&mut self) -> &mut Vec<NextRun> {
        self.next_runs
            .retain(|next| now().saturating_sub(next.since) < REQUEST_LIFE);
        &mut self.next_runs
    }
}

/// The first character and the domain, such as `a***@example.com`. Names that would look alike
/// also show the first character in which they differ, such as `al***` and `an***`. One
/// character of a name always stays hidden.
fn masked(username: &str, listed: &[Secret]) -> Secret {
    // A leading `@` marks a handle, not a domain.
    fn parts(username: &str) -> (Vec<char>, &str) {
        let at = username.rfind('@').filter(|&at| at > 0);
        let (name, domain) = username.split_at(at.unwrap_or(username.len()));
        (name.chars().collect(), domain)
    }
    let (name, domain) = parts(username);
    if name.is_empty() {
        return Secret::default();
    }
    let mut shown = BTreeSet::from([0]);
    for other in listed {
        let (other, theirs) = parts(other);
        if theirs == domain && other.first() == name.first() {
            shown.extend((1..name.len()).find(|&at| other.get(at) != name.get(at)));
        }
    }
    // Look-alike names share their first character, so it is the one to hide.
    while shown.len() >= name.len() {
        shown.pop_first();
    }
    let (mut text, mut next) = (String::new(), 0);
    for at in shown {
        if at > next {
            text.push_str("***");
        }
        text.push(name[at]);
        next = at + 1;
    }
    Secret::new(format!("{text}***{domain}"))
}

/// The host of an `https` address, with its port unless that is 443. A website of an item
/// without a scheme counts as `https`.
pub fn site(address: &str) -> Option<String> {
    let scheme = address.trim().split_once("://");
    let rest = match scheme.filter(|(scheme, _)| !scheme.contains(['/', '?', '#'])) {
        Some((scheme, rest)) => scheme.eq_ignore_ascii_case("https").then_some(rest)?,
        None => address.trim(),
    };
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = host.strip_suffix(":443").unwrap_or(host);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// The host of a page that a login can be filled into.
pub fn page(url: &str) -> Result<String> {
    let host = url.starts_with("https://").then(|| site(url)).flatten();
    host.ok_or_else(|| Error::needs_fix("only https pages can be filled"))
}

pub fn full_name(name: &str) -> String {
    if name.contains('/') {
        return name.to_owned();
    }
    format!("{DEFAULT_PREFIX}/{name}")
}

/// Splits `acme/prod/COOKIE` into `acme/prod` and `COOKIE`.
pub fn split_name(name: &str) -> (&str, &str) {
    name.rsplit_once('/').unwrap_or(("", name))
}

/// `<prefix>/<NAME>`, where `NAME` can be an environment variable and the prefix has one or
/// more parts, as in `acme/prod`.
pub fn check_name(name: &str) -> Result<()> {
    let (prefix, variable) = split_name(name);
    if is_prefix(prefix) && dotenv::is_variable(variable) {
        return Ok(());
    }
    let message = if variable.contains('-') {
        let suggested = variable.replace('-', "_").to_ascii_uppercase();
        let suggestion = if is_prefix(prefix) && dotenv::is_variable(&suggested) {
            format!("{prefix}/{suggested}")
        } else {
            "acme/API_TOKEN".to_owned()
        };
        format!(
            "{name:?} is not a secret name: hyphens are not allowed after the last slash. Use `{suggestion}`."
        )
    } else {
        format!("{name:?} is not a secret name. Use <prefix>/<NAME>, such as shop/STRIPE_KEY.")
    };
    Err(Error::needs_fix(message))
}

pub fn check_prefix(prefix: &str) -> Result<()> {
    if is_prefix(prefix) {
        return Ok(());
    }
    Err(Error::needs_fix(format!(
        "{prefix:?} is not a prefix. Use one such as shop or acme/prod."
    )))
}

fn is_prefix(prefix: &str) -> bool {
    let is_part = |part: &str| {
        let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
        !part.is_empty() && part.bytes().all(allowed)
    };
    prefix.split('/').all(is_part)
}

pub fn check_value(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::needs_fix("the value is empty"));
    }
    if value.contains('\0') {
        return Err(Error::needs_fix("the value contains a NUL character"));
    }
    if value.len() > MAX_VALUE_BYTES {
        return Err(Error::needs_fix("the value is larger than 1 MiB"));
    }
    Ok(())
}

fn vault_exists() -> Error {
    Error::needs_fix("a vault already exists. Sign in to use it")
}

pub fn check_password(password: &str) -> Result<()> {
    if password == "maple-river-copper" {
        return Err(Error::needs_fix(
            "this published example is not a safe password",
        ));
    }
    if password.chars().count() < 12 {
        return Err(Error::needs_fix(
            "the master password needs at least 12 characters",
        ));
    }
    Ok(())
}

/// A new random value of 32 letters and digits.
pub fn generate() -> Result<Secret> {
    const CHARACTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    // A byte above the last multiple of 62 would make the first characters more likely.
    const LIMIT: usize = CHARACTERS.len() * (256 / CHARACTERS.len());
    let mut value = Zeroizing::new(String::with_capacity(GENERATED_LENGTH));
    let mut bytes = Zeroizing::new([0; 2 * GENERATED_LENGTH]);
    while value.len() < GENERATED_LENGTH {
        getrandom::fill(bytes.as_mut())
            .map_err(|error| Error::general(format!("cannot read random bytes: {error}")))?;
        let usable = bytes.iter().map(|byte| usize::from(*byte));
        let missing = GENERATED_LENGTH - value.len();
        for byte in usable.filter(|byte| *byte < LIMIT).take(missing) {
            value.push(char::from(CHARACTERS[byte % CHARACTERS.len()]));
        }
    }
    Ok(value)
}

fn changed_on_disk() -> Error {
    Error::needs_fix(
        "the vault file was changed or deleted outside envault. \
         Nothing was written and the vault is locked. Check the file, then try again.",
    )
}

fn sentence(message: &str) -> String {
    format!("{}.", message.trim_end_matches('.'))
}

/// Takes the same time wherever the passwords differ.
fn same(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .fold(0, |difference, (a, b)| difference | (a ^ b))
            == 0
}

/// Counts time in suspend, unlike `Instant`.
pub fn now() -> Duration {
    clock_gettime(ClockId::CLOCK_BOOTTIME)
        .expect("Linux has CLOCK_BOOTTIME")
        .into()
}
