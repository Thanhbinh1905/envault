use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError, Weak},
    thread,
    time::{Duration, Instant},
};

use super::{
    Content, FORMAT, Mode, Open, Outcome, Settings, Vault, check_name, check_password,
    check_prefix, check_value, split_name,
};
use crate::{
    daemon::Shared,
    error::{Error, REFUSED, Result},
    files,
    ipc::{Need, Reply, Request, Secret, SyncState},
    sync_git::{Repo, Target},
};

const CHECK_INTERVAL: Duration = Duration::from_secs(180);
const FIRST_CHECK_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(super) struct View {
    revision: Option<String>,
    pub(super) content: Option<Arc<Content>>,
    pub(super) state: SyncState,
    is_checked: bool,
}

pub(crate) struct Sync {
    root: PathBuf,
    locks: Mutex<BTreeMap<String, Weak<Mutex<()>>>>,
}

impl Sync {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self {
            root,
            locks: Mutex::default(),
        }
    }

    fn lock(&self, id: &str) -> Arc<Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
        locks.retain(|_, lock| lock.strong_count() != 0);
        if let Some(lock) = locks.get(id).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(id.to_owned(), Arc::downgrade(&lock));
        lock
    }

    pub(crate) fn poll(shared: Arc<Shared>) {
        let mut previous = None;
        let mut next = Instant::now();
        loop {
            let names = {
                let broker = shared.broker();
                let vault = &broker.vault;
                let session = vault.open.as_ref().map(|_| vault.session);
                if session != previous || Instant::now() >= next {
                    previous = session;
                    next = Instant::now() + CHECK_INTERVAL;
                    vault.open.as_ref().map(|open| {
                        open.content
                            .server_passwords
                            .keys()
                            .cloned()
                            .collect::<Vec<_>>()
                    })
                } else {
                    None
                }
            };
            for name in names.into_iter().flatten() {
                let shared = Arc::clone(&shared);
                if let Err(error) = thread::Builder::new().spawn(move || {
                    let _ = shared.sync.refresh(&shared, &name, None, None, true);
                }) {
                    eprintln!("envault: cannot start server sync: {error}");
                }
            }
            thread::sleep(Duration::from_millis(200));
        }
    }

    pub(crate) fn handle(
        &self,
        shared: &Shared,
        request: Request,
        attachment: &[u8],
    ) -> (Reply, Vec<u8>) {
        let result = match request {
            Request::SyncStatus { wait } => {
                if wait {
                    wait_for_first_checks(shared);
                }
                return (shared.broker().vault.sync_status(), Vec::new());
            }
            Request::Connect {
                address,
                computer,
                password,
                new_password,
                server_password,
                name,
            } => self.connect(
                shared,
                &address,
                &computer,
                password,
                new_password,
                server_password,
                name.as_deref(),
            ),
            Request::Refresh {
                name,
                password,
                server_password,
            } => self.refresh(shared, &name, password, server_password, false),
            request => {
                let mut broker = shared.broker();
                let target = broker.vault.edit_target(&request);
                match target {
                    Ok(None) => return broker.handle(request, attachment),
                    Ok(Some(name)) => {
                        drop(broker);
                        self.edit(shared, &name, request)
                    }
                    Err(error) => Err(error.into()),
                }
            }
        };
        (result.unwrap_or_else(|reply| reply), Vec::new())
    }

    fn record(&self, name: &str) -> PathBuf {
        self.root.join("names").join(name)
    }

    fn id(&self, name: &str) -> Result<String> {
        check_vault_name(name)?;
        let bytes = files::read_optional(&self.record(name))?
            .ok_or_else(|| state_error(name, SyncState::Refused))?;
        String::from_utf8(bytes).map_err(|_| state_error(name, SyncState::Refused))
    }

    #[allow(clippy::too_many_arguments)]
    fn connect(
        &self,
        shared: &Shared,
        address: &str,
        computer: &str,
        password: Option<Secret>,
        new_password: Option<Secret>,
        server_password: Option<Secret>,
        chosen: Option<&str>,
    ) -> Outcome {
        let target = Target::parse(address)?;
        let id = target.id();
        let lock = self.lock(&id);
        let _guard = lock.try_lock().map_err(|_| {
            Error::still_waiting("a check of this server is already running. Try again.")
        })?;
        let (session, connected) = {
            let mut broker = shared.broker();
            let vault = &mut broker.vault;
            match vault.opened() {
                Ok(open) => {
                    let password = password.ok_or(Reply::Need(Need::Password))?;
                    open.check(&password)?;
                    check_password(&open.password)?;
                    let linked = open
                        .content
                        .server_passwords
                        .keys()
                        .find(|name| self.id(name).as_ref().is_ok_and(|other| *other == id))
                        .cloned();
                    (Some(vault.session), linked)
                }
                Err(Reply::Need(Need::NewPassword)) => {
                    check_password(
                        new_password
                            .as_ref()
                            .ok_or(Reply::Need(Need::NewPassword))?,
                    )?;
                    (None, None)
                }
                Err(reply) => return Err(reply),
            }
        };
        let repo = Repo::new(&self.root, &id)?;
        repo.connect(&target, computer)?;
        let mut fetched = repo.fetch();
        let is_removed = fetched == Err(SyncState::Removed);
        if is_removed {
            shared.broker().vault.check_session(session)?;
            repo.repair_access(&target, computer)?;
        }
        if let Some(name) = connected {
            if !is_removed {
                return Err(Error::needs_fix(format!(
                    "{name} is already connected. Use `envault sync --refresh {name}` to check it."
                ))
                .into());
            }
            drop(_guard);
            self.refresh(shared, &name, None, None, false)?;
            return Ok(Reply::Connected(name));
        }
        if is_removed {
            fetched = repo.fetch();
        }
        let head = fetched.map_err(|state| state_error("server vault", state))?;
        if head.is_none() && repo.accepted()?.is_some() {
            return Err(state_error("server vault", SyncState::Refused).into());
        }
        let server_password = server_password.ok_or(Reply::Need(if head.is_some() {
            Need::ServerPassword
        } else {
            Need::NewServerPassword
        }))?;
        let content = match &head {
            Some(head) => decode(&repo, head, &server_password, None)?,
            None => {
                check_password(&server_password)?;
                let name = chosen.ok_or(Reply::Need(Need::VaultName))?;
                check_vault_name(name)?;
                empty(Some(name.into()))
            }
        };
        let name = content
            .name
            .as_deref()
            .expect("validated server name")
            .to_owned();
        // A restored backup keeps the server password but not the record of its server.
        let can_relink = head.is_some() && !self.record(&name).try_exists().map_err(Error::from)?;
        {
            let mut broker = shared.broker();
            let vault = &mut broker.vault;
            vault.check_session(session)?;
            vault.check_collision(&name, can_relink)?;
            vault.reserved.insert(name.clone());
        }
        let result = (|| {
            let head = match head {
                Some(head) => head,
                None => {
                    let candidate = repo.commit(&content.seal(&server_password)?, None)?;
                    shared.broker().vault.check_session(session)?;
                    if !repo.push(&candidate, None).unwrap_or(false) {
                        let actual = repo.fetch().map_err(|state| state_error(&name, state))?;
                        if actual.as_deref() != Some(&candidate) {
                            return Err(Error::still_waiting("the server vault was not created here. Run the connection again to check the server.").into());
                        }
                    }
                    candidate
                }
            };
            if let Some(accepted) = repo.accepted()?
                && !repo.ancestor(&accepted, &head)?
            {
                return Err(state_error(&name, SyncState::Refused).into());
            }
            repo.accept(&head)?;
            files::create_private_dir(&self.root.join("names")).map_err(Error::from)?;
            files::replace(&self.record(&name), id.as_bytes()).map_err(Error::from)?;
            let mut broker = shared.broker();
            let vault = &mut broker.vault;
            vault.check_session(session)?;
            let (mut local, password) = match &vault.open {
                Some(open) => (open.content.clone(), open.password.clone()),
                None => {
                    files::clear_backup_date()?;
                    (empty(None), new_password.expect("new password checked"))
                }
            };
            local.server_passwords.insert(name.clone(), server_password);
            vault.write(local, password)?;
            vault
                .open
                .as_mut()
                .expect("just opened")
                .servers
                .insert(name.clone(), current(head, Arc::new(content)));
            Ok(Reply::Connected(name.clone()))
        })();
        shared.broker().vault.reserved.remove(&name);
        result
    }

    fn refresh(
        &self,
        shared: &Shared,
        name: &str,
        password: Option<Secret>,
        replacement: Option<Secret>,
        background: bool,
    ) -> Outcome {
        let id = self.id(name)?;
        let lock = self.lock(&id);
        let _guard = lock.try_lock().map_err(|_| {
            Error::still_waiting("a check of this server is already running. Try again.")
        })?;
        let session = {
            let mut broker = shared.broker();
            let vault = &mut broker.vault;
            if replacement.is_some() {
                vault.authorized(password, Need::Password)?;
            } else if !background {
                vault.existing()?;
            }
            vault.session
        };
        let repo = Repo::new(&self.root, &id)?;
        let view = self.fetch(shared, name, session, &repo, replacement.as_ref())?;
        if view.state == SyncState::NewPassword && replacement.is_none() && !background {
            return Err(Reply::Need(Need::ServerPassword));
        }
        Ok(Reply::SyncStatus(BTreeMap::from([(
            name.into(),
            view.state,
        )])))
    }

    fn fetch(
        &self,
        shared: &Shared,
        name: &str,
        session: u64,
        repo: &Repo,
        replacement: Option<&Secret>,
    ) -> std::result::Result<View, Reply> {
        let (password, cached) = {
            let mut broker = shared.broker();
            let open = broker.vault.live(session)?;
            let password = open
                .content
                .server_passwords
                .get(name)
                .ok_or_else(|| Error::needs_fix("no server vault has that name"))?;
            (password.clone(), open.servers.get(name).cloned())
        };
        let accepted = repo.accepted()?;
        let mut view = cached.unwrap_or_else(|| cached_view(repo, name, &password));
        let next = match repo.fetch() {
            Ok(Some(next)) => next,
            Ok(None) => return failed(shared, session, name, view, SyncState::Refused),
            Err(state) => return failed(shared, session, name, view, state),
        };
        if let Some(old) = accepted
            && !repo.ancestor(&old, &next).unwrap_or(false)
        {
            return failed(shared, session, name, view, SyncState::Refused);
        }
        if view.revision.as_deref() == Some(&next) && view.content.is_some() {
            return install_view(
                shared,
                session,
                name,
                View {
                    state: SyncState::Current,
                    is_checked: true,
                    ..view
                },
            );
        }
        shared.broker().vault.check_session(Some(session))?;
        let (content, replacement) = match decode(repo, &next, &password, Some(name)) {
            Ok(content) => (content, None),
            Err(error) if error.code == REFUSED => {
                view.content = None;
                repo.require_password(&next)?;
                let view = failed(shared, session, name, view, SyncState::NewPassword)?;
                let Some(replacement) = replacement else {
                    return Ok(view);
                };
                (
                    decode(repo, &next, replacement, Some(name))?,
                    Some(replacement),
                )
            }
            Err(_) => return failed(shared, session, name, view, SyncState::Refused),
        };
        if let Some(replacement) = replacement {
            let mut broker = shared.broker();
            let vault = &mut broker.vault;
            let open = vault.live(session)?;
            let mut local = open.content.clone();
            local
                .server_passwords
                .insert(name.into(), replacement.clone());
            let master = open.password.clone();
            vault.write(local, master)?;
        }
        repo.accept(&next)?;
        install_view(shared, session, name, current(next, Arc::new(content)))
    }

    fn edit(&self, shared: &Shared, name: &str, request: Request) -> Outcome {
        let (session, base) = {
            let mut broker = shared.broker();
            let vault = &mut broker.vault;
            let password = match &request {
                Request::Set { password, .. }
                | Request::Save { password, .. }
                | Request::Mode { password, .. }
                | Request::Remove { password, .. }
                | Request::Import { password, .. }
                | Request::SaveItem { password, .. }
                | Request::RemoveItem { password, .. } => password,
                _ => return Err(Error::version_mismatch().into()),
            };
            let open = vault.existing()?;
            let need = match &request {
                Request::Set { name, .. }
                | Request::Save {
                    name,
                    value: Some(_),
                    ..
                } if open.entry(name).is_some() => Need::PasswordToReplace,
                Request::Import { secrets, .. }
                    if secrets.iter().any(|(name, value)| {
                        open.entry(name).is_some_and(|entry| entry.value != *value)
                    }) =>
                {
                    Need::PasswordToReplace
                }
                _ => Need::Password,
            };
            let open = vault.authorized(password.clone(), need)?;
            let view = open.servers.get(name).cloned();
            (vault.session, view)
        };
        let id = self.id(name)?;
        let lock = self.lock(&id);
        let _guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let repo = Repo::new(&self.root, &id)?;
        let mut view = self.fetch(shared, name, session, &repo, None)?;
        let base = base.and_then(|view| view.content);
        for _ in 0..3 {
            if view.state != SyncState::Current {
                return Err(state_error(name, view.state).into());
            }
            let original = view.content.as_ref().expect("current vault is open");
            let Some(base) = &base else {
                return Err(Error::still_waiting(format!(
                    "{name} just opened. Check its secrets and try your change again."
                ))
                .into());
            };
            if edit_names(&request).any(|name| {
                base.secrets.get(name) != original.secrets.get(name)
                    || base.items.get(name) != original.items.get(name)
            }) {
                return Err(Error::still_waiting("another computer changed the same secret. Check its current value before trying again.").into());
            }
            let mut content = (**original).clone();
            let reply = apply_edit(&mut content, &request)?;
            if content.secrets == original.secrets && content.items == original.items {
                return Ok(reply);
            }
            let password = {
                let mut broker = shared.broker();
                broker
                    .vault
                    .live(session)?
                    .content
                    .server_passwords
                    .get(name)
                    .cloned()
                    .ok_or_else(|| Error::needs_fix("no server vault has that name"))?
            };
            check_password(&password)?;
            let candidate = repo.commit(&content.seal(&password)?, view.revision.as_deref())?;
            shared.broker().vault.check_session(Some(session))?;
            if repo
                .push(&candidate, view.revision.as_deref())
                .unwrap_or(false)
            {
                repo.accept(&candidate)?;
                install_view(shared, session, name, current(candidate, Arc::new(content)))?;
                return Ok(reply);
            }
            let old = view.revision.clone();
            view = self.fetch(shared, name, session, &repo, None)?;
            if view.state != SyncState::Current {
                return Err(Error::still_waiting(format!(
                    "Push outcome unknown. {} Check the vault before retrying.",
                    state_error(name, view.state).message
                ))
                .into());
            }
            if let Some(head) = &view.revision
                && repo.ancestor(&candidate, head)?
            {
                return Ok(reply);
            }
            if view.revision == old {
                return Err(Error::needs_fix(
                    "the server rejected the push. Your change was not saved.",
                )
                .into());
            }
        }
        Err(Error::still_waiting("the server vault kept changing. Check it and try again.").into())
    }
}

impl Vault {
    pub(super) fn load_server_views(&self, content: &Content) -> BTreeMap<String, View> {
        let sync = Sync::new(self.path.with_file_name("sync"));
        content
            .server_passwords
            .iter()
            .map(|(name, password)| {
                let view = match sync.id(name).and_then(|id| Repo::new(&sync.root, &id)) {
                    Ok(repo) => cached_view(&repo, name, password),
                    Err(_) => View {
                        revision: None,
                        content: None,
                        state: SyncState::Refused,
                        is_checked: true,
                    },
                };
                (name.clone(), view)
            })
            .collect()
    }

    fn sync_status(&mut self) -> Reply {
        match self.opened() {
            Ok(open) => Reply::SyncStatus(
                open.content
                    .server_passwords
                    .keys()
                    .map(|name| {
                        (
                            name.clone(),
                            open.servers
                                .get(name)
                                .map_or(SyncState::Offline, |view| view.state),
                        )
                    })
                    .collect(),
            ),
            Err(Reply::Need(Need::NewPassword)) => Reply::SyncStatus(BTreeMap::new()),
            Err(reply) => reply,
        }
    }

    fn check_session(&mut self, session: Option<u64>) -> std::result::Result<(), Reply> {
        self.auto_lock();
        let disk = files::read_optional(&self.path)?;
        if self.lock_if_changed(disk.as_deref())
            || match session {
                Some(id) => self.open.is_none() || self.session != id,
                None => disk.is_some(),
            }
        {
            return Err(
                Error::still_waiting("the local vault changed or locked. Try again.").into(),
            );
        }
        Ok(())
    }

    fn live(&mut self, session: u64) -> std::result::Result<&mut Open, Reply> {
        self.check_session(Some(session))?;
        Ok(self.open.as_mut().expect("session is open"))
    }

    fn check_collision(&self, name: &str, can_relink: bool) -> Result<()> {
        if self.reserved.contains(name)
            || self.open.as_ref().is_some_and(|open| {
                (open.content.server_passwords.contains_key(name) && !can_relink)
                    || open
                        .content
                        .secrets
                        .keys()
                        .chain(open.content.items.keys())
                        .any(|key| key == name || under(name, key))
            })
        {
            return Err(Error::needs_fix(format!(
                "{name}/ is already in use. Rename the existing vault or local secrets under {name}/ before connecting."
            )));
        }
        Ok(())
    }

    fn edit_target(&mut self, request: &Request) -> Result<Option<String>> {
        self.auto_lock();
        let mut routes = edit_names(request).map(|name| {
            let prefix = name.split_once('/').map_or(name, |(first, _)| first);
            if self.reserved.contains(prefix) {
                return Err(Error::still_waiting(format!(
                    "{prefix}/ is being connected. Try again after it finishes."
                )));
            }
            Ok(self
                .open
                .as_ref()
                .filter(|open| open.content.server_passwords.contains_key(prefix))
                .map(|_| prefix))
        });
        let first = routes.next().transpose()?.flatten();
        for route in routes {
            if route? != first {
                return Err(Error::needs_fix("change secrets in one vault at a time"));
            }
        }
        Ok(first.map(str::to_owned))
    }
}

fn wait_for_first_checks(shared: &Shared) {
    let deadline = Instant::now() + FIRST_CHECK_WAIT;
    while Instant::now() < deadline
        && shared
            .broker()
            .vault
            .open
            .as_ref()
            .is_some_and(|open| open.servers.values().any(|view| !view.is_checked))
    {
        thread::sleep(Duration::from_millis(50));
    }
}

fn cached_view(repo: &Repo, name: &str, password: &Secret) -> View {
    let revision = repo.accepted().ok().flatten();
    let closed = repo.password_needed().unwrap_or(true);
    let content = if closed {
        None
    } else {
        revision
            .as_ref()
            .and_then(|id| decode(repo, id, password, Some(name)).ok())
            .map(Arc::new)
    };
    let state = if closed {
        SyncState::NewPassword
    } else {
        SyncState::Offline
    };
    View {
        revision,
        content,
        state,
        is_checked: false,
    }
}

fn current(revision: String, content: Arc<Content>) -> View {
    View {
        revision: Some(revision),
        content: Some(content),
        state: SyncState::Current,
        is_checked: true,
    }
}

fn install_view(
    shared: &Shared,
    session: u64,
    name: &str,
    view: View,
) -> std::result::Result<View, Reply> {
    let mut broker = shared.broker();
    let open = broker.vault.live(session)?;
    let old = open.servers.get(name);
    if old.is_some_and(|old| {
        old.revision != view.revision || old.content.is_some() != view.content.is_some()
    }) {
        let old = old.and_then(|old| old.content.clone());
        open.end_approvals(|secret| {
            old.as_ref().and_then(|old| old.secrets.get(secret))
                != view
                    .content
                    .as_ref()
                    .and_then(|new| new.secrets.get(secret))
                && under(name, secret)
        });
    }
    open.servers.insert(name.into(), view.clone());
    Ok(view)
}

fn failed(
    shared: &Shared,
    session: u64,
    name: &str,
    mut view: View,
    state: SyncState,
) -> std::result::Result<View, Reply> {
    view.state = state;
    view.is_checked = true;
    install_view(shared, session, name, view)
}

pub(super) fn state_error(name: &str, state: SyncState) -> Error {
    let action = match state {
        SyncState::Current => "check the vault before retrying",
        SyncState::Offline => "check the connection to the server",
        SyncState::Removed => "use a new pairing link to connect this computer again",
        SyncState::NewPassword => "use `envault sync --refresh <vault>` to enter its new password",
        SyncState::Refused => "check the server's history and vault file before retrying",
    };
    Error::needs_fix(format!("{name}: {}. {action}.", state.name()))
}

pub(super) fn check_vault_name(name: &str) -> Result<()> {
    check_prefix(name)?;
    if name.contains('/') || matches!(name, "default" | "." | "..") {
        return Err(Error::needs_fix(
            "use a one-part server vault name other than `default`, `.` or `..`",
        ));
    }
    Ok(())
}

pub(super) fn under(prefix: &str, name: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|tail| tail.starts_with('/'))
}

fn empty(name: Option<String>) -> Content {
    Content {
        format: FORMAT,
        settings: Settings::default(),
        secrets: BTreeMap::new(),
        name,
        items: BTreeMap::new(),
        server_passwords: BTreeMap::new(),
    }
}

fn decode(
    repo: &Repo,
    revision: &str,
    password: &Secret,
    expected: Option<&str>,
) -> Result<Content> {
    let content = Content::unseal(&repo.read(revision)?, password)?;
    let name = content
        .name
        .as_deref()
        .ok_or_else(|| Error::needs_fix("the server vault has no name"))?;
    check_vault_name(name)?;
    if content.format != FORMAT
        || expected.is_some_and(|expected| expected != name)
        || !content.server_passwords.is_empty()
        || content
            .secrets
            .keys()
            .any(|key| !under(name, key) || check_name(key).is_err())
        || content
            .items
            .keys()
            .any(|key| !under(name, key) || check_prefix(key).is_err())
    {
        return Err(Error::needs_fix(
            "invalid server vault format, name or namespace",
        ));
    }
    Ok(content)
}

fn edit_names(request: &Request) -> Box<dyn Iterator<Item = &str> + '_> {
    match request {
        Request::Set { name, .. } | Request::Save { name, .. } | Request::Remove { name, .. } => {
            Box::new(std::iter::once(name.as_str()))
        }
        Request::Mode { names, .. } => Box::new(names.iter().map(String::as_str)),
        Request::SaveItem { prefix, .. } | Request::RemoveItem { prefix, .. } => {
            Box::new(std::iter::once(prefix.as_str()))
        }
        Request::Import { secrets, .. } => Box::new(secrets.keys().map(String::as_str)),
        _ => Box::new(std::iter::empty()),
    }
}

fn apply_edit(content: &mut Content, request: &Request) -> Result<Reply> {
    match request {
        Request::SaveItem { prefix, change, .. } => content.save_item(prefix, change),
        Request::RemoveItem { prefix, .. } => content.remove_item(prefix),
        Request::Set { name, value, .. } => save(content, name, Some(value), None),
        Request::Save {
            name, value, mode, ..
        } => save(content, name, value.as_ref(), *mode),
        Request::Remove { name, .. } => {
            content
                .secrets
                .remove(name)
                .ok_or_else(|| Error::not_found(name))?;
            Ok(Reply::Done)
        }
        Request::Mode { names, mode, .. } => {
            for name in names {
                content
                    .secrets
                    .get_mut(name)
                    .ok_or_else(|| Error::not_found(name))?
                    .mode = *mode;
            }
            Ok(Reply::Done)
        }
        Request::Import {
            secrets: incoming,
            prefix_is_chosen,
            ..
        } => {
            if !prefix_is_chosen && let Some(name) = incoming.keys().next() {
                let (prefix, _) = split_name(name);
                if content.secrets.iter().any(|(name, entry)| {
                    under(prefix, name) && incoming.get(name) != Some(&entry.value)
                }) {
                    return Err(Error::needs_fix(format!(
                        "{prefix}/ already holds secrets. Use `--as {prefix}` if they belong to this folder."
                    )));
                }
            }
            let (mut added, mut replaced) = (0, 0);
            for (name, value) in incoming {
                check_name(name)?;
                check_value(value)?;
                if let Some(entry) = content.secrets.get_mut(name) {
                    if entry.value != *value {
                        entry.value = value.clone();
                        replaced += 1;
                    }
                } else {
                    let entry = content.new_entry(name, value.clone());
                    content.secrets.insert(name.clone(), entry);
                    added += 1;
                }
            }
            Ok(Reply::Imported { added, replaced })
        }
        _ => Err(Error::version_mismatch()),
    }
}

fn save(
    content: &mut Content,
    name: &str,
    value: Option<&Secret>,
    mode: Option<Mode>,
) -> Result<Reply> {
    check_name(name)?;
    if let Some(value) = value {
        check_value(value)?;
    } else if mode.is_none() {
        return Err(Error::needs_fix("a save needs a value or a mode"));
    }
    if let Some(entry) = content.secrets.get_mut(name) {
        if let Some(value) = value {
            entry.value = value.clone();
        }
        if let Some(mode) = mode {
            entry.mode = mode;
        }
        return Ok(Reply::Replaced);
    }
    let value = value.ok_or_else(|| Error::not_found(name))?.clone();
    let mut entry = content.new_entry(name, value);
    entry.mode = mode.unwrap_or(entry.mode);
    content.secrets.insert(name.to_owned(), entry);
    Ok(Reply::Done)
}
