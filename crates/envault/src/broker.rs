//! The approval requests of `run`, see the state tables in the spec.

use std::{
    ffi::OsString,
    fs::File,
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::Path,
    sync::mpsc::{self, Receiver, Sender},
    time::Duration,
};

use crate::{
    error::{Error, Result},
    files,
    ipc::{self, Need, Question, Reply, Request},
    manifest::{Manifest, descriptor_path},
    mapping::{Entry, Mapping},
    vault::{Approval, Outcome, Vault, now},
};

const CLIENT_WAIT: Duration = Duration::from_secs(100);
/// How long a question, a Deny and an unclaimed Allow last.
pub const REQUEST_LIFE: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    folder: (u64, u64),
    pub folder_path: String,
    pub command: Vec<OsString>,
    pub entries: Vec<Entry>,
}

impl Key {
    /// `secrets` are the `-s` options of `run`. Without them `envault.toml` names the secrets.
    pub fn new(folder: &File, command: Vec<OsString>, secrets: &[String]) -> Result<Self> {
        let metadata = folder.metadata()?;
        if !metadata.is_dir() {
            return Err(Error::version_mismatch());
        }
        let entries = if secrets.is_empty() {
            Manifest::read_in(folder)?.entries
        } else {
            Entry::parse_list(secrets.iter().map(String::as_str))?
        };
        if entries.is_empty() {
            return Err(Error::needs_fix("envault.toml names no secrets"));
        }
        let path = descriptor_path(folder).read_link()?;
        Ok(Self {
            folder: (metadata.dev(), metadata.ino()),
            folder_path: path.to_string_lossy().into_owned(),
            command,
            entries,
        })
    }
}

struct Waiter {
    id: u64,
    client: UnixStream,
    /// Dropped with the waiter, which wakes the thread in `Joined`.
    _answered: Sender<()>,
}

struct Pending {
    id: u64,
    key: Key,
    /// The secrets that need an answer.
    asked: Vec<Mapping>,
    /// The `<prefix>/*` entries whose names are unknown until the vault opens.
    unresolved: Vec<String>,
    since: Duration,
    denied: bool,
    waiters: Vec<Waiter>,
}

impl Pending {
    fn answer(&mut self, reply: &Reply) -> bool {
        let mut received = false;
        for mut waiter in self.waiters.drain(..) {
            received |= ipc::send(&mut waiter.client, reply, &[]).is_ok();
        }
        received
    }
}

pub struct Joined {
    pub request: u64,
    pub is_new: bool,
    waiter: u64,
    answered: Receiver<()>,
    wait: Duration,
}

impl Joined {
    /// Returns true when the time passed without an answer.
    pub fn timed_out(&self) -> bool {
        self.answered.recv_timeout(self.wait) == Err(mpsc::RecvTimeoutError::Timeout)
    }
}

pub struct Broker {
    pub vault: Vault,
    pending: Vec<Pending>,
    last_id: u64,
}

impl Broker {
    pub fn new(vault: Vault) -> Self {
        Self {
            vault,
            pending: Vec::new(),
            last_id: 0,
        }
    }

    pub fn handle(&mut self, request: Request, attachment: &[u8]) -> (Reply, Vec<u8>) {
        let reply = match request {
            Request::Pending => {
                self.expire();
                let ids: Vec<_> = self.pending.iter().map(|pending| pending.id).collect();
                Reply::Pending(ids.iter().flat_map(|id| self.question(*id)).collect())
            }
            Request::Deny { id } => match self.deny(id) {
                Ok(()) => Reply::Done,
                Err(error) => error.into(),
            },
            other => return self.vault.handle(other, attachment),
        };
        (reply, Vec::new())
    }

    /// Answers the client at once, or adds it to a request and returns how it waits.
    pub fn run(&mut self, key: Key, mut client: UnixStream) -> Option<Joined> {
        match self.start(key) {
            Ok((id, is_new)) => self.join(id, is_new, client),
            Err(reply) => {
                let _ = ipc::send(&mut client, &reply, &[]);
                None
            }
        }
    }

    fn start(&mut self, key: Key) -> std::result::Result<(u64, bool), Reply> {
        self.expire();
        if let Some(pending) = self.pending.iter().find(|pending| pending.key == key) {
            if pending.denied {
                return Err(denied().into());
            }
            return Ok((pending.id, false));
        }
        let (asked, unresolved) = match self.vault.unapproved(&key) {
            Ok(asked) if asked.is_empty() => return Err(self.vault.values(&key.entries)?),
            Ok(asked) => (asked, Vec::new()),
            Err(Reply::Need(Need::Unlock)) => {
                let (one, all): (Vec<_>, Vec<_>) = key
                    .entries
                    .iter()
                    .partition(|entry| entry.mapping().is_some());
                let asked = one.into_iter().filter_map(Entry::mapping).cloned();
                (
                    asked.collect(),
                    all.iter().map(ToString::to_string).collect(),
                )
            }
            Err(reply) => return Err(reply),
        };
        self.last_id += 1;
        self.pending.push(Pending {
            id: self.last_id,
            key,
            asked,
            unresolved,
            since: now(),
            denied: false,
            waiters: Vec::new(),
        });
        Ok((self.last_id, true))
    }

    fn join(&mut self, id: u64, is_new: bool, mut client: UnixStream) -> Option<Joined> {
        self.last_id += 1;
        let waiter = self.last_id;
        let pending = self.pending.iter_mut().find(|pending| pending.id == id)?;
        let left = REQUEST_LIFE.saturating_sub(now().saturating_sub(pending.since));
        let _ = ipc::send(&mut client, &Reply::Asking(question(pending).lines()), &[]);
        let (sender, answered) = mpsc::channel();
        pending.waiters.push(Waiter {
            id: waiter,
            client,
            _answered: sender,
        });
        Some(Joined {
            request: id,
            is_new,
            waiter,
            answered,
            wait: left.min(CLIENT_WAIT),
        })
    }

    /// Ends the wait of one client. The request stays open for the next one.
    pub fn stop_waiting(&mut self, joined: &Joined) {
        self.expire();
        for pending in &mut self.pending {
            for mut waiter in pending
                .waiters
                .extract_if(.., |waiter| waiter.id == joined.waiter)
            {
                let reply = Error::still_waiting(
                    "no answer yet. Run the same command again to keep waiting: \
                     the request stays open for 10 minutes. `envault approve` answers it.",
                );
                let _ = ipc::send(&mut waiter.client, &Reply::from(reply), &[]);
            }
        }
    }

    pub fn is_waiting(&mut self, id: u64) -> bool {
        self.expire();
        self.pending
            .iter()
            .any(|pending| pending.id == id && !pending.denied)
    }

    /// Leaves the vault alone, because each use of it restarts the auto-lock time.
    pub fn is_open(&mut self, id: u64) -> bool {
        self.find(id).is_ok()
    }

    /// The question as it stands now. Once the vault is open, a request with `<prefix>/*` can
    /// turn out to need no answer or to be invalid. Then it ends here.
    pub fn question(&mut self, id: u64) -> Result<Question> {
        let pending = self.find(id)?;
        let key = pending.key.clone();
        let was_unresolved = !pending.unresolved.is_empty();
        let unapproved = match self.vault.unapproved(&key) {
            Ok(unapproved) if was_unresolved && unapproved.is_empty() => {
                let values = self
                    .vault
                    .values(&key.entries)
                    .unwrap_or_else(|reply| reply);
                self.close(id, &values);
                Vec::new()
            }
            Err(Reply::Failed(error)) if was_unresolved => {
                self.close(id, &error.into());
                Vec::new()
            }
            unapproved => unapproved.unwrap_or_default(),
        };
        let pending = self.find(id)?;
        if !unapproved.is_empty() {
            pending.asked = unapproved;
            pending.unresolved.clear();
        }
        Ok(question(pending))
    }

    /// `shown` are the secrets that the User saw. `authenticated` says that polkit accepted the User.
    pub fn allow(&mut self, id: u64, shown: &[Mapping], authenticated: bool) -> Outcome {
        let key = self.find(id)?.key.clone();
        if self.vault.approval()? == Approval::Password && !authenticated {
            return Err(Error::denied("the approval setting changed. Answer again.").into());
        }
        let values = match self.vault.values(&key.entries) {
            Ok(values) => values,
            Err(Reply::Failed(error)) => {
                self.close(id, &error.clone().into());
                return Err(error.into());
            }
            Err(reply) => return Err(reply),
        };
        let unapproved = self.vault.unapproved(&key)?;
        if unapproved.iter().any(|mapping| !shown.contains(mapping)) {
            return Err(Error::general(
                "more secrets need your approval than the question showed. Answer it again.",
            )
            .into());
        }
        self.vault.approve(&unapproved)?;
        let received = self.close(id, &values);
        if !received {
            self.vault.allow_next_run(key, unapproved)?;
        }
        Ok(Reply::Allowed { received })
    }

    pub fn deny(&mut self, id: u64) -> Result<()> {
        let pending = self.find(id)?;
        if !pending.denied {
            pending.denied = true;
            pending.since = now();
            pending.answer(&denied().into());
        }
        Ok(())
    }

    /// Ends a request with an answer for its clients and says whether one received it.
    pub fn close(&mut self, id: u64, reply: &Reply) -> bool {
        let closed: Vec<_> = self.pending.extract_if(.., |p| p.id == id).collect();
        closed.into_iter().any(|mut pending| pending.answer(reply))
    }

    fn find(&mut self, id: u64) -> Result<&mut Pending> {
        self.expire();
        self.pending
            .iter_mut()
            .find(|pending| pending.id == id)
            .ok_or_else(|| Error::general("this request is no longer open"))
    }

    fn expire(&mut self) {
        let now = now();
        let old = |pending: &mut Pending| now.saturating_sub(pending.since) >= REQUEST_LIFE;
        for mut pending in self.pending.extract_if(.., old) {
            let reply = Error::still_waiting("nobody answered the request for 10 minutes");
            pending.answer(&reply.into());
        }
    }
}

fn denied() -> Error {
    Error::denied(
        "denied. The same command is refused for 10 minutes, unless `envault approve` allows it.",
    )
}

pub fn short_folder(path: &str) -> String {
    let home = files::home().ok();
    let short = match home.and_then(|home| Path::new(path).strip_prefix(home).ok()) {
        Some(inside) if inside.as_os_str().is_empty() => "~".into(),
        Some(inside) => format!("~/{}", inside.display()),
        None => path.to_owned(),
    };
    ipc::printable(&short)
}

fn question(pending: &Pending) -> Question {
    Question {
        id: pending.id,
        folder: short_folder(&pending.key.folder_path),
        command: pending.key.command.clone(),
        secrets: pending.asked.clone(),
        unresolved: pending.unresolved.clone(),
        denied: pending.denied,
    }
}
