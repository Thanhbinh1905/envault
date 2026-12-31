use std::{
    env,
    ffi::OsString,
    io,
    os::{
        fd::{AsFd, FromRawFd, OwnedFd},
        unix::net::{UnixListener, UnixStream},
    },
    process,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    sys::socket::{getsockopt, sockopt::AcceptConn},
};

use crate::{
    broker::{Broker, Key},
    dialog,
    error::{Error, Result},
    files,
    ipc::{self, Need, Question, Reply, Request},
    layout::Layout,
    mapping::Mapping,
    polkit,
    popup::{self, Popup},
    vault::{self, Approval, Vault, sync::Sync},
};

const LISTEN_FD: i32 = 3;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
/// The condition variable does not count time in suspend, so wake up now and then.
const AUTO_LOCK_CHECK: Duration = Duration::from_secs(30);

/// `envault approve` gives up before its connection does.
const APPROVE_TIME: Duration = Duration::from_secs(100);

pub(crate) struct Shared {
    broker: Mutex<Broker>,
    pub(crate) sync: Sync,
    used: Condvar,
    /// Held while the dialog for the master password is open.
    password_dialog: Mutex<()>,
}

impl Shared {
    /// A panic cannot leave the vault half changed, because each write replaces it as a whole.
    pub(crate) fn broker(&self) -> MutexGuard<'_, Broker> {
        self.broker.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub fn run() -> Result<()> {
    let listener = systemd_socket()?;
    let path = files::vault_path()?;
    let shared = Arc::new(Shared {
        sync: Sync::new(path.with_file_name("sync")),
        broker: Mutex::new(Broker::new(Vault::new(path))),
        used: Condvar::new(),
        password_dialog: Mutex::new(()),
    });
    let watched = Arc::clone(&shared);
    thread::Builder::new().spawn(move || auto_lock(&watched))?;
    let syncing = Arc::clone(&shared);
    thread::Builder::new().spawn(move || Sync::poll(syncing))?;
    for connection in listener.incoming() {
        let started = connection.and_then(|stream| {
            let shared = Arc::clone(&shared);
            thread::Builder::new().spawn(move || {
                if let Err(error) = serve(stream, &shared) {
                    eprintln!("envault: client connection: {error}");
                }
            })
        });
        if let Err(error) = started {
            eprintln!("envault: cannot serve a client: {error}");
            thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}

/// Takes the listening socket that systemd passes, see sd_listen_fds(3).
fn systemd_socket() -> Result<UnixListener> {
    let for_us = env::var("LISTEN_PID").is_ok_and(|pid| pid == process::id().to_string());
    let one_socket = env::var("LISTEN_FDS").is_ok_and(|count| count == "1");
    if !for_us || !one_socket {
        return Err(Error::general("systemd starts this command, not you"));
    }
    // SAFETY: systemd gave this process descriptor 3, and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(LISTEN_FD) };
    if !getsockopt(&socket.as_fd(), AcceptConn).unwrap_or(false) {
        return Err(Error::general("systemd did not pass a listening socket"));
    }
    fcntl(&socket, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    let listener = UnixListener::from(socket);
    listener.set_nonblocking(false)?;
    Ok(listener)
}

fn serve(mut stream: UnixStream, shared: &Arc<Shared>) -> io::Result<()> {
    if !ipc::peer_is_same_user(&stream)? {
        return Err(io::Error::other("refused another user"));
    }
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
    let (reply, attachment): (Reply, _) = match ipc::receive::<Request>(&mut stream) {
        Ok((Request::Start { command, secrets }, _)) => {
            return serve_run(stream, command, &secrets, shared);
        }
        Ok((Request::Allow { id, shown }, _)) => {
            let started = Instant::now();
            let reply = allow(shared, id, &shown, &|| started.elapsed() < APPROVE_TIME);
            (reply, Vec::new())
        }
        Ok((request, attachment)) => {
            let answer = match allow_fill(shared, &request) {
                Ok(()) => shared.sync.handle(shared, request, &attachment),
                Err(reply) => (reply, Vec::new()),
            };
            shared.used.notify_one();
            answer
        }
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            (Error::version_mismatch().into(), Vec::new())
        }
        // The client only checked that the socket answers.
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
        Err(error) => return Err(error),
    };
    ipc::send(&mut stream, &reply, &attachment)
}

fn serve_run(
    mut stream: UnixStream,
    command: Vec<OsString>,
    secrets: &[String],
    shared: &Arc<Shared>,
) -> io::Result<()> {
    let folder = ipc::receive_folder(&stream)?;
    let key = match Key::new(&folder, command, secrets) {
        Ok(key) => key,
        Err(error) => return ipc::send(&mut stream, &Reply::from(error), &[]),
    };
    let joined = shared.broker().run(key, stream);
    shared.used.notify_one();
    let Some(joined) = joined else {
        return Ok(());
    };
    if joined.is_new {
        let shared = Arc::clone(shared);
        let id = joined.request;
        thread::Builder::new().spawn(move || ask(&shared, id))?;
    }
    if joined.timed_out() {
        shared.broker().stop_waiting(&joined);
    }
    Ok(())
}

/// Asks the User on the desktop. Without an answer the request keeps waiting.
fn ask(shared: &Shared, id: u64) {
    if Popup::chosen() == Popup::App && !polkit_asks(shared) {
        let is_waiting = || shared.broker().is_waiting(id);
        if let Err(error) = popup::ask(id, &is_waiting) {
            eprintln!("envault: cannot run the approval popup of the app: {error}");
        }
        if is_waiting() {
            eprintln!("envault: the app gave no answer, so the system dialogs ask");
        }
    }
    let mut shown = Vec::new();
    loop {
        let Ok(question) = shared.broker().question(id) else {
            return;
        };
        if !question.denied && !question.unresolved.is_empty() {
            if !open_vault(shared, &question) {
                return;
            }
            continue;
        }
        // A lock during the question can end approvals, which adds secrets to the question.
        if question.denied || question.secrets == shown {
            return;
        }
        ask_once(shared, &question);
        shown = question.secrets;
    }
}

/// The dialog of polkit shows the whole question, so one dialog is enough.
fn polkit_asks(shared: &Shared) -> bool {
    matches!(shared.broker().vault.approval(), Ok(Approval::Password))
}

fn ask_once(shared: &Shared, question: &Question) {
    let id = question.id;
    let is_waiting = || shared.broker().is_waiting(id);
    if !polkit_asks(shared) {
        match dialog::confirm(question, &is_waiting) {
            Some(true) => {}
            Some(false) => {
                let _ = shared.broker().deny(id);
                return;
            }
            None => return,
        }
    }
    while let Reply::Need(Need::Unlock) = allow(shared, id, &question.secrets, &is_waiting) {
        if !open_vault(shared, question) {
            return;
        }
    }
}

/// Asks for the master password until it opens the vault. Returns false without an answer.
fn open_vault(shared: &Shared, question: &Question) -> bool {
    let is_waiting = || shared.broker().is_waiting(question.id);
    let lock = shared.password_dialog.lock();
    let _only_dialog = lock.unwrap_or_else(PoisonError::into_inner);
    let mut problem: Option<String> = None;
    loop {
        // Another request may have opened the vault in the meantime.
        let state = shared.broker().vault.unlock(None);
        if !matches!(state, Err(Reply::Need(Need::Unlock))) {
            return true;
        }
        let password = dialog::master_password(question, problem.as_deref(), &is_waiting);
        if password.is_none() {
            return false;
        }
        let unlocked = shared.broker().vault.unlock(password);
        shared.used.notify_one();
        if let Err(Reply::Failed(error)) = unlocked {
            problem = Some(error.message);
        }
    }
}

/// Allows a request. In the `password` setting polkit must accept the User first.
fn allow(shared: &Shared, id: u64, shown: &[Mapping], wanted: &dyn Fn() -> bool) -> Reply {
    let approval = shared.broker().vault.approval();
    let answer = match approval {
        Ok(Approval::Button) => shared.broker().allow(id, shown, false),
        Ok(Approval::Password) => match authenticate(shared, id, wanted) {
            Ok(shown) => shared.broker().allow(id, &shown, true),
            Err(error) => return error.into(),
        },
        Err(reply) => return reply,
    };
    shared.used.notify_one();
    answer.unwrap_or_else(|reply| reply)
}

/// In the `password` setting polkit must accept the User before a login is filled.
fn allow_fill(shared: &Shared, request: &Request) -> std::result::Result<(), Reply> {
    let Request::Fill { prefix, url } = request else {
        return Ok(());
    };
    if shared.broker().vault.approval()? != Approval::Password {
        return Ok(());
    }
    let host = ipc::printable(&vault::page(url)?);
    let text = format!("Fill the login {} on {host}?", ipc::printable(prefix));
    let started = Instant::now();
    match polkit::authenticate(&text, &|| started.elapsed() < APPROVE_TIME) {
        Ok(()) => Ok(()),
        Err(polkit::Failure::Unavailable(error)) => Err(error.into()),
        Err(_) => Err(Error::denied("denied, because the password was not accepted").into()),
    }
}

/// Returns the secrets that the dialog of polkit showed.
fn authenticate(shared: &Shared, id: u64, wanted: &dyn Fn() -> bool) -> Result<Vec<Mapping>> {
    let question = shared.broker().question(id)?;
    let Some(layout) = Layout::new(&question, dialog::SHELL_LINES) else {
        let error = Error::denied(
            "denied, because the password dialog cannot show all secret names. Use fewer secrets, \
             or give some secrets the mode `never`.",
        );
        shared.broker().close(id, &error.clone().into());
        return Err(error);
    };
    let text = format!(
        "Allow this command to use these secrets?\n\n{}",
        layout.plain()
    );
    let is_open = || wanted() && shared.broker().is_open(id);
    match polkit::authenticate(&text, &is_open) {
        Ok(()) => Ok(question.secrets),
        Err(polkit::Failure::Refused) => {
            shared.broker().deny(id)?;
            Err(Error::denied(
                "denied, because the password was not accepted",
            ))
        }
        Err(polkit::Failure::Unavailable(error)) => {
            shared.broker().close(id, &error.clone().into());
            Err(error)
        }
        Err(polkit::Failure::Unwanted) => Err(Error::denied(
            "the request was answered elsewhere, or the time is over",
        )),
    }
}

fn auto_lock(shared: &Shared) {
    let mut broker = shared.broker();
    loop {
        let wait = broker
            .vault
            .auto_lock()
            .map(|left| left.min(AUTO_LOCK_CHECK));
        broker = match wait {
            Some(wait) => {
                let result = shared.used.wait_timeout(broker, wait);
                result.unwrap_or_else(PoisonError::into_inner).0
            }
            None => {
                let result = shared.used.wait(broker);
                result.unwrap_or_else(PoisonError::into_inner)
            }
        };
    }
}
