use std::{ffi::OsString, fs::File, io, os::unix::net::UnixStream, time::Duration};

use crate::{
    error::{Error, Result},
    files, install,
    ipc::{self, Reply, Request, Secret},
};

/// An answer to `run` or `approve` takes up to 100 seconds, and opening a vault usually less than one.
const REPLY_TIMEOUT: Duration = Duration::from_secs(120);

pub fn request(request: &Request) -> Result<Reply> {
    request_with_file(request, &[]).map(|(reply, _)| reply)
}

pub fn request_with_file(request: &Request, attachment: &[u8]) -> Result<(Reply, Vec<u8>)> {
    let mut stream = open()?;
    ipc::send(&mut stream, request, attachment).map_err(broken)?;
    receive(&mut stream)
}

/// Waits for the User's answer. `on_wait` gets the secrets that need it.
pub fn run(
    command: Vec<OsString>,
    secrets: Vec<String>,
    on_wait: impl Fn(&[String]),
) -> Result<Vec<(String, Secret)>> {
    let folder = File::open(".")?;
    let mut stream = open()?;
    ipc::send(&mut stream, &Request::Start { command, secrets }, &[]).map_err(broken)?;
    ipc::send_folder(&stream, &folder).map_err(broken)?;
    loop {
        match receive(&mut stream)?.0 {
            Reply::Asking(secrets) => on_wait(&secrets),
            Reply::Values(values) => return Ok(values),
            Reply::StaleValues { values, refused } => {
                for name in refused {
                    warn_refused(&name);
                }
                return Ok(values);
            }
            _ => return Err(Error::version_mismatch()),
        }
    }
}

pub(crate) fn warn_refused(name: &str) {
    eprintln!("envault: {name}: refused. Using the last accepted copy; check the server vault.");
}

fn open() -> Result<UnixStream> {
    let Some(stream) = connect()? else {
        return Err(not_reachable()?);
    };
    if !ipc::peer_is_same_user(&stream)? {
        return Err(Error::unreachable("another user owns the daemon socket"));
    }
    stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
    Ok(stream)
}

fn receive(stream: &mut UnixStream) -> Result<(Reply, Vec<u8>)> {
    let (reply, attachment) = ipc::receive(stream).map_err(broken)?;
    match reply {
        Reply::Failed(error) => Err(error),
        reply => Ok((reply, attachment)),
    }
}

pub fn ensure_installed() -> Result<()> {
    if connect()?.is_some() {
        return Ok(());
    }
    if install::is_enabled()? {
        return Err(not_reachable()?);
    }
    install::install()
}

pub fn connect() -> Result<Option<UnixStream>> {
    let path = files::socket_path()?;
    match UnixStream::connect(&path) {
        Ok(stream) => Ok(Some(stream)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(Error::unreachable(format!(
            "cannot connect to {}: {error}",
            path.display()
        ))),
    }
}

fn not_reachable() -> Result<Error> {
    if !install::is_enabled()? {
        return Ok(Error::unreachable(
            "the daemon is not installed. `envault set <prefix>/<NAME>` installs it.",
        ));
    }
    Ok(Error::unreachable(format!(
        "nothing listens on {}. Run `systemctl --user restart envault.socket`.",
        files::socket_path()?.display()
    )))
}

fn broken(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::InvalidData => Error::version_mismatch(),
        io::ErrorKind::WouldBlock => Error::unreachable("the daemon does not answer"),
        _ => Error::unreachable(format!("the daemon closed the connection: {error}")),
    }
}
