//! Requests to the daemon, away from the thread that draws.

use std::{path::PathBuf, process::Command};

use envault::{
    client,
    error::{Error, Result},
    files, install,
    ipc::{Reply, Request, Secret, State},
    popup,
};
use gtk::gio;

pub async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    let done = gio::spawn_blocking(work).await;
    done.unwrap_or_else(|_| Err(Error::general("the request failed")))
}

pub async fn send(request: Request) -> Result<Reply> {
    blocking(move || client::request(&request)).await
}

pub enum BackupError {
    Other(Error),
    Date(Error),
}

pub async fn backup(path: PathBuf) -> std::result::Result<(), BackupError> {
    let result = gio::spawn_blocking(move || {
        let (reply, sealed) = client::request_with_file(&Request::Backup, &[]).map_err(BackupError::Other)?;
        if !matches!(reply, Reply::Done) {
            return Err(BackupError::Other(Error::version_mismatch()));
        }
        files::replace(&path, &sealed).map_err(|error| BackupError::Other(Error::file("write", &path, error)))?;
        files::record_backup().map_err(BackupError::Date)
    })
    .await;
    result.unwrap_or_else(|_| Err(BackupError::Other(Error::general("the request failed"))))
}

pub async fn restore(path: PathBuf, password: Secret, first: bool) -> Result<Reply> {
    blocking(move || {
        let sealed = files::read(&path).map_err(|error| Error::file("read", &path, error))?;
        let request = if first { Request::RestoreNew { password } } else { Request::Restore { password } };
        let (reply, _) = client::request_with_file(&request, &sealed)?;
        Ok(reply)
    })
    .await
}

/// Does not restart the auto-lock time, unlike the requests that use the open vault.
pub async fn status() -> Result<State> {
    blocking(|| {
        let is_new = client::connect()?.is_none() && !install::is_enabled()?;
        if is_new && !files::vault_path()?.try_exists()? {
            return Ok(State::None);
        }
        match client::request(&Request::Status)? {
            Reply::Status(state) => Ok(state),
            _ => Err(Error::version_mismatch()),
        }
    })
    .await
}

pub async fn backup_is_old() -> Result<bool> {
    blocking(files::backup_is_old).await
}

pub async fn last_backup_unix() -> Result<Option<u64>> {
    blocking(files::last_backup_unix).await
}

pub async fn was_restored_from_backup() -> Result<bool> {
    blocking(files::was_restored_from_backup).await
}

pub async fn recovery_copies() -> Result<Vec<PathBuf>> {
    blocking(|| {
        let vault = files::vault_path()?;
        let folder = vault.parent().expect("vault path has a parent");
        let prefix = format!("{}.before-restore-", vault.file_name().unwrap_or_default().to_string_lossy());
        let entries = match std::fs::read_dir(folder) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(Error::file("read", folder, error)),
        };
        let undated = files::sibling(&vault, ".before-restore");
        let mut copies = if undated.is_file() { vec![undated] } else { Vec::new() };
        for entry in entries {
            let entry = entry.map_err(|error| Error::file("read", folder, error))?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(&prefix)
                && name.to_string_lossy().ends_with(".age")
                && entry.file_type().is_ok_and(|kind| kind.is_file())
            {
                copies.push(entry.path());
            }
        }
        copies.sort_by(|a, b| b.cmp(a));
        Ok(copies)
    })
    .await
}

pub async fn is_installed() -> Result<bool> {
    blocking(install::is_enabled).await
}

/// The systemd units must name the program `envault`, so that program writes them.
pub async fn ensure_installed() -> Result<()> {
    blocking(|| {
        if client::connect()?.is_some() || install::is_enabled()? {
            return Ok(());
        }
        let program = popup::app()?.with_file_name("envault");
        let output = Command::new(&program).arg("_install").output();
        let output = output.map_err(|error| Error::file("run", &program, error))?;
        if output.status.success() {
            return Ok(());
        }
        let problem = String::from_utf8_lossy(&output.stderr);
        let problem = problem.trim();
        Err(Error::unreachable(problem.strip_prefix("envault: ").unwrap_or(problem)))
    })
    .await
}
