//! Requests to the daemon, away from the thread that draws.

use std::process::Command;

use envault::{
    client,
    error::{Error, Result},
    files, install,
    ipc::{Reply, Request, State},
    popup,
};
use gtk::gio;

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let done = gio::spawn_blocking(work).await;
    done.unwrap_or_else(|_| Err(Error::general("the request failed")))
}

pub async fn send(request: Request) -> Result<Reply> {
    blocking(move || client::request(&request)).await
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
        Err(Error::unreachable(
            problem.strip_prefix("envault: ").unwrap_or(problem),
        ))
    })
    .await
}
