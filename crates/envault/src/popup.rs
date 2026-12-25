//! The approval popup of the app. It is a client, so only its `Allow` message allows a request.

use std::{
    env,
    io::{self, Read},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::{
    dialog::POLL,
    error::{Error, Result},
    files,
};

const APP: &str = "envault-gui";
/// The app writes a line once its window is on the screen.
const OPEN_TIME: Duration = Duration::from_secs(10);

/// Who asks on the desktop. The choice is in a file next to the vault, because the daemon needs
/// it while the vault is locked.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Popup {
    System,
    App,
}

impl Popup {
    pub fn name(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::App => "app",
        }
    }

    pub fn chosen() -> Self {
        let stored = Self::path().and_then(|path| files::read_optional(&path));
        match stored {
            Ok(Some(text)) if text == Self::App.name().as_bytes() => Self::App,
            Ok(_) => Self::System,
            Err(error) => {
                eprintln!("envault: {}", error.message);
                Self::System
            }
        }
    }

    pub fn store(self) -> Result<()> {
        let path = Self::path()?;
        files::replace(&path, self.name().as_bytes())
            .map_err(|error| Error::file("write", &path, error))
    }

    fn path() -> Result<PathBuf> {
        Ok(files::vault_path()?.with_file_name("popup"))
    }
}

/// The app is installed next to this program.
pub fn app() -> io::Result<PathBuf> {
    Ok(env::current_exe()?.with_file_name(APP))
}

/// Shows one request in the app and returns when the app has ended. Without an answer the request
/// is still waiting then.
pub fn ask(id: u64, wanted: &dyn Fn() -> bool) -> io::Result<()> {
    let mut child = Command::new(app()?)
        .args(["--ask", &id.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let is_open = Arc::new(AtomicBool::new(false));
    if let Some(mut stdout) = child.stdout.take() {
        let is_open = Arc::clone(&is_open);
        thread::spawn(move || {
            if stdout.read_exact(&mut [0]).is_ok() {
                is_open.store(true, Ordering::Relaxed);
            }
        });
    }
    let start = Instant::now();
    while child.try_wait()?.is_none() {
        let is_late = !is_open.load(Ordering::Relaxed) && start.elapsed() > OPEN_TIME;
        if is_late || !wanted() {
            child.kill()?;
            child.wait()?;
            break;
        }
        thread::sleep(POLL);
    }
    Ok(())
}
