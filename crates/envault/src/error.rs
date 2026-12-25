use std::{ffi::OsStr, fmt::Display, io, path::Path};

use serde::{Deserialize, Serialize};

const GENERAL: u8 = 1;
pub const UNREACHABLE: u8 = 69;
pub const STILL_WAITING: u8 = 75;
pub const REFUSED: u8 = 77;
pub const NEEDS_FIX: u8 = 78;
/// The codes of a shell for a command that does not start.
pub const CANNOT_START: u8 = 126;
pub const NOT_FOUND: u8 = 127;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Error {
    pub code: u8,
    pub message: String,
}

impl Error {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn general(message: impl Into<String>) -> Self {
        Self::new(GENERAL, message)
    }

    pub fn file(action: &str, path: &Path, cause: impl Display) -> Self {
        Self::general(format!("cannot {action} {}: {cause}", path.display()))
    }

    pub fn needs_fix(message: impl Into<String>) -> Self {
        Self::new(NEEDS_FIX, message)
    }

    pub fn unreachable(message: impl Into<String>) -> Self {
        Self::new(UNREACHABLE, message)
    }

    pub fn wrong_password(message: impl Into<String>) -> Self {
        Self::new(REFUSED, message)
    }

    pub fn denied(message: impl Into<String>) -> Self {
        Self::new(REFUSED, message)
    }

    pub fn still_waiting(message: impl Into<String>) -> Self {
        Self::new(STILL_WAITING, message)
    }

    pub fn not_started(program: &OsStr, cause: &io::Error) -> Self {
        let code = match cause.kind() {
            io::ErrorKind::NotFound => NOT_FOUND,
            _ => CANNOT_START,
        };
        Self::new(code, format!("cannot start {}: {cause}", program.display()))
    }

    pub fn no_vault() -> Self {
        Self::needs_fix("there is no vault yet. Create one with `envault set <prefix>/<NAME>`.")
    }

    pub fn not_found(name: &str) -> Self {
        Self::needs_fix(format!(
            "{name} is not in the vault. `envault list` shows the names."
        ))
    }

    pub fn version_mismatch() -> Self {
        Self::unreachable(
            "the daemon runs another envault version. \
             Run `systemctl --user restart envault.service`.",
        )
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::general(error.to_string())
    }
}

impl From<nix::Error> for Error {
    fn from(error: nix::Error) -> Self {
        Self::general(error.to_string())
    }
}
