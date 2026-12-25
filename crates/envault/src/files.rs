use std::{
    env,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use nix::{
    sys::{
        prctl,
        resource::{Resource, setrlimit},
        stat::{Mode, umask},
    },
    unistd::{User, getuid},
};

use crate::error::{Error, Result};

pub const MAX_VAULT_BYTES: usize = 16 * 1024 * 1024;

const DATA_DIR: &str = ".local/share/envault";

/// Blocks core dumps and inspection by other processes, and keeps new files private.
/// Returns the umask of the User.
pub fn harden_process() -> Result<Mode> {
    let user_umask = umask(Mode::from_bits_truncate(0o077));
    setrlimit(Resource::RLIMIT_CORE, 0, 0)?;
    prctl::set_dumpable(false)?;
    Ok(user_umask)
}

pub fn home() -> Result<PathBuf> {
    match env::var_os("HOME").map(PathBuf::from) {
        Some(home) if home.is_absolute() => Ok(home),
        _ => Err(Error::general("HOME is not set to an absolute path")),
    }
}

pub fn vault_path() -> Result<PathBuf> {
    Ok(home()?.join(DATA_DIR).join("vault.age"))
}

/// Ignores `HOME` and `XDG_RUNTIME_DIR`, which sandboxes replace.
pub fn socket_path() -> Result<PathBuf> {
    if let Some(path) = env::var_os("ENVAULT_SOCKET").map(PathBuf::from) {
        if path.is_absolute() {
            return Ok(path);
        }
        return Err(Error::general("ENVAULT_SOCKET must be an absolute path"));
    }
    let user = User::from_uid(getuid())?
        .ok_or_else(|| Error::general("the current user is not in the user database"))?;
    Ok(user.dir.join(DATA_DIR).join("envault.sock"))
}

pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::file("read", path, error)),
    }
}

pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_VAULT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_VAULT_BYTES {
        return Err(io::Error::other("larger than 16 MiB"));
    }
    Ok(bytes)
}

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn create_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if written.is_err() {
        let _ = fs::remove_file(path);
    }
    written
}

/// On an error the file at `path` still has its old content.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = sibling(path, ".tmp");
    remove_if_present(&temporary)?;
    create_new(&temporary, bytes)?;
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    sync_parent(path);
    Ok(())
}

/// Gives the current file a second name without a moment where `path` is missing.
pub fn keep_copy(path: &Path, copy: &Path) -> io::Result<()> {
    let temporary = sibling(copy, ".tmp");
    remove_if_present(&temporary)?;
    fs::hard_link(path, &temporary)?;
    fs::rename(&temporary, copy)
}

pub fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// The rename already happened, so a failure here cannot be reported as "nothing changed".
fn sync_parent(path: &Path) {
    let synced = path
        .parent()
        .map(|parent| File::open(parent).and_then(|dir| dir.sync_all()));
    if let Some(Err(error)) = synced {
        eprintln!(
            "envault: cannot sync the folder of {}: {error}",
            path.display()
        );
    }
}
