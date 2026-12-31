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

fn backup_marker() -> Result<PathBuf> {
    Ok(home()?.join(DATA_DIR).join("last-backup"))
}

pub fn last_backup_unix() -> Result<Option<u64>> {
    let marker = backup_marker()?;
    match fs::read_to_string(marker) {
        Ok(value) => Ok(value.trim().parse().ok()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::general(format!("cannot read backup date: {error}"))),
    }
}

pub fn was_restored_from_backup() -> Result<bool> {
    let marker = backup_marker()?;
    match fs::read_to_string(marker) {
        Ok(value) => Ok(value.trim() == "restored"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::general(format!(
            "cannot read backup status: {error}"
        ))),
    }
}

pub fn record_restore() -> Result<()> {
    let marker = backup_marker()?;
    create_private_dir(marker.parent().expect("backup marker has a parent"))?;
    replace(&marker, b"restored\n").map_err(|error| Error::file("write", &marker, error))
}

pub fn backup_is_old() -> Result<bool> {
    if !vault_path()?.try_exists()? {
        return Ok(false);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| Error::general(format!("cannot read system time: {error}")))?
        .as_secs();
    Ok(last_backup_unix()?.is_none_or(|saved| now.saturating_sub(saved) > 7 * 24 * 60 * 60))
}

pub(crate) fn clear_backup_date() -> Result<()> {
    let path = backup_marker()?;
    remove_if_present(&path).map_err(|error| Error::file("clear", &path, error))
}

pub fn record_backup() -> Result<()> {
    let path = backup_marker()?;
    create_private_dir(path.parent().expect("backup marker has a parent"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| Error::general(format!("cannot read system time: {error}")))?
        .as_secs();
    replace(&path, format!("{now}\n").as_bytes())
        .map_err(|error| Error::file("write", &path, error))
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

/// Writes through a symlink. On an error the file at `path` still has its old content.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let path = &match fs::canonicalize(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => path.to_path_buf(),
        target => target?,
    };
    let temporary = sibling(path, ".tmp");
    remove_if_present(&temporary)?;
    create_new(&temporary, bytes)?;
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    if let Err(error) = sync_parent(path) {
        eprintln!(
            "envault: cannot sync the folder of {}: {error}",
            path.display()
        );
    }
    Ok(())
}

pub fn keep_dated_copy(path: &Path, reason: &str) -> io::Result<PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let seconds = nix::libc::time_t::try_from(stamp).map_err(io::Error::other)?;
    let mut local = std::mem::MaybeUninit::<nix::libc::tm>::uninit();
    let converted = unsafe { nix::libc::localtime_r(&seconds, local.as_mut_ptr()) };
    if converted.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: localtime_r returned a pointer to the initialized `local` value.
    let local = unsafe { local.assume_init() };
    let date = format!(
        "{:04}-{:02}-{:02}-{:02}{:02}{:02}",
        local.tm_year + 1900,
        local.tm_mon + 1,
        local.tm_mday,
        local.tm_hour,
        local.tm_min,
        local.tm_sec
    );
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let source = fs::canonicalize(path)?;
    let mut suffix = 0_u64;
    loop {
        let ending = if suffix == 0 {
            String::new()
        } else {
            format!("-{suffix}")
        };
        let copy = path.with_file_name(format!("{name}.{reason}-{date}{ending}.age"));
        let kept = fs::hard_link(&source, &copy).or_else(|error| match error.kind() {
            io::ErrorKind::CrossesDevices => create_new(&copy, &read(&source)?),
            _ => Err(error),
        });
        match kept {
            Ok(()) => return sync_parent(&copy).map(|()| copy),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                suffix = suffix.checked_add(1).ok_or(error)?;
            }
            Err(error) => return Err(error),
        }
    }
}

pub fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

pub(crate) fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

pub fn sync_parent(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}
