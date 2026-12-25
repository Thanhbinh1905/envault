use std::{env, fs, path::Path, process::Command};

use crate::{
    error::{Error, Result},
    files,
};

const UNIT_DIR: &str = ".config/systemd/user";
const SOCKET_UNIT: &str = "envault.socket";
const SERVICE_UNIT: &str = "envault.service";

/// `systemctl disable` removes this link and leaves the unit file.
pub fn is_enabled() -> Result<bool> {
    let link = files::home()?
        .join(UNIT_DIR)
        .join("sockets.target.wants")
        .join(SOCKET_UNIT);
    Ok(link.symlink_metadata().is_ok())
}

pub fn install() -> Result<()> {
    let folder = files::home()?.join(UNIT_DIR);
    fs::create_dir_all(&folder).map_err(|error| Error::file("create", &folder, error))?;
    let program = env::current_exe()?;
    for (name, text) in [
        (SERVICE_UNIT, service(&program)?),
        (SOCKET_UNIT, socket(&files::socket_path()?)?),
    ] {
        let path = folder.join(name);
        files::replace(&path, text.as_bytes())
            .map_err(|error| Error::file("write", &path, error))?;
    }
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", SOCKET_UNIT])
}

/// `PartOf` locks the vault at logout even when lingering keeps the user manager alive.
fn service(program: &Path) -> Result<String> {
    let program = escape(program)?.replace('$', "$$");
    Ok(format!(
        "[Unit]
Description=envault daemon
PartOf=graphical-session.target
StartLimitIntervalSec=0

[Service]
ExecStart=\"{program}\" _daemon
UMask=0077
LimitCORE=0
NoNewPrivileges=yes
"
    ))
}

fn socket(path: &Path) -> Result<String> {
    Ok(format!(
        "[Unit]
Description=envault daemon socket

[Socket]
ListenStream={}
SocketMode=0600
DirectoryMode=0700

[Install]
WantedBy=sockets.target
",
        escape(path)?
    ))
}

fn escape(path: &Path) -> Result<String> {
    match path.to_str() {
        Some(text) if !text.contains(['"', '\\', '\n']) => Ok(text.replace('%', "%%")),
        _ => Err(Error::general(format!(
            "systemd units cannot hold the path {}",
            path.display()
        ))),
    }
}

fn systemctl(arguments: &[&str]) -> Result<()> {
    let output = Command::new("systemctl")
        .arg("--user")
        .args(arguments)
        .output()
        .map_err(|error| Error::unreachable(format!("cannot run systemctl: {error}")))?;
    if output.status.success() {
        return Ok(());
    }
    Err(Error::unreachable(format!(
        "`systemctl --user {}` failed: {}. Run the same envault command in a terminal of your \
         desktop session.",
        arguments.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}
