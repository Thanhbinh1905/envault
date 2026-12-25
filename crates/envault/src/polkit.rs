use std::{fs, path::PathBuf, process, process::Command};

use nix::unistd::getuid;

use crate::{
    dialog,
    error::{Error, Result},
    files,
};

const ACTION: &str = "io.github.thanhbinh1905.envault.approve";
const POLICY_FILE: &str = "io.github.thanhbinh1905.envault.policy";
const POLICY_FOLDER: &str = "/usr/share/polkit-1/actions";

pub enum Failure {
    /// The User cancelled, or did not give the right password.
    Refused,
    /// polkit could not ask.
    Unavailable(Error),
    /// Nobody needs the answer any more.
    Unwanted,
}

/// Asks for the Linux password in the desktop's own dialog. Only polkit sees the password.
pub fn authenticate(text: &str, wanted: &dyn Fn() -> bool) -> std::result::Result<(), Failure> {
    let subject = subject().map_err(Failure::Unavailable)?;
    let mut pkcheck = Command::new("pkcheck");
    pkcheck
        .args(["--action-id", ACTION, "--process", &subject])
        .args(["--allow-user-interaction", "--detail", "request", text]);
    let finished = dialog::run(&mut pkcheck, &[], wanted)
        .map_err(|error| unavailable(&format!("cannot run pkcheck: {error}")))?
        .ok_or(Failure::Unwanted)?;
    match finished.status.code() {
        Some(0) => Ok(()),
        Some(1 | 3) => Err(Failure::Refused),
        Some(2) => Err(unavailable(
            "no password dialog is available. Log in to the desktop first.",
        )),
        _ => Err(unavailable(&finished.errors)),
    }
}

fn unavailable(problem: &str) -> Failure {
    let hint = match install_hint() {
        Ok(Some(hint)) => hint,
        Ok(None) => "`envault config approval button` stops asking for this password.".into(),
        Err(error) => error.message,
    };
    Failure::Unavailable(Error::denied(format!(
        "denied, because polkit cannot ask for your Linux password: {problem}\n{hint}"
    )))
}

/// Writes the policy file and says how to install it, unless it is installed.
pub fn install_hint() -> Result<Option<String>> {
    let installed = PathBuf::from(POLICY_FOLDER).join(POLICY_FILE);
    let policy = policy();
    if fs::read(&installed).is_ok_and(|bytes| bytes == policy.as_bytes()) {
        return Ok(None);
    }
    let vault = files::vault_path()?;
    let copy = vault.with_file_name(POLICY_FILE);
    files::replace(&copy, policy.as_bytes()).map_err(|error| Error::file("write", &copy, error))?;
    Ok(Some(format!(
        "Install the polkit policy once:\n  sudo install -m 644 '{}' {}",
        copy.display(),
        installed.display()
    )))
}

/// polkit shows caller text only for the users that `policykit.owner` names.
fn policy() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
  "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="{ACTION}">
    <description>Let a command use envault secrets</description>
    <message>$(request)</message>
    <defaults>
      <allow_any>auth_self</allow_any>
      <allow_inactive>auth_self</allow_inactive>
      <allow_active>auth_self</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.owner">unix-user:{}</annotate>
  </action>
</policyconfig>
"#,
        getuid()
    )
}

/// This process as `pid,start time,uid`; see proc_pid_stat(5) for field 22.
fn subject() -> Result<String> {
    let stat = fs::read_to_string("/proc/self/stat")?;
    let start = stat
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .ok_or_else(|| Error::general("cannot read /proc/self/stat"))?;
    Ok(format!("{},{start},{}", process::id(), getuid()))
}
