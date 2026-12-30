use std::{
    ffi::OsStr,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    error::{Error, Result},
    files,
    ipc::{Secret, SyncState, to_json},
};

const HEAD: &str = "refs/heads/main";
const INCOMING: &str = "refs/envault/incoming/main";
const ACCEPTED: &str = "refs/envault/accepted";
const PASSWORD_NEEDED: &str = "refs/envault/password-needed";

pub struct Target<'a> {
    pub url: &'a str,
    pub code: Option<&'a str>,
}

impl<'a> Target<'a> {
    pub fn parse(address: &'a str) -> Result<Self> {
        let invalid = || Error::needs_fix("use an HTTPS pairing link or an SSH Git address");
        if let Some(link) = address.strip_prefix("https://") {
            // Without a code the address only names a server that this computer paired with.
            let (host, code) = match link.split_once("/#") {
                Some((host, code)) => (host, Some(code)),
                None => (link, None),
            };
            if host.is_empty()
                || host.starts_with('-')
                || !host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-:[]".contains(&c))
                || code.is_some_and(|code| {
                    code.len() != 16
                        || !code
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
                })
            {
                return Err(invalid());
            }
            let url = &address[..8 + host.len()];
            return Ok(Self { url, code });
        }
        let ssh = address.strip_prefix("ssh://");
        let (host, path) = match ssh {
            Some(url) => url.split_once('/'),
            None => address.split_once(':'),
        }
        .ok_or_else(invalid)?;
        if host.is_empty()
            || host.starts_with('-')
            || host.contains("@-")
            || path.is_empty()
            || !host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".@_-[]:".contains(&c))
            || !path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/._~-".contains(&c))
        {
            return Err(invalid());
        }
        Ok(Self {
            url: address,
            code: None,
        })
    }

    pub fn id(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.url.as_bytes()))
    }
}

#[derive(Serialize, Deserialize)]
struct Access {
    url: String,
    credentials: Option<Credentials>,
}

#[derive(Serialize, Deserialize)]
struct Credentials {
    computer: String,
    token: Secret,
}

pub struct Repo(PathBuf);

impl Repo {
    pub fn new(root: &Path, id: &str) -> Result<Self> {
        if id.len() != 43
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(Error::needs_fix("invalid server vault record"));
        }
        Ok(Self(root.join("repos").join(id)))
    }

    pub fn connect(&self, target: &Target, computer: &str) -> Result<()> {
        files::create_private_dir(&self.0)?;
        if !self.0.join("HEAD").exists() {
            checked(run(
                self.git().args(["init", "--bare", "--initial-branch=main"]),
                &[],
            )?)?;
        }
        if self.0.join("access").try_exists()? {
            return Ok(());
        }
        let credentials = match target.code {
            Some(code) => Some(pair(target.url, computer, code)?),
            None if target.url.starts_with("https://") => {
                return Err(Error::needs_fix("use an HTTPS pairing link"));
            }
            None => None,
        };
        let access = Access {
            url: target.url.to_owned(),
            credentials,
        };
        files::replace(&self.0.join("access"), &to_json(&access)?)?;
        Ok(())
    }

    pub fn repair_access(&self, target: &Target, computer: &str) -> Result<()> {
        let code = target
            .code
            .ok_or_else(|| Error::needs_fix("use a new pairing link"))?;
        let credentials = Some(pair(target.url, computer, code)?);
        let access = Access {
            url: target.url.to_owned(),
            credentials,
        };
        files::replace(&self.0.join("access"), &to_json(&access)?)?;
        Ok(())
    }

    fn access(&self) -> Result<Access> {
        let bytes = Zeroizing::new(files::read(&self.0.join("access"))?);
        serde_json::from_slice(&bytes)
            .map_err(|_| Error::needs_fix("invalid server credentials file"))
    }

    pub fn is_paired(&self) -> bool {
        self.0.join("access").is_file()
    }

    pub fn address(&self) -> Result<(String, Option<String>)> {
        let access = self.access()?;
        let computer = access.credentials.map(|credentials| credentials.computer);
        Ok((access.url, computer))
    }

    pub fn delete(&self) -> Result<()> {
        match std::fs::remove_dir_all(&self.0) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                Err(Error::file("delete", &self.0, error))
            }
            _ => Ok(()),
        }
    }

    pub fn computers(&self) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct Computers {
            computers: Vec<String>,
        }
        let answer = self.api("GET", "/api/computers", b"200")?;
        serde_json::from_slice::<Computers>(&answer)
            .map(|answer| answer.computers)
            .map_err(|_| Error::unreachable("the server did not list its computers"))
    }

    pub fn link(&self) -> Result<Secret> {
        #[derive(Deserialize)]
        struct Link {
            link: Secret,
        }
        let answer = self.api("POST", "/api/links", b"200")?;
        serde_json::from_slice::<Link>(&answer)
            .map(|answer| answer.link)
            .map_err(|_| Error::unreachable("the server did not return a link"))
    }

    pub fn remove_computer(&self, name: &str) -> Result<()> {
        // Every byte is escaped, so no name can change the path.
        let name: String = name.bytes().map(|byte| format!("%{byte:02X}")).collect();
        let path = format!("/api/computers/{name}");
        self.api("DELETE", &path, b"204")?;
        Ok(())
    }

    fn api(&self, method: &str, path: &str, expected: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let access = self.access()?;
        let credentials = access
            .credentials
            .ok_or_else(|| Error::needs_fix("an SSH server manages its own computers"))?;
        let config = Zeroizing::new(format!(
            "user = \"{}:{}\"\n",
            credentials.computer, *credentials.token
        ));
        let out = run(
            curl(&format!("{}{path}", access.url)).args([
                "--request",
                method,
                "--config",
                "-",
                "--write-out",
                "\n%{http_code}",
                "--max-filesize",
                "65536",
            ]),
            config.as_bytes(),
        )?;
        let mut stdout = Zeroizing::new(out.stdout);
        let end = stdout.iter().rposition(|byte| *byte == b'\n').unwrap_or(0);
        if !out.status.success() || stdout.get(end + 1..) != Some(expected) {
            return Err(Error::unreachable(match stdout.get(end + 1..) {
                Some(b"401") => "this computer was removed from the server",
                Some(b"404") => "the server does not know that computer",
                _ => "could not reach the server",
            }));
        }
        stdout.truncate(end);
        Ok(stdout)
    }

    fn git(&self) -> Command {
        let mut git = Command::new("timeout");
        git.args(["--kill-after=1", "10", "git", "--git-dir"])
            .arg(&self.0)
            .stderr(Stdio::null())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env(
                "GIT_SSH_COMMAND",
                "ssh -o BatchMode=yes -o StrictHostKeyChecking=yes",
            )
            .env("GIT_ALLOW_PROTOCOL", "https:ssh")
            .args([
                "-c",
                "http.followRedirects=false",
                "-c",
                "fetch.fsckObjects=true",
                "-c",
                "init.templateDir=",
                "-c",
                "core.hooksPath=/dev/null",
            ]);
        for (key, _) in std::env::vars_os() {
            if key.as_encoded_bytes().starts_with(b"GIT_")
                && key != "GIT_SSL_CAINFO"
                && !git.get_envs().any(|(set, _)| set == key)
            {
                git.env_remove(key);
            }
        }
        git
    }

    fn remote(&self, access: &Access) -> (Command, String) {
        let mut git = self.git();
        if let Some(credentials) = &access.credentials {
            let plain = Zeroizing::new(format!("{}:{}", credentials.computer, *credentials.token));
            let header = Zeroizing::new(format!(
                "Authorization: Basic {}",
                STANDARD.encode(plain.as_bytes())
            ));
            git.env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "http.extraHeader")
                .env("GIT_CONFIG_VALUE_0", header.as_str());
            (git, format!("{}/vault.git", access.url))
        } else {
            (git, access.url.clone())
        }
    }

    pub fn fetch(&self) -> std::result::Result<Option<String>, SyncState> {
        let access = self.access().map_err(|_| SyncState::Refused)?;
        let (mut git, url) = self.remote(&access);
        let fetched = run(
            git.args([
                "fetch",
                "--no-tags",
                "--prune",
                "--",
                &url,
                "+refs/heads/main*:refs/envault/incoming/main*",
            ]),
            &[],
        );
        if fetched.is_ok_and(|out| out.status.success()) {
            return self.reference(INCOMING).map_err(|_| SyncState::Refused);
        }
        if access
            .credentials
            .as_ref()
            .is_some_and(|credentials| unauthorized(&access.url, credentials))
        {
            return Err(SyncState::Removed);
        }
        Err(SyncState::Offline)
    }

    pub fn push(&self, commit: &str, parent: Option<&str>) -> Result<bool> {
        let access = self.access()?;
        let (mut git, url) = self.remote(&access);
        // The lease requires the exact tip we read, even if a rewind would allow a fast-forward.
        if let Some(parent) = parent
            && !self.ancestor(parent, commit)?
        {
            return Err(git_failure());
        }
        let lease = format!("--force-with-lease={HEAD}:{}", parent.unwrap_or_default());
        Ok(run(
            git.args(["push", &lease, "--", &url, &format!("{commit}:{HEAD}")]),
            &[],
        )?
        .status
        .success())
    }

    pub fn accepted(&self) -> Result<Option<String>> {
        if !self.0.join("HEAD").is_file() {
            return Ok(None);
        }
        self.reference(ACCEPTED)
    }

    pub fn accept(&self, commit: &str) -> Result<()> {
        let changes = format!("update {ACCEPTED} {commit}\ndelete {PASSWORD_NEEDED}\n");
        checked(run(
            self.git().args(["update-ref", "--stdin"]),
            changes.as_bytes(),
        )?)?;
        Ok(())
    }

    pub fn password_needed(&self) -> Result<bool> {
        Ok(self.0.join("HEAD").is_file() && self.reference(PASSWORD_NEEDED)?.is_some())
    }

    pub fn require_password(&self, commit: &str) -> Result<()> {
        checked(run(
            self.git().args(["update-ref", PASSWORD_NEEDED, commit]),
            &[],
        )?)?;
        Ok(())
    }

    fn reference(&self, reference: &str) -> Result<Option<String>> {
        let out = run(
            self.git()
                .args(["rev-parse", "--verify", "--quiet", reference]),
            &[],
        )?;
        match out.status.code() {
            Some(1) => Ok(None),
            _ => Ok(Some(oid(checked(out)?)?)),
        }
    }

    pub fn ancestor(&self, old: &str, new: &str) -> Result<bool> {
        let out = run(
            self.git().args(["merge-base", "--is-ancestor", old, new]),
            &[],
        )?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(git_failure()),
        }
    }

    pub fn read(&self, commit: &str) -> Result<Vec<u8>> {
        let entry = checked(run(self.git().args(["ls-tree", commit]), &[])?)?;
        let entry = std::str::from_utf8(&entry).map_err(|_| git_failure())?;
        let blob = entry
            .strip_prefix("100644 blob ")
            .and_then(|entry| entry.strip_suffix("\tvault.age\n"))
            .filter(|id| valid_oid(id))
            .ok_or_else(|| Error::needs_fix("the server must hold only vault.age"))?;
        let size = checked(run(self.git().args(["cat-file", "-s", blob]), &[])?)?;
        let size = String::from_utf8_lossy(&size)
            .trim()
            .parse::<usize>()
            .map_err(|_| git_failure())?;
        if size > files::MAX_VAULT_BYTES {
            return Err(Error::needs_fix("the server vault is larger than 16 MiB"));
        }
        checked(run(self.git().args(["cat-file", "blob", blob]), &[])?)
    }

    pub fn commit(&self, sealed: &[u8], parent: Option<&str>) -> Result<String> {
        let blob = oid(checked(run(
            self.git().args(["hash-object", "-w", "--stdin"]),
            sealed,
        )?)?)?;
        let entry = format!("100644 blob {blob}\tvault.age\n");
        let tree = oid(checked(run(self.git().arg("mktree"), entry.as_bytes())?)?)?;
        let mut commit = self.git();
        commit.args([
            "-c",
            "user.name=envault",
            "-c",
            "user.email=envault@localhost",
            "commit-tree",
            &tree,
            "-m",
            "Update encrypted vault",
        ]);
        if let Some(parent) = parent {
            commit.args(["-p", parent]);
        }
        oid(checked(run(&mut commit, &[])?)?)
    }
}

fn git_failure() -> Error {
    Error::needs_fix("Git could not read or update the server vault repository")
}

fn valid_oid(id: &str) -> bool {
    matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn oid(bytes: Vec<u8>) -> Result<String> {
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| git_failure())?
        .trim_end();
    valid_oid(text)
        .then(|| text.to_owned())
        .ok_or_else(git_failure)
}

fn checked(output: Output) -> Result<Vec<u8>> {
    output
        .status
        .success()
        .then_some(output.stdout)
        .ok_or_else(git_failure)
}

fn run(command: &mut Command, input: &[u8]) -> io::Result<Output> {
    if input.is_empty() {
        return command.stdin(Stdio::null()).output();
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let written = child.stdin.take().expect("piped stdin").write_all(input);
    let output = child.wait_with_output()?;
    if output.status.success() {
        written?;
    }
    Ok(output)
}

fn curl(url: &str) -> Command {
    let mut curl = Command::new("curl");
    curl.args([
        "--disable",
        "--silent",
        "--max-time",
        "5",
        "--proto",
        "=https",
        "--url",
        url,
    ]);
    if let Some(ca) = std::env::var_os("GIT_SSL_CAINFO") {
        curl.arg("--cacert").arg(ca);
    }
    curl
}

fn pair(url: &str, computer: &str, code: &str) -> Result<Credentials> {
    if computer.is_empty()
        || computer.len() > 80
        || !computer
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return Err(Error::needs_fix(
            "use a computer name of up to 80 letters, digits, dots, dashes or underscores",
        ));
    }
    let body = to_json(&serde_json::json!({"name": computer, "code": code}))?;
    let out = run(
        curl(&format!("{url}/api/pair")).args([
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            "--write-out",
            "\n%{http_code}",
            "--max-filesize",
            "4096",
        ]),
        &body,
    )?;
    let stdout = Zeroizing::new(out.stdout);
    let mut parts = stdout.rsplitn(2, |byte| *byte == b'\n');
    let (status, document) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    match status {
        b"200" if out.status.success() => {
            #[derive(Deserialize)]
            struct Token {
                token: Secret,
            }
            let Token { token } = serde_json::from_slice(document)
                .map_err(|_| Error::needs_fix("the server did not return a pairing token"))?;
            if token.len() != 43
                || !token
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
            {
                return Err(Error::needs_fix(
                    "the server returned an invalid pairing token",
                ));
            }
            Ok(Credentials {
                computer: computer.into(),
                token,
            })
        }
        b"403" => Err(Error::needs_fix(
            "the pairing link is invalid, spent or expired. Ask for a new one.",
        )),
        b"409" => Err(Error::needs_fix(
            "that computer name is already in use on this server",
        )),
        _ => Err(Error::unreachable("could not pair with the HTTPS server")),
    }
}

fn unauthorized(url: &str, credentials: &Credentials) -> bool {
    let config = Zeroizing::new(format!(
        "user = \"{}:{}\"\n",
        credentials.computer, *credentials.token
    ));
    run(
        curl(&format!("{url}/api/computers")).args([
            OsStr::new("--config"),
            OsStr::new("-"),
            OsStr::new("--output"),
            OsStr::new("/dev/null"),
            OsStr::new("--write-out"),
            OsStr::new("%{http_code}"),
        ]),
        config.as_bytes(),
    )
    .is_ok_and(|out| out.status.success() && out.stdout == b"401")
}
