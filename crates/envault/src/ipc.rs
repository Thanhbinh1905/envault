use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::File,
    io::{self, IoSlice, IoSliceMut, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::PathBuf,
};

use nix::{
    sys::socket::{
        ControlMessage, ControlMessageOwned, MsgFlags, getsockopt, recvmsg, sendmsg,
        sockopt::PeerCredentials,
    },
    unistd::getuid,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::{
    error::Error,
    files::MAX_VAULT_BYTES,
    mapping::Mapping,
    popup::Popup,
    vault::{Item, ItemChange, Mode, Setting, Settings},
};

pub type Secret = Zeroizing<String>;

const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub enum Request {
    Status,
    List,
    /// Also the blocked names.
    ListAll {
        password: Option<Secret>,
    },
    Items {
        password: Option<Secret>,
    },
    SaveItem {
        prefix: String,
        change: ItemChange,
        password: Option<Secret>,
    },
    RemoveItem {
        prefix: String,
        password: Option<Secret>,
    },
    Lock,
    Unlock {
        password: Option<Secret>,
    },
    Create {
        password: Secret,
    },
    Set {
        name: String,
        value: Secret,
        password: Option<Secret>,
        new_password: Option<Secret>,
    },
    Save {
        name: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        value: Option<Secret>,
        mode: Option<Mode>,
        /// Whether the app asks for the master password before it shows or copies the value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reprompt: Option<bool>,
        password: Option<Secret>,
        new_password: Option<Secret>,
    },
    Import {
        secrets: BTreeMap<String, Secret>,
        /// The User or `envault.toml` chose the prefix, so it may hold other secrets.
        prefix_is_chosen: bool,
        password: Option<Secret>,
        new_password: Option<Secret>,
    },
    /// The folder follows the message as a file descriptor.
    ///
    /// Not named `Run`, because a daemon of v0.1.0 accepts that and would ignore `secrets`.
    Start {
        command: Vec<OsString>,
        /// `[VAR=]<secret>` or `<prefix>/*` entries, which replace the list of `envault.toml`.
        secrets: Vec<String>,
    },
    Pending,
    Allow {
        id: u64,
        /// The secrets in the question that the User answered.
        shown: Vec<Mapping>,
    },
    Deny {
        id: u64,
    },
    ImportBitwarden {
        /// The `.json` export. It reaches no disk.
        export: Secret,
        /// A server vault; `None` is the local vault.
        to: Option<String>,
        password: Option<Secret>,
    },
    /// The logins of the `https` page at `url`.
    Logins {
        url: String,
    },
    /// One login of that page, after the User picked and allowed it.
    Fill {
        prefix: String,
        url: String,
    },
    Approvals,
    Revoke {
        name: String,
    },
    Show {
        name: String,
        password: Option<Secret>,
    },
    Remove {
        name: String,
        password: Option<Secret>,
    },
    Password {
        password: Option<Secret>,
        new_password: Option<Secret>,
    },
    Mode {
        names: Vec<String>,
        mode: Mode,
        password: Option<Secret>,
    },
    Config {
        change: Option<Setting>,
        password: Option<Secret>,
    },
    SyncStatus {
        /// Waits for the first check of each server since the vault opened.
        wait: bool,
    },
    Connect {
        address: Secret,
        computer: String,
        password: Option<Secret>,
        new_password: Option<Secret>,
        server_password: Option<Secret>,
        name: Option<String>,
    },
    Refresh {
        name: String,
        password: Option<Secret>,
        server_password: Option<Secret>,
    },
    /// Pairs with a server before its vault password is known.
    Pair {
        address: Secret,
        computer: String,
        password: Option<Secret>,
    },
    /// Servers that this computer paired with and has not connected.
    Unfinished,
    Server {
        name: String,
    },
    AddComputer {
        name: String,
        password: Option<Secret>,
    },
    RemoveComputer {
        name: String,
        computer: String,
        password: Option<Secret>,
    },
    Disconnect {
        name: String,
        password: Option<Secret>,
    },
    Move {
        /// A secret name, or a prefix whose secrets all move.
        what: String,
        /// `None` is the local vault.
        to: Option<String>,
        password: Option<Secret>,
    },
    /// The reply carries the vault file as attachment.
    Backup,
    /// The backup file is the attachment.
    Restore {
        password: Secret,
    },
    RestoreNew {
        password: Secret,
    },
}

#[derive(Serialize, Deserialize)]
pub enum Reply {
    Done,
    Unchanged,
    Replaced,
    SyncStatus(BTreeMap<String, SyncState>),
    Connected(String),
    /// Each address with the name that this computer paired under.
    Unfinished(Vec<(String, String)>),
    Server(Server),
    /// A pairing link for one more computer.
    Link(Secret),
    Moved(usize),
    Status(State),
    Names(Vec<(String, Mode)>),
    /// The answer to `List` when every name is blocked.
    AllBlocked,
    Items {
        items: BTreeMap<String, Item>,
        /// The secrets whose value the app shows only after the master password.
        reprompt: BTreeSet<String>,
    },
    /// The secrets that the change blocked.
    ItemSaved {
        blocked: Vec<String>,
    },
    Value(Secret),
    Logins(Vec<Login>),
    /// The first reply to a `Start` that waits for approval of these secrets.
    Asking(Vec<String>),
    /// Environment variables and their values.
    Values(Vec<(String, Secret)>),
    StaleValues {
        values: Vec<(String, Secret)>,
        refused: Vec<String>,
    },
    Imported {
        added: usize,
        replaced: usize,
    },
    BitwardenImported {
        items: usize,
        secrets: usize,
        /// Items that the vault already held with these values.
        unchanged: usize,
        /// Items that the export has with other values; the vault keeps its own.
        conflicts: Vec<String>,
        /// The name of an item and why it, or a part of it, stays behind.
        skipped: Vec<(String, String)>,
    },
    Pending(Vec<Question>),
    Allowed {
        received: bool,
    },
    /// Secrets that need no question until the vault locks, and commands that may run once.
    Approvals {
        held: Vec<Mapping>,
        next_runs: Vec<String>,
    },
    Settings {
        settings: Settings,
        popup: Popup,
    },
    Restored {
        secrets: usize,
        kept_old: bool,
        #[serde(default)]
        kept_path: Option<PathBuf>,
        #[serde(default)]
        warning: Option<String>,
    },
    Need(Need),
    Failed(Error),
}

#[derive(Serialize, Deserialize)]
pub struct Login {
    pub prefix: String,
    pub title: String,
    /// Masked: the full one leaves the daemon only with `Fill`.
    pub username: Secret,
    /// The app asks for the master password before it fills this login.
    pub reprompt: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Server {
    /// The `https://` address, or the SSH address.
    pub address: String,
    pub is_https: bool,
    /// What this computer is called on an HTTPS server.
    pub computer: Option<String>,
    /// `None` if the server did not answer.
    pub computers: Option<Vec<String>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Question {
    pub id: u64,
    pub folder: String,
    pub command: Vec<OsString>,
    pub secrets: Vec<Mapping>,
    /// The `<prefix>/*` entries whose names a locked vault hides.
    pub unresolved: Vec<String>,
    pub denied: bool,
}

impl Question {
    pub fn lines(&self) -> Vec<String> {
        let secrets = self.secrets.iter().map(Mapping::to_string);
        secrets.chain(self.unresolved.iter().cloned()).collect()
    }

    /// The whole question, for a terminal.
    pub fn text(&self) -> String {
        format!(
            "Secrets ({})\n{}\n\nFolder\n{}\n\nCommand\n{}",
            self.secrets.len(),
            self.lines().join("\n"),
            self.folder,
            show_command(&self.command)
        )
    }
}

/// Quotes arguments as a shell does, and shows characters that could hide text as escapes.
pub fn show_command(command: &[OsString]) -> String {
    let arguments = command.iter().map(|argument| {
        let text = printable(&argument.to_string_lossy());
        let plain = |c: char| c.is_alphanumeric() || "-_./=:,@%+".contains(c);
        if !text.is_empty() && text.chars().all(plain) {
            text
        } else {
            format!("'{}'", text.replace('\'', "'\\''"))
        }
    });
    arguments.collect::<Vec<_>>().join(" ")
}

pub fn printable(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\'' | '"' | '\\' => shown.push(character),
            other => shown.extend(other.escape_debug()),
        }
    }
    shown
}

/// What the client must ask the User before it repeats the request.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub enum Need {
    Unlock,
    Password,
    /// Same as `Password`, for a name that already has a value.
    PasswordToReplace,
    NewPassword,
    ServerPassword,
    /// The server is empty, so this password creates its vault.
    NewServerPassword,
    VaultName,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    Current,
    Offline,
    NewPassword,
    Refused,
    Removed,
}

impl SyncState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Offline => "offline",
            Self::NewPassword => "new password",
            Self::Refused => "refused",
            Self::Removed => "removed",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    None,
    Locked,
    Unlocked { gui_sign_out_minutes: Option<u32> },
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Locked => "locked",
            Self::Unlocked { .. } => "unlocked",
        }
    }
}

impl From<Error> for Reply {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

pub fn peer_is_same_user(stream: &UnixStream) -> io::Result<bool> {
    let peer = getsockopt(stream, PeerCredentials)?;
    Ok(peer.uid() == getuid().as_raw())
}

/// Frame: message length, attachment length (both u32, big endian), JSON message, attachment.
pub fn send(
    stream: &mut UnixStream,
    message: &impl Serialize,
    attachment: &[u8],
) -> io::Result<()> {
    let json = to_json(message)?;
    if json.len() > MAX_MESSAGE_BYTES || attachment.len() > MAX_VAULT_BYTES {
        return Err(io::Error::other("the message is too large"));
    }
    let mut header = [0; 8];
    header[..4].copy_from_slice(&(json.len() as u32).to_be_bytes());
    header[4..].copy_from_slice(&(attachment.len() as u32).to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(&json)?;
    stream.write_all(attachment)
}

pub fn receive<T: DeserializeOwned>(stream: &mut UnixStream) -> io::Result<(T, Vec<u8>)> {
    let mut lengths = [[0; 4]; 2];
    stream.read_exact(lengths.as_flattened_mut())?;
    let [message, attachment] = lengths.map(|length| u32::from_be_bytes(length) as usize);
    if message > MAX_MESSAGE_BYTES || attachment > MAX_VAULT_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut json = Zeroizing::new(vec![0; message]);
    stream.read_exact(&mut json)?;
    let mut bytes = vec![0; attachment];
    stream.read_exact(&mut bytes)?;
    let message = serde_json::from_slice(&json).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok((message, bytes))
}

pub fn send_folder(stream: &UnixStream, folder: &File) -> io::Result<()> {
    let descriptors = [folder.as_raw_fd()];
    let rights = [ControlMessage::ScmRights(&descriptors)];
    let data = [IoSlice::new(&[0])];
    sendmsg::<()>(stream.as_raw_fd(), &data, &rights, MsgFlags::empty(), None)?;
    Ok(())
}

pub fn receive_folder(stream: &UnixStream) -> io::Result<File> {
    let mut byte = [0];
    let mut data = [IoSliceMut::new(&mut byte)];
    let mut space = nix::cmsg_space!([i32; 1]);
    let message = recvmsg::<()>(
        stream.as_raw_fd(),
        &mut data,
        Some(&mut space),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    for control in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(descriptors) = control
            && let [descriptor] = descriptors[..]
        {
            // SAFETY: the kernel just created this descriptor for this process.
            return Ok(unsafe { OwnedFd::from_raw_fd(descriptor) }.into());
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

/// Sizes the buffer first, so that growing it leaves no unwiped copy of a secret in memory.
pub fn to_json(value: &impl Serialize) -> io::Result<Zeroizing<Vec<u8>>> {
    struct Counter(usize);
    impl Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value)?;
    let mut json = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *json, value)?;
    Ok(json)
}
