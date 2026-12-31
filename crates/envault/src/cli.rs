use std::{
    collections::BTreeMap,
    convert::Infallible,
    env,
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::PathBuf,
};

use clap::{Parser, Subcommand, ValueEnum};
use nix::sys::stat::{Mode as FileMode, umask};
use zeroize::Zeroizing;

use crate::{
    axi, child, client, daemon, dotenv,
    error::{Error, Result},
    files, install,
    ipc::{Need, Question, Reply, Request, Secret, State, SyncState, printable},
    manifest::{self, Manifest},
    polkit,
    popup::{self, Popup},
    vault::{self, Approval, ItemChange, ItemType, Mode, Setting, Settings, bitwarden},
};

#[derive(Parser)]
#[command(
    name = "envault",
    version,
    about = "A local encrypted secret store",
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a command with the secrets that envault.toml or -s names, after you allow it
    Run {
        /// Use this secret, or '<prefix>/*', instead of the list in envault.toml; repeatable
        #[arg(short = 's', value_name = "[VAR=]SECRET")]
        secrets: Vec<String>,
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    /// Store the values of a .env file and write envault.toml in this folder, or add the
    /// items of a Bitwarden export to a vault
    Import {
        #[arg(required_unless_present = "from", conflicts_with = "from")]
        file: Option<PathBuf>,
        /// The prefix of the secret names; the folder's name by default
        #[arg(long = "as", value_name = "NAME", conflicts_with = "from")]
        prefix: Option<String>,
        /// Read the unencrypted .json export, not ".json (Encrypted)", from standard input
        #[arg(long, value_name = "APP")]
        from: Option<Source>,
        /// The server vault that gets the items of the export
        #[arg(
            long,
            value_name = "VAULT",
            requires = "from",
            conflicts_with = "local"
        )]
        to: Option<String>,
        /// Put the items of the export in the vault of this computer
        #[arg(long, requires = "from")]
        local: bool,
    },
    /// Answer the open requests of `run` in this terminal
    Approve {
        /// Print the approvals in force
        #[arg(long)]
        list: bool,
        /// End the approvals that cover this secret
        #[arg(long, value_name = "NAME", conflicts_with = "list", value_parser = full_name)]
        revoke: Option<String>,
    },
    /// Store a secret; asks for the value without showing it
    Set {
        /// <prefix>/<NAME>, such as shop/prod/STRIPE_KEY; without a prefix it asks for one
        name: String,
        /// Read the value from standard input
        #[arg(long)]
        stdin: bool,
        /// Make up a value of 32 letters and digits, without printing it
        #[arg(long, conflicts_with = "stdin")]
        generate: bool,
    },
    /// List the secret names and their ask modes
    List {
        /// Also the blocked names; asks for the master password
        #[arg(long)]
        all: bool,
    },
    /// List or change logins, SSH keys and notes, each one record for a prefix
    Item {
        /// The prefix that holds the fields, such as acme/shop
        prefix: Option<String>,
        /// What the prefix is; needed for a new item
        #[arg(long = "type", value_name = "TYPE", requires = "prefix")]
        kind: Option<ItemType>,
        #[arg(long, requires = "prefix")]
        title: Option<String>,
        /// A web address of a login; repeatable, and replaces the stored ones
        #[arg(long = "site", value_name = "URL", requires = "prefix")]
        sites: Vec<String>,
        /// Delete the record and keep its secrets
        #[arg(long, requires = "prefix", conflicts_with_all = ["kind", "title", "sites"])]
        remove: bool,
    },
    /// Show the state of the daemon and the vault
    Status,
    /// List server vaults, or connect one using a pairing link or SSH address
    Sync {
        #[arg(value_name = "LINK_OR_SSH", conflicts_with = "refresh")]
        address: Option<String>,
        /// Name of this computer on the HTTPS server (defaults to its hostname)
        #[arg(long, requires = "address")]
        computer: Option<String>,
        /// Check one connected vault now and ask for its new password if needed
        #[arg(long, value_name = "VAULT")]
        refresh: Option<String>,
    },
    /// Move a secret, or every secret of a prefix, to another vault
    Move {
        /// A secret name such as shop/TOKEN, or a prefix such as shop
        what: String,
        /// The server vault to move to
        #[arg(required_unless_present = "local", conflicts_with = "local")]
        vault: Option<String>,
        /// Move to the vault of this computer
        #[arg(long)]
        local: bool,
    },
    /// Open the vault until `lock`, logout or shutdown
    Unlock,
    /// Lock the vault and wipe its values from memory
    Lock,
    /// Print the value of a secret
    Show {
        #[arg(value_parser = full_name)]
        name: String,
    },
    /// Delete a secret
    Remove {
        #[arg(value_parser = full_name)]
        name: String,
    },
    /// Change the master password
    Password,
    /// Set when `run` asks before it uses a secret
    Mode {
        #[arg(required = true, value_parser = full_name)]
        names: Vec<String>,
        mode: Mode,
    },
    /// Show the settings, or change one
    Config {
        #[arg(requires = "value")]
        key: Option<Key>,
        /// auto-lock: `off` or minutes without use; approval: `button` or `password`;
        /// gui-sign-out: 5, 15 or 60 minutes without use, or `lock`; popup: `system` or `app`
        value: Option<String>,
    },
    /// Copy the encrypted vault to a new file
    Backup { file: PathBuf },
    /// Replace the vault with a backup
    Restore { file: PathBuf },
    #[command(
        about = axi::DESCRIPTION,
        hide = true,
        disable_help_subcommand = true,
        args_conflicts_with_subcommands = true,
        override_usage = axi::USAGE,
        after_help = axi::EXAMPLES
    )]
    Axi {
        /// Print the version
        #[arg(short, short_alias = 'V', long)]
        version: bool,
        #[command(subcommand)]
        command: Option<axi::Command>,
    },
    #[command(name = "_daemon", hide = true)]
    Daemon,
    #[command(name = "_install", hide = true)]
    Install,
}

#[derive(Clone, Copy, ValueEnum)]
enum Source {
    Bitwarden,
}

#[derive(Clone, Copy, ValueEnum)]
enum Key {
    /// When the vault locks itself
    AutoLock,
    /// How you allow a command: Allow button, or the password of your Linux user
    Approval,
    /// When the app asks for the master password again
    GuiSignOut,
    /// Who shows the Allow button: zenity, or the app if it is installed
    Popup,
}

/// Returns the exit code.
pub fn run(user_umask: FileMode) -> Result<u8> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) if env::args_os().nth(1).is_some_and(|first| first == "axi") => {
            return axi::usage_error(&error);
        }
        Err(error) => error.exit(),
    };
    let done = match cli.command {
        Command::Run { secrets, command } => return run_command(command, secrets, user_umask),
        Command::Axi { version: true, .. } => print(concat!(env!("CARGO_PKG_VERSION"), "\n")),
        Command::Axi { command, .. } => return axi::run(command, user_umask),
        Command::Import {
            file: Some(file),
            prefix,
            ..
        } => import(file, prefix, user_umask),
        Command::Import { to, local, .. } => import_bitwarden(to, local),
        Command::Approve { list, revoke } => match revoke {
            Some(name) => {
                client::request(&Request::Revoke { name: name.clone() })?;
                print(&format!("Ended the approvals that cover {name}.\n"))
            }
            None if list => list_approvals(),
            None => approve(),
        },
        Command::Daemon => daemon::run(),
        Command::Install => install::install(),
        Command::Set {
            name,
            stdin,
            generate,
        } => set(name, stdin, generate),
        Command::List { all } => list(all),
        Command::Item {
            prefix,
            kind,
            title,
            sites,
            remove,
        } => {
            let sites = (!sites.is_empty())
                .then(|| sites.into_iter().filter(|site| !site.is_empty()).collect());
            let change = ItemChange { kind, title, sites };
            item(prefix, change, remove)
        }
        Command::Status => status(),
        Command::Sync {
            address,
            computer,
            refresh,
        } => sync(address, computer, refresh),
        Command::Move { what, vault, .. } => move_secrets(&what, vault.as_deref()),
        Command::Unlock => unlock(),
        Command::Lock => match client::request(&Request::Lock)? {
            Reply::Done => print("Locked.\n"),
            Reply::Unchanged => print("The vault is already locked.\n"),
            _ => Err(Error::version_mismatch()),
        },
        Command::Show { name } => show(name),
        Command::Remove { name } => {
            Prompt::terminal().request(|answers| Request::Remove {
                name: name.clone(),
                password: answers.password.clone(),
            })?;
            print(&format!("Removed {name}.\n"))
        }
        Command::Password => {
            Prompt::terminal().request(|answers| Request::Password {
                password: answers.password.clone(),
                new_password: answers.new_password.clone(),
            })?;
            print("Changed the master password. Older backups still open with the old one.\n")
        }
        Command::Mode { names, mode } => {
            Prompt::terminal().request(|answers| Request::Mode {
                names: names.clone(),
                mode,
                password: answers.password.clone(),
            })?;
            print(&format!(
                "Ask mode is now {}: {}\n",
                mode.name(),
                names.join(", ")
            ))
        }
        Command::Config { key, value } => config(key.zip(value)),
        Command::Backup { file } => backup(file),
        Command::Restore { file } => restore(file),
    };
    done.map(|()| 0)
}

fn full_name(name: &str) -> std::result::Result<String, Infallible> {
    Ok(vault::full_name(name))
}

fn run_command(command: Vec<OsString>, secrets: Vec<String>, user_umask: FileMode) -> Result<u8> {
    let values = client::run(command.clone(), secrets, |asked| {
        eprintln!(
            "envault: waiting for your approval to use {}. Answer the dialog. If none \
             appears, run `envault approve` in a terminal.",
            asked.join(", ")
        );
    })?;
    child::run(
        &command,
        &values,
        user_umask,
        child::Masking::ExceptTerminal,
    )
}

fn import(file: PathBuf, prefix: Option<String>, user_umask: FileMode) -> Result<()> {
    let folder = env::current_dir()?;
    let in_file = |problem: String| Error::needs_fix(format!("{}: {problem}", file.display()));
    let entries = dotenv::read(&file)?;
    let (entries, empty): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .partition(|(_, value)| !value.is_empty());
    if entries.is_empty() {
        return Err(in_file("holds no values".into()));
    }

    let mut manifest = Manifest::read(&folder)?.unwrap_or_default();
    let is_given = prefix.is_some();
    let prefix = match prefix.or_else(|| manifest.prefix()) {
        Some(prefix) => prefix,
        None => {
            let name = folder.file_name().unwrap_or_default().to_string_lossy();
            vault::check_name(&format!("{name}/X")).map_err(|_| {
                Error::needs_fix(format!(
                    "the folder name {name:?} cannot start a secret name. Use `--as <name>`."
                ))
            })?;
            name.into_owned()
        }
    };
    let prefix_is_chosen = is_given || manifest.uses(&prefix);
    let mut secrets = BTreeMap::new();
    let mut names = Vec::new();
    for (variable, value) in entries {
        let name = format!("{prefix}/{variable}");
        vault::check_name(&name)?;
        vault::check_value(&value)
            .map_err(|error| in_file(format!("{variable}: {}", error.message)))?;
        names.push(name.clone());
        secrets.insert(name, value);
    }
    manifest.add(&names)?;

    client::ensure_installed()?;
    let reply = Prompt::terminal().request(|answers| Request::Import {
        secrets: secrets.clone(),
        prefix_is_chosen,
        password: answers.password_to_store(),
        new_password: answers.new_password.clone(),
    })?;
    let Reply::Imported { added, replaced } = reply else {
        return Err(Error::version_mismatch());
    };
    umask(user_umask);
    let path = folder.join(manifest::FILE);
    fs::write(&path, manifest.text()).map_err(|error| Error::file("write", &path, error))?;

    let mut text = format!(
        "Imported {} under {prefix}/: {added} new, {replaced} replaced.\n",
        count(names.len(), "secret")
    );
    if !empty.is_empty() {
        let empty: Vec<_> = empty.iter().map(|(name, _)| name.as_str()).collect();
        let _ = writeln!(text, "Skipped without a value: {}.", empty.join(", "));
    }
    let _ = writeln!(
        text,
        "{} names them for `envault run`. {} still holds the values; delete it when you no \
         longer need it.",
        manifest::FILE,
        file.display()
    );
    print(&text)
}

fn import_bitwarden(to: Option<String>, local: bool) -> Result<()> {
    if io::stdin().is_terminal() {
        return Err(Error::needs_fix(
            "give the unencrypted .json export on standard input: envault import --from bitwarden < <export.json>",
        ));
    }
    let (export, found) = bitwarden::read(io::stdin().lock())?;
    if found.is_empty() {
        print(&skipped_lines(found.skipped()))?;
        return Err(Error::needs_fix(
            "envault cannot import this file: it holds nothing that envault keeps.",
        ));
    }
    // Standard input holds the export, so the questions go to the terminal itself.
    let prompt = Prompt {
        available: fs::File::open("/dev/tty").is_ok(),
    };
    prompt.check()?;
    client::ensure_installed()?;
    let is_new = state()?.1 == State::None;
    let password = if is_new {
        prompt.ask_new("master password")?
    } else {
        prompt.ask("Master password")?
    };
    let given = password.clone();
    client::request(&if is_new {
        Request::Create { password: given }
    } else {
        Request::Unlock {
            password: Some(given),
        }
    })?;
    let to = match to {
        None if !local => choose_vault(found.len())?,
        to => to,
    };
    let reply = client::request(&Request::ImportBitwarden {
        export,
        to: to.clone(),
        password: Some(password),
    })?;
    let Reply::BitwardenImported {
        items,
        secrets,
        unchanged,
        conflicts,
        skipped,
    } = reply
    else {
        return Err(Error::version_mismatch());
    };
    let place = to.as_deref().unwrap_or("this computer");
    let mut text = match items {
        0 => format!("Nothing new for {place}.\n"),
        _ => format!(
            "Imported {} ({}) into {place}.\n",
            count(items, "item"),
            count(secrets, "secret")
        ),
    };
    if unchanged > 0 {
        let _ = writeln!(text, "Already there: {}.", count(unchanged, "item"));
    }
    text.push_str(&skipped_lines(&skipped));
    if !conflicts.is_empty() {
        text.push_str("Kept as they are in envault, because the export has other values:\n");
        for name in conflicts {
            let _ = writeln!(text, "  {}", printable(&name));
        }
    }
    if items > 0 {
        text.push_str("Logins and notes start blocked, so no command can use them.\n");
    }
    text.push_str("\nBefore you rely on envault:\n");
    text.push_str(if to.is_some() {
        "1. On another computer connected to this server, check the names with \
         `envault list --all` and open a few with `envault show <name>`.\n"
    } else {
        "1. Back up this vault to a USB stick or another place that a spare computer or a new user \
         account can open: envault backup <file>\n\
         2. There, never over this vault, run `envault restore <file>` with the same master \
         password, then open a few secrets with `envault show <name>`.\n"
    });
    let next = if to.is_some() { 2 } else { 3 };
    let _ = writeln!(
        text,
        "{next}. Delete {} and empty the Trash. The file holds every value in plain text.\n\
         {}. Keep Bitwarden for a month, until you no longer need it.",
        export_name(),
        next + 1
    );
    print(&text)
}

/// The file that standard input comes from, if it is one.
fn export_name() -> String {
    fs::read_link("/proc/self/fd/0")
        .ok()
        .filter(|path| path.is_file())
        .and_then(|path| Some(printable(path.file_name()?.to_str()?).to_string()))
        .unwrap_or_else(|| "the export file".to_owned())
}

fn skipped_lines(skipped: &[(String, String)]) -> String {
    if skipped.is_empty() {
        return String::new();
    }
    let mut text = "Skipped:\n".to_owned();
    for (name, reason) in skipped {
        let _ = writeln!(text, "  {}: {reason}", printable(name));
    }
    text
}

/// Asks only when there is more than the vault of this computer.
fn choose_vault(items: usize) -> Result<Option<String>> {
    let Reply::SyncStatus(vaults) = client::request(&Request::SyncStatus { wait: true })? else {
        return Err(Error::version_mismatch());
    };
    if vaults.is_empty() {
        return Ok(None);
    }
    let mut terminal = fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    let names: Vec<_> = vaults.into_keys().collect();
    writeln!(terminal, "Where should {} go?", count(items, "item"))?;
    writeln!(terminal, "  1. This computer")?;
    for (at, name) in names.iter().enumerate() {
        writeln!(terminal, "  {}. {name}", at + 2)?;
    }
    write!(terminal, "Number: ")?;
    let mut line = String::new();
    io::BufReader::new(&terminal).read_line(&mut line)?;
    match line.trim().parse::<usize>() {
        Ok(1) => Ok(None),
        Ok(number) if (2..names.len() + 2).contains(&number) => Ok(Some(names[number - 2].clone())),
        _ => Err(Error::needs_fix(
            "no vault was chosen. Nothing was changed.",
        )),
    }
}

fn approve() -> Result<()> {
    let prompt = Prompt::terminal();
    if !prompt.available {
        return Err(Error::general(
            "this command asks for your answer. Run it in a terminal.",
        ));
    }
    let mut questions = open_questions()?;
    if questions.iter().any(|open| !open.unresolved.is_empty()) {
        prompt.unlock()?;
        questions = open_questions()?;
    }
    if questions.is_empty() {
        return print("No request is open.\n");
    }
    for question in questions {
        let state = if question.denied {
            "\nDenied before."
        } else {
            ""
        };
        print(&format!("{}{state}\n\n", question.text()))?;
        let id = question.id;
        let answer = read_line("Allow? y (yes), n (no) or Enter (later): ")?;
        match answer.to_lowercase().as_str() {
            "y" | "yes" => {
                let reply = prompt.request(|_| Request::Allow {
                    id,
                    shown: question.secrets.clone(),
                })?;
                print(match reply {
                    Reply::Allowed { received: true } => "Allowed.\n",
                    _ => "Allowed. Run the same command again within 10 minutes.\n",
                })?;
            }
            "n" | "no" => {
                client::request(&Request::Deny { id })?;
                print("Denied.\n")?;
            }
            _ => print("Left open.\n")?,
        }
    }
    Ok(())
}

fn open_questions() -> Result<Vec<Question>> {
    match client::request(&Request::Pending)? {
        Reply::Pending(questions) => Ok(questions),
        _ => Err(Error::version_mismatch()),
    }
}

fn read_line(question: &str) -> Result<String> {
    print(question)?;
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

fn list_approvals() -> Result<()> {
    let Reply::Approvals { held, next_runs } = client::request(&Request::Approvals)? else {
        return Err(Error::version_mismatch());
    };
    let mut text = String::new();
    for name in &held {
        let _ = writeln!(text, "{name}  until the vault locks");
    }
    for run in &next_runs {
        let _ = writeln!(text, "one run of {run}");
    }
    if text.is_empty() {
        text.push_str("No approval is in force.\n");
    }
    print(&text)
}

fn set(name: String, stdin: bool, generate: bool) -> Result<()> {
    let mut full = vault::full_name(&name);
    vault::check_name(&full)?;
    if full != name && io::stdin().is_terminal() {
        let prefix = read_line(&format!("Prefix (Enter = {}): ", vault::DEFAULT_PREFIX))?;
        if !prefix.is_empty() {
            full = format!("{prefix}/{name}");
            vault::check_name(&full)?;
        }
    }
    let name = full;
    let prompt = Prompt {
        available: stdin || io::stdin().is_terminal(),
    };
    if !prompt.available && !generate {
        return Err(Error::general(
            "no terminal to ask for the value. Use --stdin to read it from a pipe.",
        ));
    }
    client::ensure_installed()?;
    let value = if generate {
        vault::generate()?
    } else if stdin {
        value_from_stdin()?
    } else {
        prompt.ask(&format!("Value of {name}"))?
    };
    vault::check_value(&value)?;
    let reply = prompt.request(|answers| Request::Set {
        name: name.clone(),
        value: value.clone(),
        password: answers.password_to_store(),
        new_password: answers.new_password.clone(),
    })?;
    let note = if generate {
        " with a generated value"
    } else {
        ""
    };
    match reply {
        Reply::Replaced => print(&format!("Replaced {name}{note}.\n")),
        _ => print(&format!("Stored {name}{note}.\n")),
    }
}

/// Drops one line end, which `echo` and most tools add.
fn value_from_stdin() -> Result<Secret> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(64 * 1024));
    io::stdin()
        .take(files::MAX_VAULT_BYTES as u64)
        .read_to_end(&mut bytes)?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| Error::needs_fix("the value is not UTF-8 text"))?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let text = text.strip_suffix('\r').unwrap_or(text);
    Ok(Zeroizing::new(text.to_owned()))
}

fn list(all: bool) -> Result<()> {
    let reply = Prompt::terminal().request(|answers| {
        if all {
            Request::ListAll {
                password: answers.password.clone(),
            }
        } else {
            Request::List
        }
    })?;
    let all_blocked = matches!(reply, Reply::AllBlocked);
    let names = match reply {
        Reply::Names(names) => names,
        Reply::AllBlocked => Vec::new(),
        _ => return Err(Error::version_mismatch()),
    };
    if let Ok(Reply::SyncStatus(vaults)) = client::request(&Request::SyncStatus { wait: false }) {
        for (name, state) in vaults {
            if state != SyncState::Refused {
                continue;
            }
            let prefix = format!("{name}/");
            if names.iter().any(|(secret, _)| secret.starts_with(&prefix)) {
                client::warn_refused(&name);
            } else {
                eprintln!(
                    "envault: {name}: refused, and this computer lists no secrets from it. Check the server vault, or connect it again with `envault sync <link or SSH address>`."
                );
            }
        }
    }
    if all_blocked {
        return print("Every secret is blocked. `envault list --all` shows the names.\n");
    }
    if names.is_empty() {
        return print("The vault holds no secrets.\n");
    }
    let width = names.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
    let mut text = String::new();
    for (name, mode) in names {
        let _ = writeln!(text, "{name:width$}  {}", mode.name());
    }
    print(&text)
}

fn item(prefix: Option<String>, change: ItemChange, remove: bool) -> Result<()> {
    let prompt = Prompt::terminal();
    if let Some(prefix) = &prefix
        && remove
    {
        prompt.request(|answers| Request::RemoveItem {
            prefix: prefix.clone(),
            password: answers.password.clone(),
        })?;
        return print(&format!(
            "Removed the item {prefix}. Its secrets and their modes stay.\n"
        ));
    }
    if let Some(prefix) = &prefix
        && (change.kind.is_some() || change.title.is_some() || change.sites.is_some())
    {
        let reply = prompt.request(|answers| Request::SaveItem {
            prefix: prefix.clone(),
            change: change.clone(),
            password: answers.password.clone(),
        })?;
        let Reply::ItemSaved { blocked } = reply else {
            return Err(Error::version_mismatch());
        };
        let mut text = format!("Saved the item {prefix}.\n");
        if !blocked.is_empty() {
            let _ = writeln!(text, "Now blocked for commands: {}.", blocked.join(", "));
        }
        return print(&text);
    }
    let reply = prompt.request(|answers| Request::Items {
        password: answers.password.clone(),
    })?;
    let Reply::Items { mut items, .. } = reply else {
        return Err(Error::version_mismatch());
    };
    if let Some(prefix) = &prefix {
        items.retain(|name, _| name == prefix);
        if items.is_empty() {
            return Err(Error::needs_fix(format!("{prefix} is not an item")));
        }
    }
    if items.is_empty() {
        return print("The vault holds no items.\n");
    }
    let mut text = String::new();
    for (name, item) in items {
        let _ = writeln!(text, "{name}  {}", item.kind.name());
        if !item.title.is_empty() {
            let _ = writeln!(text, "  title: {}", printable(&item.title));
        }
        for site in &item.sites {
            let _ = writeln!(text, "  site: {}", printable(site));
        }
    }
    print(&text)
}

fn status() -> Result<()> {
    let (daemon, vault) = state()?;
    let warning = if files::backup_is_old()? {
        "warning: last backup is older than 7 days, or none exists\n"
    } else {
        ""
    };
    print(&format!(
        "daemon: {daemon}\nvault: {}\n{warning}",
        vault.name()
    ))
}

pub const RUNNING: &str = "running";

pub fn state() -> Result<(&'static str, State)> {
    if client::connect()?.is_none() && !install::is_enabled()? {
        let vault = match files::read_optional(&files::vault_path()?)? {
            Some(_) => State::Locked,
            None => State::None,
        };
        return Ok(("not installed", vault));
    }
    match client::request(&Request::Status)? {
        Reply::Status(vault) => Ok((RUNNING, vault)),
        _ => Err(Error::version_mismatch()),
    }
}

fn sync(address: Option<String>, computer: Option<String>, refresh: Option<String>) -> Result<()> {
    let prompt = Prompt::terminal();
    let reply = if let Some(address) = address {
        let address = Secret::new(address);
        let computer = computer.unwrap_or_else(|| {
            fs::read_to_string("/proc/sys/kernel/hostname")
                .map_or_else(|_| String::new(), |name| name.trim().to_owned())
        });
        client::ensure_installed()?;
        prompt.request(|answers| Request::Connect {
            address: address.clone(),
            computer: computer.clone(),
            password: answers.password.clone(),
            new_password: answers.new_password.clone(),
            server_password: answers.server_password.clone(),
            name: answers.vault_name.clone(),
        })?
    } else if let Some(name) = &refresh {
        prompt.request(|answers| Request::Refresh {
            name: name.clone(),
            password: answers.password.clone(),
            server_password: answers.server_password.clone(),
        })?
    } else {
        prompt.request(|_| Request::SyncStatus { wait: true })?
    };
    match reply {
        Reply::Connected(name) => print(&format!("Connected {name}.\n")),
        Reply::SyncStatus(vaults) => {
            if refresh.is_none() {
                print("This computer: not connected\n")?;
            }
            for (name, state) in vaults {
                print(&format!("{name}: {}\n", state.name()))?;
            }
            Ok(())
        }
        _ => Err(Error::version_mismatch()),
    }
}

fn move_secrets(what: &str, vault: Option<&str>) -> Result<()> {
    let reply = Prompt::terminal().request(|answers| Request::Move {
        what: what.to_owned(),
        to: vault.map(str::to_owned),
        password: answers.password.clone(),
    })?;
    let Reply::Moved(moved) = reply else {
        return Err(Error::version_mismatch());
    };
    let to = vault.unwrap_or("this computer");
    print(&format!("Moved {} to {to}.\n", count(moved, "secret")))
}

fn unlock() -> Result<()> {
    let reply = client::request(&Request::Unlock { password: None })?;
    if let Reply::Need(_) = reply {
        Prompt::terminal().unlock()?;
        return print("Unlocked.\n");
    }
    print("The vault is already unlocked.\n")
}

fn show(name: String) -> Result<()> {
    let reply = Prompt::terminal().request(|answers| Request::Show {
        name: name.clone(),
        password: answers.password.clone(),
    })?;
    let Reply::Value(value) = reply else {
        return Err(Error::version_mismatch());
    };
    let mut line = Zeroizing::new(String::with_capacity(value.len() + 1));
    line.push_str(&value);
    line.push('\n');
    if let Some((vault, _)) = name.split_once('/')
        && let Ok(Reply::SyncStatus(vaults)) = client::request(&Request::SyncStatus { wait: false })
        && vaults.get(vault) == Some(&SyncState::Refused)
    {
        client::warn_refused(vault);
    }
    print(&line)
}

fn config(change: Option<(Key, String)>) -> Result<()> {
    let change = change
        .map(|(key, value)| parse_setting(key, &value))
        .transpose()?;
    let reply = Prompt::terminal().request(|answers| Request::Config {
        change,
        password: answers.password.clone(),
    })?;
    let Reply::Settings {
        settings:
            Settings {
                auto_lock_minutes,
                approval,
                gui_sign_out_minutes,
            },
        popup,
    } = reply
    else {
        return Err(Error::version_mismatch());
    };
    let time = |minutes: Option<u32>, none: &str| {
        minutes.map_or(none.to_owned(), |minutes| count(minutes as usize, "minute"))
    };
    let auto_lock = time(auto_lock_minutes, "off");
    let sign_out = time(gui_sign_out_minutes, "lock");
    let (approval, hint) = match approval {
        Approval::Button => ("button", None),
        Approval::Password => ("password", polkit::install_hint()?),
    };
    let hint = hint.map_or(String::new(), |hint| format!("\n{hint}\n"));
    let missing = if popup == Popup::App && !popup::app()?.exists() {
        "\nThe app is not installed, so the system dialogs still ask.\n"
    } else {
        ""
    };
    let popup = popup.name();
    print(&format!(
        "auto-lock: {auto_lock}\napproval: {approval}\ngui-sign-out: {sign_out}\n\
         popup: {popup}\n{hint}{missing}"
    ))
}

fn parse_setting(key: Key, value: &str) -> Result<Setting> {
    match key {
        Key::AutoLock => {
            let minutes = match value {
                "off" => None,
                // Zero is outside the allowed range, so `check` explains the allowed values.
                _ => Some(value.parse().unwrap_or(0)),
            };
            Setting::AutoLock(minutes).check()
        }
        Key::Approval => match Approval::from_str(value, false) {
            Ok(approval) => Ok(Setting::Approval(approval)),
            Err(_) => Err(Error::needs_fix("approval must be `button` or `password`")),
        },
        Key::GuiSignOut => {
            let minutes = match value {
                "lock" => None,
                _ => Some(value.parse().unwrap_or(0)),
            };
            Setting::GuiSignOut(minutes).check()
        }
        Key::Popup => match Popup::from_str(value, false) {
            Ok(popup) => Ok(Setting::Popup(popup)),
            Err(_) => Err(Error::needs_fix("popup must be `system` or `app`")),
        },
    }
}

fn backup(file: PathBuf) -> Result<()> {
    let (_, sealed) = client::request_with_file(&Request::Backup, &[])?;
    files::create_new(&file, &sealed).map_err(|error| Error::file("create", &file, error))?;
    files::record_backup().map_err(|error| {
        Error::general(format!(
            "the backup was written to {}, but {}",
            file.display(),
            error.message
        ))
    })?;
    print(&format!(
        "Backed up the vault to {}. Your current master password opens it.\n",
        file.display()
    ))
}

fn restore(file: PathBuf) -> Result<()> {
    let sealed = files::read(&file).map_err(|error| Error::file("read", &file, error))?;
    let prompt = Prompt::terminal();
    prompt.check()?;
    client::ensure_installed()?;
    let password = prompt.ask("Password of the backup")?;
    let (reply, _) = client::request_with_file(&Request::Restore { password }, &sealed)?;
    let Reply::Restored {
        secrets,
        kept_old,
        kept_path,
        warning,
    } = reply
    else {
        return Err(Error::version_mismatch());
    };
    let old = if kept_old {
        let path = kept_path.unwrap_or(files::sibling(&files::vault_path()?, ".before-restore"));
        format!(" The previous vault is saved at {}.", path.display())
    } else {
        String::new()
    };
    let warning = warning.map_or_else(String::new, |warning| format!(" Warning: {warning}"));
    print(&format!(
        "Restored {}.{old}{warning} The vault is locked.\n",
        count(secrets, "secret")
    ))
}

#[derive(Default)]
struct Answers {
    password: Option<Secret>,
    is_password_needed: bool,
    password_to_replace: Option<Secret>,
    new_password: Option<Secret>,
    server_password: Option<Secret>,
    vault_name: Option<String>,
}

impl Answers {
    /// Leaves out a password typed only to unlock, so that replacing a value still asks.
    fn password_to_store(&self) -> Option<Secret> {
        let needed = self.password.as_ref().filter(|_| self.is_password_needed);
        self.password_to_replace.as_ref().or(needed).cloned()
    }
}

struct Prompt {
    available: bool,
}

impl Prompt {
    fn terminal() -> Self {
        Self {
            available: io::stdin().is_terminal(),
        }
    }

    /// Repeats the request with each answer that the daemon needs from the User.
    fn request(&self, build: impl Fn(&Answers) -> Request) -> Result<Reply> {
        let mut answers = Answers::default();
        loop {
            match client::request(&build(&answers))? {
                Reply::Need(Need::Unlock) => answers.password = Some(self.unlock()?),
                Reply::Need(Need::Password) => {
                    if answers.password.is_none() {
                        answers.password = Some(self.ask("Master password")?);
                    }
                    answers.is_password_needed = true;
                }
                Reply::Need(Need::PasswordToReplace) => {
                    answers.password_to_replace =
                        Some(self.ask("Master password to replace the stored value")?);
                }
                Reply::Need(Need::NewPassword) => {
                    answers.new_password = Some(self.ask_new("master password")?);
                }
                Reply::Need(Need::ServerPassword) if answers.server_password.is_none() => {
                    answers.server_password = Some(self.ask("Server vault password")?);
                }
                Reply::Need(Need::NewServerPassword) if answers.server_password.is_none() => {
                    answers.server_password = Some(self.ask_new("server vault password")?);
                }
                Reply::Need(Need::VaultName) if answers.vault_name.is_none() => {
                    self.check()?;
                    answers.vault_name = Some(read_line("Name for this server vault: ")?);
                }
                reply => return Ok(reply),
            }
        }
    }

    fn unlock(&self) -> Result<Secret> {
        if !self.available {
            return Err(Error::needs_fix(
                "the vault is locked. Run `envault unlock` in a terminal.",
            ));
        }
        let password = self.ask("Master password")?;
        client::request(&Request::Unlock {
            password: Some(password.clone()),
        })?;
        Ok(password)
    }

    fn ask_new(&self, kind: &str) -> Result<Secret> {
        let password = self.ask(&format!(
            "New {kind} (12+ characters from three unrelated words)"
        ))?;
        if password.chars().count() < 12 {
            return Err(Error::needs_fix(format!(
                "the {kind} needs at least 12 characters. Use three unrelated words."
            )));
        }
        if password != self.ask("Repeat the new password")? {
            return Err(Error::needs_fix(
                "the passwords differ. Nothing was changed.",
            ));
        }
        Ok(password)
    }

    fn ask(&self, question: &str) -> Result<Secret> {
        self.check()?;
        rpassword::prompt_password(format!("{question}: "))
            .map(Zeroizing::new)
            .map_err(|error| Error::general(format!("cannot ask in the terminal: {error}")))
    }

    fn check(&self) -> Result<()> {
        if self.available {
            return Ok(());
        }
        Err(Error::general(
            "this command asks for a password. Run it in a terminal.",
        ))
    }
}

fn count(number: usize, noun: &str) -> String {
    let plural = if number == 1 { "" } else { "s" };
    format!("{number} {noun}{plural}")
}

pub fn print(text: &str) -> Result<()> {
    match io::stdout().write_all(text.as_bytes()) {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        written => Ok(written?),
    }
}
