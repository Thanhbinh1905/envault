//! `envault axi`: the commands for agents, which print TOON (https://toonformat.dev).

use std::{env, ffi::OsString, path::Path};

use clap::{Subcommand, error::ErrorKind};
use nix::sys::stat::Mode as FileMode;

use crate::{
    broker, child, cli, client,
    error::{self, Error, Result},
    files, hooks,
    ipc::{Need, Reply, Request, State},
    manifest::{self, Manifest},
};

pub const DESCRIPTION: &str = "Runs commands with secrets that the User allows";
pub const USAGE: &str = "envault axi [list | run | setup]";
pub const EXAMPLES: &str = "Without a command it shows the state of envault and the secrets of \
                            this folder.\n\nExamples:\n  envault axi\n  envault axi list\n  \
                            envault axi run -- ./deploy.sh";
const RUN_USAGE: &str = "envault axi run [-s [VAR=]<prefix>/<NAME>]... -- <command>...";
/// More names than this would cost too much in the context of every session.
const MAX_FOLDER_SECRETS: usize = 20;

const ASK_FOR_SECRET: &str = "Ask the User to run `envault set <prefix>/<NAME>` in a terminal and \
                              to type the value there and not in the chat";
const RUN_FOLDER: &str = "Run `envault axi run -- <command>` to give a command the secrets of this \
                          folder after the User allows it";
const RUN: &str = "Run `envault axi run -s <prefix>/<NAME> -- <command>` to give a command that \
                   secret as $<NAME> after the User allows it. Leave out -s in a folder with \
                   envault.toml";
const RUN_LOCKED: &str = "`envault axi run` works on a locked vault. The User types the master \
                          password in a dialog";

#[derive(Subcommand)]
pub enum Command {
    /// List the secret names and their ask modes, never values
    #[command(
        override_usage = "envault axi list",
        after_help = "Modes: always (asks on every run), once (asks once until the vault locks), \
                      never. Blocked secrets are not listed.\n\nExamples:\n  envault axi list\n  \
                      envault axi list | grep ' acme/prod/'"
    )]
    List,
    /// Run a command with secrets in its environment, after the User allows it
    #[command(
        override_usage = RUN_USAGE,
        after_help = "Examples:\n  envault axi run -- ./deploy.sh\n  \
                      envault axi run -s SESSION=acme/prod/COOKIE -s 'acme/stg/*' -- ./deploy.sh"
    )]
    Run {
        /// Use this secret, or '<prefix>/*'; repeatable [default: the list in envault.toml]
        #[arg(short = 's', value_name = "[VAR=]SECRET")]
        secrets: Vec<String>,
        /// Required, after `--`: the program to run and its arguments
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    /// Show `envault axi` at the start of every agent session. Only when the User asks for it
    #[command(
        override_usage = "envault axi setup",
        after_help = "Adds a hook for Claude Code and Codex and a plugin for OpenCode, for those \
                      that are installed.\nRun it again after envault moved to repair the \
                      path.\n\nExamples:\n  envault axi setup\n  \
                      CLAUDE_CONFIG_DIR=~/.claude-work envault axi setup"
    )]
    Setup,
}

/// Returns the exit code.
pub fn run(command: Option<Command>, user_umask: FileMode) -> Result<u8> {
    let done = match command {
        None => home(),
        Some(Command::List) => list(),
        Some(Command::Run { secrets, command }) => run_command(&command, secrets, user_umask),
        Some(Command::Setup) => setup(user_umask),
    };
    done.or_else(|error| {
        let message = error
            .message
            .replace("`envault list`", "`envault axi list`")
            .replace("`envault run ", "`envault axi run ");
        let message = without_os_code(&message);
        fail(error.code, "", &message, &[&advice(error.code)?])
    })
}

pub fn usage_error(error: &clap::Error) -> Result<u8> {
    if matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        error.exit();
    }
    let text = error.to_string();
    let problem = text.split("\n\n").next().unwrap_or_default();
    let problem: Vec<_> = problem.split_whitespace().collect();
    let problem = problem.join(" ");
    let usage = text.lines().find_map(|line| line.strip_prefix("Usage: "));
    let is_run = env::args_os().nth(2).is_some_and(|name| name == "run");
    let usage = usage.unwrap_or(if is_run { RUN_USAGE } else { USAGE });
    let problem = problem.trim_start_matches("error: ");
    fail(2, "", problem, &[&format!("Usage: `{usage}`")])
}

fn home() -> Result<u8> {
    let (daemon, vault) = cli::state()?;
    let program = broker::short_folder(&env::current_exe()?.to_string_lossy());
    let (secrets, has_secrets) = folder_secrets();
    let run = if has_secrets { RUN_FOLDER } else { RUN };
    let help: &[&str] = match vault {
        _ if daemon != cli::RUNNING => {
            &["Ask the User to set up envault. In a sandbox the daemon can be installed but hidden"]
        }
        State::None => &[ASK_FOR_SECRET],
        State::Locked => &[run, RUN_LOCKED],
        State::Unlocked { .. } => &["Run `envault axi list` to see the secret names", run],
    };
    cli::print(&format!(
        "bin: {}\ndescription: {DESCRIPTION}\ndaemon: {daemon}\nvault: {}\n{secrets}\n{}",
        toon_string(&program),
        vault.name(),
        help_line(help)
    ))?;
    Ok(0)
}

/// The entries of `envault.toml` in this folder, and whether there are any.
fn folder_secrets() -> (String, bool) {
    let entries = match Manifest::read(Path::new(".")) {
        Ok(manifest) => manifest.unwrap_or_default().entries,
        Err(error) => {
            return (
                format!("folder_secrets: {}", toon_string(&error.message)),
                false,
            );
        }
    };
    let text = match entries.len() {
        0 => format!(": 0 secrets named by {} in this folder", manifest::FILE),
        count if count > MAX_FOLDER_SECRETS => {
            format!(": {count} entries in {} of this folder", manifest::FILE)
        }
        count => {
            let names = entries.iter().map(|entry| match entry.mapping() {
                Some(mapping) if mapping.is_plain() => toon_string(&mapping.secret),
                Some(mapping) => toon_string(&format!("{}={}", mapping.variable, mapping.secret)),
                None => toon_string(&entry.to_string()),
            });
            format!("[{count}]: {}", names.collect::<Vec<_>>().join(","))
        }
    };
    (format!("folder_secrets{text}"), !entries.is_empty())
}

fn setup(user_umask: FileMode) -> Result<u8> {
    let codex_without_hooks = hooks::codex_without_hooks()?;
    let hooks = hooks::setup(user_umask)?;
    if hooks.iter().all(|hook| hook.state == hooks::NOT_FOUND) {
        return Err(Error::general(
            "found no settings folder of Claude Code, Codex or OpenCode",
        ));
    }
    let rows = hooks.iter().map(|hook| {
        let file = broker::short_folder(&hook.file.to_string_lossy());
        let state = toon_string(&without_os_code(&hook.state));
        format!("  {},{},{state}\n", hook.app, toon_string(&file))
    });
    let mut text = format!("hooks[{}]{{app,file,state}}:\n", hooks.len());
    text.extend(rows);
    if hooks.iter().any(|hook| hook.failed) {
        let next = "Show the User the failed files. When they can be written, run \
                    `envault axi setup` again";
        return fail(1, &text, "not every hook was written", &[next]);
    }
    let mut help = Vec::new();
    if hooks
        .iter()
        .any(|hook| hook.app == hooks::CODEX && hook.is_changed())
    {
        help.push("Ask the User to run `/hooks` in Codex and to trust the hook".to_owned());
    }
    if let Some(path) = codex_without_hooks {
        let path = broker::short_folder(&path.to_string_lossy());
        help.push(format!(
            "Codex ignores hooks until the User removes `hooks = false` from {path}"
        ));
    }
    if !help.is_empty() {
        text.push_str(&help_line(
            &help.iter().map(String::as_str).collect::<Vec<_>>(),
        ));
    }
    cli::print(&text)?;
    Ok(0)
}

fn list() -> Result<u8> {
    let names = match client::request(&Request::List)? {
        Reply::Names(names) => names,
        Reply::AllBlocked => {
            let help = help_line(&[ASK_FOR_SECRET]);
            cli::print(&format!(
                "vault: unlocked\nsecrets: 0 secrets that a command may use\n{help}"
            ))?;
            return Ok(0);
        }
        Reply::Need(Need::Unlock) => {
            let unlock = "Ask the User to run `envault unlock` in a terminal to see the names";
            let problem = "the locked vault hides the secret names";
            return fail(
                error::NEEDS_FIX,
                "vault: locked\n",
                problem,
                &[RUN_LOCKED, unlock],
            );
        }
        _ => return Err(Error::version_mismatch()),
    };
    let (secrets, help) = if names.is_empty() {
        (
            "secrets: 0 secrets in the vault\n".to_owned(),
            ASK_FOR_SECRET,
        )
    } else {
        let rows = names
            .iter()
            .map(|(name, mode)| format!("  {},{}\n", toon_string(name), mode.name()));
        let header = format!("secrets[{}]{{name,mode}}:\n", names.len());
        (header + &rows.collect::<String>(), RUN)
    };
    cli::print(&format!("vault: unlocked\n{secrets}{}", help_line(&[help])))?;
    Ok(0)
}

fn run_command(command: &[OsString], secrets: Vec<String>, user_umask: FileMode) -> Result<u8> {
    let values = client::run(command.to_vec(), secrets, |asked| {
        let waiting = format!(
            "for the User to allow {} in a dialog. If they see none, ask them to run `envault \
             approve` in a terminal",
            asked.join(", ")
        );
        eprintln!("waiting: {}", toon_string(&waiting));
    })?;
    child::run(command, &values, user_umask, child::Masking::Always)
}

fn advice(code: u8) -> Result<String> {
    Ok(match code {
        error::UNREACHABLE => format!(
            "Show the User this error. In a sandbox, ask for access to {}",
            broker::short_folder(&files::socket_path()?.to_string_lossy())
        ),
        error::STILL_WAITING => "Tell the User that a request is open, then run the same command \
                                 in the same folder again"
            .into(),
        error::REFUSED => "Stop and ask the User. If they want to allow it, they run `envault \
                           approve` in a terminal and you run the same command again"
            .into(),
        error::NEEDS_FIX => format!("Missing secret? {ASK_FOR_SECRET}"),
        error::CANNOT_START | error::NOT_FOUND => {
            "Check the program name after `--`, then run the command again".into()
        }
        _ => "Show the User this error".into(),
    })
}

fn without_os_code(message: &str) -> String {
    let parts = message.split_once(" (os error ");
    let parts = parts.and_then(|(start, rest)| Some((start, rest.split_once(')')?.1)));
    parts.map_or(message.to_owned(), |(start, end)| format!("{start}{end}"))
}

fn fail(code: u8, state: &str, problem: &str, help: &[&str]) -> Result<u8> {
    let problem = toon_string(problem);
    cli::print(&format!("{state}error: {problem}\n{}", help_line(help)))?;
    Ok(code)
}

fn help_line(steps: &[&str]) -> String {
    let quoted: Vec<_> = steps.iter().map(|step| toon_string(step)).collect();
    format!("help[{}]: {}\n", steps.len(), quoted.join(","))
}

fn toon_string(text: &str) -> String {
    let is_plain = !text.is_empty()
        && text.trim() == text
        && !text.starts_with(['-', '#'])
        && !text.contains([',', ':', '"', '\\', '[', ']', '{', '}'])
        && !text.contains(|c: char| c < ' ')
        && !["true", "false", "null"].contains(&text)
        && text.parse::<f64>().is_err();
    if is_plain {
        return text.to_owned();
    }
    let escaped = text.chars().map(|character| match character {
        '"' | '\\' => format!("\\{character}"),
        '\n' => "\\n".into(),
        '\r' => "\\r".into(),
        '\t' => "\\t".into(),
        c if c < ' ' => format!("\\u{:04x}", c as u32),
        c => c.into(),
    });
    format!("\"{}\"", escaped.collect::<String>())
}
