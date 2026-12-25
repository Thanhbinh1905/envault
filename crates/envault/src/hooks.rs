//! `envault axi setup`: hooks that show `envault axi` to an agent when its session starts.

use std::{
    env,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
};

use nix::sys::stat::{Mode as FileMode, umask};
use serde_json::{Value, json};
use toml_edit::DocumentMut;

use crate::{
    error::{Error, Result},
    files,
    ipc::show_command,
};

/// A daemon that does not answer must not hold up a session.
const TIMEOUT_SECONDS: u32 = 10;
const PLUGIN_MARK: &str = "// Written by `envault axi setup`.";

pub const CODEX: &str = "Codex";
pub const NOT_FOUND: &str = "app not found";

#[derive(Clone, Copy)]
enum App {
    ClaudeCode,
    Codex,
    OpenCode,
}

pub struct Hook {
    pub app: &'static str,
    pub file: PathBuf,
    pub state: String,
    pub failed: bool,
}

impl Hook {
    pub fn is_changed(&self) -> bool {
        ["added", "updated"].contains(&self.state.as_str())
    }
}

impl App {
    fn name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => CODEX,
            Self::OpenCode => "OpenCode",
        }
    }

    fn folder(self) -> Result<PathBuf> {
        let (variable, inside, default) = match self {
            Self::ClaudeCode => ("CLAUDE_CONFIG_DIR", "", ".claude"),
            Self::Codex => ("CODEX_HOME", "", ".codex"),
            Self::OpenCode => ("XDG_CONFIG_HOME", "opencode", ".config/opencode"),
        };
        match env::var_os(variable).map(PathBuf::from) {
            Some(folder) if folder.is_absolute() => Ok(folder.join(inside)),
            _ => Ok(files::home()?.join(default)),
        }
    }

    fn file(self) -> &'static str {
        match self {
            Self::ClaudeCode => "settings.json",
            Self::Codex => "hooks.json",
            Self::OpenCode => "plugins/envault.js",
        }
    }
}

/// Changes no file if one of them cannot be read or understood. A failed write is a state.
pub fn setup(user_umask: FileMode) -> Result<Vec<Hook>> {
    let program = program()?;
    let mut hooks = Vec::new();
    let mut changes = Vec::new();
    for app in [App::ClaudeCode, App::Codex, App::OpenCode] {
        let folder = app.folder()?;
        let file = folder.join(app.file());
        let state = if folder.is_dir() {
            let old = files::read_optional(&file)?;
            let change = match app {
                App::OpenCode => plugin(old.as_deref(), &program),
                _ => json_hook(old.as_deref(), &program),
            };
            let (state, new) = change.ok_or_else(|| {
                let file = file.display();
                Error::general(format!(
                    "{file} has content that setup cannot change. No file was changed."
                ))
            })?;
            if let Some(text) = new {
                let target = target(&file).map_err(|error| Error::file("write", &file, error))?;
                changes.push((hooks.len(), target, text));
            }
            state
        } else {
            NOT_FOUND
        };
        hooks.push(Hook {
            app: app.name(),
            file,
            state: state.to_owned(),
            failed: false,
        });
    }
    umask(user_umask);
    for (at, file, text) in changes {
        if let Err(error) = write(&file, &text) {
            hooks[at].state = format!("failed: {error}");
            hooks[at].failed = true;
        }
    }
    Ok(hooks)
}

/// The settings file in which the User turned the hooks of Codex off.
pub fn codex_without_hooks() -> Result<Option<PathBuf>> {
    let path = App::Codex.folder()?.join("config.toml");
    let bytes = files::read_optional(&path)?.unwrap_or_default();
    let config = String::from_utf8_lossy(&bytes).parse::<DocumentMut>();
    let is_off = config.is_ok_and(|config| {
        let hooks = config.get("features").and_then(|table| table.get("hooks"));
        hooks.and_then(|hooks| hooks.as_bool()) == Some(false)
    });
    Ok(is_off.then_some(path))
}

/// The bare name only if `PATH` leads to this program and not to another one.
fn program() -> Result<OsString> {
    let current = env::current_exe()?;
    let folders = env::var_os("PATH").unwrap_or_default();
    let found = env::split_paths(&folders)
        .map(|folder| folder.join("envault"))
        .find(|path| path.is_file())
        .and_then(|path| path.canonicalize().ok());
    if found == Some(current.canonicalize()?) {
        return Ok("envault".into());
    }
    Ok(current.into())
}

/// Returns the state and, for a change, the new text. `None` means that `old` has another form.
fn json_hook(old: Option<&[u8]>, program: &OsString) -> Option<(&'static str, Option<String>)> {
    let command = show_command(&[program.clone(), "axi".into()]);
    let mut settings: Value = match old {
        Some(text) if !text.trim_ascii().is_empty() => serde_json::from_slice(text).ok()?,
        _ => json!({}),
    };
    let hooks = settings.as_object_mut()?.entry("hooks");
    let hooks = hooks.or_insert_with(|| json!({})).as_object_mut()?;
    let groups = hooks.entry("SessionStart").or_insert_with(|| json!([]));
    let groups = groups.as_array_mut()?;
    let own = groups
        .iter_mut()
        .filter_map(|group| group.get_mut("hooks")?.as_array_mut())
        .flatten()
        .filter_map(|hook| hook.get_mut("command"))
        .find(|command| command.as_str().is_some_and(is_own));
    let state = match own {
        Some(own) if *own == command => return Some(("unchanged", None)),
        Some(own) => {
            *own = command.into();
            "updated"
        }
        None => {
            let hook = json!({"type": "command", "command": command, "timeout": TIMEOUT_SECONDS});
            groups.push(json!({"hooks": [hook]}));
            "added"
        }
    };
    Some((state, Some(format!("{settings:#}\n"))))
}

/// Leaves a command that the User wrote around envault, such as one with a variable, as it is.
fn is_own(command: &str) -> bool {
    let program = command.strip_suffix(" axi").unwrap_or_default();
    let quoted = program
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .filter(|path| !path.replace(r"'\''", "").contains('\''));
    let is_word = quoted.is_some() || !program.contains(char::is_whitespace);
    let path = Path::new(quoted.unwrap_or(program));
    is_word && (program == "envault" || path.is_absolute() && path.ends_with("envault"))
}

/// OpenCode has no hook that runs a command, so a plugin adds the text to the system prompt.
fn plugin(old: Option<&[u8]>, program: &OsString) -> Option<(&'static str, Option<String>)> {
    let program = json!(program.to_string_lossy());
    let milliseconds = TIMEOUT_SECONDS * 1000;
    let text = format!(
        r#"{PLUGIN_MARK}
import {{ execFile }} from "node:child_process"

export const Envault = async ({{ directory }}) => {{
  const options = {{ cwd: directory, timeout: {milliseconds} }}
  const view = () =>
    new Promise((resolve) => execFile({program}, ["axi"], options, (_, text) => resolve(text)))
  const views = new Map()
  return {{
    "experimental.chat.system.transform": async ({{ sessionID }}, {{ system }}) => {{
      if (!views.has(sessionID)) views.set(sessionID, view())
      const text = await views.get(sessionID)
      if (text) system.push(text)
    }},
  }}
}}
"#
    );
    match old {
        Some(old) if old == text.as_bytes() => Some(("unchanged", None)),
        Some(old) if old.starts_with(PLUGIN_MARK.as_bytes()) => Some(("updated", Some(text))),
        Some(_) => None,
        None => Some(("added", Some(text))),
    }
}

/// Follows a link, such as one into a dotfiles folder, so that the write does not replace it.
fn target(file: &Path) -> io::Result<PathBuf> {
    if file.is_symlink() {
        return file.canonicalize();
    }
    Ok(file.to_owned())
}

fn write(file: &Path, text: &str) -> io::Result<()> {
    if !file.exists() {
        if let Some(folder) = file.parent() {
            fs::create_dir_all(folder)?;
        }
        return files::replace(file, text.as_bytes());
    }
    let permissions = fs::metadata(file)?.permissions();
    files::replace(file, text.as_bytes())?;
    fs::set_permissions(file, permissions)
}
