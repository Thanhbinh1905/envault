use std::{
    env, fs,
    path::{Path, PathBuf},
};

use crate::{
    dotenv,
    error::{Error, Result},
    files,
    ipc::{Request, Secret},
    popup, vault,
};

const SKILL: &[u8] = include_bytes!("../../../skills/envault/SKILL.md");

#[derive(Clone, Copy)]
pub enum Agent {
    ClaudeCode,
    Codex,
}

impl Agent {
    pub fn detected() -> Result<Vec<Self>> {
        let home = files::home()?;
        let mut agents = Vec::new();
        if home.join(".claude").is_dir() {
            agents.push(Self::ClaudeCode);
        }
        if home.join(".codex").is_dir() || home.join(".agents").is_dir() {
            agents.push(Self::Codex);
        }
        Ok(agents)
    }

    fn skill(self) -> Result<PathBuf> {
        let folder = match self {
            Self::ClaudeCode => ".claude/skills/envault",
            Self::Codex => ".agents/skills/envault",
        };
        Ok(files::home()?.join(folder).join("SKILL.md"))
    }

    pub fn has_skill(self) -> Result<bool> {
        self.skill()?.try_exists().map_err(Error::from)
    }

    pub fn install_skill(self) -> Result<()> {
        write(&self.skill()?, SKILL)
    }
}

fn autostart_entry() -> Result<PathBuf> {
    let config = env::var_os("XDG_CONFIG_HOME")
        .filter(|path| Path::new(path).is_absolute())
        .map_or_else(
            || files::home().map(|home| home.join(".config")),
            |path| Ok(path.into()),
        )?;
    Ok(config.join("autostart/io.github.thanhbinh1905.envault.desktop"))
}

pub fn starts_at_login() -> Result<bool> {
    autostart_entry()?.try_exists().map_err(Error::from)
}

pub fn start_at_login(enabled: bool) -> Result<()> {
    let path = autostart_entry()?;
    if !enabled {
        return files::remove_if_present(&path)
            .map_err(|error| Error::file("remove", &path, error));
    }
    let program = popup::app()?;
    let program = program
        .to_str()
        .filter(|path| !path.contains(['\n', '\r']))
        .ok_or_else(|| Error::needs_fix("the app’s location cannot be used for start at login"))?;
    let mut exec = String::new();
    for ch in program.chars() {
        match ch {
            '\\' => exec.push_str("\\\\\\\\"),
            '"' | '`' | '$' => {
                exec.push_str("\\\\");
                exec.push(ch);
            }
            '%' => exec.push_str("%%"),
            _ => exec.push(ch),
        }
    }
    let entry =
        format!("[Desktop Entry]\nType=Application\nName=envault\nExec=\"{exec}\" --background\n");
    write(&path, entry.as_bytes())
}

pub fn import_dotenv(
    path: &Path,
    prefix: &str,
) -> Result<impl Fn(Option<Secret>) -> Request + use<>> {
    vault::check_prefix(prefix)?;
    let secrets = dotenv::read(path)?
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| (format!("{prefix}/{name}"), value))
        .collect::<std::collections::BTreeMap<_, _>>();
    if secrets.is_empty() {
        return Err(Error::needs_fix("the file has no values to import"));
    }
    Ok(move |password| Request::Import {
        secrets: secrets.clone(),
        prefix_is_chosen: true,
        password,
        new_password: None,
    })
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let folder = path.parent().expect("setup files have a parent");
    fs::create_dir_all(folder).map_err(|error| Error::file("create", folder, error))?;
    files::replace(path, bytes).map_err(|error| Error::file("write", path, error))
}
