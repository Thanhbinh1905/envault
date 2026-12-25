use std::{
    fs::File,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};

use toml_edit::{Array, DocumentMut, Item, RawString, Value, value};

use crate::{
    error::{Error, Result},
    files,
    mapping::{Entry, Mapping},
    vault,
};

pub const FILE: &str = "envault.toml";

/// `envault.toml`: `secrets = ["shop/STRIPE_KEY", "VAR=shop/OTHER_KEY", "acme/prod/*"]`.
/// Edits keep comments and layout.
#[derive(Default)]
pub struct Manifest {
    document: DocumentMut,
    pub entries: Vec<Entry>,
}

impl Manifest {
    pub fn read(folder: &Path) -> Result<Option<Self>> {
        files::read_optional(&folder.join(FILE))?
            .map(|bytes| Self::parse(&bytes))
            .transpose()
    }

    /// Reads through the descriptor, so the path in a client's sandbox does not matter.
    pub fn read_in(folder: &File) -> Result<Self> {
        Self::read(&descriptor_path(folder))?.ok_or_else(|| {
            Error::needs_fix(format!(
                "this folder has no {FILE}. `envault import .env` writes one, and \
                 `envault run -s <secret>` works without it."
            ))
        })
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        let invalid = |problem: String| Error::needs_fix(format!("{FILE}: {problem}"));
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("not UTF-8 text".into()))?;
        let document: DocumentMut = text
            .parse()
            .map_err(|error: toml_edit::TomlError| invalid(error.message().to_owned()))?;
        if let Some((key, _)) = document.iter().find(|(key, _)| *key != "secrets") {
            return Err(invalid(format!("unknown key {key:?}")));
        }
        let entries = document
            .get("secrets")
            .and_then(Item::as_array)
            .and_then(|array| {
                let entries = array.iter().map(Value::as_str);
                entries.collect::<Option<Vec<_>>>()
            })
            .ok_or_else(|| invalid("needs `secrets = [\"<prefix>/<NAME>\"]`".into()))?;
        let entries = Entry::parse_list(entries).map_err(|error| invalid(error.message))?;
        Ok(Self { document, entries })
    }

    pub fn add(&mut self, names: &[String]) -> Result<()> {
        let array = self
            .document
            .entry("secrets")
            .or_insert_with(|| value(Array::new()))
            .as_array_mut()
            .ok_or_else(|| Error::needs_fix(format!("{FILE}: `secrets` is not a list")))?;
        let new: Vec<_> = names
            .iter()
            .filter(|name| !self.entries.iter().any(|entry| entry.covers(name)))
            .cloned()
            .collect();
        if new.is_empty() {
            return Ok(());
        }
        let raw =
            |text: Option<&RawString>| text.and_then(RawString::as_str).unwrap_or("").to_owned();
        let trailing = raw(Some(array.trailing()));
        let mut comments = String::new();
        if let Some(last) = array.iter_mut().last() {
            comments = raw(last.decor().suffix());
            last.decor_mut().set_suffix("");
        }
        comments.push_str(&trailing);
        for name in &new {
            let prefix = format!("{}\n    ", comments.trim_end());
            array.push_formatted(Value::from(name).decorated(prefix, ""));
            comments.clear();
        }
        array.set_trailing_comma(true);
        array.set_trailing("\n");
        let new = new.iter().map(|name| Entry::One(Mapping::plain(name)));
        self.entries.extend(new);
        let mappings = self.entries.iter().filter_map(Entry::mapping);
        Mapping::check_variables(&mappings.cloned().collect::<Vec<_>>())
            .map_err(|error| Error::needs_fix(format!("{FILE}: {}", error.message)))
    }

    /// The prefix of this project, when the file names one besides the shared ones.
    pub fn prefix(&self) -> Option<String> {
        let mut prefixes = self
            .prefixes()
            .filter(|prefix| !["common", vault::DEFAULT_PREFIX].contains(prefix));
        let first = prefixes.next()?;
        prefixes
            .all(|prefix| prefix == first)
            .then(|| first.to_owned())
    }

    pub fn uses(&self, prefix: &str) -> bool {
        self.prefixes().any(|used| used == prefix)
    }

    fn prefixes(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(Entry::prefix)
    }

    pub fn text(&self) -> String {
        self.document.to_string()
    }
}

pub fn descriptor_path(folder: &File) -> PathBuf {
    format!("/proc/self/fd/{}", folder.as_raw_fd()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_comments_of_a_list_that_grows() {
        for (before, after) in [
            (
                "secrets = [\n    \"shop/A\", # payment key\n    # end\n]\n",
                "secrets = [\n    \"shop/A\", # payment key\n    # end\n    \"shop/B\",\n]\n",
            ),
            (
                "secrets = [\n    \"shop/A\" # payment key\n]\n",
                "secrets = [\n    \"shop/A\", # payment key\n    \"shop/B\",\n]\n",
            ),
            (
                "secrets = [\"shop/A\"]\n",
                "secrets = [\"shop/A\",\n    \"shop/B\",\n]\n",
            ),
        ] {
            let mut manifest = Manifest::parse(before.as_bytes()).unwrap();
            manifest.add(&["shop/B".to_owned()]).unwrap();
            assert_eq!(manifest.text(), after);
        }
    }
}
