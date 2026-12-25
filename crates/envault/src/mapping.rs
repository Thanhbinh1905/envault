use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{
    dotenv,
    error::{Error, Result},
    vault,
};

/// A secret and the environment variable that a command gets it in.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Mapping {
    pub secret: String,
    pub variable: String,
}

impl Mapping {
    /// The variable is the last part of the secret name.
    pub fn plain(secret: &str) -> Self {
        Self {
            secret: secret.to_owned(),
            variable: vault::split_name(secret).1.to_owned(),
        }
    }

    pub fn is_plain(&self) -> bool {
        vault::split_name(&self.secret).1 == self.variable
    }

    pub fn check_variables(mappings: &[Self]) -> Result<()> {
        for (at, mapping) in mappings.iter().enumerate() {
            let twin = mappings[..at]
                .iter()
                .find(|earlier| earlier.variable == mapping.variable);
            if let Some(twin) = twin {
                return Err(Error::needs_fix(format!(
                    "{} would be set twice, from {} and {}",
                    mapping.variable, twin.secret, mapping.secret
                )));
            }
        }
        Ok(())
    }
}

impl fmt::Display for Mapping {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        write!(formatter, "{} <- {}", self.variable, self.secret)
    }
}

/// What `envault.toml` or `run -s` asks for.
#[derive(Clone, PartialEq, Eq)]
pub enum Entry {
    /// `[VAR=]<secret>`
    One(Mapping),
    /// `<prefix>/*`: every secret directly in the prefix. Only an open vault knows the names.
    All(String),
}

impl Entry {
    pub fn parse_list<'a>(entries: impl IntoIterator<Item = &'a str>) -> Result<Vec<Self>> {
        let entries = entries.into_iter().map(Self::parse);
        let entries = entries.collect::<Result<Vec<_>>>()?;
        let mappings: Vec<_> = entries.iter().filter_map(Self::mapping).cloned().collect();
        Mapping::check_variables(&mappings)?;
        Ok(entries)
    }

    fn parse(entry: &str) -> Result<Self> {
        let (variable, secret) = match entry.split_once('=') {
            Some((variable, secret)) => (Some(variable), secret),
            None => (None, entry),
        };
        let secret = vault::full_name(secret);
        if let (prefix, "*") = vault::split_name(&secret) {
            vault::check_prefix(prefix)?;
            if variable.is_some() {
                return Err(Error::needs_fix(format!(
                    "{entry:?} gives many secrets one variable. Use {secret:?} without a variable."
                )));
            }
            return Ok(Self::All(prefix.to_owned()));
        }
        vault::check_name(&secret)?;
        let mut mapping = Mapping::plain(&secret);
        if let Some(variable) = variable {
            if !dotenv::is_variable(variable) {
                return Err(Error::needs_fix(format!(
                    "{variable:?} is not a variable name. Use <VAR>=<prefix>/<NAME>."
                )));
            }
            mapping.variable = variable.to_owned();
        }
        Ok(Self::One(mapping))
    }

    pub fn mapping(&self) -> Option<&Mapping> {
        match self {
            Self::One(mapping) => Some(mapping),
            Self::All(_) => None,
        }
    }

    pub fn prefix(&self) -> &str {
        match self {
            Self::One(mapping) => vault::split_name(&mapping.secret).0,
            Self::All(prefix) => prefix,
        }
    }

    pub fn covers(&self, secret: &str) -> bool {
        match self {
            Self::One(mapping) => mapping.secret == secret,
            Self::All(prefix) => vault::split_name(secret).0 == prefix,
        }
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::One(mapping) => mapping.fmt(formatter),
            Self::All(prefix) => write!(formatter, "{prefix}/*"),
        }
    }
}
