//! Secret names as a tree of prefixes.

use std::{collections::BTreeMap, rc::Rc};

use envault::{
    ipc::SyncState,
    vault::{DEFAULT_PREFIX, Mode},
};

pub struct Node {
    /// `prod/` or `COOKIE`
    pub name: String,
    /// `acme/prod/` or `acme/prod/COOKIE`
    pub path: String,
    pub kind: Kind,
}

pub enum Kind {
    Secret(Mode),
    /// The top level once a server vault is connected. This computer has no state.
    Vault {
        state: Option<SyncState>,
        nodes: Vec<Rc<Node>>,
        count: usize,
    },
    Prefix {
        nodes: Vec<Rc<Node>>,
        /// The number of secrets at every level below.
        count: usize,
    },
}

#[derive(Default)]
struct Level {
    prefixes: BTreeMap<String, Level>,
    secrets: BTreeMap<String, Mode>,
}

impl Node {
    pub fn children(&self) -> Option<&[Rc<Node>]> {
        match &self.kind {
            Kind::Secret(_) => None,
            // An empty vault has nothing to open.
            Kind::Vault { nodes, .. } | Kind::Prefix { nodes, .. } => (!nodes.is_empty()).then_some(nodes),
        }
    }
}

/// This computer first, then each server vault with its names shown without the vault's. An item
/// keeps a row of its own, also without secrets.
pub fn vaults(secrets: &[(String, Mode)], items: &[&str], servers: &[(String, SyncState)]) -> Vec<Rc<Node>> {
    if servers.is_empty() {
        return below(secrets, items, "");
    }
    let server_of = |path: &str| servers.iter().find(|(name, _)| path.split('/').next() == Some(name));
    let local: Vec<_> = secrets.iter().filter(|(path, _)| server_of(path).is_none()).cloned().collect();
    let vault = |name: &str, path: String, state, nodes: Vec<Rc<Node>>| {
        let count = nodes.iter().map(|node| node.count()).sum();
        Rc::new(Node { name: name.to_owned(), path, kind: Kind::Vault { state, nodes, count } })
    };
    let is_local = |item: &&&str| server_of(item).is_none();
    let mine: Vec<_> = items.iter().filter(is_local).copied().collect();
    let this = vault("This computer", String::new(), None, below(&local, &mine, ""));
    let others = servers.iter().map(|(name, state)| {
        let path = format!("{name}/");
        let nodes = below(secrets, items, &path);
        vault(name, path, Some(*state), nodes)
    });
    std::iter::once(this).chain(others).collect()
}

#[cfg(test)]
fn build(secrets: &[(String, Mode)]) -> Vec<Rc<Node>> {
    below(secrets, &[], "")
}

/// The names below `top`. `default/` comes first, then the prefixes from A to Z. A prefix that
/// holds only one other prefix shares its row, as in `media/r2/`.
fn below(secrets: &[(String, Mode)], items: &[&str], top: &str) -> Vec<Rc<Node>> {
    let mut root = Level::default();
    for (path, mode) in secrets {
        let Some(mut rest) = path.strip_prefix(top) else { continue };
        let mut level = &mut root;
        while let Some((part, after)) = rest.split_once('/') {
            level = level.prefixes.entry(part.to_owned()).or_default();
            rest = after;
        }
        level.secrets.insert(rest.to_owned(), *mode);
    }
    for rest in items.iter().filter_map(|item| item.strip_prefix(top)) {
        rest.split('/').fold(&mut root, |level, part| level.prefixes.entry(part.to_owned()).or_default());
    }
    let mut nodes = nodes(root, items, top);
    let is_default = |node: &Rc<Node>| matches!(node.kind, Kind::Prefix { .. }) && node.name.split('/').next() == Some(DEFAULT_PREFIX);
    if let Some(at) = nodes.iter().position(is_default) {
        nodes[..=at].rotate_right(1);
    }
    nodes
}

fn nodes(level: Level, items: &[&str], path: &str) -> Vec<Rc<Node>> {
    let mut nodes = Vec::new();
    for (part, mut level) in level.prefixes {
        let mut name = format!("{part}/");
        while level.secrets.is_empty() && level.prefixes.len() == 1 && !items.contains(&format!("{path}{name}").trim_end_matches('/')) {
            let Some((part, only)) = level.prefixes.pop_first() else {
                break;
            };
            name.push_str(&format!("{part}/"));
            level = only;
        }
        let path = format!("{path}{name}");
        let nodes_below = self::nodes(level, items, &path);
        let count = nodes_below.iter().map(|node| node.count()).sum();
        nodes.push(Rc::new(Node { name, path, kind: Kind::Prefix { nodes: nodes_below, count } }));
    }
    nodes.extend(level.secrets.into_iter().map(|(name, mode)| {
        let path = format!("{path}{name}");
        let kind = Kind::Secret(mode);
        Rc::new(Node { name, path, kind })
    }));
    nodes
}

/// The secrets whose full name contains `wanted`, without prefixes.
pub fn find(secrets: &[(String, Mode)], wanted: &str) -> Vec<Rc<Node>> {
    let wanted = wanted.to_lowercase();
    let found = secrets.iter().filter(|(path, _)| path.to_lowercase().contains(&wanted));
    found
        .map(|(path, mode)| {
            let name = envault::vault::split_name(path).1.to_owned();
            let kind = Kind::Secret(*mode);
            let path = path.clone();
            Rc::new(Node { name, path, kind })
        })
        .collect()
}

impl Node {
    fn count(&self) -> usize {
        match &self.kind {
            Kind::Secret(_) => 1,
            Kind::Vault { count, .. } | Kind::Prefix { count, .. } => *count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outline(nodes: &[Rc<Node>], depth: usize) -> String {
        let line = |node: &Rc<Node>| {
            let below = match &node.kind {
                Kind::Secret(_) => String::new(),
                Kind::Vault { nodes, count, .. } | Kind::Prefix { nodes, count } => {
                    format!(" {count}\n{}", outline(nodes, depth + 1))
                }
            };
            format!("{}{}{below}\n", " ".repeat(depth), node.name)
        };
        nodes.iter().map(line).collect::<String>().replace("\n\n", "\n")
    }

    #[test]
    fn puts_default_first_and_joins_lonely_prefixes() {
        let names = ["acme/DSN", "acme/prod/COOKIE", "acme/prod/TOKEN", "default/ONE", "media/r2/eu/KEY"];
        let secrets = names.map(|name| (name.to_owned(), Mode::Always));
        assert_eq!(outline(&build(&secrets), 0), "default/ 1\n ONE\nacme/ 3\n prod/ 2\n  COOKIE\n  TOKEN\n DSN\nmedia/r2/eu/ 1\n KEY\n");
    }
}
