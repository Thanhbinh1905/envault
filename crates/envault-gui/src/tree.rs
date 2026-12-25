//! Secret names as a tree of prefixes.

use std::{collections::BTreeMap, rc::Rc};

use envault::vault::{DEFAULT_PREFIX, Mode};

pub struct Node {
    /// `prod/` or `COOKIE`
    pub name: String,
    /// `acme/prod/` or `acme/prod/COOKIE`
    pub path: String,
    pub kind: Kind,
}

pub enum Kind {
    Secret(Mode),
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

/// `default/` comes first, then the prefixes from A to Z. A prefix that holds only one other
/// prefix shares its row, as in `media/r2/`.
pub fn build(secrets: &[(String, Mode)]) -> Vec<Rc<Node>> {
    let mut root = Level::default();
    for (path, mode) in secrets {
        let mut level = &mut root;
        let mut rest = path.as_str();
        while let Some((part, after)) = rest.split_once('/') {
            level = level.prefixes.entry(part.to_owned()).or_default();
            rest = after;
        }
        level.secrets.insert(rest.to_owned(), *mode);
    }
    let mut nodes = nodes(root, "");
    if let Some(at) = nodes.iter().position(|node| {
        node.path.split('/').next() == Some(DEFAULT_PREFIX) && node.path.contains('/')
    }) {
        nodes[..=at].rotate_right(1);
    }
    nodes
}

fn nodes(level: Level, path: &str) -> Vec<Rc<Node>> {
    let mut nodes = Vec::new();
    for (part, mut level) in level.prefixes {
        let mut name = format!("{part}/");
        while level.secrets.is_empty() && level.prefixes.len() == 1 {
            let Some((part, only)) = level.prefixes.pop_first() else {
                break;
            };
            name.push_str(&format!("{part}/"));
            level = only;
        }
        let path = format!("{path}{name}");
        let nodes_below = self::nodes(level, &path);
        let count = nodes_below.iter().map(|node| node.count()).sum();
        nodes.push(Rc::new(Node {
            name,
            path,
            kind: Kind::Prefix {
                nodes: nodes_below,
                count,
            },
        }));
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
    let found = secrets
        .iter()
        .filter(|(path, _)| path.to_lowercase().contains(&wanted));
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
            Kind::Prefix { count, .. } => *count,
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
                Kind::Prefix { nodes, count } => {
                    format!(" {count}\n{}", outline(nodes, depth + 1))
                }
            };
            format!("{}{}{below}\n", " ".repeat(depth), node.name)
        };
        nodes
            .iter()
            .map(line)
            .collect::<String>()
            .replace("\n\n", "\n")
    }

    #[test]
    fn puts_default_first_and_joins_lonely_prefixes() {
        let names = [
            "acme/DSN",
            "acme/prod/COOKIE",
            "acme/prod/TOKEN",
            "default/ONE",
            "media/r2/eu/KEY",
        ];
        let secrets = names.map(|name| (name.to_owned(), Mode::Always));
        assert_eq!(
            outline(&build(&secrets), 0),
            "default/ 1\n ONE\nacme/ 3\n prod/ 2\n  COOKIE\n  TOKEN\n DSN\nmedia/r2/eu/ 1\n KEY\n"
        );
    }
}
