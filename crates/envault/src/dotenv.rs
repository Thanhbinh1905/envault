use std::{collections::BTreeSet, path::Path};

use zeroize::Zeroizing;

use crate::{
    error::{Error, Result},
    files,
    ipc::Secret,
};

pub fn read(path: &Path) -> Result<Vec<(String, Secret)>> {
    let bytes = files::read(path).map_err(|error| Error::file("read", path, error))?;
    let bytes = Zeroizing::new(bytes);
    let in_file = |problem| Error::needs_fix(format!("{}: {problem}", path.display()));
    let text = std::str::from_utf8(&bytes).map_err(|_| in_file("not UTF-8 text".to_owned()))?;
    parse(text).map_err(|error| in_file(error.message))
}

/// Reads values literally: `$NAME` is not expanded. A quoted value may span lines.
pub fn parse(text: &str) -> Result<Vec<(String, Secret)>> {
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut entries = Vec::new();
    let mut names = BTreeSet::new();
    while !rest.is_empty() {
        let line = 1 + text[..text.len() - rest.len()].matches('\n').count();
        let fail = |problem: &str| Error::needs_fix(format!("line {line}: {problem}"));
        let (first, after) = rest.split_once('\n').unwrap_or((rest, ""));
        let trimmed = first.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            rest = after;
            continue;
        }
        let (left, _) = first
            .split_once('=')
            .ok_or_else(|| fail("expected NAME=value"))?;
        let name = left.trim();
        let name = name.strip_prefix("export ").unwrap_or(name).trim();
        if !is_variable(name) {
            return Err(fail("the name before `=` is not a variable name"));
        }
        if !names.insert(name.to_owned()) {
            return Err(fail(&format!("{name} is set twice")));
        }
        let (value, after) = value(&rest[left.len() + 1..]).map_err(fail)?;
        entries.push((name.to_owned(), value));
        rest = after;
    }
    Ok(entries)
}

pub fn is_variable(name: &str) -> bool {
    name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && name.bytes().next().is_some_and(|b| !b.is_ascii_digit())
}

fn value(raw: &str) -> std::result::Result<(Secret, &str), &'static str> {
    let start = raw.trim_start_matches([' ', '\t']);
    let (value, after) = if let Some(quoted) = start.strip_prefix('"') {
        double_quoted(quoted)?
    } else if let Some(quoted) = start.strip_prefix('\'') {
        let (value, after) = quoted.split_once('\'').ok_or("the quote never closes")?;
        (Zeroizing::new(value.to_owned()), after)
    } else {
        let (line, after) = start.split_once('\n').unwrap_or((start, ""));
        let comment = line
            .match_indices('#')
            .find(|(at, _)| line[..*at].ends_with([' ', '\t']) || (*at == 0 && start != raw));
        let value = comment.map_or(line, |(at, _)| &line[..at]);
        return Ok((Zeroizing::new(value.trim().to_owned()), after));
    };
    let (tail, after) = after.split_once('\n').unwrap_or((after, ""));
    let tail = tail.trim();
    if !tail.is_empty() && !tail.starts_with('#') {
        return Err("there is text after the closing quote");
    }
    Ok((value, after))
}

fn double_quoted(quoted: &str) -> std::result::Result<(Secret, &str), &'static str> {
    let mut value = Zeroizing::new(String::with_capacity(quoted.len()));
    let mut characters = quoted.char_indices();
    while let Some((at, character)) = characters.next() {
        match character {
            '"' => return Ok((value, &quoted[at + 1..])),
            '\\' => value.push(match characters.next().map(|(_, escaped)| escaped) {
                Some('n') => '\n',
                Some('r') => '\r',
                Some('t') => '\t',
                Some(same @ ('\\' | '"' | '$')) => same,
                _ => return Err("unknown escape. Use single quotes to keep a backslash"),
            }),
            other => value.push(other),
        }
    }
    Err("the quote never closes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Vec<(String, String)> {
        let entries = parse(text).unwrap();
        entries
            .into_iter()
            .map(|(name, value)| (name, value.to_string()))
            .collect()
    }

    #[test]
    fn reads_the_forms_that_env_files_use() {
        let text = "\u{feff}# comment\r\nexport TOKEN=literal-$HOME # note\r\n\n HASH = a#b\n\
                    EMPTY=\nNOTE= # none\nLINES=\"one\\ntwo\nthree\" # note\nRAW='a\\n\"b'\nLAST=\"end\"";
        let expected = [
            ("TOKEN", "literal-$HOME"),
            ("HASH", "a#b"),
            ("EMPTY", ""),
            ("NOTE", ""),
            ("LINES", "one\ntwo\nthree"),
            ("RAW", "a\\n\"b"),
            ("LAST", "end"),
        ];
        assert_eq!(
            parsed(text),
            expected.map(|(name, value)| (name.to_owned(), value.to_owned()))
        );
    }

    #[test]
    fn names_the_line_of_a_mistake_and_not_its_text() {
        for (text, line) in [
            ("A=1\nsecret text", "line 2"),
            ("A=\"1\n2\"\nA=3", "line 3"),
            ("1A=x", "line 1"),
            ("A=\"never closed\nB=2", "line 1"),
            ("A='x' y", "line 1"),
            ("A=\"\\x\"", "line 1"),
        ] {
            let message = parse(text).unwrap_err().message;
            assert!(message.starts_with(line), "{text:?}: {message}");
            assert!(!message.contains("secret"), "{message}");
        }
    }
}
