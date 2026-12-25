//! Breaks a question into lines, because the dialogs clip long words and have no scroll bar.

use crate::ipc::{Question, show_command};

/// The text width of a GNOME Shell password dialog, 28 em less its padding.
const LINE_PIXELS: usize = 360;
/// Three headings and two blank lines.
const FIXED_LINES: usize = 5;
const COMMAND_LINES: usize = 8;
/// The start of a cut command, the note about hidden characters, and its end.
const CUT_COMMAND_LINES: usize = 3;

pub struct Layout {
    pub heading: String,
    pub names: String,
    pub folder: String,
    pub command: String,
    /// The number of hidden characters after `command`, and the end of the command.
    pub cut: Option<(usize, String)>,
}

impl Layout {
    /// Returns `None` when the names and the folder do not fit: they are never cut.
    pub fn new(question: &Question, max_lines: usize) -> Option<Self> {
        let heading = if question.unresolved.is_empty() {
            format!("Secrets ({})", question.secrets.len())
        } else {
            "Secrets".to_owned()
        };
        let lines = question.lines();
        let names = lines.iter().flat_map(|line| wrap(line)).collect();
        Self::fit(question, max_lines, heading.clone(), names).or_else(|| {
            let short = question.secrets.iter().map(|mapping| {
                if mapping.is_plain() {
                    mapping.secret.clone()
                } else {
                    mapping.to_string()
                }
            });
            let short = short.chain(question.unresolved.iter().cloned());
            let names = wrap(&short.collect::<Vec<_>>().join(", "));
            let heading = format!("{heading}, variable after the last /");
            Self::fit(question, max_lines, heading, names)
        })
    }

    fn fit(
        question: &Question,
        max_lines: usize,
        heading: String,
        names: Vec<String>,
    ) -> Option<Self> {
        let folder = wrap(&question.folder);
        let command = wrap(&show_command(&question.command));
        let left = max_lines.checked_sub(FIXED_LINES + names.len() + folder.len())?;
        let limit = left.min(COMMAND_LINES);
        if limit < command.len().min(CUT_COMMAND_LINES) {
            return None;
        }
        let (command, cut) = if command.len() <= limit {
            (command.join("\n"), None)
        } else {
            let shown = limit - 1;
            let (start, rest) = command.split_at(shown.div_ceil(2));
            let (hidden, end) = rest.split_at(rest.len() - shown / 2);
            let hidden = hidden.iter().map(|line| line.chars().count()).sum();
            (start.join("\n"), Some((hidden, end.join("\n"))))
        };
        Some(Self {
            heading,
            names: names.join("\n"),
            folder: folder.join("\n"),
            command,
            cut,
        })
    }

    pub fn plain(&self) -> String {
        let end = self.cut.as_ref().map_or(String::new(), |(hidden, end)| {
            format!("\n[{hidden} characters hidden]\n{end}")
        });
        format!(
            "{}\n{}\n\nFolder\n{}\n\nCommand\n{}{end}",
            self.heading, self.names, self.folder, self.command
        )
    }
}

/// Breaks at spaces, and inside a word that is wider than a line.
fn wrap(text: &str) -> Vec<String> {
    let mut lines = vec![String::new()];
    let mut used = 0;
    for word in text.split_inclusive(' ') {
        let width = pixels(word.trim_end_matches(' '));
        if used > 0 && used + width > LINE_PIXELS {
            lines.push(String::new());
            used = 0;
        }
        for character in word.chars() {
            let width = advance(character);
            if character != ' ' && used + width > LINE_PIXELS {
                lines.push(String::new());
                used = 0;
            }
            if let Some(line) = lines.last_mut() {
                line.push(character);
            }
            used += width;
        }
    }
    lines
}

fn pixels(text: &str) -> usize {
    text.chars().map(advance).sum()
}

/// An upper estimate for the 11 pt interface font of GNOME.
fn advance(character: char) -> usize {
    match character {
        'M' | 'W' | 'm' | 'w' | '@' | '%' => 15,
        'A'..='Z' | '#' | '&' | '+' | '<' | '=' | '>' | '~' => 11,
        ' '..='~' => 9,
        _ => 20,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapping::Mapping;

    fn layout(names: usize, command: &str) -> Option<Layout> {
        let question = Question {
            id: 1,
            folder: "~/shop".into(),
            command: vec!["curl".into(), command.into()],
            secrets: (0..names)
                .map(|n| Mapping::plain(&format!("shop/SERVICE_KEY_{n}")))
                .collect(),
            unresolved: Vec::new(),
            denied: false,
        };
        Layout::new(&question, 26)
    }

    #[test]
    fn wraps_long_words_and_hides_only_the_middle_of_the_command() {
        let command = format!("A{}Z", "x".repeat(2000));
        let layout = layout(12, &command).unwrap();
        let text = layout.plain();
        assert!(text.lines().count() <= 26, "{text}");
        assert!(text.lines().all(|line| pixels(line) <= LINE_PIXELS + 9));
        assert!(text.contains("shop/SERVICE_KEY_11"), "{text}");
        let (hidden, end) = layout.cut.unwrap();
        assert!(layout.command.starts_with("curl ") && end.ends_with('Z'));
        let shown = layout.command.replace('\n', "").len() + end.replace('\n', "").len();
        assert_eq!(shown + hidden, "curl ".len() + command.len());
    }

    #[test]
    fn refuses_names_that_do_not_fit() {
        assert!(layout(17, "x").is_some());
        assert!(layout(40, "x").is_none());
    }
}
