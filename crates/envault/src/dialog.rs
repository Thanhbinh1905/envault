use std::{
    io::{self, Read, Write},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::Duration,
};

use zeroize::Zeroizing;

use crate::{
    ipc::{Question, Secret},
    layout::Layout,
};

pub const POLL: Duration = Duration::from_millis(100);
// By default zenity uses exit code 1 for Deny and for a missing display alike.
const DENY: i32 = 10;
const CLOSED: i32 = 11;

/// With the buttons this stays below 1080 pixels at 18 pixels a line.
const ZENITY_LINES: usize = 40;
/// The password dialogs of GNOME Shell have larger text and more controls.
pub const SHELL_LINES: usize = 26;

/// pinentry ends at a line of more than 1000 bytes, with the command name and the line end.
const PINENTRY_BYTES: usize = 980;

pub struct Finished {
    pub status: ExitStatus,
    pub output: Zeroizing<Vec<u8>>,
    pub errors: String,
}

/// Runs a desktop tool, and stops it once `wanted` says that nobody needs the answer.
pub fn run(
    command: &mut Command,
    input: &[u8],
    wanted: &dyn Fn() -> bool,
) -> io::Result<Option<Finished>> {
    // Without a UTF-8 locale zenity rejects arguments with other characters than ASCII.
    let mut child = command
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A tool that ends early reports why through its exit code.
        let _ = stdin.write_all(input);
    }
    let errors = child.stderr.take().map(|mut stderr| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stderr.read_to_end(&mut bytes);
            String::from_utf8_lossy(&bytes).trim().to_owned()
        })
    });
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if !wanted() {
            child.kill()?;
            child.wait()?;
            return Ok(None);
        }
        thread::sleep(POLL);
    };
    let mut output = Zeroizing::new(Vec::with_capacity(4096));
    if let Some(mut stdout) = child.stdout.take() {
        stdout.read_to_end(&mut output)?;
    }
    let errors = errors.and_then(|errors| errors.join().ok());
    Ok(Some(Finished {
        status,
        output,
        errors: errors.unwrap_or_default(),
    }))
}

/// Shows Allow and Deny. `None` means that the dialog gave no answer.
pub fn confirm(question: &Question, wanted: &dyn Fn() -> bool) -> Option<bool> {
    let Some(layout) = Layout::new(question, ZENITY_LINES) else {
        eprintln!("envault: too many secret names for a dialog, use `envault approve`");
        return None;
    };
    let mut zenity = Command::new("zenity");
    zenity
        // zenity_util_return_exit_code() in zenity's src/util.c reads both variables with g_getenv.
        .env("ZENITY_CANCEL", DENY.to_string())
        .env("ZENITY_ESC", CLOSED.to_string())
        .args(["--question", "--modal", "--title=envault"])
        .args(["--ok-label=Allow", "--cancel-label=Deny"])
        .arg("--width=420")
        .arg(format!("--text={}", markup(&layout)));
    match run(&mut zenity, &[], wanted) {
        Ok(Some(finished)) => match finished.status.code() {
            Some(0) => Some(true),
            Some(DENY | CLOSED) => Some(false),
            _ => {
                eprintln!(
                    "envault: zenity showed no dialog ({}): {}",
                    finished.status, finished.errors
                );
                None
            }
        },
        Ok(None) => None,
        Err(error) => {
            eprintln!("envault: cannot run zenity: {error}");
            None
        }
    }
}

fn markup(layout: &Layout) -> String {
    let code = |text: &str| {
        format!(
            "<span font_family=\"monospace\" background=\"#101010\" foreground=\"#e8e8e8\">{}</span>",
            literal(text)
        )
    };
    let end = layout.cut.as_ref().map_or(String::new(), |(hidden, end)| {
        format!("\n<i>{hidden} characters hidden</i>\n{}", code(end))
    });
    format!(
        "Allow this command to use these secrets?\n\n<b>{}</b>\n{}\n\n\
         <b>Folder</b>\n{}\n\n<b>Command</b>\n{}{end}",
        layout.heading,
        literal(&layout.names),
        literal(&layout.folder),
        code(&layout.command)
    )
}

/// zenity expands backslash escapes before Pango reads the markup.
fn literal(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\\', "\\\\")
}

/// `None` means that the User cancelled or that the dialog could not be shown.
pub fn master_password(
    question: &Question,
    problem: Option<&str>,
    wanted: &dyn Fn() -> bool,
) -> Option<Secret> {
    let intro = if question.unresolved.is_empty() {
        "The vault is locked. Your master password opens it for this command."
    } else {
        "The vault is locked. Your master password opens it, then a question lists the secrets."
    };
    // The Allow dialog before or after this one has more room and shows every name.
    let description = (0..=SHELL_LINES)
        .rev()
        .filter_map(|lines| Layout::new(question, lines))
        .map(|layout| escape(&format!("{intro}\n\n{}", layout.plain())))
        .find(|description| description.len() <= PINENTRY_BYTES)
        .unwrap_or_else(|| intro.to_owned());
    let mut script =
        format!("SETTITLE envault\nSETDESC {description}\nSETPROMPT Master password:\n");
    if let Some(problem) = problem {
        script.push_str(&format!("SETERROR {}\n", escape(problem)));
    }
    script.push_str("GETPIN\nBYE\n");
    match run(&mut Command::new("pinentry"), script.as_bytes(), wanted) {
        Ok(Some(finished)) => {
            let password = pin(&finished.output);
            if password.is_none() {
                eprintln!("envault: pinentry gave no password: {}", finished.errors);
            }
            password
        }
        Ok(None) => None,
        Err(error) => {
            eprintln!("envault: cannot run pinentry: {error}");
            None
        }
    }
}

fn escape(text: &str) -> String {
    text.replace('%', "%25")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Finds the data line `D <password>`, where `%XX` stands for one byte.
fn pin(output: &[u8]) -> Option<Secret> {
    let data = output
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"D "))?;
    let mut password = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut rest = data;
    while let [first, after @ ..] = rest {
        rest = after;
        match (first, after) {
            (b'%', [high, low, after @ ..]) => {
                let hex = [*high, *low];
                let hex = std::str::from_utf8(&hex).ok()?;
                password.push(u8::from_str_radix(hex, 16).ok()?);
                rest = after;
            }
            _ => password.push(*first),
        }
    }
    let password = std::str::from_utf8(&password).ok()?;
    Some(Zeroizing::new(password.to_owned()))
}
