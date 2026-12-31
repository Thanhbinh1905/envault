//! User journeys on the built binary, with a real terminal and a socket-activated daemon.

use std::{
    env, fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use age::{Encryptor, scrypt};
use envault::{
    ipc::{self, Reply, Request, Secret},
    vault::Mode,
};

const ENVAULT: &str = env!("CARGO_BIN_EXE_envault");

/// Stands in for zenity, pinentry and pkcheck: records the question, then waits for an answer.
const DESKTOP_TOOL: &str = r#"#!/bin/sh
tool=$(basename "$0")
{ echo "$tool $*"; [ "$tool" != pinentry ] || cat; } > "$HOME/$tool.new"
mv "$HOME/$tool.new" "$HOME/$tool.asked"
until mv "$HOME/$tool.answer" "$HOME/$tool.taken" 2>/dev/null; do sleep 0.02; done
answer=$(cat "$HOME/$tool.taken")
case $tool:$answer in
  zenity:deny) exit "$ZENITY_CANCEL" ;;
  zenity:close) exit "$ZENITY_ESC" ;;
  pinentry:*) echo "OK"; echo "D $answer"; echo "OK" ;;
  *) echo "fake problem" >&2; exit "$answer" ;;
esac
"#;

struct Lab {
    home: PathBuf,
    daemon: Child,
}

impl Lab {
    fn new(name: &str) -> Self {
        let home = env::temp_dir().join(format!("envault-{name}-{}", std::process::id()));
        fs::create_dir_all(home.join(".local/share/envault")).unwrap();
        fs::create_dir(home.join("bin")).unwrap();
        for tool in ["zenity", "pinentry", "pkcheck"] {
            let path = home.join("bin").join(tool);
            fs::write(&path, DESKTOP_TOOL).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let daemon = Self::listen(&home);
        Self { home, daemon }
    }

    /// The copy in `bin/`, if a test made one, so that the daemon finds the app next to itself.
    fn program(home: &Path) -> PathBuf {
        let copy = home.join("bin/envault");
        if copy.exists() { copy } else { ENVAULT.into() }
    }

    /// Outside `TMPDIR`, which can be too long for a Unix socket path.
    fn socket(home: &Path) -> PathBuf {
        Path::new("/tmp")
            .join(home.file_name().unwrap())
            .with_extension("sock")
    }

    /// systemd-socket-activate becomes the daemon at the first connection.
    fn listen(home: &Path) -> Child {
        let socket = Self::socket(home);
        let _ = fs::remove_file(&socket);
        let child = Command::new("systemd-socket-activate")
            .arg("-E")
            .arg(format!("HOME={}", home.display()))
            .arg("-E")
            .arg(format!("PATH={}/bin:/usr/bin:/bin", home.display()))
            .arg("-l")
            .arg(&socket)
            .arg(Self::program(home))
            .arg("_daemon")
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !socket.exists() {
            assert!(start.elapsed() < Duration::from_secs(10), "no socket");
            thread::sleep(Duration::from_millis(20));
        }
        child
    }

    fn kill_daemon(&mut self) {
        self.daemon.kill().unwrap();
        self.daemon.wait().unwrap();
        self.daemon = Self::listen(&self.home);
    }

    fn vault(&self) -> PathBuf {
        self.home.join(".local/share/envault/vault.age")
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env("HOME", &self.home)
            .env("ENVAULT_SOCKET", Self::socket(&self.home))
            .current_dir(&self.home);
        command
    }

    /// Runs without a terminal, as an agent does.
    fn piped(&self, arguments: &str) -> Output {
        self.command(ENVAULT)
            .args(arguments.split(' '))
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// Starts `envault run` without a terminal.
    fn run(&self, script: &str) -> Child {
        self.run_with(&[], script)
    }

    fn run_with(&self, secrets: &[&str], script: &str) -> Child {
        self.command(ENVAULT)
            .arg("run")
            .args(secrets.iter().flat_map(|secret| ["-s", secret]))
            .args(["--", "sh", "-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Waits for the question of a desktop tool, answers it and returns the question.
    fn answer(&self, tool: &str, answer: &str) -> String {
        let asked = self.home.join(format!("{tool}.asked"));
        let start = Instant::now();
        while !asked.exists() {
            assert!(start.elapsed() < Duration::from_secs(20), "no {tool}");
            thread::sleep(Duration::from_millis(20));
        }
        let question = fs::read_to_string(&asked).unwrap();
        fs::remove_file(&asked).unwrap();
        let ready = self.home.join(format!("{tool}.ready"));
        fs::write(&ready, answer).unwrap();
        fs::rename(ready, self.home.join(format!("{tool}.answer"))).unwrap();
        question
    }

    fn import(&self) {
        fs::write(self.home.join(".env"), "TOKEN=sk_test_fake\nPORT=80\n").unwrap();
        self.succeeds(
            "import .env --as shop",
            &["copper-river-maple", "copper-river-maple"],
        );
    }

    fn list(&self) -> String {
        String::from_utf8(self.piped("list").stdout).unwrap()
    }

    /// Runs in a terminal and types one answer at each prompt.
    fn typed(&self, arguments: &str, answers: &[&str]) -> (i32, String) {
        let mut child = self
            .command("script")
            .args(["-qec", &format!("{ENVAULT} {arguments}"), "/dev/null"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut keyboard = child.stdin.take().unwrap();
        let mut screen = child.stdout.take().unwrap();
        let mut answers = answers.iter();
        let mut text = Vec::new();
        let mut byte = [0];
        while screen.read(&mut byte).unwrap() == 1 {
            text.push(byte[0]);
            if text.ends_with(b": ")
                && let Some(answer) = answers.next()
            {
                // The prompt appears just before the terminal stops echoing.
                thread::sleep(Duration::from_millis(100));
                writeln!(keyboard, "{answer}").unwrap();
            }
        }
        let code = child.wait().unwrap().code().unwrap();
        (code, String::from_utf8(text).unwrap())
    }

    fn succeeds(&self, arguments: &str, answers: &[&str]) -> String {
        let (code, screen) = self.typed(arguments, answers);
        assert_eq!(code, 0, "{arguments}: {screen}");
        screen
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        let _ = fs::remove_file(Self::socket(&self.home));
        let _ = fs::remove_dir_all(&self.home);
    }
}

#[test]
fn secrets_survive_a_killed_daemon() {
    let mut lab = Lab::new("kill");
    let screen = lab.succeeds(
        "set shop/KEY",
        &["sk_fake", "copper-river-maple", "copper-river-maple"],
    );
    assert!(!screen.contains("sk_fake"), "{screen}");
    assert_eq!(lab.list(), "shop/KEY  always\n");
    let mode = fs::metadata(lab.vault()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    lab.kill_daemon();
    let locked = lab.piped("list");
    assert_eq!(locked.status.code(), Some(78));
    assert!(String::from_utf8_lossy(&locked.stderr).contains("the vault is locked"));
    assert_eq!(lab.typed("unlock", &["wrong"]).0, 77);
    lab.succeeds("unlock", &["copper-river-maple"]);

    let other_sandbox = lab
        .command(ENVAULT)
        .arg("list")
        .env("XDG_RUNTIME_DIR", "/nonexistent")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(other_sandbox.stdout, b"shop/KEY  always\n");
}

#[test]
fn a_vault_from_a_newer_format_is_not_reported_as_damaged() {
    let lab = Lab::new("newer-format");
    let seal = |plain: &[u8]| {
        let mut recipient = scrypt::Recipient::new("pass".into());
        recipient.set_work_factor(10);
        let encryptor =
            Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient)).unwrap();
        let mut sealed = Vec::new();
        let mut writer = encryptor.wrap_output(&mut sealed).unwrap();
        writer.write_all(plain).unwrap();
        writer.finish().unwrap();
        sealed
    };

    fs::write(
        lab.vault(),
        seal(br#"{"format":3,"settings":{},"secrets":{},"items":{}}"#),
    )
    .unwrap();
    let (code, screen) = lab.typed("unlock", &["pass"]);
    assert_eq!(code, 78, "{screen}");
    assert!(
        screen.contains("this vault was made by a newer envault. Update envault to open it."),
        "{screen}"
    );

    fs::write(lab.vault(), seal(b"not json")).unwrap();
    let (code, screen) = lab.typed("unlock", &["pass"]);
    assert_eq!(code, 78, "{screen}");
    assert!(
        screen.contains("the file is damaged or is not an envault vault"),
        "{screen}"
    );
}

#[test]
fn refused_secret_names_explain_the_hyphen_rule_and_suggest_a_valid_name() {
    let lab = Lab::new("secret-name");
    let (code, screen) = lab.typed("set acme/api-token", &[]);
    assert_eq!(code, 78, "{screen}");
    assert!(
        screen.contains("hyphens are not allowed after the last slash"),
        "{screen}"
    );
    assert!(screen.contains("acme/API_TOKEN"), "{screen}");
    let (code, screen) = lab.typed("set shop/stripe-key", &[]);
    assert_eq!(code, 78, "{screen}");
    assert!(screen.contains("shop/STRIPE_KEY"), "{screen}");
}

#[test]
fn a_vault_with_a_short_existing_password_still_opens() {
    let lab = Lab::new("short-password");
    let mut recipient = scrypt::Recipient::new("pass".into());
    recipient.set_work_factor(10);
    let encryptor =
        Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient)).unwrap();
    let mut sealed = Vec::new();
    let mut writer = encryptor.wrap_output(&mut sealed).unwrap();
    writer
        .write_all(
            br#"{"format":1,"settings":{"auto_lock_minutes":null,"approval":"button","gui_sign_out_minutes":15},"secrets":{"shop/KEY":{"value":"sk_fake","mode":"always"}}}"#,
        )
        .unwrap();
    writer.finish().unwrap();
    fs::write(lab.vault(), sealed).unwrap();

    assert!(lab.succeeds("show shop/KEY", &["pass"]).contains("sk_fake"));
}

#[test]
fn new_passwords_need_twelve_characters_and_status_warns_about_old_backups() {
    let lab = Lab::new("password-policy");
    let status = lab.succeeds("status", &[]);
    assert!(
        !status.contains("last backup is older than 7 days"),
        "{status}"
    );
    let (code, screen) = lab.typed("set shop/KEY", &["sk_fake", "short"]);
    assert_eq!(code, 78, "{screen}");
    assert!(screen.contains("at least 12 characters"), "{screen}");
    assert!(screen.contains("three unrelated words"), "{screen}");
    assert!(!lab.vault().exists());

    let (code, screen) = lab.typed(
        "set shop/KEY",
        &["sk_fake", "maple-river-copper", "maple-river-copper"],
    );
    assert_eq!(code, 78, "{screen}");
    assert!(screen.contains("published example"), "{screen}");
    assert!(!lab.vault().exists());
    lab.succeeds(
        "set shop/KEY",
        &["sk_fake", "forest-river-copper", "forest-river-copper"],
    );
    let (code, screen) = lab.typed("password", &["forest-river-copper", "short"]);
    assert_eq!(code, 78, "{screen}");
    assert!(screen.contains("at least 12 characters"), "{screen}");
    assert!(
        lab.succeeds("show shop/KEY", &["forest-river-copper"])
            .contains("sk_fake")
    );

    let status = lab.succeeds("status", &[]);
    assert!(
        status.contains("last backup is older than 7 days"),
        "{status}"
    );
    lab.succeeds("backup copy.age", &[]);
    let status = lab.succeeds("status", &[]);
    assert!(
        !status.contains("last backup is older than 7 days"),
        "{status}"
    );
}

#[test]
fn backup_reports_the_written_file_when_its_date_cannot_be_recorded() {
    let lab = Lab::new("backup-marker-failure");
    lab.succeeds(
        "set shop/KEY",
        &["sk_fake", "copper-river-maple", "copper-river-maple"],
    );
    let marker = lab.home.join(".local/share/envault/last-backup");
    fs::create_dir(&marker).unwrap();

    let (code, screen) = lab.typed("backup copy.age", &[]);
    assert_ne!(code, 0, "{screen}");
    assert!(screen.contains("the backup was written to"), "{screen}");
    assert!(lab.home.join("copy.age").exists());
}

#[test]
fn a_backup_brings_a_deleted_vault_back() {
    let lab = Lab::new("backup");
    lab.succeeds(
        "set shop/KEY",
        &["sk_fake", "copper-river-maple", "copper-river-maple"],
    );
    lab.succeeds("backup copy.age", &[]);
    fs::remove_file(lab.vault()).unwrap();
    lab.succeeds("restore copy.age", &["copper-river-maple"]);
    assert!(lab.succeeds("status", &[]).contains("vault: locked"));
    assert!(
        lab.succeeds("show shop/KEY", &["copper-river-maple"])
            .contains("sk_fake")
    );
    lab.succeeds("set shop/OTHER", &["another"]);
    let old_vault = fs::read(lab.vault()).unwrap();
    let first = lab.succeeds("restore copy.age", &["copper-river-maple"]);
    let first_path = first
        .split("The previous vault is saved at ")
        .nth(1)
        .and_then(|text| text.split(". The vault is locked.").next())
        .expect("first restore reports its recovery file");
    let first_path = Path::new(first_path);
    assert!(first_path.exists(), "{first}");
    assert_eq!(fs::read(first_path).unwrap(), old_vault);
    let second = lab.succeeds("restore copy.age", &["copper-river-maple"]);
    let second_path = second
        .split("The previous vault is saved at ")
        .nth(1)
        .and_then(|text| text.split(". The vault is locked.").next())
        .expect("second restore reports its recovery file");
    assert_ne!(first_path, Path::new(second_path));
    assert!(Path::new(second_path).exists(), "{second}");
    lab.succeeds(
        &format!("restore {}", first_path.display()),
        &["copper-river-maple"],
    );
    assert!(
        lab.succeeds("show shop/OTHER", &["copper-river-maple"])
            .contains("another")
    );
    let names = lab.list();
    assert!(names.contains("shop/KEY"), "{names}");
    assert!(names.contains("shop/OTHER"), "{names}");
    assert!(
        lab.succeeds("show shop/KEY", &["copper-river-maple"])
            .contains("sk_fake")
    );

    let vault = fs::read(lab.vault()).unwrap();
    let mut damaged = vault.clone();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(lab.home.join("damaged.age"), damaged).unwrap();
    let (code, screen) = lab.typed("restore damaged.age", &["copper-river-maple"]);
    assert_eq!(code, 78, "{screen}");
    assert_eq!(fs::read(lab.vault()).unwrap(), vault);
    let names = lab.list();
    assert!(names.contains("shop/KEY"), "{names}");
    assert!(names.contains("shop/OTHER"), "{names}");
}

#[test]
fn backup_age_resets_for_new_and_restored_vaults() {
    let mut lab = Lab::new("backup-age");
    lab.succeeds(
        "set shop/OLD",
        &["old", "copper-river-maple", "copper-river-maple"],
    );
    lab.succeeds("backup old.age", &[]);
    let moved = lab.home.join(".local/share/envault/vault.old");
    fs::rename(lab.vault(), moved).unwrap();
    lab.kill_daemon();

    lab.succeeds(
        "set shop/NEW",
        &["new", "copper-river-maple", "copper-river-maple"],
    );
    let status = lab.succeeds("status", &[]);
    assert!(
        status.contains("last backup is older than 7 days"),
        "{status}"
    );

    lab.succeeds("backup new.age", &[]);
    lab.succeeds("restore old.age", &["copper-river-maple"]);
    let status = lab.succeeds("status", &[]);
    assert!(
        status.contains("last backup is older than 7 days"),
        "{status}"
    );
    let marker = lab.home.join(".local/share/envault/last-backup");
    assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "restored");
    lab.succeeds("backup current.age", &[]);
    assert!(
        fs::read_to_string(&marker)
            .unwrap()
            .trim()
            .parse::<u64>()
            .is_ok()
    );
    assert!(
        !lab.succeeds("status", &[])
            .contains("last backup is older than 7 days")
    );
    assert!(
        lab.succeeds("show shop/OLD", &["copper-river-maple"])
            .contains("old")
    );
}

#[test]
fn restore_reports_its_recovery_copy_when_the_status_marker_cannot_be_written() {
    let lab = Lab::new("restore-marker-failure");
    lab.succeeds(
        "set shop/KEY",
        &["old", "copper-river-maple", "copper-river-maple"],
    );
    lab.succeeds("backup copy.age", &[]);
    lab.succeeds("set shop/OTHER", &["new"]);
    let old_vault = fs::read(lab.vault()).unwrap();

    let marker = lab.home.join(".local/share/envault/last-backup");
    fs::remove_file(&marker).unwrap();
    fs::create_dir(&marker).unwrap();

    let (code, screen) = lab.typed("restore copy.age", &["copper-river-maple"]);
    assert_eq!(code, 0, "{screen}");
    assert!(
        screen.contains("Warning: The backup status could not be updated"),
        "{screen}"
    );
    assert!(
        screen.contains("old backup marker could not be cleared"),
        "{screen}"
    );
    let recovery = screen
        .split_once("The previous vault is saved at ")
        .map(|(_, text)| {
            text.split(" Warning:")
                .next()
                .unwrap_or(text)
                .trim()
                .trim_end_matches('.')
        })
        .expect("restore warning reports its recovery file");
    assert!(recovery.contains("vault.age.before-restore-"), "{screen}");
    assert_eq!(fs::read(recovery).unwrap(), old_vault);
    assert_ne!(fs::read(lab.vault()).unwrap(), old_vault);
    assert!(
        lab.succeeds("show shop/KEY", &["copper-river-maple"])
            .contains("old")
    );
}

#[test]
fn a_failed_restore_removes_its_recovery_copy() {
    let lab = Lab::new("failed-restore");
    lab.succeeds(
        "set shop/KEY",
        &["sk_fake", "copper-river-maple", "copper-river-maple"],
    );
    lab.succeeds("backup copy.age", &[]);
    let old_vault = fs::read(lab.vault()).unwrap();
    let temporary = lab.home.join(".local/share/envault/vault.age.tmp");
    fs::create_dir(&temporary).unwrap();

    let (code, screen) = lab.typed("restore copy.age", &["copper-river-maple"]);
    assert_ne!(code, 0, "{screen}");
    assert!(screen.contains("cannot write"), "{screen}");
    assert_eq!(fs::read(lab.vault()).unwrap(), old_vault);
    let recovery_files = fs::read_dir(lab.home.join(".local/share/envault"))
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .contains("before-restore")
        })
        .count();
    assert_eq!(recovery_files, 0);
}

#[test]
fn only_the_password_reveals_replaces_or_deletes() {
    let lab = Lab::new("password");
    lab.succeeds(
        "set shop/KEY",
        &["first", "copper-river-maple", "copper-river-maple"],
    );
    lab.succeeds("set shop/OTHER", &["other"]);
    for (command, answers) in [
        ("show shop/KEY", &["wrong"] as &[&str]),
        ("set shop/KEY", &["second", "wrong"]),
        ("remove shop/KEY", &["wrong"]),
        ("mode shop/KEY never", &["wrong"]),
        ("password", &["wrong"]),
    ] {
        assert_eq!(lab.typed(command, answers).0, 77, "{command}");
    }
    lab.succeeds(
        "password",
        &[
            "copper-river-maple",
            "forest-copper-maple",
            "forest-copper-maple",
        ],
    );
    lab.succeeds("remove shop/OTHER", &["forest-copper-maple"]);
    assert_eq!(lab.list(), "shop/KEY  always\n");
    assert!(
        lab.succeeds("show shop/KEY", &["forest-copper-maple"])
            .contains("first")
    );

    let mut changed = fs::read(lab.vault()).unwrap();
    changed.push(b'x');
    fs::write(lab.vault(), &changed).unwrap();
    assert_eq!(lab.typed("set shop/NEW", &["value"]).0, 78);
    assert_eq!(fs::read(lab.vault()).unwrap(), changed);
    assert_eq!(lab.piped("list").status.code(), Some(78));
}

#[test]
fn mode_only_save_keeps_the_value_changed_since_dialog_load() {
    let lab = Lab::new("save-mode");
    lab.succeeds(
        "set shop/KEY",
        &["old-value", "copper-river-maple", "copper-river-maple"],
    );
    assert!(
        lab.succeeds("show shop/KEY", &["copper-river-maple"])
            .contains("old-value")
    );
    lab.succeeds("set shop/KEY", &["new-value", "copper-river-maple"]);

    let save_mode = || {
        let mut stream = UnixStream::connect(Lab::socket(&lab.home)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .unwrap();
        let request = Request::Save {
            name: "shop/KEY".to_owned(),
            value: None,
            mode: Some(Mode::Never),
            reprompt: None,
            password: Some(Secret::new("copper-river-maple".to_owned())),
            new_password: None,
        };
        assert!(
            serde_json::to_value(&request).unwrap()["Save"]
                .get("value")
                .is_none()
        );
        ipc::send(&mut stream, &request, &[]).unwrap();
        ipc::receive::<Reply>(&mut stream).unwrap().0
    };
    assert!(matches!(save_mode(), Reply::Replaced));
    assert_eq!(lab.list(), "shop/KEY  never\n");
    assert!(
        lab.succeeds("show shop/KEY", &["copper-river-maple"])
            .contains("new-value")
    );

    lab.succeeds("remove shop/KEY", &["copper-river-maple"]);
    assert!(
        matches!(save_mode(), Reply::Failed(error) if error.message.contains("is not in the vault"))
    );
    assert_eq!(lab.list(), "The vault holds no secrets.\n");
}

fn finish(run: Child) -> (i32, String, String) {
    let output = run.wait_with_output().unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn an_allowed_command_gets_its_secrets_and_piped_output_is_masked() {
    let lab = Lab::new("run");
    lab.import();
    let manifest = fs::read_to_string(lab.home.join("envault.toml")).unwrap();
    assert_eq!(
        manifest,
        "secrets = [\n    \"shop/TOKEN\",\n    \"shop/PORT\",\n]\n"
    );

    let script = "echo $TOKEN $PORT; echo $TOKEN >&2; [ $TOKEN = sk_test_fake ] && exit 5";
    let mut run = lab.run(script);
    thread::sleep(Duration::from_millis(500));
    assert!(run.try_wait().unwrap().is_none(), "did not wait");
    let question = lab.answer("zenity", "0").replace(" \n", " ");
    for part in [
        "--width=420",
        "<b>Secrets (2)</b>\nTOKEN &lt;- shop/TOKEN\nPORT &lt;- shop/PORT\n\n<b>Folder</b>\n~\n\n<b>Command</b>\n<span",
        "echo $TOKEN &gt;&amp;2;",
        "--ok-label=Allow --cancel-label=Deny",
    ] {
        assert!(question.contains(part), "{question}");
    }
    // zenity gives the button of this option the Enter key.
    assert!(!question.contains("--default-cancel"), "{question}");
    let (code, output, errors) = finish(run);
    assert_eq!((code, output.as_str()), (5, "*** 80\n"));
    assert!(errors.ends_with("***\n"), "{errors}");

    lab.succeeds("mode shop/PORT never", &["copper-river-maple"]);
    lab.succeeds("mode shop/TOKEN once", &["copper-river-maple"]);
    let run = lab.run("true");
    let question = lab.answer("zenity", "0");
    assert!(
        question.contains("(1)</b>\nTOKEN &lt;- shop/TOKEN\n"),
        "{question}"
    );
    assert_eq!(finish(run).0, 0);
    assert_eq!(finish(lab.run("exit 3")).0, 3);
    lab.succeeds("approve --revoke shop/TOKEN", &[]);
    let run = lab.run("true");
    lab.answer("zenity", "close");
    assert_eq!(finish(run).0, 77);
}

#[test]
fn a_denied_command_stays_denied_until_the_terminal_allows_it() {
    let lab = Lab::new("deny");
    lab.import();
    let run = lab.run("echo ran");
    lab.answer("zenity", "deny");
    assert_eq!(finish(run).0, 77);
    let (code, output, errors) = finish(lab.run("echo ran"));
    assert_eq!((code, output.as_str()), (77, ""), "{errors}");

    assert!(lab.succeeds("approve", &["y"]).contains("Denied before."));
    assert_eq!(finish(lab.run("echo ran")).1, "ran\n");

    let run = lab.run("echo ran");
    // The exit code of zenity without a display.
    lab.answer("zenity", "1");
    lab.succeeds("approve", &["y"]);
    let (code, output, _) = finish(run);
    assert_eq!((code, output.as_str()), (0, "ran\n"));

    let run = lab.run("echo revoked");
    lab.answer("zenity", "deny");
    assert_eq!(finish(run).0, 77);
    lab.succeeds("approve", &["y"]);
    let approvals = lab.succeeds("approve --list", &[]);
    let both = "with TOKEN <- shop/TOKEN, PORT <- shop/PORT";
    assert!(approvals.contains(both), "{approvals}");
    lab.succeeds("approve --revoke shop/TOKEN", &[]);
    let run = lab.run("echo revoked");
    lab.answer("zenity", "deny");
    assert_eq!(finish(run).0, 77);
}

#[test]
fn a_changed_secret_ends_a_late_allow() {
    let lab = Lab::new("changed");
    lab.import();
    let allow_late = |script| {
        let run = lab.run(script);
        lab.answer("zenity", "deny");
        assert_eq!(finish(run).0, 77);
        lab.succeeds("approve", &["y"]);
    };
    let asks_again = |script| {
        let run = lab.run(script);
        let question = lab.answer("zenity", "0");
        assert!(question.contains("TOKEN &lt;- shop/TOKEN"), "{question}");
        assert_eq!(finish(run).0, 0);
    };

    allow_late("echo removed");
    lab.succeeds("remove shop/TOKEN", &["copper-river-maple"]);
    lab.succeeds("set shop/TOKEN", &["sk_test_new"]);
    asks_again("echo removed");

    allow_late("echo mode");
    lab.succeeds("mode shop/TOKEN once", &["copper-river-maple"]);
    asks_again("echo mode");

    allow_late("echo replaced");
    lab.succeeds("set shop/TOKEN", &["sk_test_other", "copper-river-maple"]);
    asks_again("echo replaced");
}

#[test]
fn a_locked_vault_opens_after_allow_and_the_password() {
    let lab = Lab::new("locked");
    lab.import();
    lab.succeeds("lock", &[]);
    let run = lab.run("echo ran");
    lab.answer("zenity", "0");
    assert!(!lab.answer("pinentry", "wrong").contains("SETERROR"));
    assert!(
        lab.answer("pinentry", "copper-river-maple")
            .contains("SETERROR")
    );
    assert_eq!(finish(run).1, "ran\n");

    // The lock ends the approval of TOKEN after the question that left it out.
    lab.succeeds("mode shop/TOKEN once", &["copper-river-maple"]);
    let run = lab.run("echo first");
    lab.answer("zenity", "0");
    assert_eq!(finish(run).0, 0);
    let run = lab.run("echo second");
    let asked = lab.home.join("zenity.asked");
    while !asked.exists() {
        thread::sleep(Duration::from_millis(20));
    }
    lab.succeeds("lock", &[]);
    assert!(!lab.answer("zenity", "0").contains("shop/TOKEN"));
    lab.answer("pinentry", "copper-river-maple");
    let both = "TOKEN &lt;- shop/TOKEN\nPORT &lt;- shop/PORT";
    assert!(lab.answer("zenity", "0").contains(both));
    assert_eq!(finish(run).1, "second\n");

    lab.succeeds("remove shop/PORT", &["copper-river-maple"]);
    let (code, _, errors) = finish(lab.run("echo ran"));
    assert_eq!(code, 78);
    assert!(errors.contains("shop/PORT is not in the vault"), "{errors}");
}

#[test]
fn the_password_setting_lets_only_polkit_allow() {
    let lab = Lab::new("polkit");
    lab.import();
    assert_eq!(lab.typed("config approval password", &["wrong"]).0, 77);
    let screen = lab.succeeds("config approval password", &["copper-river-maple"]);
    // The hint depends on whether this machine has the policy file.
    let policy = "/usr/share/polkit-1/actions/io.github.thanhbinh1905.envault.policy";
    let is_installed = Path::new(policy).exists();
    let install = "sudo install -m 644";
    assert_eq!(screen.contains(install), !is_installed, "{screen}");

    let run = lab.run("echo ran");
    let question = lab.answer("pkcheck", "0");
    for part in [
        "Secrets (2)\nTOKEN <- shop/TOKEN\nPORT <- shop/PORT",
        "Folder\n~\n",
        "echo ran",
    ] {
        assert!(question.contains(part), "{question}");
    }
    assert_eq!(finish(run).1, "ran\n");

    for refused in ["1", "3"] {
        let script = format!("echo {refused}");
        let run = lab.run(&script);
        lab.answer("pkcheck", refused);
        assert_eq!(finish(run).0, 77);
    }
    for unavailable in ["2", "127"] {
        let run = lab.run("echo unavailable");
        lab.answer("pkcheck", unavailable);
        let (code, output, errors) = finish(run);
        assert_eq!((code, output.as_str()), (77, ""));
        assert!(errors.contains("polkit cannot ask"), "{errors}");
        assert_eq!(errors.contains(install), !is_installed, "{errors}");
    }

    let approved = thread::scope(|scope| {
        let terminal = scope.spawn(|| lab.typed("approve", &["y"]));
        lab.answer("pkcheck", "3");
        terminal.join().unwrap()
    });
    assert_eq!(approved.0, 77, "{}", approved.1);
    assert!(!lab.home.join("zenity.asked").exists());
}

#[test]
fn a_run_names_its_secrets_and_their_variables() {
    let lab = Lab::new("names");
    let screen = lab.succeeds(
        "set COOKIE",
        &["", "one", "copper-river-maple", "copper-river-maple"],
    );
    assert!(screen.contains("Prefix (Enter = default): "), "{screen}");
    assert!(screen.contains("Stored default/COOKIE."), "{screen}");
    let screen = lab.succeeds("set COOKIE", &["acme/prod", "two"]);
    assert!(screen.contains("Stored acme/prod/COOKIE."), "{screen}");
    let screen = lab.succeeds("set acme/stg/COOKIE", &["three"]);
    assert!(!screen.contains("Prefix"), "{screen}");
    let mut piped = lab.command(ENVAULT);
    piped.args(["set", "PIPED", "--stdin"]);
    let mut piped = piped.stdin(Stdio::piped()).spawn().unwrap();
    piped.stdin.take().unwrap().write_all(b"four").unwrap();
    assert!(piped.wait().unwrap().success());
    assert!(lab.list().contains("default/PIPED"));

    lab.succeeds("mode acme/prod/COOKIE once", &["copper-river-maple"]);
    let run = lab.run_with(&["COOKIE=acme/prod/COOKIE"], "echo $COOKIE");
    let question = lab.answer("zenity", "0");
    assert!(question.contains("\nCOOKIE &lt;- acme/prod/COOKIE\n"));
    assert_eq!(finish(run).1, "two\n");
    assert_eq!(finish(lab.run_with(&["acme/prod/COOKIE"], "true")).0, 0);

    // The Allow above was for another variable.
    let manifest = "secrets = [\"SESSION=acme/prod/COOKIE\", \"COOKIE\"]";
    fs::write(lab.home.join("envault.toml"), manifest).unwrap();
    let run = lab.run("echo $SESSION $COOKIE");
    let question = lab.answer("zenity", "0");
    let both = "\nSESSION &lt;- acme/prod/COOKIE\nCOOKIE &lt;- default/COOKIE\n";
    assert!(question.contains(both), "{question}");
    assert_eq!(finish(run).1, "two one\n");

    let twice = ["acme/prod/COOKIE", "acme/stg/COOKIE"];
    let (code, output, errors) = finish(lab.run_with(&twice, "echo ran"));
    assert_eq!((code, output.as_str()), (78, ""));
    assert!(errors.contains("COOKIE would be set twice"), "{errors}");
    let manifest = "secrets = [\"acme/prod/COOKIE\", \"COOKIE=PIPED\"]";
    fs::write(lab.home.join("envault.toml"), manifest).unwrap();
    let (code, output, _) = finish(lab.run("echo ran"));
    assert_eq!((code, output.as_str()), (78, ""));
}

#[test]
fn a_whole_prefix_covers_only_the_names_that_were_allowed() {
    let lab = Lab::new("prefix");
    lab.succeeds(
        "set acme/A",
        &["one", "copper-river-maple", "copper-river-maple"],
    );
    lab.succeeds("set acme/prod/DEEP", &["deep"]);
    lab.succeeds("mode acme/A once", &["copper-river-maple"]);
    let script = "echo $A $B $DEEP";
    let start = || lab.run_with(&["acme/*"], script);

    let run = start();
    assert!(
        lab.answer("zenity", "0")
            .contains("(1)</b>\nA &lt;- acme/A\n")
    );
    assert_eq!(finish(run).1, "one\n");
    assert_eq!(finish(start()).1, "one\n");
    lab.succeeds("set acme/B", &["two"]);
    let run = start();
    assert!(
        lab.answer("zenity", "deny")
            .contains("(1)</b>\nB &lt;- acme/B\n")
    );
    assert_eq!(finish(run).0, 77);

    // No client received this Allow, and C is newer than it.
    lab.succeeds("approve", &["y"]);
    lab.succeeds("set acme/C", &["three"]);
    let run = start();
    assert!(
        lab.answer("zenity", "0")
            .contains("B &lt;- acme/B\nC &lt;- acme/C\n")
    );
    assert_eq!(finish(run).1, "one two\n");

    // A locked vault hides the names, so the password comes before the question.
    lab.succeeds("lock", &[]);
    let run = start();
    assert!(
        lab.answer("pinentry", "copper-river-maple")
            .contains("acme/*")
    );
    let all = "(3)</b>\nA &lt;- acme/A\nB &lt;- acme/B\nC &lt;- acme/C\n";
    assert!(lab.answer("zenity", "0").contains(all));
    assert_eq!(finish(run).1, "one two\n");

    for refused in [
        &["none/*"] as &[&str],
        &["X=acme/*"],
        &["acme/*", "A=acme/prod/DEEP"],
    ] {
        let (code, output, errors) = finish(lab.run_with(refused, "echo ran"));
        assert_eq!((code, output.as_str()), (78, ""), "{errors}");
    }
}

#[test]
fn an_app_popup_that_ends_without_an_answer_allows_nothing() {
    let mut lab = Lab::new("popup");
    lab.import();
    let app = lab.home.join("bin/envault-gui");
    fs::copy(ENVAULT, lab.home.join("bin/envault")).unwrap();
    fs::write(&app, "#!/bin/sh\necho \"$*\" >> \"$HOME/app.asked\"\n").unwrap();
    fs::set_permissions(&app, fs::Permissions::from_mode(0o755)).unwrap();
    lab.kill_daemon();
    lab.succeeds("config popup app", &["copper-river-maple"]);

    let run = lab.run("echo $PORT");
    lab.answer("zenity", "0");
    assert_eq!(finish(run).0, 0);
    let asked = fs::read_to_string(lab.home.join("app.asked")).unwrap();
    assert_eq!(asked.lines().count(), 1, "{asked}");
    assert!(asked.starts_with("--ask "), "{asked}");

    fs::remove_file(&app).unwrap();
    let run = lab.run("echo again $PORT");
    lab.answer("zenity", "deny");
    assert_eq!(finish(run).0, 77);
}

#[test]
fn an_agent_uses_only_the_axi_commands() {
    let lab = Lab::new("axi");
    let axi = |arguments: &str| {
        let output = lab.piped(&format!("axi {arguments}"));
        assert!(output.stderr.is_empty(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        (output.status.code().unwrap(), text)
    };
    let run = |script: &str| {
        let mut run = lab.command(ENVAULT);
        run.args(["axi", "run", "-s", "shop/TOKEN", "--", "sh", "-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        run.spawn().unwrap()
    };
    let (code, text) = axi("list");
    assert_eq!(code, 78);
    assert!(text.starts_with("error: there is no vault yet."), "{text}");
    lab.import();

    let (code, text) = axi("list");
    let rows = "vault: unlocked\nsecrets[2]{name,mode}:\n  shop/PORT,always\n  shop/TOKEN,always\n\
                help[1]: Run `envault axi run -s";
    assert_eq!(code, 0);
    assert!(text.starts_with(rows), "{text}");

    let script = "echo $TOKEN; echo problem >&2; [ $TOKEN = sk_test_fake ] && exit 5";
    let allowed = run(script);
    lab.answer("zenity", "0");
    let (code, output, errors) = finish(allowed);
    assert_eq!((code, output.as_str()), (5, "***\n"));
    assert!(errors.starts_with("waiting: "), "{errors}");
    assert!(errors.ends_with("\nproblem\n"), "{errors}");

    let denied = run("echo ran");
    lab.answer("zenity", "deny");
    let (code, output, _) = finish(denied);
    assert_eq!(code, 77);
    assert!(output.starts_with("error: \"denied. "), "{output}");
    assert!(
        output.contains("\nhelp[1]: \"Stop and ask the User."),
        "{output}"
    );

    lab.succeeds("lock", &[]);
    let (code, text) = axi("list");
    assert_eq!(code, 78);
    let locked = "vault: locked\nerror: the locked vault hides the secret names\nhelp[2]: ";
    assert!(text.starts_with(locked), "{text}");
    let unlocks = run("echo $TOKEN");
    lab.answer("zenity", "0");
    lab.answer("pinentry", "copper-river-maple");
    assert_eq!(finish(unlocks).1, "***\n");

    lab.succeeds("mode shop/TOKEN never", &["copper-river-maple"]);
    let screen = lab.succeeds("axi run -s shop/TOKEN -- printenv TOKEN", &[]);
    assert_eq!(screen, "***\r\n");

    let (code, text) = axi("list --all");
    assert_eq!(code, 2);
    let refused =
        "error: unexpected argument '--all' found\nhelp[1]: \"Usage: `envault axi list`\"\n";
    assert_eq!(text, refused);
}

#[test]
fn axi_setup_keeps_the_other_settings_and_repairs_its_own_path() {
    let lab = Lab::new("setup");
    let setup = || {
        let mut command = lab.command(ENVAULT);
        for variable in ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_CONFIG_HOME"] {
            command.env_remove(variable);
        }
        let output = command.args(["axi", "setup"]).output().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        (output.status.code().unwrap(), text)
    };
    let (code, text) = setup();
    assert_eq!(code, 1);
    assert!(text.starts_with("error: "), "{text}");

    let claude = lab.home.join(".claude/settings.json");
    let codex = lab.home.join(".codex/hooks.json");
    fs::create_dir(lab.home.join(".claude")).unwrap();
    fs::create_dir(lab.home.join(".codex")).unwrap();
    fs::write(&codex, "not JSON").unwrap();
    let old = r#"{"z": 1, "a": 2, "hooks": {"SessionStart": [{"hooks": [
        {"type": "command", "command": "MINE=1 /usr/bin/envault axi"},
        {"type": "command", "command": "'/old place/envault' axi"}]}]}}"#;
    fs::write(&claude, old).unwrap();
    assert_eq!(setup().0, 1);
    assert_eq!(fs::read_to_string(&claude).unwrap(), old);

    fs::remove_file(&codex).unwrap();
    let (code, text) = setup();
    assert_eq!(code, 0);
    assert!(text.contains("settings.json,updated\n"), "{text}");
    assert!(text.contains("hooks.json,added\n"), "{text}");
    assert!(text.contains("envault.js,app not found\n"), "{text}");
    let new = fs::read_to_string(&claude).unwrap();
    assert!(new.contains("\"MINE=1 /usr/bin/envault axi\""), "{new}");
    assert!(new.contains(&format!("\"{ENVAULT} axi\"")), "{new}");
    assert!(!new.contains("old place"), "{new}");
    assert!(new.find("\"z\"") < new.find("\"a\""), "{new}");

    let (code, text) = setup();
    assert_eq!((code, text.matches(",unchanged\n").count()), (0, 2));
    assert_eq!(fs::read_to_string(&claude).unwrap(), new);
}

#[test]
fn a_login_item_keeps_its_generated_password_from_commands_and_lists() {
    let lab = Lab::new("item");
    lab.import();
    lab.succeeds(
        "item shop --type login --site https://shop.example.com",
        &["copper-river-maple"],
    );
    let stored = lab.succeeds("set shop/PASSWORD --generate", &[]);
    assert!(stored.starts_with("Stored shop/PASSWORD with a generated value."));
    let value = lab.succeeds("show shop/PASSWORD", &["copper-river-maple"]);
    let value = value.lines().last().unwrap().trim();
    assert!(value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    assert_eq!(
        lab.list(),
        "Every secret is blocked. `envault list --all` shows the names.\n"
    );
    assert!(
        lab.succeeds("list --all", &["copper-river-maple"])
            .contains("shop/PASSWORD")
    );
    let run = lab.piped("run -s shop/PASSWORD -- true");
    assert_eq!(run.status.code(), Some(78));
    let run = lab.piped("run -s shop/* -- true");
    assert!(String::from_utf8_lossy(&run.stderr).contains("matches no secret"));
}

#[test]
fn a_bitwarden_export_is_imported_once_and_lists_what_it_skips() {
    let lab = Lab::new("bitwarden");
    let export = r#"{"encrypted":false,"folders":[{"id":"f","name":"Work"}],"items":[
        {"type":1,"name":"Example Shop","folderId":"f",
         "login":{"username":"ana@example.com","password":"made-up-password"}},
        {"type":3,"name":"Example card"}]}"#;
    fs::write(lab.home.join("export.json"), export).unwrap();
    let import = "import --from bitwarden < export.json";
    let password = "copper-river-maple";

    let first = lab.succeeds(import, &[password, password]);
    assert!(first.contains("Imported 1 item (2 secrets)"), "{first}");
    assert!(first.contains("Example card: envault does not keep cards"));
    assert!(!first.contains("made-up-password"), "{first}");
    let again = lab.succeeds(import, &[password]);
    assert!(again.contains("Already there: 1 item."), "{again}");
    let changed = export.replace("made-up-password", "another-made-up-password");
    fs::write(lab.home.join("export.json"), changed).unwrap();
    let conflict = lab.succeeds(import, &[password]);
    let kept = "because the export has other values:\n  Example Shop";
    assert!(conflict.replace('\r', "").contains(kept), "{conflict}");

    let (_, names) = lab.typed("list --all", &[password]);
    assert!(
        names.contains("work/example-shop/PASSWORD  blocked"),
        "{names}"
    );
    assert!(!names.contains("example-shop-2"), "{names}");
}

#[test]
fn a_login_is_filled_only_for_the_exact_https_host_of_its_websites() {
    let lab = Lab::new("fill");
    let password = "copper-river-maple";
    let item = "item acme/shop --type login --site https://shop.example.com/sign-in";
    let set = "set acme/shop/PASSWORD --stdin < value";
    fs::write(lab.home.join("value"), "made-up-password").unwrap();
    lab.succeeds(
        "set acme/shop/USERNAME",
        &["alice@example.com", password, password],
    );
    lab.succeeds(item, &[password]);
    lab.succeeds(set, &[]);
    fs::write(lab.home.join("value"), "anna@example.com").unwrap();
    lab.succeeds(&item.replace("acme/shop", "acme/other"), &[password]);
    lab.succeeds("set acme/other/USERNAME --stdin < value", &[]);

    let ask = |request: Request| {
        let socket = Lab::socket(&lab.home);
        let mut stream = UnixStream::connect(socket).unwrap();
        ipc::send(&mut stream, &request, &[]).unwrap();
        ipc::receive::<Reply>(&mut stream).unwrap().0
    };
    let logins = |url: &str| ask(Request::Logins { url: url.into() });
    let fill = |url: &str| {
        ask(Request::Fill {
            prefix: "acme/shop".into(),
            url: url.into(),
        })
    };

    let Reply::Logins(found) = logins("https://shop.example.com/account?next=1") else {
        panic!("no logins");
    };
    let names: Vec<_> = found.iter().map(|login| login.username.as_str()).collect();
    assert_eq!(names, ["an***@example.com", "al***@example.com"]);
    // A short name never shows whole, and two that look alike stay apart.
    for (prefix, username) in [("acme/ab", "ab"), ("acme/ac", "ac"), ("acme/one", "a")] {
        fs::write(lab.home.join("value"), format!("{username}@example.org")).unwrap();
        let item = format!("item {prefix} --type login --site https://short.example.com");
        lab.succeeds(&item, &[password]);
        let set = format!("set {prefix}/USERNAME --stdin < value");
        lab.succeeds(&set, &[]);
    }
    let Reply::Logins(found) = logins("https://short.example.com/") else {
        panic!("no logins");
    };
    let names: Vec<_> = found.iter().map(|login| login.username.as_str()).collect();
    assert_eq!(
        names,
        [
            "***b***@example.org",
            "***c***@example.org",
            "***@example.org"
        ]
    );
    for other in [
        "https://example.com/",
        "https://www.shop.example.com/",
        "https://shop.example.com.evil.test/",
        "https://shop.example.com@evil.test/",
        "https://shop.example.com:8443/",
    ] {
        assert!(matches!(logins(other), Reply::Logins(found) if found.is_empty()));
        assert!(matches!(fill(other), Reply::Failed(_)), "{other}");
    }
    assert!(matches!(
        logins("http://shop.example.com/"),
        Reply::Failed(_)
    ));
    let Reply::Values(values) = fill("https://SHOP.example.com:443/") else {
        panic!("not filled");
    };
    assert_eq!(values.len(), 2);
    assert_eq!(values[0].1.as_str(), "alice@example.com");
    assert_eq!(values[1].1.as_str(), "made-up-password");
}
