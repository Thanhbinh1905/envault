use std::{path::PathBuf, rc::Rc};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{Need, Reply, Request, State},
    setup::{self, Agent},
    vault,
};
use gtk::glib;

use crate::{app::App, daemon, kit, secret::Dialog, settings};

pub fn create(app: &Rc<App>) {
    let dialog = adw::Dialog::builder().title("Create a vault").build();
    let heading = kit::label("Create a vault", "sh");
    let password = kit::password();
    let repeat = kit::password();
    let hint = kit::wrapped("Use 12 or more characters from three unrelated words.", "dim caption");
    let first = kit::field(&kit::label("Master password", "fl"), &password);
    first.append(&hint);
    let second = kit::field(&kit::label("Repeat master password", "fl"), &repeat);
    let problem = kit::problem();
    let save = kit::button("Create vault", "primary");
    let cancel = kit::button("Cancel", "ghost");
    close_on_click(&cancel, &dialog);
    let actions = kit::row(8, &[kit::spacer().upcast_ref(), cancel.upcast_ref(), save.upcast_ref()]);
    let form = kit::column(16, &[heading.upcast_ref(), first.upcast_ref(), second.upcast_ref(), problem.upcast_ref(), actions.upcast_ref()]);
    let busy = busy_form(&dialog, &form);
    dialog.set_default_widget(Some(&save));
    for field in [&password, &repeat] {
        let problem = problem.clone();
        field.connect_changed(move |field| {
            field.remove_css_class("err");
            kit::show_problem(&problem, "");
        });
    }
    let (this, sheet, input) = (Rc::clone(app), dialog.downgrade(), password.clone());
    save.connect_clicked(move |save| {
        let Some(sheet) = sheet.upgrade() else { return };
        if !save.is_sensitive() {
            return;
        }
        let chosen = kit::text(&input);
        if let Err(error) = vault::check_password(&chosen) {
            input.add_css_class("err");
            kit::show_problem(&problem, &kit::sentence(&error.message));
            return kit::retry(&input);
        }
        if chosen != kit::text(&repeat) {
            repeat.add_css_class("err");
            kit::show_problem(&problem, "The passwords differ.");
            return kit::retry(&repeat);
        }
        let (app, busy, problem) = (Rc::clone(&this), busy.clone(), problem.clone());
        kit::show_problem(&problem, "");
        busy.set(true, "Creating your vault…");
        sheet.set_can_close(false);
        glib::spawn_future_local(async move {
            let result = async {
                daemon::ensure_installed().await.map_err(|_| Error::unreachable("envault couldn't get ready. Try again"))?;
                match daemon::send(Request::Create { password: chosen.clone() }).await? {
                    Reply::Done => Ok(()),
                    _ => Err(Error::version_mismatch()),
                }
            }
            .await;
            match result {
                Ok(()) => {
                    sheet.force_close();
                    if app.sign_in(chosen).await.is_ok() {
                        finish(&app, false, None).await;
                    } else {
                        app.show_start(false);
                        app.toast("Your vault was created. Sign in to open it.");
                    }
                }
                Err(error) => {
                    if matches!(daemon::status().await, Ok(State::Locked | State::Unlocked { .. })) {
                        sheet.force_close();
                        app.show_start(false);
                        app.toast("A vault already exists. Sign in to use it.");
                    } else {
                        busy.set(false, "");
                        sheet.set_can_close(true);
                        kit::show_problem(&problem, &kit::sentence(&error.message));
                    }
                }
            }
        });
    });
    dialog.present(Some(&app.window));
    password.grab_focus();
}

#[derive(Clone, Copy)]
enum OptionKind {
    Skill(Agent),
    Login,
}

impl OptionKind {
    fn label(self) -> &'static str {
        match self {
            Self::Skill(Agent::ClaudeCode) => "Install the skill for Claude Code",
            Self::Skill(Agent::Codex) => "Install the skill for Codex",
            Self::Login => "Start envault when I log in",
        }
    }

    fn apply(self, enabled: bool) -> Result<()> {
        match self {
            Self::Skill(agent) if enabled => agent.install_skill(),
            Self::Skill(_) => Ok(()),
            Self::Login => setup::start_at_login(enabled),
        }
    }
}

pub async fn finish(app: &Rc<App>, restored: bool, warning: Option<&str>) {
    let agents = daemon::blocking(Agent::detected).await.unwrap_or_default();
    if !app.is_signed_in() {
        return;
    }
    let dialog = adw::Dialog::builder().title("Finish setup").build();
    let heading = kit::label("Finish setup", "sh");
    let status = kit::wrapped(if restored { "Your backup is restored." } else { "Your vault is ready on this computer." }, "dim");
    let form = kit::column(16, &[heading.upcast_ref(), status.upcast_ref()]);
    if let Some(warning) = warning {
        form.append(&kit::wrapped(warning, "errt"));
    }
    let choices = agents.into_iter().map(OptionKind::Skill).chain([OptionKind::Login]);
    let controls: Vec<_> = choices
        .map(|kind| {
            let label = kit::wrapped(kind.label(), "");
            label.set_hexpand(true);
            let toggle = gtk::Switch::builder().active(true).valign(gtk::Align::Center).build();
            label.set_mnemonic_widget(Some(&toggle));
            toggle.update_relation(&[gtk::accessible::Relation::LabelledBy(&[label.upcast_ref()])]);
            let row = kit::row(12, &[label.upcast_ref(), toggle.upcast_ref()]);
            let problem = kit::problem();
            form.append(&kit::column(4, &[row.upcast_ref(), problem.upcast_ref()]));
            (kind, toggle, problem)
        })
        .collect();
    let next = kit::button("Continue", "primary");
    let skip = kit::button("Continue anyway", "ghost");
    skip.set_visible(false);
    let actions = kit::row(8, &[kit::spacer().upcast_ref(), skip.upcast_ref(), next.upcast_ref()]);
    form.append(&actions);
    let busy = busy_form(&dialog, &form);
    let (this, sheet) = (Rc::clone(app), dialog.downgrade());
    skip.connect_clicked(move |_| {
        if let Some(sheet) = sheet.upgrade() {
            advance(&this, &sheet);
        }
    });
    let (this, sheet) = (Rc::clone(app), dialog.downgrade());
    next.connect_clicked(move |next| {
        let Some(sheet) = sheet.upgrade() else { return };
        if !next.is_sensitive() {
            return;
        }
        let choices: Vec<_> = controls.iter().map(|(kind, toggle, _)| (*kind, toggle.is_active())).collect();
        for (_, _, problem) in &controls {
            kit::show_problem(problem, "");
        }
        let (this, busy, controls, next, skip) = (Rc::clone(&this), busy.clone(), controls.clone(), next.clone(), skip.clone());
        busy.set(true, "Saving your choices…");
        sheet.set_can_close(false);
        glib::spawn_future_local(async move {
            let results = daemon::blocking(move || Ok(choices.into_iter().map(|(kind, enabled)| kind.apply(enabled)).collect::<Vec<_>>())).await;
            if let Ok(results) = results {
                let mut failed = false;
                for ((kind, _, problem), result) in controls.iter().zip(results) {
                    if result.is_err() {
                        failed = true;
                        let error = match kind {
                            OptionKind::Login => "Couldn't change this login setting.",
                            OptionKind::Skill(_) => "Couldn't install this skill.",
                        };
                        kit::show_problem(problem, error);
                    }
                }
                if !failed {
                    return advance(&this, &sheet);
                }
            } else {
                this.toast("Couldn't save these choices.");
            }
            busy.set(false, "");
            sheet.set_can_close(true);
            next.set_label("Try again");
            skip.set_visible(true);
        });
    });
    dialog.present(Some(&app.window));
}

fn advance(app: &Rc<App>, dialog: &adw::Dialog) {
    dialog.force_close();
    if app.is_signed_in() {
        add_secrets(app);
    }
}

fn add_secrets(app: &Rc<App>) {
    let dialog = adw::Dialog::builder().title("Add your secrets").build();
    let heading = kit::label("Add your secrets", "sh");
    let import = kit::button("Import a .env file", "primary");
    let add = kit::button("Add a secret", "ghost");
    let later = kit::button("Go to Secrets", "link");
    let form = kit::column(12, &[heading.upcast_ref(), import.upcast_ref(), add.upcast_ref(), later.upcast_ref()]);
    kit::fill_dialog(&dialog, &form);
    let (app_for_add, sheet) = (Rc::clone(app), dialog.downgrade());
    add.connect_clicked(move |_| {
        if let Some(sheet) = sheet.upgrade() {
            sheet.force_close();
            Dialog::add(&app_for_add);
        }
    });
    close_on_click(&later, &dialog);
    let (app_for_import, sheet) = (Rc::clone(app), dialog.downgrade());
    import.connect_clicked(move |import| {
        let Some(sheet) = sheet.upgrade() else { return };
        import.set_sensitive(false);
        let (app, button) = (Rc::clone(&app_for_import), import.clone());
        glib::spawn_future_local(async move {
            let picker = gtk::FileDialog::builder().title("Choose a .env file").build();
            let path = match picker.open_future(Some(&app.window)).await {
                Ok(file) => file.path(),
                Err(error) if settings::dialog_cancelled(&error) => {
                    button.set_sensitive(true);
                    return;
                }
                Err(_) => {
                    button.set_sensitive(true);
                    return app.toast("Couldn't open the file picker.");
                }
            };
            button.set_sensitive(true);
            if !app.is_signed_in() || !sheet.is_mapped() {
                return;
            }
            let Some(path) = path else {
                return app.toast("Choose a local .env file.");
            };
            sheet.force_close();
            import_file(&app, path);
        });
    });
    dialog.present(Some(&app.window));
}

fn import_file(app: &Rc<App>, path: PathBuf) {
    let dialog = adw::Dialog::builder().title("Import a .env file").build();
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let heading = kit::label("Import a .env file", "sh");
    let file = kit::wrapped(&name, "mono");
    let prefix = gtk::Entry::builder().placeholder_text("acme").activates_default(true).build();
    let field = kit::field(&kit::label("Secret prefix", "fl"), &prefix);
    field.append(&kit::wrapped("For example, API_KEY becomes acme/API_KEY with the prefix acme.", "dim caption"));
    let note = kit::wrapped("The original file still contains your secret values and won't be changed.", "dim");
    let problem = kit::problem();
    let import = kit::button("Import secrets", "primary");
    let back = kit::button("Back", "ghost");
    let (this, sheet) = (Rc::clone(app), dialog.downgrade());
    back.connect_clicked(move |_| {
        if let Some(sheet) = sheet.upgrade() {
            advance(&this, &sheet);
        }
    });
    let actions = kit::row(8, &[kit::spacer().upcast_ref(), back.upcast_ref(), import.upcast_ref()]);
    let form =
        kit::column(16, &[heading.upcast_ref(), file.upcast_ref(), field.upcast_ref(), note.upcast_ref(), problem.upcast_ref(), actions.upcast_ref()]);
    let busy = busy_form(&dialog, &form);
    dialog.set_default_widget(Some(&import));
    let (this, sheet, entry) = (Rc::clone(app), dialog.downgrade(), prefix.clone());
    import.connect_clicked(move |import| {
        let Some(sheet) = sheet.upgrade() else { return };
        if !import.is_sensitive() {
            return;
        }
        let prefix = entry.text().trim().to_owned();
        if prefix.is_empty() {
            kit::show_problem(&problem, "Enter a prefix for the imported secrets.");
            entry.grab_focus();
            return;
        }
        let (app, path, busy, problem) = (Rc::clone(&this), path.clone(), busy.clone(), problem.clone());
        kit::show_problem(&problem, "");
        busy.set(true, "Importing secrets…");
        sheet.set_can_close(false);
        glib::spawn_future_local(async move {
            let result = async {
                let request = daemon::blocking(move || setup::import_dotenv(&path, &prefix)).await?;
                match app.send(|_| request).await? {
                    Reply::Imported { added, .. } => Ok(added),
                    Reply::Need(Need::PasswordToReplace) => {
                        Err(Error::needs_fix("some secret names already exist. Use another prefix to import without replacing them"))
                    }
                    _ => Err(Error::version_mismatch()),
                }
            }
            .await;
            match result {
                Ok(added) => {
                    sheet.force_close();
                    app.reload();
                    app.toast(&match added {
                        0 => "These secrets are already in your vault.".to_owned(),
                        1 => "Imported 1 secret.".to_owned(),
                        _ => format!("Imported {added} secrets."),
                    });
                }
                Err(error) => {
                    busy.set(false, "");
                    sheet.set_can_close(true);
                    kit::show_problem(&problem, &kit::sentence(&error.message));
                }
            }
        });
    });
    dialog.present(Some(&app.window));
    prefix.grab_focus();
}

fn close_on_click(button: &gtk::Button, dialog: &adw::Dialog) {
    let dialog = dialog.downgrade();
    button.connect_clicked(move |_| {
        if let Some(dialog) = dialog.upgrade() {
            dialog.force_close();
        }
    });
}

fn busy_form(dialog: &adw::Dialog, form: &gtk::Box) -> kit::Busy {
    let busy = kit::Busy::new();
    busy.controls(form);
    kit::fill_dialog(dialog, &kit::column(12, &[busy.widget.upcast_ref(), form.upcast_ref()]));
    busy
}
