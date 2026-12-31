//! The settings page for the app and vault.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{Reply, Request, State},
    polkit,
    popup::Popup,
    setup::{self, Agent},
    vault::{self, Approval, GUI_SIGN_OUT_MINUTES, Setting, Settings},
};
use gtk::{gio, glib};

use crate::{
    app::{App, RestoreNotice},
    daemon, kit,
};

pub struct Page {
    app: Rc<App>,
    page: gtk::ScrolledWindow,
    pub controls: gtk::Box,
    busy: kit::Busy,
    popup: Choice<Popup>,
    approval: Choice<Approval>,
    sign_out: Choice<Option<u32>>,
    auto_lock: Choice<Option<u32>>,
    login: gtk::Switch,
    /// The code is moving the switch, not the User.
    is_showing_login: Cell<bool>,
    skills: [(Agent, gtk::Button); 2],
    backup_status: gtk::Label,
    backup_stale: Cell<bool>,
}

struct Choice<T> {
    list: gtk::DropDown,
    values: RefCell<Vec<(T, String)>>,
    /// The code is changing the list, not the User.
    is_loading: Cell<bool>,
}

impl<T: Copy + PartialEq + 'static> Choice<T> {
    fn new(values: Vec<(T, String)>) -> Self {
        let list = gtk::DropDown::builder().valign(gtk::Align::Center).build();
        Self { list, values: RefCell::new(values), is_loading: Cell::new(false) }
    }

    /// Selects a value, which `config` may have set to one that the list does not offer.
    fn select(&self, value: T, label: impl Fn(T) -> String) {
        let mut values = self.values.borrow_mut();
        if !values.iter().any(|(one, _)| *one == value) {
            values.push((value, label(value)));
        }
        let labels: Vec<_> = values.iter().map(|(_, label)| label.as_str()).collect();
        let at = values.iter().position(|(one, _)| *one == value);
        self.is_loading.set(true);
        if self.list.model().map_or(0, |model| model.n_items()) as usize != labels.len() {
            self.list.set_model(Some(&gtk::StringList::new(&labels)));
        }
        self.list.set_selected(at.unwrap_or(0) as u32);
        self.is_loading.set(false);
    }

    fn picked(&self) -> Option<T> {
        if self.is_loading.get() {
            return None;
        }
        let values = self.values.borrow();
        values.get(self.list.selected() as usize).map(|(value, _)| *value)
    }
}

fn minutes(value: Option<u32>, none: &str) -> String {
    match value {
        None => none.to_owned(),
        Some(1) => "1 minute".to_owned(),
        Some(minutes) => format!("{minutes} minutes"),
    }
}

fn sign_out_text(value: Option<u32>) -> String {
    minutes(value, "When the vault locks")
}

fn auto_lock_text(value: Option<u32>) -> String {
    minutes(value, "Off")
}

fn popup_text(popup: Popup) -> String {
    match popup {
        Popup::System => "System (zenity)".into(),
        Popup::App => "envault app".into(),
    }
}

fn approval_text(approval: Approval) -> String {
    match approval {
        Approval::Button => "Allow button".into(),
        Approval::Password => "Linux password".into(),
    }
}

fn skill_button(app: &Rc<App>, agent: Agent) -> gtk::Button {
    let button = kit::button("Install", "ghost");
    let app = Rc::downgrade(app);
    button.connect_clicked(move |button| {
        let Some(app) = app.upgrade() else { return };
        let button = button.clone();
        button.set_sensitive(false);
        glib::spawn_future_local(async move {
            let result = daemon::blocking(move || agent.install_skill()).await;
            if result.is_ok() {
                button.set_label("Reinstall");
            }
            app.toast(if result.is_ok() { "Skill installed." } else { "Couldn't install this skill." });
            button.set_sensitive(true);
            button.grab_focus();
        });
    });
    button
}

fn labelled<T: Copy>(values: &[T], label: impl Fn(T) -> String) -> Vec<(T, String)> {
    values.iter().map(|value| (*value, label(*value))).collect()
}

impl Page {
    pub fn new(app: &Rc<App>) -> Rc<Self> {
        let backup_status = kit::wrapped("No backup yet", "backup-stale");
        let sign_out = GUI_SIGN_OUT_MINUTES.map(Some);
        let sign_out = [&sign_out[..], &[None]].concat();
        let page = Rc::new(Self {
            app: Rc::clone(app),
            page: gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).build(),
            controls: kit::class(kit::column(0, &[]), "setp"),
            busy: kit::Busy::new(),
            popup: Choice::new(labelled(&[Popup::System, Popup::App], popup_text)),
            approval: Choice::new(labelled(&[Approval::Button, Approval::Password], approval_text)),
            sign_out: Choice::new(labelled(&sign_out, sign_out_text)),
            auto_lock: Choice::new(labelled(&[None, Some(15), Some(60)], auto_lock_text)),
            login: gtk::Switch::new(),
            is_showing_login: Cell::default(),
            skills: [Agent::ClaudeCode, Agent::Codex].map(|agent| (agent, skill_button(app, agent))),
            backup_status,
            backup_stale: Cell::default(),
        });
        let password = kit::button("Change password", "ghost");
        let this = Rc::clone(app);
        password.connect_clicked(move |_| change_password(&this));
        let appearance = gtk::DropDown::from_strings(&kit::APPEARANCES);
        appearance.set_valign(gtk::Align::Center);
        appearance.set_selected(kit::appearance() as u32);
        let settings = Rc::downgrade(&page);
        appearance.connect_selected_notify(move |list| {
            let Some(page) = settings.upgrade() else {
                return;
            };
            if !page.controls.is_sensitive() {
                return;
            }
            page.busy.set(true, "Saving…");
            let list = list.clone();
            let at = list.selected() as usize;
            glib::spawn_future_local(async move {
                let saved = gtk::gio::spawn_blocking(move || kit::save_appearance(at)).await;
                let problem = match saved {
                    Ok(Ok(())) => {
                        kit::show_appearance(at);
                        None
                    }
                    Ok(Err(error)) => Some(kit::sentence(&error.message)),
                    Err(_) => Some("The request failed".to_owned()),
                };
                if let Some(problem) = &problem {
                    list.set_selected(kit::appearance() as u32);
                    page.app.toast(problem);
                }
                page.finish(problem.is_none());
            });
        });
        let backup = kit::button("Back up", "ghost");
        let this = Rc::downgrade(app);
        backup.connect_clicked(move |_| {
            if let Some(app) = this.upgrade() {
                backup_vault(&app);
            }
        });
        let restore = kit::button("Restore", "ghost");
        let this = Rc::clone(app);
        restore.connect_clicked(move |_| restore_vault(&this));
        let [(_, claude), (_, codex)] = &page.skills;
        let connect = kit::button("Connect", "ghost");
        let this = Rc::clone(app);
        connect.connect_clicked(move |_| crate::connect::show(&this));
        let (import, import_hint) = crate::setup::import_action(app, None);
        import.set_label("Import");
        import.remove_css_class("primary");
        import.add_css_class("ghost");
        let (from_bitwarden, bitwarden_hint) = crate::bitwarden::button(app, None);
        from_bitwarden.set_label("Import");
        let settings = Rc::downgrade(&page);
        page.login.connect_active_notify(move |switch| {
            let Some(page) = settings.upgrade() else { return };
            if page.is_showing_login.get() {
                return;
            }
            let enabled = switch.is_active();
            switch.set_sensitive(false);
            glib::spawn_future_local(async move {
                if daemon::blocking(move || setup::start_at_login(enabled)).await.is_err() {
                    page.show_login(!enabled);
                    page.app.toast("Couldn't change whether envault starts at login.");
                }
                page.login.set_sensitive(true);
                page.login.grab_focus();
            });
        });
        let rows = [
            ("Appearance", appearance.upcast_ref()),
            ("Approval popup", page.popup.list.upcast_ref()),
            ("Allow a command with", page.approval.list.upcast_ref()),
            ("Sign out of this window after", page.sign_out.list.upcast_ref()),
            ("Lock the vault after", page.auto_lock.list.upcast_ref()),
            ("Start envault at login", page.login.upcast_ref()),
            ("Claude Code skill", claude.upcast_ref()),
            ("Codex skill", codex.upcast_ref()),
            ("Import a .env file", import.upcast_ref()),
            ("Import from Bitwarden", from_bitwarden.upcast_ref()),
            ("Connect to a server", connect.upcast_ref()),
            ("Master password", password.upcast_ref::<gtk::Widget>()),
            ("Vault backup", backup.upcast_ref::<gtk::Widget>()),
            ("Restore a backup", restore.upcast_ref::<gtk::Widget>()),
        ];
        for (at, (name, control)) in rows.into_iter().enumerate() {
            let label = kit::label(name, "");
            label.set_hexpand(true);
            control.update_relation(&[gtk::accessible::Relation::LabelledBy(&[label.upcast_ref()])]);
            let detail = kit::column(3, &[label.upcast_ref()]);
            match name {
                "Vault backup" => detail.append(&page.backup_status),
                "Import a .env file" => detail.append(&import_hint),
                "Import from Bitwarden" => detail.append(&bitwarden_hint),
                _ => (),
            }
            control.set_valign(gtk::Align::Center);
            detail.set_hexpand(true);
            detail.set_valign(gtk::Align::Center);
            let row = kit::row(12, &[detail.upcast_ref(), control]);
            page.controls.append(&kit::class(row, if at == 0 { "set first" } else { "set" }));
        }
        page.busy.controls(&page.controls);
        let content = kit::column(0, &[page.busy.widget.upcast_ref(), page.controls.upcast_ref()]);
        page.page.set_child(Some(&content));
        page.watch(|page| &page.popup, Setting::Popup);
        page.watch(|page| &page.approval, Setting::Approval);
        page.watch(|page| &page.sign_out, Setting::GuiSignOut);
        page.watch(|page| &page.auto_lock, Setting::AutoLock);
        page
    }

    pub fn widget(&self) -> &gtk::ScrolledWindow {
        &self.page
    }

    fn watch<T: Copy + PartialEq + 'static>(self: &Rc<Self>, choice: fn(&Self) -> &Choice<T>, setting: fn(T) -> Setting) {
        let page = Rc::downgrade(self);
        choice(self).list.connect_selected_notify(move |_| {
            let Some(page) = page.upgrade() else { return };
            let Some(value) = choice(&page).picked() else {
                return;
            };
            if !page.controls.is_sensitive() {
                return;
            }
            page.busy.set(true, "Saving…");
            glib::spawn_future_local(async move {
                let saved = page.change(setting(value)).await;
                page.finish(saved);
            });
        });
    }

    pub fn backup_is_stale(&self) -> bool {
        self.backup_stale.get()
    }

    pub async fn load(&self) -> Result<()> {
        if let Ok(enabled) = daemon::blocking(setup::starts_at_login).await {
            self.show_login(enabled);
        }
        for (agent, button) in &self.skills {
            let agent = *agent;
            let installed = daemon::blocking(move || agent.has_skill()).await.unwrap_or(false);
            button.set_label(if installed { "Reinstall" } else { "Install" });
        }
        let (text, stale) = match daemon::last_backup_unix().await {
            Ok(Some(saved)) => {
                let date = glib::DateTime::from_unix_local(saved as i64).map_or_else(|_| "unknown date".to_owned(), |date| date_text(&date));
                let days = backup_days_ago(saved);
                let age = match days {
                    0 => "today".to_owned(),
                    1 => "1 day ago".to_owned(),
                    days => format!("{days} days ago"),
                };
                (format!("Last backup {date}, {age}"), daemon::backup_is_old().await.unwrap_or(true))
            }
            Ok(None) => match daemon::was_restored_from_backup().await {
                Ok(true) => ("Restored from a backup".to_owned(), true),
                Ok(false) => ("No backup yet".to_owned(), true),
                Err(_) => ("Backup status unavailable".to_owned(), true),
            },
            Err(_) => ("Backup status unavailable".to_owned(), true),
        };
        self.backup_stale.set(stale);
        self.backup_status.set_label(&text);
        self.backup_status.set_css_classes(&[if stale { "backup-stale" } else { "backup-date" }]);
        self.request(None).await
    }

    fn show_login(&self, enabled: bool) {
        self.is_showing_login.set(true);
        self.login.set_active(enabled);
        self.is_showing_login.set(false);
    }

    fn finish(&self, saved: bool) {
        self.busy.set(false, "");
        self.app.settings_finished(saved);
    }

    async fn change(&self, setting: Setting) -> bool {
        if let Err(error) = self.request(Some(setting)).await {
            self.app.toast(&kit::sentence(&error.message));
            // Show the value that is still in force.
            let _ = self.load().await;
            return false;
        }
        if let Setting::Approval(Approval::Password) = setting {
            match polkit::install_hint() {
                Ok(Some(hint)) => show_hint(&self.app, &hint),
                Ok(None) => {}
                Err(error) => self.app.toast(&kit::sentence(&error.message)),
            }
        }
        true
    }

    async fn request(&self, change: Option<Setting>) -> Result<()> {
        let config = |password| Request::Config { change, password };
        let Reply::Settings { settings, popup } = self.app.send(config).await? else {
            return Err(Error::version_mismatch());
        };
        let Settings { auto_lock_minutes, approval, gui_sign_out_minutes } = settings;
        self.popup.select(popup, popup_text);
        self.approval.select(approval, approval_text);
        self.sign_out.select(gui_sign_out_minutes, sign_out_text);
        self.auto_lock.select(auto_lock_minutes, auto_lock_text);
        Ok(())
    }
}

fn backup_name() -> String {
    let date = glib::DateTime::now_local().and_then(|date| date.format("%Y-%m-%d")).map_or_else(|_| "backup".to_owned(), |date| date.to_string());
    format!("envault-backup-{date}.age")
}

fn file_filters() -> (gio::ListStore, gtk::FileFilter) {
    let age = gtk::FileFilter::new();
    age.set_name(Some("Vault backups (*.age)"));
    age.add_suffix("age");
    let all = gtk::FileFilter::new();
    all.set_name(Some("All files"));
    all.add_pattern("*");
    let filters = gio::ListStore::builder().item_type(gtk::FileFilter::static_type()).build();
    filters.append(&age);
    filters.append(&all);
    (filters, age)
}

pub fn backup_vault(app: &Rc<App>) {
    let picker = gtk::FileDialog::builder().title("Back up the vault").initial_name(backup_name()).build();
    let app = Rc::clone(app);
    glib::spawn_future_local(async move {
        let file = match picker.save_future(Some(&app.window)).await {
            Ok(file) => file,
            Err(error) if dialog_cancelled(&error) => return,
            Err(error) => return app.toast(&error.to_string()),
        };
        let Some(path) = file.path() else {
            return app.toast("Choose a local backup file.");
        };
        if is_active_vault(&path) {
            return app.toast("The active vault cannot be used as a backup.");
        }
        let replacing = path.exists();
        match daemon::backup(path.clone()).await {
            Ok(()) => {
                let name = path.file_name().map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned());
                app.toast(&format!("{} {name}", if replacing { "Replaced" } else { "Backed up" }));
                app.reload();
            }
            Err(error) => backup_failed(&app, path, error),
        }
    });
}

fn backup_failed(app: &Rc<App>, path: std::path::PathBuf, error: daemon::BackupError) {
    let (heading, body, action) = match error {
        daemon::BackupError::Other(error) => (
            "Backup not created",
            format!(
                "No backup was made. {} Check that the vault is available and the destination is writable, then try again.",
                kit::sentence(error.message.split(" (os error ").next().unwrap_or(&error.message))
            ),
            "Try again",
        ),
        daemon::BackupError::Date(error) => (
            "Backup date not saved",
            format!(
                "The backup was written to {}, but its date could not be recorded: {}",
                path.display(),
                kit::sentence(error.message.split(" (os error ").next().unwrap_or(&error.message))
            ),
            "Close",
        ),
    };
    let alert = kit::alert(heading, &body, action);
    if action == "Close" {
        alert.remove_response("cancel");
        alert.set_close_response("ok");
        alert.set_default_response(Some("ok"));
    }
    if action == "Try again" {
        let retry_app = Rc::clone(app);
        alert.connect_response(Some("ok"), move |_, _| backup_vault(&retry_app));
    }
    alert.present(Some(&app.window));
}

pub fn restore_first_vault(app: &Rc<App>) {
    let app = Rc::clone(app);
    glib::spawn_future_local(async move {
        if let Some(path) = backup_file(&app).await {
            restore_dialog(&app, path, true, true);
        }
    });
}

pub fn restore_vault(app: &Rc<App>) {
    let app = Rc::clone(app);
    glib::spawn_future_local(async move {
        let copies = match daemon::recovery_copies().await {
            Ok(copies) => copies,
            Err(error) => return app.toast(&kit::sentence(&error.message)),
        };
        let path = if copies.is_empty() {
            backup_file(&app).await
        } else {
            let dates = copies.iter().map(|path| recovery_date(path).unwrap_or_else(|| NO_DATE.to_owned())).collect::<Vec<_>>();
            let dates = dates.iter().map(String::as_str).collect::<Vec<_>>();
            let choice = gtk::DropDown::from_strings(&dates);
            let field = kit::field(&kit::label("Previous vault", "fl"), &choice);
            let dialog = adw::AlertDialog::new(Some("Choose a backup"), Some("The active vault is not listed."));
            dialog.set_extra_child(Some(&field));
            dialog.add_response("cancel", "Cancel");
            dialog.add_response("browse", "Browse for a backup");
            dialog.add_response("restore", "Restore selected");
            dialog.set_close_response("cancel");
            dialog.set_default_response(Some("restore"));
            dialog.set_response_appearance("restore", adw::ResponseAppearance::Suggested);
            match dialog.choose_future(Some(&app.window)).await.as_str() {
                "restore" => copies.get(choice.selected() as usize).cloned(),
                "browse" => backup_file(&app).await,
                _ => None,
            }
        };
        let Some(path) = path else { return };
        let no_vault = matches!(daemon::status().await, Ok(State::None));
        restore_dialog(&app, path, no_vault, false);
    });
}

async fn backup_file(app: &Rc<App>) -> Option<std::path::PathBuf> {
    let picker = gtk::FileDialog::builder().title("Choose a vault backup").build();
    let (filters, age) = file_filters();
    picker.set_filters(Some(&filters));
    picker.set_default_filter(Some(&age));
    let file = match picker.open_future(Some(&app.window)).await {
        Ok(file) => file,
        Err(error) if dialog_cancelled(&error) => return None,
        Err(error) => {
            app.toast(&error.to_string());
            return None;
        }
    };
    let Some(path) = file.path() else {
        app.toast("Choose a local backup file.");
        return None;
    };
    if is_active_vault(&path) {
        app.toast("The active vault is not a backup.");
        return None;
    }
    Some(path)
}

fn is_active_vault(path: &std::path::Path) -> bool {
    let Ok(vault) = envault::files::vault_path() else { return false };
    path == vault.as_path() || path.canonicalize().ok().zip(vault.canonicalize().ok()).is_some_and(|(selected, active)| selected == active)
}

pub(crate) fn dialog_cancelled(error: &glib::Error) -> bool {
    error.matches(gtk::DialogError::Dismissed) || error.matches(gtk::DialogError::Cancelled) || error.matches(gtk::gio::IOErrorEnum::Cancelled)
}

fn date_text(date: &glib::DateTime) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    format!("{} {} {}", date.day_of_month(), MONTHS[(date.month() - 1) as usize], date.year())
}

fn date_time_text(date: &glib::DateTime) -> String {
    format!("{}, {:02}:{:02}:{:02}", date_text(date), date.hour(), date.minute(), date.second())
}

fn backup_days_ago(saved: u64) -> i64 {
    let Ok(saved) = glib::DateTime::from_unix_local(saved as i64) else { return 0 };
    let Ok(today) = glib::DateTime::now_local() else { return 0 };
    let midnight = |date: &glib::DateTime| glib::DateTime::from_utc(date.year(), date.month(), date.day_of_month(), 0, 0, 0.0);
    let (Ok(today), Ok(saved)) = (midnight(&today), midnight(&saved)) else {
        return 0;
    };
    today.difference(&saved).as_days().max(0)
}

const NO_DATE: &str = "Date unavailable";

fn recovery_date(path: &std::path::Path) -> Option<String> {
    let Some(stamp) =
        path.file_name().and_then(|name| name.to_str()).and_then(|name| name.strip_prefix("vault.age.before-restore-")).and_then(|stamp| stamp.get(..17))
    else {
        return file_date(path);
    };
    let number = |value: Option<&str>| value.and_then(|value| value.parse::<i32>().ok());
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(stamp.get(..4)),
        number(stamp.get(5..7)),
        number(stamp.get(8..10)),
        number(stamp.get(11..13)),
        number(stamp.get(13..15)),
        number(stamp.get(15..17)),
    ) else {
        return file_date(path);
    };
    let date = glib::DateTime::from_local(year, month, day, hour, minute, f64::from(second));
    date.map_or_else(|_| file_date(path), |date| Some(date_time_text(&date)))
}

fn file_date(path: &std::path::Path) -> Option<String> {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .and_then(|seconds| glib::DateTime::from_unix_local(seconds).ok())
        .map(|date| date_time_text(&date))
}

fn restore_dialog(app: &Rc<App>, path: std::path::PathBuf, no_vault: bool, first: bool) {
    let password = app.password_box();
    let problem = kit::problem();
    let busy = kit::Busy::new();
    let dialog = adw::Dialog::builder().title("Restore a backup").build();
    let name = path.file_name().map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned());
    let count = app.secret_count();
    let summary = count.map_or_else(
        || {
            if no_vault {
                "There is no current vault to replace.".to_owned()
            } else {
                "Restoring replaces the current vault and keeps a dated copy.".to_owned()
            }
        },
        |count| {
            let noun = if count == 1 { "secret" } else { "secrets" };
            format!("The current vault has {count} {noun}. Restoring replaces it and keeps a dated copy in ~/.local/share/envault/.")
        },
    );
    let summary = if app.has_kept_edit() { format!("{summary} The unsaved edit in this window will be discarded.") } else { summary };
    let details = kit::column(
        4,
        &[
            kit::wrapped(&name, "mono").upcast_ref(),
            kit::wrapped(&recovery_date(&path).map_or_else(|| NO_DATE.to_owned(), |date| format!("Date {date}")), "dim").upcast_ref(),
            kit::wrapped(&summary, "").upcast_ref(),
        ],
    );
    let heading = kit::wrapped("Restore this backup?", "sh");
    let fields = kit::column(12, &[kit::field(&kit::label("Backup master password", "fl"), &password).upcast_ref(), problem.upcast_ref()]);
    let cancel = kit::button("Cancel", "ghost");
    let restore = kit::button("Restore vault", "primary");
    let actions = kit::row(8, &[kit::spacer().upcast_ref(), cancel.upcast_ref(), restore.upcast_ref()]);
    let body = kit::column(16, &[heading.upcast_ref(), details.upcast_ref(), fields.upcast_ref(), actions.upcast_ref()]);
    busy.controls(&body);
    let content = kit::column(18, &[busy.widget.upcast_ref(), body.upcast_ref()]);
    kit::fill_dialog(&dialog, &content);
    let closed = dialog.downgrade();
    cancel.connect_clicked(move |_| {
        if let Some(dialog) = closed.upgrade() {
            dialog.force_close();
        }
    });
    let problem_changed = problem.clone();
    let input_changed = password.clone();
    password.connect_changed(move |_| {
        input_changed.remove_css_class("err");
        kit::show_problem(&problem_changed, "");
    });
    let is_busy = Rc::new(Cell::default());
    let (restore_app, restore_dialog, restore_password, restore_problem, restore_busy) =
        (Rc::clone(app), dialog.downgrade(), password.clone(), problem.clone(), busy.clone());
    let restore_running = Rc::clone(&is_busy);
    restore.connect_clicked(move |_| {
        let Some(dialog) = restore_dialog.upgrade() else { return };
        if restore_running.replace(true) {
            return;
        }
        let entered = kit::text(&restore_password);
        if entered.is_empty() {
            restore_running.set(false);
            restore_password.add_css_class("err");
            kit::show_problem(&restore_problem, "Enter the backup master password.");
            return kit::retry(&restore_password);
        }
        kit::show_problem(&restore_problem, "");
        dialog.set_can_close(false);
        restore_busy.set(true, "Restoring the vault…");
        let (app, dialog, input, problem, busy, path, running) = (
            Rc::clone(&restore_app),
            dialog,
            restore_password.clone(),
            restore_problem.clone(),
            restore_busy.clone(),
            path.clone(),
            Rc::clone(&restore_running),
        );
        glib::spawn_future_local(async move {
            let result = async {
                daemon::ensure_installed().await?;
                daemon::restore(path, entered.clone(), first).await
            }
            .await;
            match result {
                Ok(Reply::Restored { secrets: _, kept_old, kept_path, warning }) => {
                    let previous =
                        if kept_path.is_some() || kept_old { " Your previous vault was kept. To go back, choose Restore a backup." } else { "" };
                    let notice = format!("Sign in with the backup's master password.{previous}");
                    let warning = warning.map(|_| "Warning: the backup date in Settings may be wrong. Make a new backup.".to_owned());
                    dialog.force_close();
                    if first && app.sign_in(entered).await.is_ok() {
                        crate::setup::finish(&app, "Your backup is restored.", warning.as_deref()).await;
                    } else {
                        app.restored_backup(RestoreNotice { text: notice, warning });
                    }
                }
                Ok(_) => {
                    running.set(false);
                    busy.set(false, "");
                    dialog.set_can_close(true);
                    restore_error(&input, &problem, "The restore request failed.");
                }
                Err(error) => {
                    if first && matches!(daemon::status().await, Ok(State::Locked | State::Unlocked { .. })) {
                        dialog.force_close();
                        app.show_start(false);
                        app.toast("A vault already exists. Sign in to use it.");
                    } else {
                        running.set(false);
                        busy.set(false, "");
                        dialog.set_can_close(true);
                        restore_error(&input, &problem, &kit::password_problem(&error));
                    }
                }
            }
        });
    });
    let escape_dialog = dialog.downgrade();
    let escape_running = Rc::clone(&is_busy);
    let keys = gtk::EventControllerKey::new();
    keys.connect_key_pressed(move |_, key, _, _| {
        if key == gtk::gdk::Key::Escape
            && !escape_running.get()
            && let Some(dialog) = escape_dialog.upgrade()
        {
            dialog.force_close();
            glib::Propagation::Stop
        } else {
            glib::Propagation::Proceed
        }
    });
    dialog.add_controller(keys);
    dialog.set_default_widget(Some(&restore));
    dialog.present(Some(&app.window));
    password.grab_focus();
}

fn restore_error(password: &gtk::PasswordEntry, problem: &gtk::Label, message: &str) {
    password.add_css_class("err");
    kit::show_problem(problem, message);
    kit::retry(password);
}

/// Until this command runs, polkit cannot ask and every request is denied.
fn show_hint(app: &Rc<App>, hint: &str) {
    let command = hint.lines().last().unwrap_or(hint).trim().to_owned();
    let alert = adw::AlertDialog::new(Some("Install the polkit policy once"), Some("Until you run this command in a terminal, every request is denied."));
    let text = kit::wrapped(&command, "mono");
    text.set_selectable(true);
    alert.set_extra_child(Some(&text));
    alert.add_response("close", "Close");
    alert.add_response("copy", "Copy command");
    alert.set_response_appearance("copy", adw::ResponseAppearance::Suggested);
    alert.set_close_response("close");
    let this = Rc::clone(app);
    alert.connect_response(Some("copy"), move |_, _| {
        this.window.clipboard().set_text(&command);
        this.toast("Copied the command");
    });
    alert.present(Some(&app.window));
}

fn change_password(app: &Rc<App>) {
    let (current, new, again) = (app.password_box(), app.password_box(), app.password_box());
    let (problem, current_problem, new_problem, repeat_problem) = (kit::problem(), kit::problem(), kit::problem(), kit::problem());
    let new_field = kit::column(
        5,
        &[
            kit::field(&kit::label("New master password", "fl"), &new).upcast_ref(),
            kit::wrapped("Use 12 or more characters from three unrelated words.", "dim caption").upcast_ref(),
            new_problem.upcast_ref(),
        ],
    );
    let current_field = kit::column(5, &[kit::field(&kit::label("Current master password", "fl"), &current).upcast_ref(), current_problem.upcast_ref()]);
    let repeat_field = kit::column(5, &[kit::field(&kit::label("Repeat the new password", "fl"), &again).upcast_ref(), repeat_problem.upcast_ref()]);
    let fields = kit::column(12, &[current_field.upcast_ref(), new_field.upcast_ref(), repeat_field.upcast_ref(), problem.upcast_ref()]);
    let dialog = adw::Dialog::builder().title("Change the master password").build();
    let cancel = kit::button("Cancel", "ghost");
    let save = kit::button("Change password", "primary");
    let busy = kit::Busy::new();
    let actions = kit::row(8, &[kit::spacer().upcast_ref(), cancel.upcast_ref(), save.upcast_ref()]);
    let body = kit::column(18, &[kit::wrapped("Change the master password", "sh").upcast_ref(), fields.upcast_ref(), actions.upcast_ref()]);
    busy.controls(&body);
    let content = kit::column(18, &[busy.widget.upcast_ref(), body.upcast_ref()]);
    kit::fill_dialog(&dialog, &content);
    let closed = dialog.clone();
    cancel.connect_clicked(move |_| {
        closed.close();
    });
    let default = save.clone();
    for (entry, issue) in [(&current, &current_problem), (&new, &new_problem), (&again, &repeat_problem)] {
        let issue = issue.clone();
        entry.connect_changed(move |entry| {
            entry.remove_css_class("err");
            kit::show_problem(&issue, "");
        });
    }
    let (this, shown) = (Rc::clone(app), dialog.clone());
    save.connect_clicked(move |_| {
        if kit::text(&current).is_empty() {
            current.add_css_class("err");
            kit::show_problem(&current_problem, "Enter the current master password.");
            return kit::retry(&current);
        }
        let password = kit::text(&new);
        if let Err(error) = vault::check_password(&password) {
            new.add_css_class("err");
            kit::show_problem(&new_problem, &kit::sentence(&error.message));
            return kit::retry(&new);
        }
        if password != kit::text(&again) {
            again.add_css_class("err");
            kit::show_problem(&repeat_problem, "The passwords differ. Nothing was changed.");
            return kit::retry(&again);
        }
        kit::show_problem(&problem, "");
        shown.set_can_close(false);
        busy.set(true, "Changing password…");
        let old_password = kit::text(&current);
        let (app, dialog, busy) = (Rc::clone(&this), shown.clone(), busy.clone());
        let (current, current_problem, problem) = (current.clone(), current_problem.clone(), problem.clone());
        glib::spawn_future_local(async move {
            let result = app.change_password(old_password, password).await;
            busy.set(false, "");
            dialog.set_can_close(true);
            match result {
                Ok(()) => {
                    dialog.force_close();
                    app.toast("Changed the master password. Older backups open with the old one");
                }
                Err(error) => {
                    if error.code == kit::REFUSED {
                        let text = "Wrong current password. Nothing was changed.";
                        current.add_css_class("err");
                        kit::show_problem(&current_problem, text);
                        kit::retry(&current);
                    } else {
                        kit::show_problem(&problem, &kit::sentence(&error.message));
                    }
                }
            }
        });
    });
    dialog.set_default_widget(Some(&default));
    dialog.present(Some(&app.window));
}
