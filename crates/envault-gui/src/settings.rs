//! The settings page. Each control is one key of `envault config`, except the appearance.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{Reply, Request},
    polkit,
    popup::Popup,
    vault::{Approval, GUI_SIGN_OUT_MINUTES, Setting, Settings},
};
use gtk::glib;

use crate::{app::App, daemon, kit};

pub struct Page {
    app: Rc<App>,
    page: gtk::ScrolledWindow,
    pub controls: gtk::Box,
    busy: kit::Busy,
    popup: Choice<Popup>,
    approval: Choice<Approval>,
    sign_out: Choice<Option<u32>>,
    auto_lock: Choice<Option<u32>>,
    warning: gtk::Label,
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
        Self {
            list,
            values: RefCell::new(values),
            is_loading: Cell::new(false),
        }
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
        values
            .get(self.list.selected() as usize)
            .map(|(value, _)| *value)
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

fn labelled<T: Copy>(values: &[T], label: impl Fn(T) -> String) -> Vec<(T, String)> {
    values.iter().map(|value| (*value, label(*value))).collect()
}

impl Page {
    pub fn new(app: &Rc<App>) -> Rc<Self> {
        let warning = kit::wrapped(
            "The last backup is older than 7 days, or none exists.",
            "warning",
        );
        warning.set_visible(false);
        let sign_out = GUI_SIGN_OUT_MINUTES.map(Some);
        let sign_out = [&sign_out[..], &[None]].concat();
        let page = Rc::new(Self {
            app: Rc::clone(app),
            page: gtk::ScrolledWindow::builder()
                .hscrollbar_policy(gtk::PolicyType::Never)
                .build(),
            controls: kit::class(kit::column(0, &[]), "setp"),
            busy: kit::Busy::new(),
            popup: Choice::new(labelled(&[Popup::System, Popup::App], popup_text)),
            approval: Choice::new(labelled(
                &[Approval::Button, Approval::Password],
                approval_text,
            )),
            sign_out: Choice::new(labelled(&sign_out, sign_out_text)),
            auto_lock: Choice::new(labelled(&[None, Some(15), Some(60)], auto_lock_text)),
            warning,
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
        let rows = [
            ("Appearance", appearance.upcast_ref()),
            ("Approval popup", page.popup.list.upcast_ref()),
            ("Allow a command with", page.approval.list.upcast_ref()),
            (
                "Sign out of this window after",
                page.sign_out.list.upcast_ref(),
            ),
            ("Lock the vault after", page.auto_lock.list.upcast_ref()),
            ("Master password", password.upcast_ref::<gtk::Widget>()),
            ("Vault backup", backup.upcast_ref::<gtk::Widget>()),
            ("Restore a backup", restore.upcast_ref::<gtk::Widget>()),
        ];
        for (at, (name, control)) in rows.into_iter().enumerate() {
            let label = kit::label(name, "");
            label.set_hexpand(true);
            control
                .update_relation(&[gtk::accessible::Relation::LabelledBy(&[label.upcast_ref()])]);
            let row = kit::row(12, &[label.upcast_ref(), control]);
            page.controls
                .append(&kit::class(row, if at == 0 { "set first" } else { "set" }));
        }
        page.busy.controls(&page.controls);
        let content = kit::column(
            12,
            &[
                page.warning.upcast_ref(),
                page.busy.widget.upcast_ref(),
                page.controls.upcast_ref(),
            ],
        );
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

    fn watch<T: Copy + PartialEq + 'static>(
        self: &Rc<Self>,
        choice: fn(&Self) -> &Choice<T>,
        setting: fn(T) -> Setting,
    ) {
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

    pub async fn load(&self) -> Result<()> {
        let backup_is_old = daemon::backup_is_old().await?;
        self.warning.set_visible(backup_is_old);
        self.request(None).await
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
        let Settings {
            auto_lock_minutes,
            approval,
            gui_sign_out_minutes,
        } = settings;
        self.popup.select(popup, popup_text);
        self.approval.select(approval, approval_text);
        self.sign_out.select(gui_sign_out_minutes, sign_out_text);
        self.auto_lock.select(auto_lock_minutes, auto_lock_text);
        Ok(())
    }
}

fn backup_vault(app: &Rc<App>) {
    let picker = gtk::FileDialog::builder()
        .title("Back up the vault")
        .build();
    let app = Rc::clone(app);
    glib::spawn_future_local(async move {
        let file = match picker.save_future(Some(&app.window)).await {
            Ok(file) => file,
            Err(error) if error.matches(gtk::gio::IOErrorEnum::Cancelled) => return,
            Err(error) => return app.toast(&error.to_string()),
        };
        let Some(path) = file.path() else {
            return app.toast("Choose a local backup file.");
        };
        match daemon::backup(path).await {
            Ok(()) => {
                app.toast("Vault backed up.");
                app.reload();
            }
            Err(error) => app.toast(&kit::sentence(&error.message)),
        }
    });
}

fn restore_vault(app: &Rc<App>) {
    let picker = gtk::FileDialog::builder()
        .title("Choose a vault backup")
        .build();
    let app = Rc::clone(app);
    glib::spawn_future_local(async move {
        let file = match picker.open_future(Some(&app.window)).await {
            Ok(file) => file,
            Err(error) if error.matches(gtk::gio::IOErrorEnum::Cancelled) => return,
            Err(error) => return app.toast(&error.to_string()),
        };
        let Some(path) = file.path() else {
            return app.toast("Choose a local backup file.");
        };
        let password = kit::password();
        let problem = kit::problem();
        let busy = kit::Busy::new();
        let dialog = adw::Dialog::builder().title("Restore a backup").build();
        let cancel = kit::button("Cancel", "ghost");
        let restore = kit::button("Restore vault", "primary");
        let fields = kit::column(
            12,
            &[
                kit::field(&kit::label("Backup master password", "fl"), &password).upcast_ref(),
                problem.upcast_ref(),
            ],
        );
        let actions = kit::row(
            8,
            &[
                kit::spacer().upcast_ref(),
                cancel.upcast_ref(),
                restore.upcast_ref(),
            ],
        );
        let body = kit::column(18, &[fields.upcast_ref(), actions.upcast_ref()]);
        busy.controls(&body);
        let content = kit::column(18, &[busy.widget.upcast_ref(), body.upcast_ref()]);
        kit::fill_dialog(&dialog, &content);
        let closed = dialog.clone();
        cancel.connect_clicked(move |_| {
            closed.close();
        });
        let (restore_app, restore_dialog, restore_password, restore_problem, restore_busy) = (
            Rc::clone(&app),
            dialog.clone(),
            password.clone(),
            problem.clone(),
            busy.clone(),
        );
        restore.connect_clicked(move |_| {
            let entered = kit::text(&restore_password);
            if entered.is_empty() {
                return kit::show_problem(&problem, "Enter the backup master password.");
            }
            let app = Rc::clone(&restore_app);
            let dialog = restore_dialog.clone();
            let problem = restore_problem.clone();
            let busy = restore_busy.clone();
            let path = path.clone();
            dialog.set_can_close(false);
            busy.set(true, "Restoring the vault…");
            glib::spawn_future_local(async move {
                match daemon::restore(path, entered).await {
                    Ok(Reply::Restored { secrets, kept_old }) => {
                        dialog.force_close();
                        let previous = if kept_old {
                            " The previous vault was kept."
                        } else {
                            ""
                        };
                        app.toast(&format!(
                            "Restored {secrets} secrets.{previous} The vault is locked."
                        ));
                        app.sign_out();
                    }
                    Ok(_) => {
                        busy.set(false, "");
                        dialog.set_can_close(true);
                        kit::show_problem(&problem, "The restore request failed.");
                    }
                    Err(error) => {
                        busy.set(false, "");
                        dialog.set_can_close(true);
                        kit::show_problem(&problem, &kit::sentence(&error.message));
                    }
                }
            });
        });
        dialog.set_default_widget(Some(&restore));
        dialog.present(Some(&app.window));
    });
}

/// Until this command runs, polkit cannot ask and every request is denied.
fn show_hint(app: &Rc<App>, hint: &str) {
    let command = hint.lines().last().unwrap_or(hint).trim().to_owned();
    let alert = adw::AlertDialog::new(
        Some("Install the polkit policy once"),
        Some("Until you run this command in a terminal, every request is denied."),
    );
    let text = kit::wrapped(&command, "mono");
    text.set_selectable(true);
    alert.set_extra_child(Some(&text));
    alert.add_response("close", "Close");
    alert.add_response("copy", "Copy command");
    alert.set_close_response("close");
    let this = Rc::clone(app);
    alert.connect_response(Some("copy"), move |_, _| {
        this.window.clipboard().set_text(&command);
        this.toast("Copied the command");
    });
    alert.present(Some(&app.window));
}

fn change_password(app: &Rc<App>) {
    let (current, new, again) = (kit::password(), kit::password(), kit::password());
    let problem = kit::problem();
    let fields = kit::column(
        12,
        &[
            kit::field(&kit::label("Current master password", "fl"), &current).upcast_ref(),
            kit::field(&kit::label("New master password", "fl"), &new).upcast_ref(),
            kit::wrapped("Use at least 12 characters. Try maple-river-copper.", "dim").upcast_ref(),
            kit::field(&kit::label("Repeat the new password", "fl"), &again).upcast_ref(),
            problem.upcast_ref(),
        ],
    );
    let dialog = adw::Dialog::builder()
        .title("Change the master password")
        .build();
    let cancel = kit::button("Cancel", "ghost");
    let save = kit::button("Change password", "primary");
    let busy = kit::Busy::new();
    let actions = kit::row(
        8,
        &[
            kit::spacer().upcast_ref(),
            cancel.upcast_ref(),
            save.upcast_ref(),
        ],
    );
    let body = kit::column(
        18,
        &[
            kit::wrapped("Change the master password", "sh").upcast_ref(),
            fields.upcast_ref(),
            actions.upcast_ref(),
        ],
    );
    busy.controls(&body);
    let content = kit::column(18, &[busy.widget.upcast_ref(), body.upcast_ref()]);
    kit::fill_dialog(&dialog, &content);
    let closed = dialog.clone();
    cancel.connect_clicked(move |_| {
        closed.close();
    });
    let default = save.clone();
    current.connect_changed(|entry| entry.remove_css_class("err"));
    let (this, shown) = (Rc::clone(app), dialog.clone());
    save.connect_clicked(move |_| {
        if kit::text(&current).is_empty() {
            current.grab_focus();
            return kit::show_problem(&problem, "Enter the current master password.");
        }
        let password = kit::text(&new);
        if password.chars().count() < 12 {
            new.grab_focus();
            return kit::show_problem(
                &problem,
                "Use at least 12 characters. Try maple-river-copper.",
            );
        }
        if password != kit::text(&again) {
            return kit::show_problem(&problem, "The passwords differ. Nothing was changed.");
        }
        kit::show_problem(&problem, "");
        shown.set_can_close(false);
        busy.set(true, "Changing password…");
        let old_password = kit::text(&current);
        let (app, dialog, busy) = (Rc::clone(&this), shown.clone(), busy.clone());
        let (current, problem) = (current.clone(), problem.clone());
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
                        kit::show_problem(&problem, text);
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
