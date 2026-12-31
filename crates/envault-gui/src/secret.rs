//! The dialog that adds or edits one secret.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{Need, Reply, Request, Secret},
    mapping::Mapping,
    vault::{self, Mode},
};
use gtk::glib;

use crate::{
    app::{self, App, Editor},
    kit, moving, window,
};

/// What the User typed and did not save.
pub struct Edit {
    is_new: bool,
    name: String,
    /// `None` if only the mode changed, because the stored value can change until the next sign-in.
    value: Option<Secret>,
    mode: Mode,
    /// `None` if the User left the box as it was, because the stored mark can change until the next sign-in.
    reprompt: Option<bool>,
    /// The server vault that a new secret goes to.
    store: Option<String>,
    chose_mode: bool,
}

impl Edit {
    pub fn title(&self) -> &str {
        if self.name.is_empty() { "a new secret" } else { &self.name }
    }
}

enum Name {
    Stored(String),
    New(gtk::Entry),
}

pub struct Dialog {
    app: Rc<App>,
    dialog: adw::Dialog,
    name: Name,
    /// "Store in" for a new secret: This computer, then the server vaults.
    store: gtk::DropDown,
    /// The choice that a typed vault name replaced.
    store_before_name: Cell<Option<u32>>,
    vaults: Vec<String>,
    saved_as: gtk::Label,
    value: gtk::PasswordEntry,
    value_label: gtk::Label,
    controls: gtk::Box,
    modes: Vec<(Mode, gtk::ToggleButton)>,
    check: gtk::CheckButton,
    stored_check: bool,
    /// What the vault holds, once it is known.
    stored: RefCell<Option<Secret>>,
    stored_mode: Mode,
    /// The User clicked a mode, so a new name no longer changes it.
    chose_mode: Cell<bool>,
    problem: gtk::Label,
    close: gtk::Button,
    save: gtk::Button,
    busy: kit::Busy,
    is_busy: Cell<bool>,
}

impl Dialog {
    pub fn show(app: &Rc<App>, path: &str, mode: Mode, held: &[Mapping]) {
        Self::open(app, Name::Stored(path.to_owned()), mode, held, None);
    }

    pub fn add(app: &Rc<App>) {
        Self::open(app, Self::new_name(), Mode::Always, &[], None);
    }

    pub fn resume(app: &Rc<App>, edit: Edit) {
        let name = if edit.is_new { Self::new_name() } else { Name::Stored(edit.name.clone()) };
        let main = app.main();
        let (mode, held) = main.map_or((Mode::Always, Vec::new()), |main| (main.mode(&edit.name), main.held(&edit.name)));
        Self::open(app, name, mode, &held, Some(edit));
    }

    fn new_name() -> Name {
        let entry = gtk::Entry::builder().placeholder_text("acme/prod/API_KEY").activates_default(true);
        Name::New(kit::class(entry.build(), "mono"))
    }

    fn open(app: &Rc<App>, name: Name, mode: Mode, held: &[Mapping], edit: Option<Edit>) {
        let title = match &name {
            Name::Stored(path) => path,
            Name::New(_) => "Add a secret",
        };
        let is_new = matches!(name, Name::New(_));
        let dialog = adw::Dialog::builder().title(title);
        let mut modes: Vec<(Mode, gtk::ToggleButton)> = Vec::new();
        for mode in kit::MODES {
            let button = gtk::ToggleButton::builder().label(kit::mode_text(mode)).hexpand(true).build();
            button.set_group(modes.first().map(|(_, first)| first));
            modes.push((mode, button));
        }
        let vaults: Vec<_> = app.vaults().into_iter().map(|(name, _)| name).collect();
        let places: Vec<_> = std::iter::once("This computer").chain(vaults.iter().map(String::as_str)).collect();
        let stored_check = matches!(&name, Name::Stored(path) if app.main().is_some_and(|main| main.reprompt(path)));
        let check = kit::check();
        check.set_active(stored_check);
        let this = Rc::new(Self {
            app: Rc::clone(app),
            store: gtk::DropDown::from_strings(&places),
            store_before_name: Cell::new(None),
            vaults,
            saved_as: kit::wrapped("", "dim caption"),
            dialog: dialog.build(),
            name,
            value: kit::password(),
            value_label: kit::label("Value", "fl"),
            controls: kit::column(18, &[]),
            modes,
            check,
            stored_check,
            stored: RefCell::default(),
            stored_mode: mode,
            chose_mode: Cell::new(false),
            problem: kit::problem(),
            close: kit::button(if is_new { "Cancel" } else { "Close" }, "ghost"),
            save: kit::button(if is_new { "Add secret" } else { "Save" }, "primary"),
            busy: kit::Busy::new(),
            is_busy: Cell::new(false),
        });

        this.set_mode(mode);
        this.build(held);
        this.connect();
        this.dialog.present(Some(&app.window));
        app.dialog.replace(Some(Rc::clone(&this) as Rc<dyn Editor>));
        match (&this.name, edit) {
            (Name::New(entry), edit) => {
                if let Some(edit) = edit {
                    entry.set_text(&edit.name);
                    this.set_value(edit.value.as_ref());
                    if edit.chose_mode {
                        this.set_mode(edit.mode);
                        this.chose_mode.set(true);
                    }
                    if let Some(reprompt) = edit.reprompt {
                        this.check.set_active(reprompt);
                    }
                    let at = this.vaults.iter().position(|vault| Some(vault) == edit.store.as_ref());
                    this.store.set_selected(at.map_or(0, |at| at as u32 + 1));
                }
                entry.grab_focus();
            }
            (Name::Stored(_), edit) => this.load(edit),
        }
        this.update();
    }

    fn build(self: &Rc<Self>, held: &[Mapping]) {
        let modes = kit::class(kit::row(3, &[]), "modes");
        modes.set_homogeneous(true);
        for (_, button) in &self.modes {
            modes.append(button);
        }
        let body = &self.controls;
        self.app.guard_value(&self.value);
        match &self.name {
            Name::Stored(path) => {
                let (prefix, name) = vault::split_name(path);
                let prefix = kit::wrapped(&format!("{prefix}/"), "path mono");
                let name = kit::wrapped(name, "nm mono");
                let named = kit::icon_button("edit-copy", "Copy the name");
                let (app, full) = (Rc::clone(&self.app), path.clone());
                named.connect_clicked(move |_| app.copy_name(&full));
                let name = kit::row(8, &[name.upcast_ref(), named.upcast_ref()]);
                body.append(&kit::column(1, &[prefix.upcast_ref(), name.upcast_ref()]));
                body.append(&kit::field(&self.value_label, &self.value));
                let generate = kit::generate_button(&self.value, "value");
                let copy = kit::icon_button("edit-copy", "Copy the value");
                let this = Rc::downgrade(self);
                copy.connect_clicked(move |_| {
                    if let Some(this) = this.upgrade() {
                        this.app.copy(&kit::text(&this.value));
                    }
                });
                if let Some(field) = self.value.parent().and_downcast::<gtk::Box>() {
                    field.remove(&self.value);
                    field.append(&kit::row(2, &[self.value.upcast_ref(), generate.upcast_ref(), copy.upcast_ref()]));
                }
            }
            Name::New(entry) => {
                body.append(&kit::label("Add a secret", "sh"));
                let name = kit::field(&kit::label("Name", "fl"), entry);
                name.append(&self.saved_as);
                body.append(&name);
                let value = kit::field(&self.value_label, &self.value);
                value.remove(&self.value);
                let generate = kit::generate_button(&self.value, "value");
                value.append(&kit::row(2, &[self.value.upcast_ref(), generate.upcast_ref()]));
                body.append(&value);
                if !self.vaults.is_empty() {
                    body.append(&kit::field(&kit::label("Store in", "fl"), &self.store));
                }
            }
        }
        body.append(&kit::field(&kit::label("When a command uses it", "fl"), &modes));
        body.append(&self.check);
        if !held.is_empty() {
            body.append(&self.held(held));
        }
        if let Name::Stored(path) = &self.name {
            let state = self.app.vaults().into_iter().find(|(vault, _)| path.split('/').next() == Some(vault));
            if let Some(note) = state.and_then(|(_, state)| kit::state_note(state)) {
                body.append(&kit::wrapped(note, "errt"));
            }
        }
        body.append(&self.problem);
        let foot = kit::row(8, &[]);
        if let Name::Stored(_) = self.name {
            let delete = kit::button("Delete secret", "del");
            let this = Rc::downgrade(self);
            delete.connect_clicked(move |_| {
                if let Some(this) = this.upgrade() {
                    this.ask_delete();
                }
            });
            foot.append(&delete);
            if !self.vaults.is_empty() {
                let move_to = kit::button("Move to…", "ghost");
                let this = Rc::downgrade(self);
                move_to.connect_clicked(move |_| {
                    let Some(this) = this.upgrade() else { return };
                    // A move keeps the stored value, so an unsaved edit has to go first.
                    if this.edit().is_some() {
                        return kit::show_problem(&this.problem, "Save or discard your changes before you move this secret.");
                    }
                    this.dialog.force_close();
                    moving::show(&this.app, &this.path());
                });
                foot.append(&move_to);
            }
        }
        foot.append(&kit::spacer());
        foot.append(&self.close);
        foot.append(&self.save);
        let content = kit::column(18, &[body.upcast_ref(), foot.upcast_ref()]);
        self.busy.controls(&content);
        let content = kit::column(12, &[self.busy.widget.upcast_ref(), content.upcast_ref()]);
        kit::fill_dialog(&self.dialog, &content);
        self.dialog.set_default_widget(Some(&self.save));
    }

    /// The approval in force and the button that ends it.
    fn held(self: &Rc<Self>, held: &[Mapping]) -> gtk::Box {
        let renamed = held.iter().filter(|mapping| !mapping.is_plain());
        let renamed: Vec<_> = renamed.map(|one| format!("${}", one.variable)).collect();
        let text = if renamed.is_empty() { "Allowed until lock".to_owned() } else { format!("Allowed until lock as {}", renamed.join(", ")) };
        let text = kit::wrapped(&text, "okw");
        text.set_hexpand(true);
        let revoke = kit::button("Revoke", "link");
        revoke.set_tooltip_text(Some("Ask again before a command uses it"));
        let line = kit::class(kit::row(8, &[text.upcast_ref(), revoke.upcast_ref()]), "held");
        let (this, hidden) = (Rc::downgrade(self), line.clone());
        revoke.connect_clicked(move |_| {
            let Some(this) = this.upgrade() else { return };
            let hidden = hidden.clone();
            glib::spawn_future_local(async move {
                let name = this.path();
                let revoke = Request::Revoke { name: name.clone() };
                match this.app.send(|_| revoke).await {
                    Ok(_) => {
                        hidden.set_visible(false);
                        this.app.toast(&format!("{name} asks again"));
                        this.app.reload();
                    }
                    Err(error) => this.fail(&error),
                }
            });
        });
        line
    }

    fn connect(self: &Rc<Self>) {
        let update = |this: &Rc<Self>| {
            let this = Rc::downgrade(this);
            move || {
                if let Some(this) = this.upgrade() {
                    this.update();
                }
            }
        };
        let changed = update(self);
        self.value.connect_changed(move |_| changed());
        let changed = update(self);
        let this = Rc::downgrade(self);
        self.store.connect_selected_notify(move |_| {
            // An item of the chosen vault decides the mode that a new secret starts with.
            if let Some(this) = this.upgrade()
                && !this.chose_mode.get()
            {
                this.set_mode(this.app.new_mode(&this.path()));
            }
            changed();
        });
        if let Name::New(entry) = &self.name {
            let field = entry.clone();
            let this = Rc::downgrade(self);
            entry.connect_changed(move |_| {
                field.remove_css_class("err");
                if let Some(this) = this.upgrade() {
                    kit::follow_vault(&field.text(), &this.store, &this.vaults, &this.store_before_name);
                    kit::show_problem(&this.problem, "");
                    if !this.chose_mode.get() {
                        this.set_mode(this.app.new_mode(&this.path()));
                    }
                    this.update();
                }
            });
        }
        let changed = update(self);
        self.check.connect_toggled(move |_| changed());
        for (_, button) in &self.modes {
            let changed = update(self);
            button.connect_toggled(move |_| changed());
            let this = Rc::downgrade(self);
            button.connect_clicked(move |_| {
                if let Some(this) = this.upgrade() {
                    this.chose_mode.set(true);
                }
            });
        }
        let this = Rc::downgrade(self);
        self.close.connect_clicked(move |_| {
            let Some(this) = this.upgrade() else { return };
            if this.is_busy.get() {
                return;
            }
            let says_discard = matches!(this.name, Name::Stored(_)) && this.edit().is_some();
            if says_discard {
                this.dialog.force_close();
            } else {
                this.dialog.close();
            }
        });
        let this = Rc::downgrade(self);
        self.dialog.connect_close_attempt(move |_| {
            if let Some(this) = this.upgrade() {
                this.ask_discard();
            }
        });
        let this = Rc::downgrade(self);
        self.save.connect_clicked(move |_| {
            let Some(this) = this.upgrade() else { return };
            glib::spawn_future_local(async move { this.submit().await });
        });
        // `App` holds the only strong reference, so this ends the dialog.
        let this = Rc::downgrade(self);
        self.dialog.connect_closed(move |_| {
            let Some(this) = this.upgrade() else { return };
            this.app.closed_editor(Rc::as_ptr(&this).cast());
        });
    }

    /// Fetches the stored value, then puts a kept edit on top of it.
    fn load(self: &Rc<Self>, edit: Option<Edit>) {
        self.value.set_sensitive(false);
        self.check.set_sensitive(false);
        for (_, mode) in &self.modes {
            mode.set_sensitive(false);
        }
        let this = Rc::clone(self);
        glib::spawn_future_local(async move {
            let value = match window::value(&this.app, &this.path()).await {
                Ok(value) => value,
                Err(error) => {
                    // The secret can be gone, but the User still wants what they typed.
                    if let Some(edit) = edit {
                        this.set_value(edit.value.as_ref());
                        this.set_mode(edit.mode);
                        if let Some(reprompt) = edit.reprompt {
                            this.check.set_active(reprompt);
                        }
                        this.value.set_sensitive(true);
                    }
                    this.check.set_sensitive(true);
                    for (_, mode) in &this.modes {
                        mode.set_sensitive(true);
                    }
                    this.update();
                    return this.fail(&error);
                }
            };
            this.value.set_text(&value);
            this.stored.replace(Some(value));
            if let Some(edit) = edit {
                this.set_value(edit.value.as_ref());
                this.set_mode(edit.mode);
                if let Some(reprompt) = edit.reprompt {
                    this.check.set_active(reprompt);
                }
            }
            this.value.set_sensitive(true);
            this.check.set_sensitive(true);
            for (_, mode) in &this.modes {
                mode.set_sensitive(true);
            }
            this.value.grab_focus();
            this.value.set_position(-1);
            this.update();
        });
    }

    fn path(&self) -> String {
        match &self.name {
            Name::Stored(path) => path.clone(),
            Name::New(entry) => {
                let name = entry.text().trim().to_owned();
                match self.chosen_vault() {
                    Some(vault) if !name.starts_with(&format!("{vault}/")) => format!("{vault}/{name}"),
                    Some(_) => name,
                    None => vault::full_name(&name),
                }
            }
        }
    }

    fn chosen_vault(&self) -> Option<&String> {
        self.vaults.get((self.store.selected() as usize).checked_sub(1)?)
    }

    fn mode(&self) -> Mode {
        let active = self.modes.iter().find(|(_, button)| button.is_active());
        active.map_or(self.stored_mode, |(mode, _)| *mode)
    }

    fn set_mode(&self, mode: Mode) {
        for (one, button) in &self.modes {
            button.set_active(*one == mode);
        }
    }

    fn set_value(&self, value: Option<&Secret>) {
        if let Some(value) = value {
            self.value.set_text(value);
        }
    }

    fn has_new_value(&self) -> bool {
        match (&self.name, &*self.stored.borrow()) {
            (Name::Stored(_), Some(stored)) => *stored != kit::text(&self.value),
            (_, None) | (Name::New(_), _) => !self.value.text().is_empty(),
        }
    }

    fn edit(&self) -> Option<Edit> {
        let is_new = matches!(self.name, Name::New(_));
        let name = match &self.name {
            Name::Stored(path) => path.clone(),
            Name::New(entry) => entry.text().trim().to_owned(),
        };
        let is_other = self.mode() != self.stored_mode || self.check.is_active() != self.stored_check;
        let is_changed = if is_new { self.has_new_value() || !name.is_empty() } else { self.has_new_value() || is_other };
        is_changed.then(|| Edit {
            is_new,
            name,
            value: self.has_new_value().then(|| kit::text(&self.value)),
            mode: self.mode(),
            reprompt: self.check_change(),
            store: self.chosen_vault().cloned(),
            chose_mode: self.chose_mode.get(),
        })
    }

    fn check_change(&self) -> Option<bool> {
        let is_checked = self.check.is_active();
        (is_checked != self.stored_check).then_some(is_checked)
    }

    fn update(&self) {
        self.dialog.set_can_close(self.edit().is_none() && !self.is_busy.get());
        let is_ready = match &self.name {
            Name::Stored(_) => {
                let is_changed = self.edit().is_some();
                let new = self.has_new_value();
                let label = if new { "New value, not saved" } else { "Value" };
                self.value_label.set_label(label);
                self.close.set_label(if is_changed { "Discard" } else { "Close" });
                is_changed
            }
            Name::New(entry) => {
                let typed = entry.text();
                let typed = typed.trim();
                let path = self.path();
                let named = self.vaults.iter().find(|vault| typed.starts_with(&format!("{vault}/")));
                self.saved_as.set_label(&match named {
                    Some(vault) => format!("Goes to {vault}, because the name starts with {vault}/"),
                    None => format!("Saved as {path}"),
                });
                self.saved_as.set_visible(named.is_some() || !typed.is_empty() && self.chosen_vault().is_some() && path != typed);
                !typed.is_empty() && self.has_new_value()
            }
        };
        self.save.set_sensitive(is_ready && !self.is_busy.get());
    }

    fn fail(&self, error: &Error) {
        kit::show_problem(&self.problem, &kit::sentence(&error.message));
        if let Name::New(name) = &self.name
            && error.message.contains("not a secret name")
        {
            name.add_css_class("err");
            name.grab_focus();
            name.select_region(0, -1);
        } else if !self.value.grab_focus() {
            // The controls that were off lost the focus, without which Escape does nothing.
            self.close.grab_focus();
        }
    }

    async fn submit(self: &Rc<Self>) {
        if self.is_busy.get() {
            return;
        }
        self.is_busy.set(true);
        kit::show_problem(&self.problem, "");
        self.update();
        let message = format!("Saved {}", self.path());
        self.perform("Saving…", self.save(), message).await;
    }

    async fn perform(self: &Rc<Self>, label: &str, request: impl std::future::Future<Output = Result<()>>, message: String) {
        let result = self.busy.run(label, request).await;
        self.is_busy.set(false);
        self.update();
        match result {
            Ok(()) => {
                self.dialog.force_close();
                self.app.toast(&message);
                self.app.reload();
            }
            Err(error) => self.fail(&error),
        }
    }

    async fn save(self: &Rc<Self>) -> Result<()> {
        let (name, mode) = (self.path(), self.mode());
        let is_new = matches!(self.name, Name::New(_));
        let value = self.has_new_value().then(|| kit::text(&self.value));
        // An untouched default stays unsent, so the daemon applies the item it holds now.
        let is_chosen = if is_new { self.chose_mode.get() } else { mode != self.stored_mode };
        let mode = is_chosen.then_some(mode);
        let reprompt = self.check_change();
        let set = |password| Request::Save { name: name.clone(), value: value.clone(), mode, reprompt, password, new_password: None };
        let reply = if is_new { self.app.store_new(set).await? } else { self.app.send(set).await? };
        match reply {
            Reply::Done | Reply::Replaced => {}
            Reply::Need(Need::PasswordToReplace) => {
                return Err(Error::needs_fix(format!("{name} already exists. Open it in the list to change it")));
            }
            _ => return Err(Error::version_mismatch()),
        }
        if let Some(value) = value {
            self.stored.replace(Some(value));
        }
        Ok(())
    }

    fn ask_discard(self: &Rc<Self>) {
        if self.is_busy.get() {
            return;
        }
        let (heading, body) = match &self.name {
            Name::Stored(path) => ("Discard the changes?", format!("{path} keeps its old value and mode.")),
            Name::New(_) => ("Discard the new secret?", "It is not in the vault yet.".to_owned()),
        };
        let alert = kit::alert(heading, &body, "Discard");
        alert.set_response_label("cancel", "Keep editing");
        alert.set_response_appearance("ok", adw::ResponseAppearance::Destructive);
        let this = Rc::downgrade(self);
        alert.connect_response(Some("ok"), move |_, _| {
            if let Some(this) = this.upgrade() {
                this.dialog.force_close();
            }
        });
        alert.present(Some(&self.dialog));
    }

    fn ask_delete(self: &Rc<Self>) {
        if self.is_busy.get() {
            return;
        }
        let path = self.path();
        let (prefix, name) = vault::split_name(&path);
        let body = format!("It is in {prefix}/. Commands that name it will fail. There is no undo.");
        let alert = kit::alert(&format!("Delete {name}?"), &body, "Delete secret");
        alert.set_response_appearance("ok", adw::ResponseAppearance::Destructive);
        let this = Rc::downgrade(self);
        alert.connect_response(Some("ok"), move |_, _| {
            let Some(this) = this.upgrade() else { return };
            if this.is_busy.replace(true) {
                return;
            }
            this.update();
            let name = this.path();
            let message = format!("Deleted {name}");
            let remove = move |password| Request::Remove { name: name.clone(), password };
            let app = Rc::clone(&this.app);
            glib::spawn_future_local(async move {
                this.perform("Deleting…", async move { app.send(remove).await.map(|_| ()) }, message).await;
            });
        });
        alert.present(Some(&self.dialog));
    }
}

impl Editor for Dialog {
    fn unsaved(&self) -> Option<app::Edit> {
        self.edit().map(app::Edit::Secret)
    }
}
